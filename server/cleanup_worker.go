package server

// 작업 삭제 후 비동기 정리 worker.
//
// PostgreSQL 트랜잭션은 작업 행 삭제와 작업을 cleanup_jobs에 기록하는 일만 담당합니다; 여기서는 순서대로 가져옵니다
// 작업: 트래픽 인덱스, LLM 감사, 작업 파일을 배치로 모두 정리합니다. 각 배치는 독립적인 소규모 트랜잭션이며, 프로세스
// 크래시 후 작업은 pending으로 돌아가 계속 실행된다; 작업 파일 스테이징 디렉터리에 journal이 있어 재시작 시 작업 행에 따라
// 존재 여부가 '파일 복원'인지 '삭제 계속'인지를 결정합니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/chu0119/pojun/db"
)

type cleanupTrafficPayload struct {
	TaskID        int64    `json:"task_id"`
	ExplorationID int64    `json:"exploration_id"`
	Hosts         []string `json:"hosts"`
	Cutoff        int64    `json:"cutoff"`
}

type cleanupLLMPayload struct {
	TaskID int64 `json:"task_id"`
}

type cleanupFilesPayload struct {
	StageDir string `json:"stage_dir"`
}

const (
	cleanupPollInterval = 2 * time.Second
	cleanupLLMBatch     = 1000
	cleanupJobTimeout   = 2 * time.Hour
)

// var so tests can disable the grace period; production waits a minute so a
// concurrent task that starts on the same host is visible to the guard query.
var cleanupJobGrace = 60 * time.Second

func cleanupTaskLabel(job *pgdb.CleanupJob) string {
	if job == nil || job.TaskID == nil {
		return "-"
	}
	return strconv.FormatInt(*job.TaskID, 10)
}

// startCleanupWorker starts the single cleanup lane. One job at a time is
// deliberate: traffic deletion is disk-bound, and parallel jobs would only
// fight for the same SQLite write lock and PG connection pool.
func (s *Server) startCleanupWorker(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	// Recover before the HTTP listener starts serving: a concurrent user delete
	// could otherwise create a fresh stage directory and this scan would race it.
	if n, err := s.m.pg.RequeueStaleCleanupJobs(ctx); err != nil {
		log.Printf("[cleanup] 시간 초과 작업 회수 실패: %v", err)
	} else if n > 0 {
		log.Printf("[cleanup] 타임아웃 작업 %d개 회수", n)
	}
	s.recoverTaskFileStaging()
	s.pinEvidenceTraffic(ctx)
	s.goBackground(func() {
		ticker := time.NewTicker(cleanupPollInterval)
		defer ticker.Stop()
		for {
			if ctx.Err() != nil {
				return
			}
			if s.runOneCleanupJob(ctx) {
				continue // 큐에 아직 있을 수 있으니 즉시 다음 항목을 가져오세요
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	})
}

// pinEvidenceTraffic backfills evidence pins from PostgreSQL. Evidence-only
// capture must never delete a row a live finding still references, and pins are
// written inside the traffic SQLite database so the pruning path can stay local.
func (s *Server) pinEvidenceTraffic(ctx context.Context) {
	if s == nil || s.m == nil || s.m.traffic == nil || s.m.pg == nil || s.m.TrafficMode() != "evidence" {
		return
	}
	protected, err := s.m.pg.ProtectedTrafficIDs(ctx)
	if err != nil {
		log.Printf("[cleanup] 증거 트래픽 보호 세트 읽기 실패: %v", err)
		return
	}
	if len(protected) == 0 {
		return
	}
	ids := make([]string, 0, len(protected))
	for id := range protected {
		ids = append(ids, id)
	}
	if err := s.m.traffic.PinEvidence(ids); err != nil {
		log.Printf("[cleanup] 증거 트래픽 pin 백필 실패: %v", err)
		return
	}
	log.Printf("[cleanup] 보호된 트래픽 %d건을 표시했습니다. 증거 모드 정리에서는 삭제하지 않습니다", len(ids))
}

func (s *Server) recoverTaskFileStaging() {
	taskExists := func(id string) bool {
		n, err := strconv.ParseInt(id, 10, 64)
		if err != nil || n <= 0 {
			return true // 파싱할 수 없으면 존재로 처리해, 잘못 삭제하기보다 보존하는 쪽을 택한다
		}
		task, err := s.m.pg.GetTask(n)
		if err != nil {
			return true
		}
		return task != nil
	}
	n, err := recoverTaskFileStaging(s.m.dir, taskExists)
	if err != nil {
		log.Printf("[cleanup] 작업 파일 복구 스테이징 완료 %d개, 오류: %v", n, err)
	} else if n > 0 {
		log.Printf("[cleanup] 복구 작업 파일 스테이징 %d개", n)
	}
}

func (s *Server) runOneCleanupJob(parent context.Context) bool {
	job, err := s.m.pg.ClaimCleanupJob(parent, cleanupJobGrace)
	if err != nil {
		log.Printf("[cleanup] 작업 가져오기 실패: %v", err)
		return false
	}
	if job == nil {
		return false
	}
	s.executeCleanupJob(parent, job)
	return true
}

// executeCleanupJob runs one already-claimed job and records its outcome.
func (s *Server) executeCleanupJob(parent context.Context, job *pgdb.CleanupJob) {
	ctx, cancel := context.WithTimeout(parent, cleanupJobTimeout)
	defer cancel()
	start := time.Now()
	log.Printf("[cleanup] start job=%d kind=%s task=%s attempts=%d", job.ID, job.Kind, cleanupTaskLabel(job), job.Attempts)

	var runErr error
	switch job.Kind {
	case "traffic":
		runErr = s.runCleanupTraffic(ctx, job)
	case "llm":
		runErr = s.runCleanupLLM(ctx, job)
	case "files":
		runErr = s.runCleanupFiles(ctx, job)
	default:
		runErr = fmt.Errorf("알 수 없는 정리 유형 %q", job.Kind)
	}
	if runErr != nil {
		log.Printf("[cleanup] failed job=%d kind=%s in %s: %v", job.ID, job.Kind, time.Since(start).Round(time.Millisecond), runErr)
		if err := s.m.pg.FinishCleanupJob(context.Background(), job.ID, runErr.Error()); err != nil {
			log.Printf("[cleanup] 실패 결과 기록 job=%d: %v", job.ID, err)
		}
		return
	}
	if err := s.m.pg.FinishCleanupJob(context.Background(), job.ID, ""); err != nil {
		log.Printf("[cleanup] 완료 결과 기록 job=%d: %v", job.ID, err)
	}
	log.Printf("[cleanup] done job=%d kind=%s in %s", job.ID, job.Kind, time.Since(start).Round(time.Millisecond))
}

func (s *Server) runCleanupTraffic(ctx context.Context, job *pgdb.CleanupJob) error {
	var payload cleanupTrafficPayload
	if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil {
		return fmt.Errorf("트래픽 정리 매개변수 파싱: %w", err)
	}
	if s.m.traffic == nil {
		return nil // 녹화 프록시가 꺼져 있어 원래 정리할 트래픽이 없습니다
	}
	if len(payload.Hosts) == 0 {
		return nil
	}
	guard := func(ctx context.Context, hosts []string) (map[string]bool, error) {
		shared, err := s.m.pg.TrafficHostsStillShared(ctx, payload.TaskID, payload.ExplorationID, hosts)
		if err != nil {
			return nil, err
		}
		allowed := make(map[string]bool, len(hosts))
		for _, host := range hosts {
			if !shared[host] {
				allowed[host] = true
			}
		}
		return allowed, nil
	}
	var lastLog int64
	deleted, err := s.m.traffic.DeleteHostsBatched(ctx, payload.Hosts, payload.Cutoff, guard, func(done, total int64) {
		_ = s.m.pg.UpdateCleanupJobProgress(ctx, job.ID, done, total)
		if done-lastLog >= 20000 {
			lastLog = done
			log.Printf("[cleanup] job=%d 트래픽 %d/%d", job.ID, done, total)
		}
	})
	if err != nil {
		return fmt.Errorf("트래픽 삭제(%d개 삭제됨): %w", deleted, err)
	}
	return nil
}

func (s *Server) runCleanupLLM(ctx context.Context, job *pgdb.CleanupJob) error {
	var payload cleanupLLMPayload
	if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil {
		return fmt.Errorf("LLM 정리 매개변수 파싱: %w", err)
	}
	if payload.TaskID <= 0 {
		return nil
	}
	total, err := s.m.pg.CountLLMRecordsForTask(ctx, payload.TaskID)
	if err != nil {
		return fmt.Errorf("LLM 레코드 집계: %w", err)
	}
	_ = s.m.pg.UpdateCleanupJobProgress(ctx, job.ID, 0, total)
	var done int64
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		n, err := s.m.pg.DeleteLLMRecordsBatch(ctx, payload.TaskID, cleanupLLMBatch)
		if err != nil {
			return fmt.Errorf("LLM 기록 삭제(%d개 삭제됨): %w", done, err)
		}
		done += n
		_ = s.m.pg.UpdateCleanupJobProgress(ctx, job.ID, done, total)
		if n < cleanupLLMBatch {
			return nil
		}
	}
}

func (s *Server) runCleanupFiles(ctx context.Context, job *pgdb.CleanupJob) error {
	var payload cleanupFilesPayload
	if err := json.Unmarshal([]byte(job.Payload), &payload); err != nil {
		return fmt.Errorf("파일 정리 인자 파싱: %w", err)
	}
	if payload.StageDir == "" {
		return nil
	}
	if !validTaskStagingDir(s.m.dir, payload.StageDir) {
		return fmt.Errorf("스테이징 디렉터리 외부의 경로 %q 정리를 거부", payload.StageDir)
	}
	_ = s.m.pg.UpdateCleanupJobProgress(ctx, job.ID, 0, 1)
	if err := os.RemoveAll(payload.StageDir); err != nil {
		return fmt.Errorf("작업 파일 스테이징 삭제 %s: %w", payload.StageDir, err)
	}
	_ = s.m.pg.UpdateCleanupJobProgress(ctx, job.ID, 1, 1)
	return nil
}

// validTaskStagingDir keeps a malformed/attacker-controlled payload from
// turning the cleanup worker into an arbitrary recursive delete. Only direct
// children of <data>/.delete-staging named task-* are accepted.
func validTaskStagingDir(dataDir, raw string) bool {
	base := filepath.Join(dataDir, ".delete-staging")
	abs, err := filepath.Abs(raw)
	if err != nil {
		return false
	}
	baseAbs, err := filepath.Abs(base)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(baseAbs, abs)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") {
		return false
	}
	if strings.ContainsRune(rel, filepath.Separator) {
		return false
	}
	return strings.HasPrefix(filepath.Base(abs), "task-")
}
