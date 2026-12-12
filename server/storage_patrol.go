package server

// 스토리지 점검: 'DB 행은 이미 없고 디스크/감사 테이블에는 남아 있는' 잔여물 정리.
//
// 이 잔여물은 이전 버전이나 크래시로 중단된 비동기 정리에서 발생하며, 정상 삭제 경로의 일부가 아님:
//   - data/tasks/<id>: 작업 행이 더 이상 존재하지 않음(보관 작업에는 행이 남아 있어 고아로 간주되지 않음);
//   - data/sessions/conv-<id>: 세션 행이 더 이상 존재하지 않음;
//   - data/transcripts/conv-<id>.jsonl / exp<id>-*.jsonl: 해당 행이 더 이상 존재하지 않음;
//   - llm_records.task_id가 삭제된 작업을 가리킴(비동기 LLM 정리 크래시 후 소량 잔여).
//
// 24시간 보호 창으로 진행 중인 생성/삭제와의 경쟁을 피한다; 모든 삭제는 data 디렉터리 내로 제한된다.

import (
	"context"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	pgdb "github.com/chu0119/pojun/db"
)

type orphanPruneStats struct {
	Files int
	Bytes int64
}

// orphanGrace keeps freshly created/deleted paths out of the patrol: a task row
// may be committed a moment after its workspace directory appears.
const orphanGrace = 24 * time.Hour

func (s *Server) pruneOrphanStorage(ctx context.Context, dryRun bool) (orphanPruneStats, error) {
	var stats orphanPruneStats
	if s == nil || s.m == nil || s.m.pg == nil {
		return stats, nil
	}
	root := s.m.dir
	if root == "" {
		return stats, nil
	}
	tasks, err := int64Set(ctx, s.m.pg, `SELECT id FROM tasks`)
	if err != nil {
		return stats, fmt.Errorf("작업 목록 읽기: %w", err)
	}
	explorations, err := int64Set(ctx, s.m.pg, `SELECT id FROM explorations`)
	if err != nil {
		return stats, fmt.Errorf("탐색 목록 읽기: %w", err)
	}
	conversations, err := int64Set(ctx, s.m.pg, `SELECT id FROM conversations`)
	if err != nil {
		return stats, fmt.Errorf("세션 목록 읽기: %w", err)
	}
	cutoff := time.Now().Add(-orphanGrace)

	var firstErr error
	remove := func(path string) {
		size, files := pathFootprint(path)
		if !dryRun {
			if err := os.RemoveAll(path); err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("고아 %s 삭제: %w", filepath.Base(path), err)
				}
				return
			}
		}
		stats.Files += files
		stats.Bytes += size
	}
	oldEnough := func(path string) bool {
		info, err := os.Lstat(path)
		return err == nil && info.ModTime().Before(cutoff)
	}

	if entries, err := os.ReadDir(filepath.Join(root, "tasks")); err == nil {
		for _, entry := range entries {
			if !pathInsideDir(root, filepath.Join(root, "tasks", entry.Name())) {
				continue
			}
			id, perr := strconv.ParseInt(entry.Name(), 10, 64)
			if perr != nil || tasks[id] {
				continue
			}
			path := filepath.Join(root, "tasks", entry.Name())
			if oldEnough(path) {
				remove(path)
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(root, "sessions")); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			if !strings.HasPrefix(name, "conv-") {
				continue
			}
			id, perr := strconv.ParseInt(strings.TrimPrefix(name, "conv-"), 10, 64)
			if perr != nil || conversations[id] {
				continue
			}
			path := filepath.Join(root, "sessions", name)
			if !pathInsideDir(root, path) {
				continue
			}
			if oldEnough(path) {
				remove(path)
			}
		}
	}
	if entries, err := os.ReadDir(filepath.Join(root, "transcripts")); err == nil {
		for _, entry := range entries {
			name := entry.Name()
			path := filepath.Join(root, "transcripts", name)
			if !pathInsideDir(root, path) {
				continue
			}
			orphan := false
			switch {
			case strings.HasPrefix(name, "conv-") && strings.HasSuffix(name, ".jsonl"):
				id, perr := strconv.ParseInt(strings.TrimSuffix(strings.TrimPrefix(name, "conv-"), ".jsonl"), 10, 64)
				orphan = perr == nil && !conversations[id]
			case strings.HasPrefix(name, "exp") && strings.HasSuffix(name, ".jsonl"):
				rest := strings.TrimPrefix(name, "exp")
				if i := strings.IndexByte(rest, '-'); i > 0 {
					id, perr := strconv.ParseInt(rest[:i], 10, 64)
					orphan = perr == nil && !explorations[id]
				}
			}
			if orphan && oldEnough(path) {
				remove(path)
			}
		}
	}
	if !dryRun {
		if _, err := s.m.pg.DeleteOrphanLLMRecords(ctx, 1000); err != nil {
			return stats, fmt.Errorf("고아 LLM 감사 정리: %w", err)
		}
	}
	return stats, firstErr
}

func int64Set(ctx context.Context, pg *pgdb.DB, query string) (map[int64]bool, error) {
	rows, err := pg.QueryContext(ctx, query)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make(map[int64]bool)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out[id] = true
	}
	return out, rows.Err()
}

func pathFootprint(path string) (int64, int) {
	var size int64
	var files int
	_ = filepath.WalkDir(path, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if info, ierr := d.Info(); ierr == nil {
			size += info.Size()
			files++
		}
		return nil
	})
	return size, files
}
