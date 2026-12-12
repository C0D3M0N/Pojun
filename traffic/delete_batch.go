package traffic

// 지정한 host의 트래픽을 일괄 삭제합니다.
//
// 이전 경로 StageDeleteHostsExact는 PostgreSQL 작업 트랜잭션에 맞추기 위해 전체 삭제를 넣습니다.
// 하나의 SQLite 트랜잭션에서. 10만여 건의 교환과 10여 GB 본문을 단일 트랜잭션으로 커밋하면 전체 DB
// checkpoint는 PG 트랜잭션을 장시간 점유할 뿐 아니라 WAL이 통제 불가능하게 증가하게 합니다. 여기서는 다음과 같이 변경합니다:
//   - 배치당 최대 2000건, 독립 트랜잭션, 커밋 후 쓰기 잠금 해제;
//   - 각 배치 전에 ts <= cutoff로 제한하며, 삭제 시작 후 새로 기록된 트래픽은 절대 건드리지 않습니다;
//   - host 소유권을 주기적으로 재확인하고, 다른 살아 있는 작업이 인수한 host는 즉시 삭제 집합에서 제거;
//   - 각 배치 커밋 후 PASSIVE checkpoint를 한 번 수행하고, 종료 시 TRUNCATE하여 WAL이 무한히 커지는 것을 방지합니다.

import (
	"context"
	"database/sql"
	"fmt"
	"log"
	"math"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// HostGuard returns the subset of hosts that are still safe to delete. The
// worker supplies a PostgreSQL ownership re-check; nil means "no re-check".
type HostGuard func(ctx context.Context, hosts []string) (map[string]bool, error)

const (
	hostDeleteGuardEvery = 20
	// Checkpoint after every batch: the recorder's own connections still use
	// wal_autocheckpoint=1000, and a small WAL means a recorder commit never
	// triggers a multi-hundred-MB checkpoint in the middle of the cleanup.
	hostDeleteCheckpointEvery = 1
)

// var so tests can shrink it; production uses 2000 rows per SQLite transaction.
var hostDeleteBatchSize = 2000

// DeleteHostsBatched removes traffic for the given hosts in bounded SQLite
// transactions. cutoff is the unix second when the delete was requested; rows
// recorded after it are never touched, so a task that starts on the same host
// after the deletion keeps its fresh traffic.
func (t *Traffic) DeleteHostsBatched(ctx context.Context, hosts []string, cutoff int64, guard HostGuard, progress func(done, total int64)) (int64, error) {
	if t == nil || len(hosts) == 0 {
		return 0, nil
	}
	// A background reclaim may be holding wmu for up to one 60s chunk; stop it
	// now so the first batch does not wait a minute for a page move.
	t.CancelReclaim()
	if cutoff <= 0 {
		cutoff = math.MaxInt64
	}
	unique := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for _, raw := range hosts {
		host := strings.ToLower(strings.TrimSpace(raw))
		if host == "" {
			continue
		}
		if _, ok := seen[host]; ok {
			continue
		}
		seen[host] = struct{}{}
		unique = append(unique, host)
	}
	if len(unique) == 0 {
		return 0, nil
	}

	conn, err := t.db.Conn(ctx)
	if err != nil {
		return 0, fmt.Errorf("트래픽 저장소 연결 가져오기: %w", err)
	}
	defer func() {
		// PRAGMA is per physical connection: leaving autocheckpoint off would
		// silently change every later writer that reuses this connection.
		restoreCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, _ = conn.ExecContext(restoreCtx, `PRAGMA wal_autocheckpoint=1000`)
		cancel()
		_ = conn.Close()
	}()
	if _, err := conn.ExecContext(ctx, `PRAGMA wal_autocheckpoint=0`); err != nil {
		return 0, fmt.Errorf("자동 checkpoint 끄기: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `PRAGMA busy_timeout=10000`); err != nil {
		return 0, fmt.Errorf("busy_timeout 설정: %w", err)
	}

	// The host set lives in a TEMP table on this dedicated connection. It
	// survives across the per-batch transactions below and disappears with it.
	if _, err := conn.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS _cleanup_hosts(host TEXT PRIMARY KEY)`); err != nil {
		return 0, fmt.Errorf("삭제 대기 host 테이블 생성: %w", err)
	}
	if _, err := conn.ExecContext(ctx, `DELETE FROM _cleanup_hosts`); err != nil {
		return 0, err
	}
	for i := 0; i < len(unique); i += 300 {
		end := min(i+300, len(unique))
		chunk := unique[i:end]
		args := make([]any, len(chunk))
		placeholders := make([]string, len(chunk))
		for j, host := range chunk {
			args[j] = host
			placeholders[j] = "(?)"
		}
		q := `INSERT OR IGNORE INTO _cleanup_hosts(host) VALUES ` + strings.Join(placeholders, ",")
		if _, err := conn.ExecContext(ctx, q, args...); err != nil {
			return 0, fmt.Errorf("삭제 대기 host 등록: %w", err)
		}
	}
	if _, err := conn.ExecContext(ctx, `CREATE TEMP TABLE IF NOT EXISTS _del_ids(rowid INTEGER PRIMARY KEY, id TEXT)`); err != nil {
		return 0, fmt.Errorf("삭제 대기 행 테이블 생성: %w", err)
	}

	if guard != nil {
		if err := trimBlockedHosts(ctx, conn, guard, unique); err != nil {
			return 0, err
		}
	}

	var total int64
	if err := conn.QueryRowContext(ctx, `
SELECT count(*) FROM exchanges
WHERE COALESCE(ts,0) <= ? AND host IN (SELECT host FROM _cleanup_hosts)`, cutoff).Scan(&total); err != nil {
		return 0, fmt.Errorf("삭제 대기 트래픽 집계: %w", err)
	}
	if total == 0 {
		return 0, nil
	}
	if progress != nil {
		progress(0, total)
	}

	var deleted int64
	for batch := 1; ; batch++ {
		if err := ctx.Err(); err != nil {
			return deleted, err
		}
		if guard != nil && batch%hostDeleteGuardEvery == 0 {
			remaining, err := remainingHosts(ctx, conn)
			if err != nil {
				return deleted, err
			}
			if err := trimBlockedHosts(ctx, conn, guard, remaining); err != nil {
				return deleted, err
			}
			if len(remaining) == 0 {
				break
			}
		}
		n, err := t.deleteHostBatch(ctx, conn, cutoff, hostDeleteBatchSize)
		if err != nil {
			return deleted, err
		}
		if n == 0 {
			break
		}
		deleted += n
		if progress != nil {
			progress(deleted, total)
		}
		if batch%hostDeleteCheckpointEvery == 0 {
			t.checkpointPassive(ctx, conn)
		}
	}

	if deleted > 0 {
		// Blob files are content-addressed and shared across hosts; only a
		// reference sweep after all rows are gone can know which are orphaned.
		t.wmu.Lock()
		gcErr := t.gcBlobs()
		t.wmu.Unlock()
		if gcErr != nil {
			log.Printf("[traffic] 일괄 삭제 후 blob 회수 실패(다음 라운드에서 계속): %v", gcErr)
		}
		t.checkpointTruncateBestEffort(conn)
		// 히스토리 host 디렉터리(구버전이 디스크에 남긴 .http 트리)는 DB 행이 모두 삭제된 후에야 제거할 수 있다.
		// 아직 삭제 대기 집합에 있는 host만 처리합니다: 다른 작업에 인계된 host는 이미 guard가
		// 이동해도 해당 디렉터리는 반드시 보존해야 합니다. 실패해도 디렉터리만 남을 뿐 정확성에는 영향 없습니다.
		remaining, _ := remainingHosts(ctx, conn)
		for _, host := range remaining {
			dir := filepath.Join(t.dir, sanitize(host))
			if !pathWithin(t.dir, dir) {
				continue
			}
			if _, statErr := os.Lstat(dir); statErr == nil {
				if rmErr := os.RemoveAll(dir); rmErr != nil {
					log.Printf("[traffic] 이전 트래픽 디렉터리 %s 삭제 실패: %v", dir, rmErr)
				}
			}
		}
	}
	return deleted, nil
}

func remainingHosts(ctx context.Context, conn *sql.Conn) ([]string, error) {
	rows, err := conn.QueryContext(ctx, `SELECT host FROM _cleanup_hosts`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var host string
		if err := rows.Scan(&host); err != nil {
			return nil, err
		}
		out = append(out, host)
	}
	return out, rows.Err()
}

func trimBlockedHosts(ctx context.Context, conn *sql.Conn, guard HostGuard, hosts []string) error {
	if len(hosts) == 0 {
		return nil
	}
	allowed, err := guard(ctx, hosts)
	if err != nil {
		return fmt.Errorf("host 소유권 재검토: %w", err)
	}
	for _, host := range hosts {
		if allowed[host] {
			continue
		}
		if _, err := conn.ExecContext(ctx, `DELETE FROM _cleanup_hosts WHERE host=?`, host); err != nil {
			return fmt.Errorf("다른 작업이 인수한 host %s 제거: %w", host, err)
		}
	}
	return nil
}

// deleteHostBatch removes at most limit rows in one transaction.
func (t *Traffic) deleteHostBatch(ctx context.Context, conn *sql.Conn, cutoff int64, limit int) (int64, error) {
	t.wmu.Lock()
	defer t.wmu.Unlock()

	tx, err := conn.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	committed := false
	defer func() {
		if !committed {
			_ = tx.Rollback()
		}
	}()
	if _, err := tx.ExecContext(ctx, `DELETE FROM _del_ids`); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `
INSERT OR IGNORE INTO _del_ids(rowid,id)
SELECT rowid,id FROM exchanges
WHERE COALESCE(ts,0) <= ? AND host IN (SELECT host FROM _cleanup_hosts)
LIMIT ?`, cutoff, limit); err != nil {
		return 0, err
	}
	var n int64
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM _del_ids`).Scan(&n); err != nil {
		return 0, err
	}
	if n == 0 {
		if err := tx.Commit(); err != nil {
			return 0, err
		}
		committed = true
		return 0, nil
	}
	if t.fts {
		if _, err := tx.ExecContext(ctx, `DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM _del_ids)`); err != nil {
			return 0, fmt.Errorf("전문 인덱스 삭제: %w", err)
		}
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exchange_bodies WHERE id IN (SELECT id FROM _del_ids)`); err != nil {
		return 0, fmt.Errorf("본문 삭제: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM blob_refs WHERE exchange_id IN (SELECT id FROM _del_ids)`); err != nil {
		return 0, fmt.Errorf("blob 참조 삭제: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM evidence_pins WHERE exchange_id IN (SELECT id FROM _del_ids)`); err != nil {
		return 0, fmt.Errorf("증거 마커 삭제: %w", err)
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM exchanges WHERE rowid IN (SELECT rowid FROM _del_ids)`); err != nil {
		return 0, fmt.Errorf("인덱스 행 삭제: %w", err)
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	committed = true
	return n, nil
}

// checkpointPassive is called outside wmu: checkpointing copies WAL frames back
// into the database and must not stall the recorder. busy_timeout makes a
// reader-held checkpoint give up instead of blocking the cleanup worker.
func (t *Traffic) checkpointPassive(ctx context.Context, conn *sql.Conn) {
	ckCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ckCtx, `PRAGMA wal_checkpoint(PASSIVE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		log.Printf("[traffic] checkpoint 일괄 삭제 실패(다음 라운드에 계속): %v", err)
	}
}

func (t *Traffic) checkpointTruncateBestEffort(conn *sql.Conn) {
	ckCtx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	var busy, logFrames, checkpointed int
	if err := conn.QueryRowContext(ckCtx, `PRAGMA wal_checkpoint(TRUNCATE)`).Scan(&busy, &logFrames, &checkpointed); err != nil {
		log.Printf("[traffic] 일괄 삭제 후 WAL 잘라내기 실패(다음 라운드에 계속): %v", err)
		return
	}
	if busy != 0 {
		log.Printf("[traffic] 일괄 삭제 후 WAL 잘림이 사용 중입니다(busy=%d log=%d checkpointed=%d)", busy, logFrames, checkpointed)
	}
}
