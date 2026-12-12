package traffic

// 트래픽은 시간/용량에 따라 회수(증거 모드).
//
// 녹화 저장소는 디스크 증가의 주요 원인입니다: 각 MITM 교환은 인덱스 행 + 가능한 blob을 기록합니다.
// 전체 모드에서는 서버 측이 PostgreSQL 보호 집합을 채운 뒤 DeleteUnreferencedBefore를 호출합니다;
// 증거 모드(취약점/증거 관련 트래픽만 장기 보존)는 여기 진입점을 사용:
//   - PruneUnpinnedBefore: cutoff 이전이면서 evidence_pins가 없는 교환 삭제;
//   - PruneUnpinnedToSize: 용량 초과 시 가장 오래된 것 우선으로 바인딩되지 않은 레코드를 삭제합니다.
//
// pin은 증거가 저장될 때 기록되며, 서버는 점검 전에 PostgreSQL 보호 세트로 백필합니다. 어느 단계에서든
// 실패하면 모두 이번 라운드 정리를 중단합니다(fail closed). '보호 집합을 읽을 수 없음'을 '보호 없음'으로 절대 간주하지 않습니다.

import (
	"fmt"
	"io/fs"
	"log"
	"path/filepath"
	"strings"
)

// TrafficStats는 저장 페이지 표시용 경량 통계이다.
type TrafficStats struct {
	IndexBytes int64 `json:"index_bytes"`
	BlobBytes  int64 `json:"blob_bytes"`
	Exchanges  int64 `json:"exchanges"`
	OldestTS   int64 `json:"oldest_ts"`
	NewestTS   int64 `json:"newest_ts"`
}

// BlobBytes는 콘텐츠 주소 지정 blob 디렉터리가 차지하는 바이트 수를 반환합니다(두 가지 과거 계층형 레이아웃 포함).
func (t *Traffic) BlobBytes() int64 {
	if t == nil {
		return 0
	}
	root := filepath.Join(t.dir, "_blobs")
	var total int64
	_ = filepath.WalkDir(root, func(_ string, d fs.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil {
			total += info.Size()
		}
		return nil
	})
	return total
}

// Stats는 인덱스/blob/항목 수와 시간 범위를 집계합니다. 조회 실패 시 이미 확보한 디스크 크기를 반환합니다.
func (t *Traffic) Stats() (TrafficStats, error) {
	if t == nil {
		return TrafficStats{}, nil
	}
	st := TrafficStats{IndexBytes: t.indexBytes(), BlobBytes: t.BlobBytes()}
	var oldest, newest *int64
	if err := t.db.QueryRow(`SELECT count(*), min(ts), max(ts) FROM exchanges`).Scan(&st.Exchanges, &oldest, &newest); err != nil {
		return st, err
	}
	if oldest != nil {
		st.OldestTS = *oldest
	}
	if newest != nil {
		st.NewestTS = *newest
	}
	return st, nil
}

// PruneUnpinnedBefore removes exchanges older than cutoff that no finding has
// pinned. Evidence-only capture uses this instead of PruneBefore: findings keep
// their own snapshot copy, and the pin keeps the original searchable.
func (t *Traffic) PruneUnpinnedBefore(cutoffUnix int64) (int64, error) {
	if t == nil {
		return 0, nil
	}
	return t.pruneUnpinned(cutoffUnix, 0)
}

// PruneUnpinnedToSize deletes the oldest unpinned exchanges until the index and
// blob files fall under maxBytes. Pinned (evidence-referenced) rows are never
// selected, so the cap can be exceeded when evidence itself is larger.
func (t *Traffic) PruneUnpinnedToSize(maxBytes int64) (int64, error) {
	if t == nil || maxBytes <= 0 {
		return 0, nil
	}
	return t.pruneUnpinned(0, maxBytes)
}

func (t *Traffic) pruneUnpinned(cutoffUnix, maxBytes int64) (int64, error) {
	t.CancelReclaim()
	var total int64
	for batch := 0; batch < 512; batch++ {
		if maxBytes > 0 && batch%10 == 0 {
			st, err := t.Stats()
			if err != nil {
				return total, err
			}
			if st.IndexBytes+st.BlobBytes <= maxBytes {
				break
			}
		}
		t.wmu.Lock()
		ids, err := t.pickUnpinnedIDs(cutoffUnix, 500)
		if err == nil && len(ids) > 0 {
			err = t.deleteIDsLocked(ids)
		}
		t.wmu.Unlock()
		if err != nil {
			return total, err
		}
		if len(ids) == 0 {
			break
		}
		total += int64(len(ids))
	}
	if total > 0 {
		t.wmu.Lock()
		if err := t.gcBlobs(); err != nil {
			log.Printf("[traffic] 증거 모드에서 blob 회수 실패: %v", err)
		}
		t.wmu.Unlock()
		t.reclaim()
	}
	return total, nil
}

func (t *Traffic) pickUnpinnedIDs(cutoffUnix int64, limit int) ([]string, error) {
	q := `SELECT e.id FROM exchanges e
WHERE NOT EXISTS (SELECT 1 FROM evidence_pins p WHERE p.exchange_id=e.id)
  AND COALESCE(e.ts,0) > 0`
	args := []any{}
	if cutoffUnix > 0 {
		q += ` AND e.ts < ?`
		args = append(args, cutoffUnix)
	}
	q += ` ORDER BY e.ts ASC, e.id ASC LIMIT ?`
	args = append(args, limit)
	rows, err := t.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]string, 0, limit)
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// deleteIDsLocked removes one bounded batch. Caller holds wmu.
func (t *Traffic) deleteIDsLocked(ids []string) error {
	if len(ids) == 0 {
		return nil
	}
	placeholders := make([]string, len(ids))
	args := make([]any, len(ids))
	for i, id := range ids {
		placeholders[i] = "?"
		args[i] = id
	}
	in := strings.Join(placeholders, ",")
	tx, err := t.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if t.fts {
		if _, err := tx.Exec(`DELETE FROM ex_fts WHERE rowid IN (SELECT rowid FROM exchanges WHERE id IN (`+in+`))`, args...); err != nil {
			return fmt.Errorf("증거 모드에서 전체 텍스트 인덱스 삭제: %w", err)
		}
	}
	if _, err := tx.Exec(`DELETE FROM exchange_bodies WHERE id IN (`+in+`)`, args...); err != nil {
		return fmt.Errorf("증거 모드 본문 삭제: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM blob_refs WHERE exchange_id IN (`+in+`)`, args...); err != nil {
		return fmt.Errorf("증거 모드에서 blob 참조 삭제: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM evidence_pins WHERE exchange_id IN (`+in+`)`, args...); err != nil {
		return fmt.Errorf("증거 모드 삭제 표시: %w", err)
	}
	if _, err := tx.Exec(`DELETE FROM exchanges WHERE id IN (`+in+`)`, args...); err != nil {
		return fmt.Errorf("증거 모드 인덱스 행 삭제: %w", err)
	}
	return tx.Commit()
}

// PreviewUnpinnedBefore is the read-only dry-run used by the storage page.
func (t *Traffic) PreviewUnpinnedBefore(cutoffUnix int64) (int64, error) {
	if t == nil {
		return 0, nil
	}
	var n int64
	err := t.db.QueryRow(`SELECT count(*) FROM exchanges e
WHERE COALESCE(e.ts,0) > 0 AND e.ts < ?
  AND NOT EXISTS (SELECT 1 FROM evidence_pins p WHERE p.exchange_id=e.id)`, cutoffUnix).Scan(&n)
	return n, err
}
