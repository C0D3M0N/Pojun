package db

// LLM 감사 보존 거버넌스.
//
// llm_records는 문제 해결용 보조 감사이며 증거가 아닙니다: 요청/응답 본문을 저장하며 장기적으로 증가만 합니다
// 줄이지 않으면 저장소가 커지고 민감한 내용이 권한 창을 넘어섭니다. 여기서 두 개의 제한된 진입점을 제공하며 서버 측이
// 보존 점검은 설정에 따라 호출됩니다:
//   - PruneLLMRecordsBefore: ts가 cutoff보다 이른 레코드를 삭제합니다;
//   - TrimLLMRecordsToMaxRows: 전체 행 수가 상한을 넘으면 가장 오래된 것부터 삭제합니다.
//
// 둘 다 배치 단위로 삭제하며, 각 배치는 독립 트랜잭션이라 대형 테이블 작업이 분 단위 장기 트랜잭션으로 끌리지 않습니다.

import (
	"context"
	"fmt"
	"time"
)

// PruneLLMRecordsBefore deletes at most batch rows older than cutoff and returns
// the number removed. Callers loop until fewer than batch rows are returned.
func (d *DB) PruneLLMRecordsBefore(ctx context.Context, cutoff time.Time, batch int) (int64, error) {
	if batch <= 0 {
		batch = 1000
	}
	if cutoff.IsZero() {
		return 0, nil
	}
	res, err := d.ExecContext(ctx, `
DELETE FROM llm_records WHERE id IN (
  SELECT id FROM llm_records WHERE ts < $1 ORDER BY id LIMIT $2
)`, cutoff, batch)
	if err != nil {
		return 0, fmt.Errorf("만료된 LLM 감사 삭제: %w", err)
	}
	return res.RowsAffected()
}

// TrimLLMRecordsToMaxRows deletes at most batch rows, oldest first, while the
// table holds more than maxRows. It returns the number removed.
func (d *DB) TrimLLMRecordsToMaxRows(ctx context.Context, maxRows int64, batch int) (int64, error) {
	if maxRows <= 0 {
		return 0, nil
	}
	if batch <= 0 {
		batch = 1000
	}
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return total, err
		}
		var n int64
		if err := d.QueryRowContext(ctx, `SELECT count(*) FROM llm_records`).Scan(&n); err != nil {
			return total, err
		}
		excess := n - maxRows
		if excess <= 0 {
			return total, nil
		}
		if int64(batch) > excess {
			batch = int(excess)
		}
		res, err := d.ExecContext(ctx, `
DELETE FROM llm_records WHERE id IN (
  SELECT id FROM llm_records ORDER BY id LIMIT $1
)`, batch)
		if err != nil {
			return total, fmt.Errorf("행 수 상한 기준 LLM 감사 삭제: %w", err)
		}
		removed, _ := res.RowsAffected()
		total += removed
		if removed == 0 {
			return total, nil
		}
	}
}

// DeleteOrphanLLMRecords removes LLM rows whose numeric task id no longer exists.
// Empty/NULL task_id rows (chat calls) are kept. Used by the storage patrol after
// a crash left the asynchronous cleanup half-done.
func (d *DB) DeleteOrphanLLMRecords(ctx context.Context, batch int) (int64, error) {
	if batch <= 0 {
		batch = 1000
	}
	var total int64
	for {
		res, err := d.ExecContext(ctx, `
DELETE FROM llm_records WHERE id IN (
  SELECT r.id FROM llm_records r
  WHERE r.task_id ~ '^[0-9]+$'
    AND NOT EXISTS (SELECT 1 FROM tasks t WHERE t.id::text = r.task_id)
  LIMIT $1)`, batch)
		if err != nil {
			return total, fmt.Errorf("고아 LLM 감사 정리: %w", err)
		}
		n, _ := res.RowsAffected()
		total += n
		if n < int64(batch) {
			return total, nil
		}
		if err := ctx.Err(); err != nil {
			return total, err
		}
	}
}
