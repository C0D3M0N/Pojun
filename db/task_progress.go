package db

import (
	"database/sql"
	"errors"
	"time"
)

// TaskProgress는 한 작업의 자동 마무리 진행 스냅샷입니다(v0.5.0). 각 일반 계획 라운드는 엔진에 의해
// 한 번 기록합니다; idle_rounds가 연속으로 0 증가 상태로 임계값에 도달하고 frontier가 고갈되면 자동으로 마무리합니다.
type TaskProgress struct {
	TaskID       string    `json:"task_id"`
	RoundNo      int64     `json:"round_no"`
	IdleRounds   int       `json:"idle_rounds"`
	FactCount    int64     `json:"fact_count"`
	FindingCount int64     `json:"finding_count"`
	TestedCount  int64     `json:"tested_count"`
	UpdatedAt    time.Time `json:"updated_at"`
}

// RecordTaskProgress는 한 라운드의 진행 상황을 기록합니다. round는 반드시 단조 증가해야 합니다: 늦게 도착한 이전 라운드(round <=
// 기록된 값)은 현재 idle을 그대로 반환하고 중복 계산하지 않습니다. 카운트 중 하나라도 증가 → idle 0; 아니면 +1.
func (d *DB) RecordTaskProgress(taskID string, round, facts, findings, tested int64) (int, error) {
	var idle int
	err := d.QueryRow(`
INSERT INTO task_progress(task_id,round_no,idle_rounds,fact_count,finding_count,tested_count,updated_at)
VALUES($1,$2,0,$3,$4,$5,now())
ON CONFLICT (task_id) DO UPDATE SET
    idle_rounds = CASE
        WHEN EXCLUDED.round_no <= task_progress.round_no THEN task_progress.idle_rounds
        WHEN EXCLUDED.fact_count    > task_progress.fact_count
          OR EXCLUDED.finding_count > task_progress.finding_count
          OR EXCLUDED.tested_count  > task_progress.tested_count THEN 0
        ELSE task_progress.idle_rounds + 1
    END,
    fact_count = CASE
        WHEN EXCLUDED.round_no > task_progress.round_no
        THEN GREATEST(task_progress.fact_count, EXCLUDED.fact_count)
        ELSE task_progress.fact_count END,
    finding_count = CASE
        WHEN EXCLUDED.round_no > task_progress.round_no
        THEN GREATEST(task_progress.finding_count, EXCLUDED.finding_count)
        ELSE task_progress.finding_count END,
    tested_count = CASE
        WHEN EXCLUDED.round_no > task_progress.round_no
        THEN GREATEST(task_progress.tested_count, EXCLUDED.tested_count)
        ELSE task_progress.tested_count END,
    round_no = GREATEST(task_progress.round_no, EXCLUDED.round_no),
    updated_at = now()
RETURNING idle_rounds`, taskID, round, facts, findings, tested).Scan(&idle)
	return idle, err
}

// GetTaskProgress는 진행 스냅샷을 읽습니다(없으면 nil, nil 반환).
func (d *DB) GetTaskProgress(taskID string) (*TaskProgress, error) {
	var p TaskProgress
	err := d.QueryRow(`
SELECT task_id,round_no,idle_rounds,fact_count,finding_count,tested_count,updated_at
FROM task_progress WHERE task_id=$1`, taskID).
		Scan(&p.TaskID, &p.RoundNo, &p.IdleRounds, &p.FactCount, &p.FindingCount, &p.TestedCount, &p.UpdatedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	return &p, nil
}

// ResetTaskProgress는 idle을 0으로 초기화합니다(새 목표/힌트 추가, 작업 부활 시 호출). 카운트 기준선은 유지하며,
// 다음 라운드에서는 증가가 없더라도 0부터 다시 누적할 뿐이다.
func (d *DB) ResetTaskProgress(taskID string) error {
	_, err := d.Exec(`UPDATE task_progress SET idle_rounds=0, updated_at=now() WHERE task_id=$1`, taskID)
	return err
}

// DeleteTaskProgress는 작업 삭제 시 정리합니다.
func (d *DB) DeleteTaskProgress(taskID string) error {
	_, err := d.Exec(`DELETE FROM task_progress WHERE task_id=$1`, taskID)
	return err
}

// CountExplorationProgress는 특정 탐색 그래프의 fact/finding 수를 정확히 집계합니다(목록 상한 미사용).
func (d *DB) CountExplorationProgress(expID int64) (facts, findings int64, err error) {
	err = d.QueryRow(`
SELECT COUNT(*) FILTER (WHERE kind='fact'), COUNT(*) FILTER (WHERE kind='finding')
FROM exploration_nodes WHERE exploration_id=$1`, expID).Scan(&facts, &findings)
	return
}

// ResetPlannerRoundForRevival은 작업의 계획 라운드 번호를 0으로 만듭니다(최종 상태 부활 전용).
// 메모리 내 plannerRound는 되살아날 때 이미 0으로 초기화되었습니다; task_progress.round_no가 여전히 이전 생명 주기의 값이라면
// (예: 80), RecordTaskProgress의 round_no<=이전 값 가드는 idle_rounds를 계속 0에 머물게 한다,
// auto_idle/auto_coverage는 되살아난 작업에 대해 이전 예산 주기 전체 동안 조용히 무효화된다.
func (d *DB) ResetPlannerRoundForRevival(taskID string) error {
	_, err := d.Exec(`UPDATE task_progress SET round_no = 0 WHERE task_id = $1`, taskID)
	return err
}
