package db

import (
	"database/sql"
	"errors"
	"time"
)

// 자율 진행(Autopilot)의 영속 계층: 스위치, deadline 자동 연장 횟수, 이벤트 기록.
// 设计见 docs/自主推进.md / 计划文件。这里只放纯 SQL，判定逻辑在 server/autopilot.go。

// AutopilotTaskState는 한 번의 워치독 스캔에 필요한 모든 신호입니다(단일 쿼리로 N×3회 왕복을 피함).
type AutopilotTaskState struct {
	TaskID         string
	IdleRounds     int
	LastRoundAt    time.Time // task_progress 최근 계획 라운드 시간; 기록 없으면=작업 생성 시간
	Facts          int64
	Findings       int64
	Assets         int64 // 작업 연관 자산 수(와치독은 순수 팩트 수가 아니라 "신규 자산/신규 취약점"으로 진행을 판단)
	GoalsTotal     int
	GoalsMet       int
	OpenIntents    int
	RunningIntents int
}

// Unmet은 목표가 아직 모두 달성되지 않았음을 의미합니다. total=0은 미달성으로 간주합니다(아직 목표가 없으므로 완료로 볼 수 없음).
func (s AutopilotTaskState) Unmet() bool { return s.GoalsMet < s.GoalsTotal || s.GoalsTotal == 0 }

// AutopilotTaskStates는 모든 '자율 진행 중' 작업을 스캔합니다. autopilot 표시가 있는 항목만 반환하며,
// 실행 중이고, 일시정지되지 않았고, 대기열에 없고, 삭제되지 않은 작업 — 워치독 후보 조건과 일치시킨다.
func (d *DB) AutopilotTaskStates() (map[string]AutopilotTaskState, error) {
	rows, err := d.Query(`
SELECT t.id::text,
       COALESCE(p.idle_rounds,0),
       COALESCE(p.updated_at, t.created_at),
       COALESCE(p.fact_count,0),
       COALESCE(p.finding_count,0),
       COALESCE(a.cnt,0),
       COALESCE(g.total,0), COALESCE(g.met,0),
       COALESCE(i.open,0), COALESCE(i.running,0)
FROM tasks t
LEFT JOIN task_progress p ON p.task_id = t.id::text
LEFT JOIN LATERAL (
    SELECT count(*) AS cnt FROM task_asset_links l WHERE l.task_id = t.id
) a ON true
LEFT JOIN LATERAL (
    SELECT count(*) AS total, count(*) FILTER (WHERE n.state='met') AS met
    FROM exploration_nodes n
    WHERE n.exploration_id = t.exploration_id AND n.kind='goal'
) g ON true
LEFT JOIN LATERAL (
    SELECT count(*) FILTER (WHERE n.state='open')    AS open,
           count(*) FILTER (WHERE n.state='running') AS running
    FROM exploration_nodes n
    WHERE n.exploration_id = t.exploration_id AND n.kind='intent'
) i ON true
WHERE t.deleted_at IS NULL AND t.autopilot
  AND t.status='running' AND NOT t.paused AND NOT t.queued`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]AutopilotTaskState{}
	for rows.Next() {
		var s AutopilotTaskState
		if err := rows.Scan(&s.TaskID, &s.IdleRounds, &s.LastRoundAt, &s.Facts, &s.Findings, &s.Assets,
			&s.GoalsTotal, &s.GoalsMet, &s.OpenIntents, &s.RunningIntents); err != nil {
			return nil, err
		}
		out[s.TaskID] = s
	}
	return out, rows.Err()
}

// SetTaskAutopilot은 단일 작업 토글을 영속화한다.
func (d *DB) SetTaskAutopilot(id int64, on bool) error {
	res, err := d.Exec(`UPDATE tasks SET autopilot=$2 WHERE id=$1 AND deleted_at IS NULL`, id, on)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// ExtendTaskDeadline은 "아직 실행 중이며 일시정지되지 않았고 autopilot이며 연장 횟수가 남아 있음" 가드 아래에서
// deadline을 seconds초만큼 미루고 카운트를 누적한다. 새 deadline, 사용 횟수, 성공 여부를 반환한다.
//
// 먼저 읽고 쓰는 대신 단일 guarded UPDATE를 사용하세요: 재시작 후 이전 코디네이터와 새 코디네이터가 동시에 만료될 수 있습니다,
// 하나만 성공할 수 있어 같은 작업이 두 번 연장되는 것을 방지합니다.
func (d *DB) ExtendTaskDeadline(id int64, seconds int, maxExtensions int) (time.Time, int, bool, error) {
	if seconds <= 0 || maxExtensions <= 0 {
		return time.Time{}, 0, false, nil
	}
	var deadline time.Time
	var used int
	// GREATEST(deadline_at, now()): 원래 deadline을 기준으로 뒤로만 더하며, 남은
	// 30분 예산을 now+15로 재설정합니다. 기존 구현은 now()+ext를 사용했으며, worker의 TaskClock은
	// run 시작 시 스냅샷을 찍으며, deadline이 재설정된 뒤에는 긴 체인을 조기에 끊어 버린다(실측에서 다량의 「실행 타임아웃」).
	err := d.QueryRow(`
UPDATE tasks
SET deadline_at = GREATEST(deadline_at, now()) + make_interval(secs => $2::double precision),
    autopilot_extensions = autopilot_extensions + 1
WHERE id=$1 AND deleted_at IS NULL AND status='running' AND NOT paused
  AND autopilot AND autopilot_extensions < $3
RETURNING deadline_at, autopilot_extensions`, id, float64(seconds), maxExtensions).Scan(&deadline, &used)
	if errors.Is(err, sql.ErrNoRows) {
		return time.Time{}, 0, false, nil
	}
	if err != nil {
		return time.Time{}, 0, false, err
	}
	return deadline, used, true, nil
}

// AutopilotEvent는 자율 진행 결정의 기록입니다(작업 상세 페이지/문제 해결용).
type AutopilotEvent struct {
	ID        int64     `json:"id"`
	TaskID    string    `json:"task_id"`
	Kind      string    `json:"kind"`
	Detail    string    `json:"detail"`
	CreatedAt time.Time `json:"created_at"`
}

// InsertAutopilotEvent는 이벤트 하나를 기록합니다. 실패해도 주 흐름을 막지 않습니다(호출자는 로그만 남깁니다).
func (d *DB) InsertAutopilotEvent(taskID, kind, detail string) error {
	_, err := d.Exec(`INSERT INTO autopilot_events(task_id,kind,detail) VALUES($1,$2,$3)`,
		taskID, kind, detail)
	return err
}

// ListAutopilotEvents는 특정 작업의 이벤트를 시간 역순으로 읽는다.
func (d *DB) ListAutopilotEvents(taskID string, limit int) ([]AutopilotEvent, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id, task_id, kind, detail, created_at
FROM autopilot_events WHERE task_id=$1 ORDER BY id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AutopilotEvent
	for rows.Next() {
		var e AutopilotEvent
		if err := rows.Scan(&e.ID, &e.TaskID, &e.Kind, &e.Detail, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// DeleteAutopilotEvents는 작업 하드 삭제 시 정리합니다.
func (d *DB) DeleteAutopilotEvents(taskID string) error {
	_, err := d.Exec(`DELETE FROM autopilot_events WHERE task_id=$1`, taskID)
	return err
}
