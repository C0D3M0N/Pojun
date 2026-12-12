package server

import (
	"testing"
	"time"
)

// TestTerminalRevivalResetsDeadline은 작업 13(2026-11-05) 사고의 회귀 테스트입니다:
//
// 재현: 작업이 11-04에 '모든 대상 달성'으로 done 되었지만 first_run_at/deadline_at
// 여전히 11-04의 8시간 예산에 남아 있음; 11-05 인간이 「심층 취약점」 후속 의도를 제출 → admitTask
// done을 running으로 되살리며, 기존 코드는 timeout에 대해서만 되살릴 때 시계를 재설정합니다 → 되살아난 coordinator
// 만료된 deadline을 읽고 1초 후 다시 마무리(최종 라운드 「새 의도 생성 금지」),
// 사람의 의도가 조용히 무시되어 작업 최종 상태가 timeout이 됩니다.
//
// 수정 후: 모든 종료 상태(done/failed/timeout)가 되살아날 때 first_run_at/deadline_at을 비웁니다,
// Engine per-run 게이트(settling/deadline/stamped/coordStarted)와 남은 항목을 지움
// 마무리 요청을 보류합니다. 다음 실제 실행에서 전체 예산을 다시 확정합니다.
func TestTerminalRevivalResetsDeadline(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	// 동시성 제한을 끕니다: 부활은 바로 시작되고 FIFO에 들어가지 않습니다(이 테스트는 시계/게이트 재설정만 신경 씁니다).
	if err := m.SetConcurrency(false, 0); err != nil {
		t.Fatal(err)
	}

	task, err := m.CreateTask("terminal revival deadline regression", "follow-up must get a fresh budget", nil, 3600, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	defer func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) }()

	// 사고 전 현장 시뮬레이션: 작업이 이미 실행되어(스탬프됨) 모든 목표 달성으로 done 상태가 되었고, deadline도 만료되었습니다.
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatalf("initial stamp: %v", err)
	}
	// 최종 상태는 정식 경로(DB+메모리 동기화)를 타고, 이후 시계를 만료 값으로 바꿉니다.
	if err := m.SetTaskStatus(task.ID, "done"); err != nil {
		t.Fatalf("mark done: %v", err)
	}
	expiredFirst := time.Now().Add(-26 * time.Hour)
	expiredDeadline := time.Now().Add(-18 * time.Hour)
	if _, err := m.pg.Exec(
		`UPDATE tasks SET first_run_at=$2, deadline_at=$3 WHERE id=$1`,
		task.ID, expiredFirst, expiredDeadline); err != nil {
		t.Fatalf("seed expired clocks: %v", err)
	}

	// 이전 라운드가 Engine 메모리에 남긴 잔여 상태: deadline 매핑, 최초 스탬프, 조정자 표시,
	// 마무리 요청 보류 — 사고 당일에는 네 가지 모두가 복구 즉시 다시 마무리하게 만듭니다.
	s := newAdmissionTestServer(m, nil)
	s.engine.deadline.Store(task.ID, expiredDeadline.Unix())
	s.engine.stamped.Store(task.ID, true)
	s.engine.coordStarted.Store(task.ID, true)
	s.engine.settling.Store(task.ID, true)
	task.requestSettle("auto_idle", "stale settle from the previous life")

	// UI의 「심층 취약점」과 동일한 진입점으로 간다: admitTask(resume).
	queued, err := s.admitTask(task, "resume")
	if err != nil {
		t.Fatalf("admit revived task: %v", err)
	}
	if queued {
		t.Fatal("revived task should start immediately with concurrency disabled")
	}

	// DB: 두 클록은 반드시 0으로 초기화되어야 하며, 상태는 running입니다.
	var status string
	var firstNull, deadlineNull bool
	if err := m.pg.QueryRow(
		`SELECT status, first_run_at IS NULL, deadline_at IS NULL FROM tasks WHERE id=$1`,
		task.ID).Scan(&status, &firstNull, &deadlineNull); err != nil {
		t.Fatalf("read back task: %v", err)
	}
	if status != "running" {
		t.Fatalf("status = %q, want running", status)
	}
	if !firstNull || !deadlineNull {
		t.Fatalf("terminal revival must clear clocks: first_run_at null=%v deadline_at null=%v", firstNull, deadlineNull)
	}

	// 메모리 상태 동기화: deadline 코디네이터가 lifecycleSnapshot을 읽으며, 반드시 동기적으로 클리어해야 함.
	state := task.lifecycleSnapshot()
	if state.Status != "running" {
		t.Fatalf("memory status = %q, want running", state.Status)
	}
	if state.FirstRunAt != 0 || state.DeadlineAt != 0 {
		t.Fatalf("memory clocks not reset: FirstRunAt=%d DeadlineAt=%d", state.FirstRunAt, state.DeadlineAt)
	}

	// Engine 게이트: 네 가지 잔여 항목을 모두 제거해야 하며, 그렇지 않으면 되살아난 작업이 이전 deadline/settling에 걸려 멈춥니다.
	if s.engine.isSettling(task.ID) {
		t.Fatal("revival retained the stale settling gate")
	}
	if _, ok := s.engine.deadline.Load(task.ID); ok {
		t.Fatal("revival retained the stale in-memory deadline")
	}
	if _, ok := s.engine.stamped.Load(task.ID); ok {
		t.Fatal("revival retained the stale first-run stamp")
	}
	// 새 계획/실행 시작 시 코디네이터를 다시 등록합니다. 여기서는 이전 표시가 지워졌음만 보장합니다.
	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("revival retained stale pending settle %q", reason)
	}

	// 다시 stamp하면 '지금부터 계산한' 새 예산을 받아야 하며, 기존 deadline을 이어 쓰면 안 됨.
	dl, err := m.StampTaskFirstRun(task.ID)
	if err != nil {
		t.Fatalf("re-stamp first run: %v", err)
	}
	if dl <= 0 {
		t.Fatal("stamp returned no deadline for a task with timeout_seconds=3600")
	}
	if dl < time.Now().Add(50*time.Minute).Unix() {
		t.Fatalf("fresh deadline %d looks stale (expected ≈ now+1h)", dl)
	}
}
