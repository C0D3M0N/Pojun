package server

// issue #110: 타임아웃된 작업은 다시 시작할 수 없으며, 새 작업을 열어 이전 작업과 연결하는 것만 가능합니다.
// 이 파일은 POST /api/tasks/{id}/restart의 왕복 동작을 다룹니다:
//   - timeout 작업 재시작 성공(상태/시계/일시정지 플래그 초기화, 설명과 fact에 재시작 이력 기록)
//   - 남아 있는 running 의도를 open으로 재설정
//   - 재시작 후 Engine 루프와 deadline 코디네이터가 다시 등록됨(engine.Run 적용)
//   - timeout이 아닌 상태는 거부한다(멱등: 반복 클릭은 부작용 없음)
//   - done 작업은 영향을 받지 않음(기본 동작 변화 없음)

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

func restartRequest(s *Server, taskID string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/api/tasks/"+taskID+"/restart", nil)
	req.SetPathValue("id", taskID)
	rec := httptest.NewRecorder()
	s.restartTask(rec, req)
	return rec
}

// mustSeedTimeoutTask는 '실행되었고, 도장이 찍혔고, 타임아웃으로 종료된' 작업 현장을 만든다:
// stamp 예산 → 7라운드 진행 기록 → running 의도 하나 남김 → timeout 종료 상태로 전환.
func mustSeedTimeoutTask(t *testing.T, m *Manager, timeoutSeconds int) *Task {
	t.Helper()
	task, err := m.CreateTask("timeout restart roundtrip", "continue where the previous life stopped", nil, timeoutSeconds, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	if _, err := m.StampTaskFirstRun(task.ID); err != nil {
		t.Fatalf("stamp first run: %v", err)
	}
	if _, err := m.pg.RecordTaskProgress(task.ID, 7, 3, 1, 2); err != nil {
		t.Fatalf("record progress: %v", err)
	}
	intentID, err := task.Store.AddIntent(map[string]any{"summary": "stuck by settle"}, 1, nil, "planner")
	if err != nil {
		t.Fatalf("add intent: %v", err)
	}
	if err := task.Store.SetIntentState(intentID, "running"); err != nil {
		t.Fatalf("mark intent running: %v", err)
	}
	if err := m.SetTaskStatus(task.ID, "timeout"); err != nil {
		t.Fatalf("mark timeout: %v", err)
	}
	t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
	return task
}

func TestRestartTimeoutTaskRoundTrip(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()
	defer restoreConcurrencySetting(t, m)()
	if err := m.SetConcurrency(false, defaultConcurrencyLimit); err != nil {
		t.Fatal(err)
	}

	task := mustSeedTimeoutTask(t, m, 120)
	s := newAdmissionTestServer(m, nil)
	// 이전 세대가 남긴 Engine 잔여물 시뮬레이션: 마무리 게이트, 이전 deadline, 이미 스탬프됨, 코디네이터 마크.
	s.engine.settling.Store(task.ID, true)
	s.engine.deadline.Store(task.ID, task.lifecycleSnapshot().DeadlineAt)
	s.engine.stamped.Store(task.ID, true)
	s.engine.coordStarted.Store(task.ID, true)
	task.requestSettle("timeout", "stale settle from the previous life")

	expIDBefore := task.ExpID
	rec := restartRequest(s, task.ID)
	if rec.Code != http.StatusOK {
		t.Fatalf("restart status=%d body=%s", rec.Code, rec.Body.String())
	}
	var payload struct {
		ID             string `json:"id"`
		Status         string `json:"status"`
		Queued         bool   `json:"queued"`
		ResetIntents   int64  `json:"reset_intents"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &payload); err != nil {
		t.Fatal(err)
	}
	if payload.ID != task.ID || payload.Status != "running" || payload.Queued {
		t.Fatalf("restart payload=%+v, want id=%s running queued=false", payload, task.ID)
	}
	if payload.ResetIntents != 1 || payload.TimeoutSeconds != 120 {
		t.Fatalf("restart payload=%+v, want reset_intents=1 timeout_seconds=120", payload)
	}

	// DB 리셋 계약: 최종 상태는 running으로 복귀, 세 시계는 0으로 초기화, 보류 표시는 모두 해제, exploration_id는 유지.
	stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
	if err != nil {
		t.Fatal(err)
	}
	if stored == nil {
		t.Fatal("task vanished after restart")
	}
	if stored.Status != "running" || stored.Paused || stored.Queued || stored.PeakHold {
		t.Fatalf("stored lifecycle not reset: %+v", stored)
	}
	if stored.FirstRunAt != nil || stored.DeadlineAt != nil || stored.CompletedAt != nil {
		t.Fatalf("stored clocks not cleared: first=%v deadline=%v completed=%v", stored.FirstRunAt, stored.DeadlineAt, stored.CompletedAt)
	}
	if stored.ExplorationID != expIDBefore {
		t.Fatalf("exploration changed: before=%d after=%d", expIDBefore, stored.ExplorationID)
	}
	// 타임아웃 원인 유지: 이전 예산과 완료된 라운드 수를 설명에 기록합니다.
	if !strings.Contains(stored.Description, "【超时重启】") ||
		!strings.Contains(stored.Description, "7 轮规划") ||
		!strings.Contains(stored.Description, "timeout_seconds=120 秒") {
		t.Fatalf("description missing restart history: %q", stored.Description)
	}

	// 그래프 측: 재시작 fact는 이미 작업 루트 아래에 연결됨, exploration_id 변경 없음(그래프 정리 안 함).
	foundRestartFact := false
	facts, err := task.Store.ListByKind(db.KindFact, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range facts {
		if strings.Contains(string(f.Payload), "task_restart") && strings.Contains(string(f.Payload), "超时重启") {
			foundRestartFact = true
		}
	}
	if !foundRestartFact {
		t.Fatal("restart fact node was not written to the exploration graph")
	}

	// 잔여 의도를 open으로 재설정하면 worker가 다시 인계받을 수 있습니다.
	node, err := task.Store.GetNode(mustIntentID(t, task, "stuck by settle"))
	if err != nil || node == nil {
		t.Fatalf("read back intent: node=%v err=%v", node, err)
	}
	if node.State != "open" {
		t.Fatalf("residual running intent not reset: state=%q", node.State)
	}

	// 메모리 상태와 Engine 게이트: 상태를 running으로 동기화하고 기존 게이트를 모두 지우며 루프와 코디네이터를 재등록합니다.
	state := task.lifecycleSnapshot()
	if state.Status != "running" || state.FirstRunAt != 0 || state.DeadlineAt != 0 || state.CompletedAt != 0 {
		t.Fatalf("memory lifecycle not reset: %+v", state)
	}
	if s.engine.isSettling(task.ID) {
		t.Fatal("restart retained the stale settling gate")
	}
	if _, ok := s.engine.deadline.Load(task.ID); ok {
		t.Fatal("restart retained the stale in-memory deadline")
	}
	if _, ok := s.engine.stamped.Load(task.ID); ok {
		t.Fatal("restart retained the stale first-run stamp")
	}
	if !s.engine.Started(task.ID) {
		t.Fatal("engine.Run was not invoked: task loops not registered")
	}
	if _, ok := s.engine.coordStarted.Load(task.ID); !ok {
		t.Fatal("restart did not re-register the deadline coordinator")
	}
	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("restart retained stale pending settle %q", reason)
	}
	// 재도장은 「지금부터」 새로 산정된 예산을 받아야 한다.
	dl, err := m.StampTaskFirstRun(task.ID)
	if err != nil {
		t.Fatal(err)
	}
	if dl <= 0 {
		t.Fatalf("re-stamp returned no deadline: %d", dl)
	}

	// 멱등성: 작업이 이미 running이면 반복 재시작은 거부되어야 하며 부작용이 없어야 합니다.
	rec = restartRequest(s, task.ID)
	if rec.Code != http.StatusConflict {
		t.Fatalf("duplicate restart status=%d body=%s, want 409", rec.Code, rec.Body.String())
	}
}

func TestRestartRejectsNonTimeoutTask(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	for _, status := range []string{"done", "failed", "running", "paused", "created"} {
		task, err := m.CreateTask(fmt.Sprintf("restart reject %s", status), "must stay untouched", nil, 0, 0)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = m.DeleteTask(task.ID, DeleteTaskOptions{}) })
		if err := m.SetTaskStatus(task.ID, status); err != nil {
			t.Fatal(err)
		}
		s := newAdmissionTestServer(m, nil)
		rec := restartRequest(s, task.ID)
		if rec.Code != http.StatusConflict {
			t.Fatalf("restart %s task status=%d body=%s, want 409", status, rec.Code, rec.Body.String())
		}
		stored, err := m.pg.GetTask(mustTaskID(t, task.ID))
		if err != nil {
			t.Fatal(err)
		}
		if stored == nil || stored.Status != status {
			t.Fatalf("rejected restart mutated task %s: stored=%+v", status, stored)
		}
		if strings.Contains(stored.Description, "【超时重启】") {
			t.Fatalf("rejected restart appended restart history to a %s task", status)
		}
	}
}

func TestRestartPreservesGraphAndFindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer m.Close()

	task := mustSeedTimeoutTask(t, m, 60)
	// 확인된 fact 한 건(이전 세대의 산출물을 모사).
	if _, err := task.Store.AddNode(db.KindFact, map[string]any{"summary": "上一年代的产出"}, 0, "confirmed", "worker", nil); err != nil {
		t.Fatal(err)
	}
	s := newAdmissionTestServer(m, nil)
	if rec := restartRequest(s, task.ID); rec.Code != http.StatusOK {
		t.Fatalf("restart status=%d body=%s", rec.Code, rec.Body.String())
	}
	facts, err := task.Store.ListByKind(db.KindFact, 10000)
	if err != nil {
		t.Fatal(err)
	}
	foundOld, foundRestart := false, false
	for _, f := range facts {
		if strings.Contains(string(f.Payload), "上一年代的产出") {
			foundOld = true
		}
		if strings.Contains(string(f.Payload), "task_restart") {
			foundRestart = true
		}
	}
	if !foundOld {
		t.Fatal("restart wiped the pre-existing exploration facts")
	}
	if !foundRestart {
		t.Fatal("restart did not append its own fact")
	}
}

// mustIntentID는 요약으로 테스트 의도의 노드 id를 찾음.
func mustIntentID(t *testing.T, task *Task, summary string) int64 {
	t.Helper()
	intents, err := task.Store.ListByKind(db.KindIntent, 10000)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range intents {
		if strings.Contains(string(n.Payload), summary) {
			return n.ID
		}
	}
	t.Fatalf("intent with summary %q not found", summary)
	return 0
}
