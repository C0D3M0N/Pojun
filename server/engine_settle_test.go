package server

import (
	"context"
	"errors"
	"testing"

	"github.com/chu0119/pojun/agent"
)

// TestHandlePlannerRoundOutcomeRegistersSettleBeforeCancelExec는 마무리 판정 기준을 고정하는
// 등록 순서: cancelExec가 취소하는 대상은 이번 라운드의 ectx이므로, 먼저 취소하고 ectx.Err()를 검사하면 goal_met
// 마무리는 met 라운드에 영원히 등록되지 않습니다(작업은 하트비트/타임아웃으로만 끝날 수 있습니다).
func TestHandlePlannerRoundOutcomeRegistersSettleBeforeCancelExec(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "t1"}
	ectx := e.execContextFor(context.Background(), task.ID)

	e.handlePlannerRoundOutcome(task, 1, nil, plannerRoundOutcome{met: true, reason: "all goals met"}, context.Background(), ectx)

	if reason, _ := task.peekSettle(); reason != "goal_met" {
		t.Fatalf("挂起收尾 reason=%q，期望 goal_met（登记被 cancelExec 遮掉了）", reason)
	}
	if ectx.Err() == nil {
		t.Fatal("判定目标达成后在跑 worker 未被取消")
	}
	if code, _, _, ok := agent.AbortReason(ectx); !ok || code != "goal_met" {
		t.Fatalf("取消原因 code=%q ok=%v，期望 goal_met", code, ok)
	}
}

// TestHandlePlannerRoundOutcomeSkipsSettleAfterExternalCancel 이번 라운드는 이미 외부에서 취소되었습니다
// (pause / 종료 강제 취소) 시 종료를 등록해서는 안 됩니다: 그렇지 않으면 pause 중 누적된 goal_met이
// resume 후 즉시 작업을 정리한다.
func TestHandlePlannerRoundOutcomeSkipsSettleAfterExternalCancel(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "t2"}
	ectx := e.execContextFor(context.Background(), task.ID)
	e.Pause(task.ID, agent.AbortPausedByUser)

	e.handlePlannerRoundOutcome(task, 1, nil, plannerRoundOutcome{met: true, reason: "all goals met"}, context.Background(), ectx)

	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("外部取消后仍登记了收尾 %q", reason)
	}
}

// TestHandlePlannerRoundOutcomeIgnoresGoalMetOnPlannerError 반쯤 성공한 라운드는 사용할 수 없습니다
// 마무리: Plan은 prove_goal이 GoalMet을 세운 뒤에야 LLM/전송 오류로 nil이 아닌 err를 반환할 수 있음
// (agent/planner.go에서 tsx.GoalMet을 그대로 전달), 이때는 마무리를 등록해서도 안 되고 worker를 종료시켜서도 안 됩니다.
func TestHandlePlannerRoundOutcomeIgnoresGoalMetOnPlannerError(t *testing.T) {
	e := NewEngine(nil)
	task := &Task{ID: "t3"}
	ectx := e.execContextFor(context.Background(), task.ID)

	e.handlePlannerRoundOutcome(task, 1, nil, plannerRoundOutcome{met: true, err: errors.New("llm down")}, context.Background(), ectx)

	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("规划出错却登记了收尾 %q", reason)
	}
	if ectx.Err() != nil {
		t.Fatal("规划出错却取消了在跑 worker")
	}
}

// TestMaybePendingSettleRechecksGoalsBeforeGoalMet는 goal_met 마무리 전의 데이터베이스를 고정한다
// 재검토: planner가 「목표 달성」을 판정하는 근거는 **당시**의 목표 집합이고, 새 목표는 먼저 DB에 저장된 뒤,
// NotifyGoal은 메모리 트리거를 추가하며 둘 사이에 윈도가 있습니다. 이 기간에 open 목표가 하나 늘면 이전
// 목표 집합 마무리 시 방금 추가된 목표를 작업과 함께 종료합니다(settleTaskWithReason이 사용할
// taskGoalProgress가 달성 상황을 재계산하여 이전 판정 기준으로 새 목표를 종료하는 셈).
func TestMaybePendingSettleRechecksGoalsBeforeGoalMet(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTask("settle recheck", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if task.Store == nil {
		t.Fatal("task.Store 为 nil")
	}
	// 아직 달성하지 못한 목표가 하나 있습니다.
	if _, err := task.Store.AddNode("goal", map[string]any{"text": "still open"}, 0, "open", "test", nil); err != nil {
		t.Fatal(err)
	}

	task.requestSettle("goal_met", "planner 判定目标达成")

	e := NewEngine(m)
	if e.maybePendingSettle(context.Background(), task) {
		t.Fatal("仍有 open 目标却执行了收尾")
	}
	// 재검토가 통과되지 않으면 보류 마무리를 취소하고 기획 라운드로 되돌려 재판정해야 함; 아니면 다음 깨어남에서 다시 시도함.
	if reason, _ := task.peekSettle(); reason != "" {
		t.Fatalf("复核撤销后仍留有挂起收尾 %q", reason)
	}
}

// TestMaybePendingSettleSettlesGoalMetWhenAllGoalsMet는 앞 항목의 긍정 대조군이다:
// 모든 목표가 met이면 goal_met 마무리는 소비되어 최종 상태 done으로 전환되어야 합니다——이는 「목표 달성 후
// 「즉시 마무리」라는 체인의 종점이며, 이것이 빠지면 앞 항목은 절반의 단언만 남는다.
func TestMaybePendingSettleSettlesGoalMetWhenAllGoalsMet(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()

	task, err := m.CreateTask("settle all met", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if task.Store == nil {
		t.Fatal("task.Store 为 nil")
	}
	id, err := task.Store.AddNode("goal", map[string]any{"text": "done"}, 0, "open", "test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := task.Store.SetNodeState(id, "met"); err != nil {
		t.Fatal(err)
	}

	task.requestSettle("goal_met", "planner 判定目标达成")

	e := NewEngine(m)
	if !e.maybePendingSettle(context.Background(), task) {
		t.Fatal("全部目标已 met 却未执行收尾")
	}
	if got := task.lifecycleSnapshot().Status; got != "done" {
		t.Fatalf("终态=%q，期望 done", got)
	}
}
