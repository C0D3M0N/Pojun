package server

import (
	"context"
	"testing"
	"time"
)

// 계획 라운드가 막힐 때 planner 루프는 계속 응답해야 합니다.
//
// 회귀 배경(2026-10-21 프로덕션 사고): planner가 1시간 5분간 먹통—서비스는 평소처럼
// 실행 중이고 작업 상태는 여전히 running이며 planner 로그가 전혀 없습니다. goroutine dump는 이를 보여줍니다
// agent/compaction.go의 자체 교착 상태에 걸림(tryStart가 c.mu를 보유한 채 다시 잠그는 것을 호출
// cooldownFor）。
//
// 핵심: **교착 상태의 goroutine은 절대 반환하지 않으며, ctx 취소도 효과가 없습니다**. 따라서 「계획 라운드에
// "월 클록 상한 추가"처럼 ctx에 의존하는 안전장치는 데드락에 무용지물입니다—Plan을 직접 호출하면 영원히 멈춥니다.
// runRound 이후 모든 웨이크업(에지 + 하트비트)이 그 뒤에서 막힙니다.
//
// 수정 방식: Plan은 독립 goroutine에서 실행하고, 메인 측 select는 ctx를 기다립니다; ctx가 도착하면 **포기
// 이번 라운드**、planner 루프를 계속 진행시킴(그 막힌 goroutine은 누수되지만 planner는 더 이상
// 음성 상실).
func TestRunPlannerRoundAbandonsStuckPlan(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	release := make(chan struct{})
	defer close(release)

	start := time.Now()
	out := runPlannerRound(ctx, func(context.Context) (bool, string, error) {
		// 교착 상태 시뮬레이션: 반환도 하지 않고 ctx에도 응답하지 않음.
		<-release
		return true, "should never be seen", nil
	})
	elapsed := time.Since(start)

	if elapsed > 3*time.Second {
		t.Fatalf("runPlannerRound waited %v for a stuck plan — it must give up when ctx ends", elapsed)
	}
	if out.err == nil {
		t.Fatal("an abandoned round must report an error")
	}
	if out.met {
		t.Error("an abandoned round must not claim the goal was met")
	}
}

// 정상 반환된 계획 라운드는 결과를 그대로 노출해야 하며, 타임아웃 로직에 삼켜지면 안 됩니다.
func TestRunPlannerRoundPassesThroughResult(t *testing.T) {
	out := runPlannerRound(context.Background(), func(context.Context) (bool, string, error) {
		return true, "goal reached", nil
	})
	if !out.met {
		t.Error("met must be preserved")
	}
	if out.reason != "goal reached" {
		t.Errorf("reason = %q, want %q", out.reason, "goal reached")
	}
	if out.err != nil {
		t.Errorf("err = %v, want nil", out.err)
	}
}

// 계획 라운드에서 오류가 발생하면 오류가 그대로 드러나야 합니다(타임아웃으로 바뀌면 안 됨).
func TestRunPlannerRoundPassesThroughError(t *testing.T) {
	want := context.Canceled
	out := runPlannerRound(context.Background(), func(context.Context) (bool, string, error) {
		return false, "", want
	})
	if out.err != want {
		t.Errorf("err = %v, want %v", out.err, want)
	}
	if out.met {
		t.Error("met must be false on error")
	}
}

// 월클록 상한은 주입 가능해야 합니다. 그렇지 않으면 '멈춰도 무한 루프로 끌고 가지 않는다'는 것을 테스트에서 검증할 수 없습니다
// (프로덕션 값은 15분입니다).
func TestPlannerRoundLimitOverride(t *testing.T) {
	if plannerRoundLimit() != plannerRoundTimeout {
		t.Errorf("default limit = %v, want %v", plannerRoundLimit(), plannerRoundTimeout)
	}
	old := plannerRoundTimeoutOverride
	plannerRoundTimeoutOverride = 3 * time.Second
	t.Cleanup(func() { plannerRoundTimeoutOverride = old })
	if plannerRoundLimit() != 3*time.Second {
		t.Errorf("overridden limit = %v, want 3s", plannerRoundLimit())
	}
}
