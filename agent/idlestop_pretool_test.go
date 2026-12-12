package agent

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 도구를 계속 호출하는 worker라면 공회전 판정도 끝낼 수 있어야 합니다.
//
// 회귀 배경(2026-10-21 라이브 실측): 작업 5의 5개 의도가 34~58라운드를 돌았고,
// **write-back이 한 번도 없음**(tool_result에는 Bash/Read/WebFetch만 있고, 한 번도
// record_fact / report_finding / insert_assets), 그러나 계속 마무리되지 않습니다.
//
// 근본 원인: idlestop은 harness의 **Stop** hook에 걸려 있고, SDK는 오직
// `len(toolUses) == 0`(모델이 해당 턴에 도구를 호출하지 않음)일 때만 Stop을 호출합니다
// (harness/query.go:466). 계속 작업하는 worker가 매 라운드 도구를 호출 →
// **Stop은 절대 호출되지 않음** → 공회전 판단 기준이 무의미해진다.
//
// 반면 PreToolUse(harness/tools.go:78)가 **매 도구 호출 전**마다 호출되는 훅이며,
// steer_work의 교정 메커니즘은 바로 그 위에 붙어서 동작한다. 공회전 판정 기준은 반드시 그곳으로 옮겨야 한다.
func TestIdleStopFiresWhileWorkerKeepsCallingTools(t *testing.T) {
	fw := &fakeWrites{}
	hooks := wrapIdleStop(nil, fw.get, func(reason string) {})
	ageStopper(hooks.stop, time.Hour) // 시작 유예 기간 초과

	// 도구를 계속 호출하는 worker를 시뮬레이션합니다: 매 라운드 PreToolUse를 통과하고 도구도 모두 실행되었습니다,
	// 그러나 끝까지 어떤 쓰기 반영도 없습니다. **그동안 Stop을 호출하지 않습니다**(SDK는 이러한 상황에서 이를 호출하지 않습니다).
	for round := 0; round < idleStopRounds+2; round++ {
		block, msg, _ := hooks.PreToolUse(context.Background(), "Bash", []byte(`{"command":"true"}`))
		if block {
			// 차단됨은 공회전 판정이 발동했음을 의미: 모델에 마무리를 알리고 다시 기록하게 함.
			if !strings.Contains(msg, "写回") {
				t.Errorf("拦截消息应说明要写回: %q", msg)
			}
			if !strings.Contains(msg, "停止") && !strings.Contains(msg, "收手") {
				t.Errorf("拦截消息应要求停止探测: %q", msg)
			}
			return
		}
		// 도구가 「실행」됐지만 쓰기 반영이 전혀 없음 → 다음 라운드도 여전히 증가분 0.
		hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
	}
	t.Fatalf("连续 %d 轮调工具且零写回后，空转判据应拦住本次工具调用", idleStopRounds+2)
}

// 지속적으로 산출하는 worker는 절대 PreToolUse에 막혀서는 안 됩니다——심층 탐색은 영향을 받지 않습니다.
func TestIdleStopDoesNotBlockProductiveWorker(t *testing.T) {
	fw := &fakeWrites{}
	hooks := wrapIdleStop(nil, fw.get, func(string) {})
	ageStopper(hooks.stop, time.Hour)

	for round := 0; round < 10; round++ {
		fw.addFacts(1) // 매 라운드마다 write-back이 수행됩니다.
		block, _, _ := hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if block {
			t.Fatalf("第 %d 轮有写回却被拦住——持续产出的 worker 必须能一直跑", round+1)
		}
		hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
	}
}

// PreToolUse 차단은 '제로 쓰기 도달 임계값'일 때만 발생해야 하며, 한 번의 버퍼를 줘야 합니다:
// 첫 번째 차단은 경고이며, 모델이 계속 멈추지 않으면 두 번째에야 실제로 종료된다.
func TestIdleStopPreToolUseNudgesThenStops(t *testing.T) {
	fw := &fakeWrites{}
	stoppedReason := ""
	hooks := wrapIdleStop(nil, fw.get, func(reason string) { stoppedReason = reason })
	ageStopper(hooks.stop, time.Hour)

	// 임계값은 연속 idleStopRounds 라운드 동안 쓰기 백이 없는 것이며, 그래서 처음 몇 라운드는 모두 통과시킵니다.
	// 카운트는 PostToolUse(도구 실행 후)에서 증가하고, 판정 기준은 PreToolUse(도구 실행 전)에 있습니다 —
	// 따라서 'N번째 도구 실행'이 차단되는 것은 'N+1번째 PreToolUse'에서입니다. 루프가 충분히 실행되면
	// idleStopRounds+1회면 반드시 차단에 걸림.
	var block bool
	var msg string
	for i := 0; i < idleStopRounds+1; i++ {
		block, msg, _ = hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if block {
			break
		}
		// 도구 실행됨(쓰기 없음) → 라운드 카운트를 1 증가시킵니다.
		hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
	}
	if !block {
		t.Fatalf("连续 %d 轮零写回后应拦住本次工具调用", idleStopRounds)
	}
	if msg == "" {
		t.Error("拦截时必须给出提示文案")
	}
	if stoppedReason != "" {
		t.Error("第一次拦截不应直接收场（要给模型写回的机会）")
	}

	// 모델이 알림을 받고도 멈추지 않으면(계속 쓰기 없이): 먼저 계속 차단 알림을 하고, prevent 라운드에
	// 이제야 진짜 종료(v0.4.62: nudge 3회 + prevent 5회, 더 이상 무한 block 논쟁 없음).
	var block2 bool
	// nudge 후 prevent-nudge 라운드로 진행합니다. cancel은 "prevent 라운드에 도달한 그때" 발생합니다
	// PreToolUse」에(peek 판단 기준) 있으므로, 루프 후 PreToolUse 트리거를 한 번 더 추가합니다.
	for i := 0; i < idleStopPreventRounds-idleStopRounds; i++ {
		block2, _, _ = hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		if !block2 {
			t.Fatalf("提示后第 %d 轮仍零写回，应继续拦截", i+1)
		}
		hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
	}
	block2, _, _ = hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`))
	if !block2 {
		t.Fatal("到 prevent 轮仍应拦截")
	}
	if stoppedReason == "" {
		t.Errorf("到 prevent 轮(%d)应真收场并记原因", idleStopPreventRounds)
	}
}

// 도구 호출을 가로막을 때에도 inner(guard 제어 체인)는 평소처럼 호출되어야 합니다 — 우리의
// 공전 판정 기준이 차단 규칙을 우회한다.
func TestIdleStopPreToolUseStillCallsInner(t *testing.T) {
	fw := &fakeWrites{}
	inner := &recordingHookRunner{}
	hooks := wrapIdleStop(inner, fw.get, func(string) {})
	ageStopper(hooks.stop, time.Hour)

	// 제로 라이트백이 임계값에 도달 → 우리 판정 기준이 막아야 합니다.
	for i := 0; i < idleStopRounds; i++ {
		if block, _, _ := hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
			hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
		}
	}

	// inner가 최소 한 번은 호출되었습니다(체인이 단락되지 않았음을 의미).
	if inner.preCalls == 0 {
		t.Error("inner.PreToolUse 未被调用——拦截链被短路了")
	}
}

// recordingHookRunner는 PreToolUse가 몇 번 호출되었는지 기록합니다.
type recordingHookRunner struct {
	preCalls int
}

func (r *recordingHookRunner) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	r.preCalls++
	return false, "", nil
}

func (r *recordingHookRunner) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
}

func (r *recordingHookRunner) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	return false, nil, ""
}

var _ harness.HookRunner = (*recordingHookRunner)(nil)

// 쓰기 반영형 도구는 절대 공회전 판정에 막히면 안 된다.
//
// 회귀 위험: worker가 여러 성과를 모아 record_fact로 기록하려는 순간 차단되면 = 성과가 전부 유실됩니다.
// 그건 공회전보다 더 나쁩니다——공회전은 시간만 낭비하지만, 쓰기 저장을 막는 것은 데이터 유실입니다.
func TestIdleStopNeverBlocksWriteBackTools(t *testing.T) {
	fw := &fakeWrites{}
	hooks := wrapIdleStop(nil, fw.get, func(string) {})
	ageStopper(hooks.stop, time.Hour)

	// 먼저 카운트를 임계값까지 밀어 올린다(연속 0 쓰기 반영).
	for i := 0; i < idleStopRounds+1; i++ {
		if block, _, _ := hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`)); !block {
			hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
		}
	}

	for _, name := range []string{"record_fact", "insert_assets", "report_finding"} {
		block, msg, _ := hooks.PreToolUse(context.Background(), name, []byte(`{}`))
		if block {
			t.Errorf("写回工具 %q 被空转判据拦住了（msg=%q）——成果会丢", name, msg)
		}
	}
}

// 쓰기 반영 계열 도구는 공회전 카운트를 올리지 않습니다—쓰기 반영 자체가 '산출이 있음'입니다(writes 증가는 카운트를
// refreshLocked에 의해 0으로 초기화됨), 추가로 +1 해서는 안 됩니다. 그렇지 않으면 '한 라운드에 산출물 있음'이 두 라운드로 계산됩니다,
// 임계값을 3회에서 1.5회로 줄임.
func TestIdleStopWriteBackDoesNotAdvanceCounter(t *testing.T) {
	fw := &fakeWrites{}
	hooks := wrapIdleStop(nil, fw.get, func(string) {})
	ageStopper(hooks.stop, time.Hour)

	// 2회차 탐지 도구(쓰기 없음) → 카운트 2.
	for i := 0; i < 2; i++ {
		hooks.PreToolUse(context.Background(), "Bash", []byte(`{}`))
		hooks.PostToolUse(context.Background(), "Bash", []byte(`{}`), []byte(`ok`), false)
	}
	roundsAfterProbes := hooks.stop.rounds
	if roundsAfterProbes != 2 {
		t.Fatalf("两轮探测后计数 = %d, want 2", roundsAfterProbes)
	}

	// 한 번의 쓰기 도구: 카운트는 변하지 않아야 합니다(쓰기는 writes를 증가시키고 → refreshLocked가 0으로 만듭니다).
	hooks.PreToolUse(context.Background(), "record_fact", []byte(`{}`))
	hooks.PostToolUse(context.Background(), "record_fact", []byte(`{}`), []byte(`ok`), false)
	if hooks.stop.rounds != roundsAfterProbes {
		t.Errorf("写回工具推进了计数：%d → %d（写回不推进）",
			roundsAfterProbes, hooks.stop.rounds)
	}
}
