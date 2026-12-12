package agent

import (
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 가짜 쓰기백 소스: 테스트에서 쓰기백 카운트를 수동으로 진행.
type fakeWrites struct {
	mu sync.Mutex
	w  WriteCounts
}

func (f *fakeWrites) get() WriteCounts {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.w
}

func (f *fakeWrites) addFacts(n int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.w.Facts += n
}

// 시작 유예 기간은 건너뛸 수 있어야 합니다—테스트가 실제로 3분을 기다려서는 안 됩니다.
// 여기서는 start를 직접 바꿔 「실행 경과 시간」이 유예 기간을 넘게 한다.
func ageStopper(s *idleStopper, d time.Duration) {
	s.mu.Lock()
	s.start = time.Now().Add(-d)
	s.mu.Unlock()
}

// 연속으로 쓰기 반환이 없음이 임계값에 도달하면 반드시 마무리해야 합니다.
func TestIdleStopFiresAfterNoWrites(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour) // 시작 유예 기간 초과

	// 처음 두 라운드: 아직 임계값에 도달하지 않았습니다.
	for i := 0; i < idleStopRounds-1; i++ {
		if prevent, _ := s.check(); prevent {
			t.Fatalf("第 %d 轮就要求收场了（阈值 %d 未到）", i+1, idleStopRounds)
		}
	}
	prevent, reason := s.check()
	if !prevent {
		t.Fatalf("连续 %d 轮无写回后应要求收场", idleStopRounds)
	}
	if !strings.Contains(reason, "无写回") {
		t.Errorf("收场原因应说明无写回: %q", reason)
	}
}

// 쓰기 반환이 있으면 카운트를 재설정——지속적으로 산출하는 worker는 절대 회수되어서는 안 됩니다.
// 이것은 '깊이 우선은 영향받지 않음'이라는 설계의 핵심입니다.
func TestIdleStopResetsOnWrite(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)

	// 연속 두 라운드 동안 write-back 없음.
	s.check()
	s.check()
	// 세 번째 라운드에 쓰기 반환이 있으면 → 카운트가 0으로 돌아갑니다.
	fw.addFacts(1)
	if prevent, _ := s.check(); prevent {
		t.Fatal("有写回时不该要求收场")
	}
	// 다시 연속 idleStopRounds 라운드 후에야 마무리해야 한다.
	for i := 0; i < idleStopRounds-1; i++ {
		if prevent, _ := s.check(); prevent {
			t.Fatalf("写回后计数应归零，第 %d 轮就收了", i+1)
		}
	}
	if prevent, _ := s.check(); !prevent {
		t.Fatal("再次连续无写回到阈值后应要求收场")
	}
}

// 시작 유예 기간에는 종료하지 않는다 — worker가 막 시작한 초기 몇 라운드는 준비 작업 중일 수 있다.
func TestIdleStopHasGracePeriod(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	// 막 시작함(start = now), 유예 기간이 지나지 않았습니다.
	for i := 0; i < idleStopRounds+3; i++ {
		if prevent, _ := s.check(); prevent {
			t.Fatalf("起跑宽限期内不该收场（第 %d 轮）", i+1)
		}
	}
}

// 첫 번째 트리거는 「모델에 쓰기 유도」이며 바로 종료가 아닙니다——
// 즉시 종료하면 모델이 '탐색했지만 아직 기록하지 못한' 것을 전부 잃습니다.
func TestIdleStopNudgesBeforeStopping(t *testing.T) {
	fw := &fakeWrites{}
	inner := &spyHook{}
	h := wrapIdleStop(inner, fw.get, nil)
	ageStopper(h.stop, time.Hour)

	ctx := context.Background()
	// 임계값에 도달한 그 라운드에서는 이 호출이 blocking(알림)을 반환하며, prevent가 아닙니다.
	// 임계값은 idleStopRounds번째 라운드이므로 앞의 idleStopRounds-1 라운드에서는 트리거되지 않는다.
	var prevent bool
	var blocking []string
	for i := 0; i < idleStopRounds; i++ {
		prevent, blocking, _ = h.Stop(ctx, nil)
		if i < idleStopRounds-1 && (prevent || len(blocking) > 0) {
			t.Fatalf("第 %d 轮不该触发（阈值 %d）", i+1, idleStopRounds)
		}
	}
	if prevent {
		t.Fatal("第一次触发应先提示模型写回，不该直接终止")
	}
	if len(blocking) == 0 {
		t.Fatal("应返回一条 blocking 提示")
	}
	if !strings.Contains(blocking[0], "写回") {
		t.Errorf("提示语应说明要写回: %q", blocking[0])
	}
	// 알림 후에도 멈추지 않음: idleStopPreventRounds-idleStopRounds 라운드만큼 추가 쓰기 기회를 줌,
	// prevent 라운드에 이르러서야 실제로 마무리됩니다(v0.4.62: 더 이상 '알림 후 즉시 종료'하지 않고 무한 block 도 하지 않음).
	p := false
	var msg string
	for i := 0; i < idleStopPreventRounds-idleStopRounds; i++ {
		p, _, msg = h.Stop(ctx, nil)
	}
	if !p {
		t.Fatalf("到 prevent 轮(%d)应真的终止", idleStopPreventRounds)
	}
	if msg == "" {
		t.Error("终止时应带收场原因")
	}
}

// 프롬프트 후 모델이 실제로 다시 작성했다 → 더 이상 마무리하지 말아야 함(모델이 정상적으로 마무리 중).
func TestIdleStopStopsNudgingAfterWrite(t *testing.T) {
	fw := &fakeWrites{}
	h := wrapIdleStop(nil, fw.get, nil)
	ageStopper(h.stop, time.Hour)

	ctx := context.Background()
	var prevent bool
	var blocking []string
	for i := 0; i < idleStopRounds; i++ {
		prevent, blocking, _ = h.Stop(ctx, nil)
	}
	if prevent || len(blocking) == 0 {
		t.Fatal("第一次触发应是提示")
	}
	// 모델이 프롬프트에 응답하여 결과를 다시 기록했습니다.
	fw.addFacts(1)
	prevent, _, _ = h.Stop(ctx, nil)
	if prevent {
		t.Fatal("模型写回后不该再收场")
	}
}

// inner(차단/제어)가 중지하라고 하면 반드시 중지해야 합니다 — idle-stop이 제어 결정을 덮어쓸 수 없습니다.
func TestIdleStopRespectsInnerStop(t *testing.T) {
	// spyHook.Stop은 항상 false를 반환합니다(호출 횟수만 집계함). 여기서는 실제로
	// 중지시키는 inner.
	inner := &blockingHook{prevent: true, msg: "平台管控拦截"}
	fw := &fakeWrites{}
	h := wrapIdleStop(inner, fw.get, nil)
	ageStopper(h.stop, time.Hour)

	prevent, _, msg := h.Stop(context.Background(), nil)
	if !prevent {
		t.Fatal("inner 的停止决定必须透传")
	}
	if msg != "平台管控拦截" {
		t.Errorf("inner 的消息应透传: %q", msg)
	}
	if inner.stopCalls != 1 {
		t.Errorf("inner 应被调用一次,实际 %d", inner.stopCalls)
	}
}

// blockingHook은 미리 설정된 대로 반환하는 hook입니다(내부의 중지 결정이 전달되는지 검증하는 데 사용).
type blockingHook struct {
	prevent   bool
	msg       string
	stopCalls int
}

func (b *blockingHook) PreToolUse(context.Context, string, []byte) (bool, string, []byte) {
	return false, "", nil
}
func (b *blockingHook) PostToolUse(context.Context, string, []byte, []byte, bool) {}
func (b *blockingHook) Stop(context.Context, []llm.Message) (bool, []string, string) {
	b.stopCalls++
	return b.prevent, nil, b.msg
}

// inner가 「계속」이라고 해도 idle-stop 판단은 여전히 적용됩니다(두 계층은 독립적).
func TestIdleStopAppliesWhenInnerAllows(t *testing.T) {
	inner := &spyHook{}
	fw := &fakeWrites{}
	h := wrapIdleStop(inner, fw.get, nil)
	ageStopper(h.stop, time.Hour)

	ctx := context.Background()
	var prevent bool
	var blocking []string
	for i := 0; i < idleStopRounds; i++ {
		prevent, blocking, _ = h.Stop(ctx, nil)
	}
	if prevent {
		t.Fatal("第一次触发应是提示")
	}
	if len(blocking) == 0 {
		t.Fatal("应有 blocking 提示")
	}
}

// 도구 호출은 그대로 inner에 전달되어야 합니다 — idle-stop은 우회 경로이며, 가로채기에 영향을 주면 안 됩니다.
func TestIdleStopForwardsToolHooks(t *testing.T) {
	inner := &spyHook{}
	fw := &fakeWrites{}
	h := wrapIdleStop(inner, fw.get, nil)
	ctx := context.Background()

	h.PreToolUse(ctx, "Bash", []byte(`{"command":"ls"}`))
	h.PostToolUse(ctx, "Bash", []byte(`{}`), []byte("ok"), false)

	if inner.preCalls != 1 || inner.postCalls != 1 {
		t.Fatalf("工具事件未透传: pre=%d post=%d", inner.preCalls, inner.postCalls)
	}
}

// 쓰기 함수가 nil일 때 panic하면 안 됩니다(방어적: ToolSet은 항상 있지만 그것에 의존하지 마세요).
func TestIdleStopNilWritesSafe(t *testing.T) {
	s := newIdleStopper(nil)
	ageStopper(s, time.Hour)
	for i := 0; i < idleStopRounds; i++ {
		s.check()
	}
	if prevent, _ := s.check(); !prevent {
		t.Fatal("nil 写回源时也应能判定收场")
	}
}

// 종료 사유에는 '연속 여러 라운드 쓰기 응답 없음'을 명확히 적어야 합니다 — planner가 이를 기준으로 구분합니다.
// 「월 클록에 의해 중단됨」과 「이 방향 자체에는 더 이상 할 것이 없음」은 의사결정상 완전히 반대다.
func TestIdleStopReasonExplainsWhy(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)
	for i := 0; i < idleStopRounds; i++ {
		s.check()
	}
	_, reason := s.check()
	for _, want := range []string{"连续", "无写回", "产出率"} {
		if !strings.Contains(reason, want) {
			t.Errorf("收场原因缺少 %q: %q", want, reason)
		}
	}
}

// idleStopMessage는 세 가지를 분명히 말해야 함: 왜 멈췄는지, 무엇을 해야 하는지, 무엇을 하지 말아야 하는지.
// 문구는 모델의 동작에 직접 영향을 줍니다: '예산 소진으로 종료됨'이라고 하면 모델이 처벌받았다고 생각하게 됩니다,
// 그래서 검증되지 않은 추측도 결론으로 쓰는 경향이 있습니다.
func TestIdleStopMessageContent(t *testing.T) {
	for _, want := range []string{"写回", "insert_assets", "record_fact", "save_evidence", "负结果", "不要"} {
		if !strings.Contains(idleStopMessage, want) {
			t.Errorf("收场提示缺少 %q: %s", want, idleStopMessage)
		}
	}
}

// 프롬프트에 '예산 소진' 같은 표현이 들어가면 안 됩니다. 모델이 처벌받는다고 오해할 수 있기 때문입니다.
// 그리하여 검증되지 않은 추측까지 결론으로 씀.
func TestIdleStopMessageDoesNotSayBudget(t *testing.T) {
	for _, bad := range []string{"预算耗尽", "被终止", "超时"} {
		if strings.Contains(idleStopMessage, bad) {
			t.Errorf("收场提示不应含 %q: %s", bad, idleStopMessage)
		}
	}
}

// idleStopHooks가 harness.HookRunner 인터페이스를 만족하는지 확인한다.
var _ = func(h *idleStopHooks) harness.HookRunner { return h }

// v0.4.62(issue #2): 경고 후에도 쓰기 반영이 없으면 prevent 라운드에서 반드시 cancel run context해야 한다——
// 도구 호출만 block하면 모델은 매 라운드 hook과 논쟁하며 token을 소모합니다(온라인 실측에서 단일 의도가 차단될 때까지
// '연속 20라운드', journal 2583건의 종료 로그).
func TestIdleStopCancelsRunAfterPreventRounds(t *testing.T) {
	fw := &fakeWrites{}

	var cancelled []error
	h := wrapIdleStop(nil, fw.get, func(string) {}, func(err error) { cancelled = append(cancelled, err) })
	ageStopper(h.stop, time.Hour) // 시작 유예 기간을 넘김(age는 hooks가 실제로 사용하는 stopper에 적용되어야 함)

	// nudge 라운드(rounds==idleStopRounds)로 진행: 첫 PreToolUse는 block하고 안내해야 함.
	for i := 0; i < idleStopRounds; i++ {
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	block, msg, _ := h.PreToolUse(context.Background(), "Bash", nil)
	if !block || !strings.Contains(msg, "写回") {
		t.Fatalf("nudge 轮应提示写回: block=%v msg=%q", block, msg)
	}
	if len(cancelled) != 0 {
		t.Fatalf("nudge 轮不应 cancel")
	}

	// 프롬프트 후 쓰기 반환이 더 이상 없으면 prevent 라운드로 진행: cancel(AbortIdleStop)해야 함.
	for i := idleStopRounds; i < idleStopPreventRounds; i++ {
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	_, _, _ = h.PreToolUse(context.Background(), "Bash", nil)
	if len(cancelled) == 0 {
		t.Fatalf("到 prevent 轮(%d)应 cancel run context", idleStopPreventRounds)
	}
	if !errors.Is(cancelled[0], AbortIdleStop) {
		t.Fatalf("cancel cause 应为 AbortIdleStop，实际 %v", cancelled[0])
	}
}

// 프롬프트 후 write-back → 카운트 재설정, 더 이상 cancel하지 않음(모델에 write-back 기회를 남김).
func TestIdleStopWriteAfterNudgeResets(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)

	var cancelled []error
	h := wrapIdleStop(nil, fw.get, func(string) {}, func(err error) { cancelled = append(cancelled, err) })

	for i := 0; i < idleStopRounds-1; i++ {
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	h.PreToolUse(context.Background(), "Bash", nil) // nudge
	fw.addFacts(1)                                  // 모델이 다시 기록했다
	h.PostToolUse(context.Background(), "record_fact", nil, nil, false)
	// 여러 라운드를 더 진행해도 cancel하면 안 됩니다(카운트가 재설정됨).
	for i := 0; i < idleStopPreventRounds+2; i++ {
		h.PostToolUse(context.Background(), "Bash", nil, nil, false)
	}
	if len(cancelled) != 0 {
		t.Fatalf("写回后不应再 cancel: %v", cancelled)
	}
}
