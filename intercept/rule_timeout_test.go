package intercept

import (
	"context"
	"encoding/json"
	"testing"
	"time"
)

// 규칙 수준 timeout 재정의(P0 수정: timeout_enabled/seconds/action은 죽은 필드였음).
//
// 배경: 규칙의 timeout_* 세 필드는 CRUD(db/intercept.go, server/intercept.go)에서만
// 여기에 저장/조회되며, 판정 경로 intercept.judge()는 전혀 읽지 않습니다—오직 전역 settings만 읽습니다
// (llm_judge_timeout_seconds / llm_judge_fail_action). 그래서 인터페이스에는 각 규칙이 표시됩니다
// 「타임아웃 60s / 타임아웃 후 deny」인데, 실제 적용은 「전역 180s / 실패 시 ask 전환」입니다.
// 사용자가 보는 것과 실제 수행이 불일치하는 것은 이 필드가 없는 것보다 더 나쁘다.
//
// 의미(이 파일에서 고정):
//   - 규칙 timeout_enabled=false → 전역 llm_judge_timeout_seconds + 전역
//     llm_judge_fail_action。
//   - 규칙 timeout_enabled=true → 규칙 자체의 timeout_seconds + timeout_action을 사용합니다.
//     이는 규칙 작성자의 명시적 선언으로, 전역 설정보다 우선합니다.
//
// 이 두 테스트 그룹은 「죽은 필드」의 회귀 기준선이다: 다시 전역 읽기로 바꾸면 빨간불이 된다.

// judgeRuleWithTimeout은 '규칙 적중 judge' 경로를 사용하며, 규칙 수준 timeout 오버라이드를 포함합니다.
func judgeRuleWithTimeout(t *testing.T, rt RuleTimeout, reviewer Reviewer) (Decision, bool) {
	t.Helper()
	ic := New(nil)
	if reviewer != nil {
		ic.SetReviewer(reviewer)
	}
	return ic.JudgeRuleWithTimeout(context.Background(), "Bash", json.RawMessage(`{"command":"rm -rf /tmp/x"}`), rt)
}

// 규칙이 timeout(enabled=true)을 명시적으로 선언한 경우, 판정 월클록 상한은 규칙 자체의 값을 사용해야 합니다,
// 전역 180s가 아니라.
func TestRuleTimeoutOverridesGlobalJudgeTimeout(t *testing.T) {
	var seen time.Duration
	ic := New(nil)
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		// ctx에 남은 데드라인을 기록해 실제 적용되는 월클록 상한을 역산한다.
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("裁决 context 没有 deadline——超时上限没生效")
			return Decision{Action: "allow"}, nil
		}
		seen = time.Until(deadline)
		return Decision{Action: "allow", Message: "放行"}, nil
	})

	dec, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"rm -rf /tmp/x"}`),
		RuleTimeout{Enabled: true, Seconds: 30, Action: "deny"})
	if !ok {
		t.Fatal("规则要求研判时应产出裁决")
	}
	if dec.Action != "allow" {
		t.Fatalf("裁决动作=%q want allow", dec.Action)
	}
	// 2s의 스케줄링 오차 허용(context 생성과 샘플링 사이에 오버헤드가 있음).
	if seen < 28*time.Second || seen > 32*time.Second {
		t.Errorf("规则级超时未生效：实际墙钟上限 %v，期望约 30s", seen)
	}
}

// 규칙 timeout_enabled=false일 때는 반드시 전역 설정을 사용해야 한다(규칙이 말이 없으면 전역을 따른다).
func TestRuleTimeoutDisabledFallsBackToGlobal(t *testing.T) {
	var seen time.Duration
	ic := New(nil)
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("裁决 context 没有 deadline——全局超时也没生效")
			return Decision{Action: "allow"}, nil
		}
		seen = time.Until(deadline)
		return Decision{Action: "allow"}, nil
	})

	// 규칙에서 timeout이 켜져 있지 않음(enabled=false) → 전역 기본값 180s 사용.
	_, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"rm -rf /tmp/x"}`),
		RuleTimeout{Enabled: false, Seconds: 30, Action: "deny"})
	if !ok {
		t.Fatal("规则要求研判时应产出裁决")
	}
	if seen < 170*time.Second || seen > 190*time.Second {
		t.Errorf("规则未启用 timeout 时应回落到全局 180s，实际 %v", seen)
	}
}

// 규칙 수준 timeout_action은 '모델 판정 실패/시간 초과' 후 동작을 결정합니다.
// 하드 deny 유형 규칙은 반드시 「타임아웃 시 deny」여야 합니다—모델이 흔들린다고 해서 mkfs를 통과시켜서는 안 됩니다.
func TestRuleTimeoutActionGovernsJudgeFailure(t *testing.T) {
	// 모델을 사용할 수 없음(reviewer가 오류 반환) → '실패/타임아웃 후 동작'을 수행합니다.
	ic := New(nil)
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		return Decision{}, context.DeadlineExceeded
	})

	dec, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"mkfs.ext4 /dev/sda"}`),
		RuleTimeout{Enabled: true, Seconds: 5, Action: "deny"})
	if !ok {
		t.Fatal("模型失败时仍应按失败策略给出动作")
	}
	if dec.Action != "deny" {
		t.Fatalf("规则级 timeout_action=deny 未生效：裁决动作=%q want deny", dec.Action)
	}
}

// 규칙 수준 timeout_action=allow일 때 모델이 실패하면 통과시킵니다.
func TestRuleTimeoutActionAllowGovernsJudgeFailure(t *testing.T) {
	ic := New(nil)
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		return Decision{}, context.DeadlineExceeded
	})

	dec, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"curl -X DELETE http://x/api/users/1"}`),
		RuleTimeout{Enabled: true, Seconds: 5, Action: "allow"})
	if !ok {
		t.Fatal("模型失败时仍应按失败策略给出动作")
	}
	if dec.Action != "allow" {
		t.Fatalf("规则级 timeout_action=allow 未生效：裁决动作=%q want allow", dec.Action)
	}
}

// 규칙 수준 timeout 재정의가 전역 설정을 오염시켜서는 안 됩니다: 다음번 재정의 없는 판정은 여전히 전역 값을 사용해야 합니다.
func TestRuleTimeoutOverrideDoesNotLeakToGlobal(t *testing.T) {
	ic := New(nil)
	var seen time.Duration
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		deadline, _ := ctx.Deadline()
		seen = time.Until(deadline)
		return Decision{Action: "allow"}, nil
	})

	// 먼저 규칙 오버라이드가 포함된 것을 한 번 실행합니다(30s).
	if _, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"x"}`),
		RuleTimeout{Enabled: true, Seconds: 30, Action: "deny"}); !ok {
		t.Fatal("第一次裁决未生效")
	}
	// 다시 한 번, 덮어쓰기 없이 — 반드시 전역 180s로 돌아가야 하며, 이전 30s의 영향을 받으면 안 됩니다.
	if _, ok := ic.JudgeRuleWithTimeout(context.Background(), "Bash",
		json.RawMessage(`{"command":"y"}`),
		RuleTimeout{Enabled: false}); !ok {
		t.Fatal("第二次裁决未生效")
	}
	if seen < 170*time.Second || seen > 190*time.Second {
		t.Errorf("规则级覆盖泄漏到了全局：实际 %v，期望约 180s", seen)
	}
}

// 폴백 판정(규칙 매칭 없음)은 어떤 규칙 수준 오버라이드에도 영향받지 않음——근거로 삼을 규칙이 없으므로,
// 전역만 들을 수 있습니다.
//
// 참고: 전역 judge 스위치는 기본적으로 꺼져 있으며, 이때 폴백은 전혀 판정하지 않습니다(이는 기존 동작이며,
// 이번 변경에서 도입된 것이 아닙니다). 그래서 여기서 단언하는 것은 '어떤 타임아웃을 사용했는지'가 아니라 '판정하지 않음'입니다——
// 정말로 타임아웃 값을 단언하려면 스위치를 켠 데이터베이스 인스턴스가 필요하며, 그건 db 패키지의 테스트에 속합니다.
func TestFallbackJudgeUsesGlobalTimeout(t *testing.T) {
	ic := New(nil)
	called := false
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input ReviewInput) (Decision, error) {
		called = true
		return Decision{Action: "allow"}, nil
	})

	dec, ok := ic.Judge(context.Background(), "Bash", json.RawMessage(`{"command":"x"}`))
	if ok {
		t.Fatalf("全局 judge 关闭时兜底不应裁决，got action=%q", dec.Action)
	}
	if called {
		t.Error("全局 judge 关闭时不该调用 reviewer")
	}
}
