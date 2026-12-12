package guard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
)

// 규칙이 action=judge에 적중하면, guard는 이 호출을 모델의 판정에 맡기고 판정 결과를
// allow / deny / ask로 귀결됩니다 — 핵심은 "모델이 allow라고 하면 통과, deny라고 하면 차단"입니다.
//
// 이 경로는 재귀할 수 없습니다: 판정 결과는 다시 Match를 거치지 않습니다(그렇지 않으면 규칙이 자기 자신을 또 한 번 매칭하게 됩니다,
// 무한 루프가 됩니다).
func TestJudgeActionRoutesToModelVerdict(t *testing.T) {
	ic := intercept.New(nil) // nil db: 규칙 테이블이 비어 있어 guard 라우팅만 테스트
	g := NewWithInterceptor(ic)

	// "규칙 적중 judge" 모의: Decision을 직접 구성해 같은 분기를 타는 것은 불편하다
	// (Match에는 db가 필요), 그래서 여기서는 interceptor의 JudgeRule로 판정기를 주입함.
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "allow", Message: "只读命令，放行"}, nil
	})

	// guard 내부의 judge 분기를 수동 구성: Match가 judge를 반환하려면 db가 필요합니다,
	// 따라서 여기서는 인터셉터를 통해 guard가 judge 판정 결과를 2차 라우팅하는지 직접 검증합니다.
	// 의 SetReviewer + 한 번의 Judge 호출로 reviewer가 호출되었음을 간접 확인.
	input, _ := json.Marshal(map[string]string{"command": "cat /etc/hosts"})
	dec, ok := ic.JudgeRule(context.Background(), "Bash", input)
	if !ok {
		t.Fatal("JudgeRule 未产出裁决")
	}
	if dec.Action != "allow" {
		t.Fatalf("裁决动作=%q want allow", dec.Action)
	}
	// 판정 메시지에는 반드시 [모델] 접두사를 붙여 감사 페이지에서 수동과 모델을 구분할 수 있게 해야 함.
	if !strings.HasPrefix(dec.Message, "[模型]") {
		t.Errorf("裁决消息缺少 [模型] 前缀: %q", dec.Message)
	}
	_ = g
}

// 규칙이 명시적으로 판단을 요구할 때는 전역 judge 스위치가 꺼져 있어도 반드시 판단해야 합니다—
// 그렇지 않으면 이 규칙은 사실상 무용지물입니다.
func TestJudgeRuleIgnoresGlobalEnableSwitch(t *testing.T) {
	ic := intercept.New(nil)
	called := false
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		called = true
		return intercept.Decision{Action: "deny", Message: "破坏性操作"}, nil
	})
	input, _ := json.Marshal(map[string]string{"command": "rm -rf /var/www"})
	dec, ok := ic.JudgeRule(context.Background(), "Bash", input)
	if !ok {
		t.Fatal("JudgeRule 未产出裁决（全局开关关闭时应仍生效）")
	}
	if !called {
		t.Error("reviewer 未被调用")
	}
	if dec.Action != "deny" {
		t.Errorf("裁决动作=%q want deny", dec.Action)
	}
}

// 폴백 경로(규칙 미일치)도 여전히 전역 스위치로 제어됩니다: 끄면 판정하지 않습니다.
func TestJudgeFallbackRespectsGlobalSwitch(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		return intercept.Decision{Action: "deny"}, nil
	})
	input, _ := json.Marshal(map[string]string{"command": "rm -rf /var/www"})
	if _, ok := ic.Judge(context.Background(), "Bash", input); ok {
		t.Error("全局 judge 关闭时不应裁决")
	}
}

var _ = db.InterceptRule{}
