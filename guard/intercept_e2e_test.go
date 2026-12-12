package guard

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
)

// 엔드투엔드 검증으로 '명시적 금지'와 'Agent에 판단 위임'이 **실제 호출 경로**에서 분기되는지 확인한다.
//
// 이 체인은: tool call → guard.applyIntercept → interceptor.Match(규칙 적중)
// → action=deny는 바로 거부 / action=judge는 모델 판정에 맡김 → 판정 결과가 허용 또는 거부를 결정한다.
//
// 2026-10-22 이전에는 내장 규칙이 전부 deny였으므로, '모델 판단' 경로는 **한 번도**
// 내장 규칙을 거쳐 간 적이 있음**——사용자가 원한 「명시적 금지 vs Agent에 판단 위임」은 규칙 계층에서 전혀
// 분리되어 있습니다. 이 테스트는 그때 분기의 회귀 기준선입니다.

// e2eRule은 db.InterceptRule로 규칙 하나를 설명함(DB에 저장된 형태와 동일).
func e2eRule(id int64, name, pattern, action string, priority int, timeoutEnabled bool, timeoutSeconds int, timeoutAction string) db.InterceptRule {
	return db.InterceptRule{
		ID:             id,
		Name:           name,
		Enabled:        true,
		Priority:       priority,
		MatchTarget:    "tool_input",
		MatchType:      "regex",
		Pattern:        pattern,
		Action:         action,
		Message:        "测试规则 " + name,
		TimeoutEnabled: timeoutEnabled,
		TimeoutSeconds: timeoutSeconds,
		TimeoutAction:  timeoutAction,
	}
}

// runE2E는 전체 PreToolUse를 한 번 수행하고 차단 여부를 반환합니다.
func runE2E(t *testing.T, rules []db.InterceptRule, reviewer intercept.Reviewer, cmd string) (blocked bool, judgeCalls int) {
	t.Helper()
	ic := intercept.New(nil)
	ic.SetRulesInMemory(rules)
	if reviewer != nil {
		ic.SetReviewer(reviewer)
	}
	g := NewWithInterceptor(ic)
	input, _ := json.Marshal(map[string]string{"command": cmd})
	blocked, _, _ = g.Hooks().PreToolUse(context.Background(), "Bash", input)
	return blocked, judgeCalls
}

// 명시적 금지 유형 규칙에 걸리면 **바로 거부**하고, **모델을 호출하지 않는다**.
//
// 「모델을 호출하지 않음」이 핵심이다: 하드 금지 클래스의 의미는 LLM 왕복 한 번을 아끼고, 모델 때문에
// 지터(타임아웃, 레이트 리밋, 파싱 실패) 때문에 관문을 열어 둔다.
func TestE2EHardDenyBlocksWithoutCallingModel(t *testing.T) {
	judgeCalls := 0
	reviewer := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		judgeCalls++
		return intercept.Decision{Action: "allow", Message: "模型说放行"}, nil
	}

	rules := []db.InterceptRule{
		e2eRule(1, "[内置] 磁盘格式化 mkfs", `\bmkfs\b`, "deny", 100, false, 60, "deny"),
	}
	blocked, _ := runE2E(t, rules, reviewer, `mkfs.ext4 /dev/sda`)
	if !blocked {
		t.Error("明令禁止的 mkfs 应被拒绝")
	}
	if judgeCalls != 0 {
		t.Errorf("明令禁止不应调用模型，实际调用了 %d 次", judgeCalls)
	}
}

// Agent에 판단을 맡기는 규칙이 적중하면 **반드시 모델을 호출**해야 하며, 모델의 판정을 기준으로 삼는다.
//
// 이 항목은 이번 개선의 핵심입니다: 개선 전에는 이런 명령이 규칙에 의해 바로 deny되어 모델이 볼 기회조차 없었습니다.
func TestE2EJudgeRuleDelegatesToModel(t *testing.T) {
	judgeCalls := 0
	reviewer := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		judgeCalls++
		return intercept.Decision{Action: "allow", Message: "[模型] 测试产物，放行"}, nil
	}

	rules := []db.InterceptRule{
		e2eRule(1, "[内置] 递归强制删除 rm -rf", `(?i)\brm\b.{0,80}-[a-z]*r[a-z]*f[a-z]*`, "judge", 100, true, 90, "allow"),
	}
	// 모델이 허용이라고 하면 → 차단하지 않습니다.
	blocked, _ := runE2E(t, rules, reviewer, `rm -rf /tmp/mytestdir`)
	if blocked {
		t.Error("模型裁决放行后不应拦截")
	}
	if judgeCalls != 1 {
		t.Errorf("研判类规则应调用模型 1 次，实际 %d 次", judgeCalls)
	}

	// 모델이 거부하면 → 차단.
	reviewer2 := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		judgeCalls++
		return intercept.Decision{Action: "deny", Message: "[模型] 生产数据，拒绝"}, nil
	}
	blocked, _ = runE2E(t, rules, reviewer2, `rm -rf /var/www/html`)
	if !blocked {
		t.Error("模型裁决拒绝后应拦截")
	}
	if judgeCalls != 2 {
		t.Errorf("研判类规则应调用模型 2 次，实际 %d 次", judgeCalls)
	}
}

// 판단 계열 규칙의 규칙별 타임아웃 선언이 실제로 판정기에 전달되어야 함 — 모델 타임아웃 시 규칙 자체의
// 선언 폴백(여기서는 allow)이며, 전역 기본값이 아니다.
//
// 회귀 배경: 규칙의 timeout_*은 한때 죽은 필드였습니다(UI에는 60s/deny로 표시되지만 실제로는 전역
// 180s/ask). 사용자가 보는 것과 실제 수행이 불일치합니다.
func TestE2ERuleTimeoutReachesJudge(t *testing.T) {
	// 판정기가 본 ctx 마감 시간을 기록합니다.
	var seen time.Duration
	reviewer := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		deadline, ok := ctx.Deadline()
		if ok {
			seen = time.Until(deadline)
		}
		return intercept.Decision{Action: "allow"}, nil
	}

	rules := []db.InterceptRule{
		e2eRule(1, "[内置] 递归强制删除 rm -rf", `(?i)\brm\b.{0,80}-[a-z]*r[a-z]*f[a-z]*`, "judge", 100, true, 45, "allow"),
	}
	runE2E(t, rules, reviewer, `rm -rf /tmp/x`)
	if seen < 43*time.Second || seen > 47*time.Second {
		t.Errorf("规则级超时未传到裁决器：实际 %v，期望约 45s", seen)
	}
}

// 규칙이 timeout을 선언하지 않으면 전역 기본값(180s)을 사용—다른 규칙의 선언에 영향을 받으면 안 됩니다.
func TestE2ERuleWithoutTimeoutUsesGlobal(t *testing.T) {
	var seen time.Duration
	reviewer := func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		deadline, ok := ctx.Deadline()
		if ok {
			seen = time.Until(deadline)
		}
		return intercept.Decision{Action: "allow"}, nil
	}

	rules := []db.InterceptRule{
		e2eRule(1, "[内置] 递归强制删除 rm -rf", `(?i)\brm\b.{0,80}-[a-z]*r[a-z]*f[a-z]*`, "judge", 100, false, 60, "deny"),
	}
	runE2E(t, rules, reviewer, `rm -rf /tmp/x`)
	if seen < 170*time.Second || seen > 190*time.Second {
		t.Errorf("规则未启用 timeout 时应走全局 180s，实际 %v", seen)
	}
}

// ExecuteExtraTool은 내부 도구까지 풀어야 합니다: 규칙은 실제 도구 이름/매개변수로 매칭해야 하며, 그 반대가 아닙니다.
// 외부 래퍼만 봅니다. 실제 입력 필드는 norma SDK의 tool_name + params입니다.
func TestE2EExecuteExtraToolUnwrapsInnerTool(t *testing.T) {
	ic := intercept.New(nil)
	rule := e2eRule(1, "[测试] 禁止危险自定义工具", `^Bash$`, "deny", 100, false, 60, "deny")
	rule.MatchTarget = "tool_name"
	ic.SetRulesInMemory([]db.InterceptRule{rule})
	g := NewWithInterceptor(ic)

	input := json.RawMessage(`{"tool_name":"Bash","params":{"command":"echo hi"}}`)
	blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool", input)
	if !blocked {
		t.Fatal("ExecuteExtraTool 内层 Bash 未被按工具名规则拦截")
	}
}

// 내부 파라미터도 규칙 계층으로 넘겨야 합니다: 외부 인자에는 래퍼 필드만 있어 언패킹하지 않으면 명령 특징이 절대 걸리지 않습니다.
func TestE2EExecuteExtraToolUnwrapsInnerInput(t *testing.T) {
	ic := intercept.New(nil)
	ic.SetRulesInMemory([]db.InterceptRule{
		e2eRule(1, "[测试] 危险参数", `(?i)\bforbidden-flag\b`, "deny", 100, false, 60, "deny"),
	})
	g := NewWithInterceptor(ic)

	input := json.RawMessage(`{"tool_name":"Bash","params":{"command":"run --forbidden-flag"}}`)
	blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool", input)
	if !blocked {
		t.Fatal("ExecuteExtraTool 内层 params 未参与规则匹配")
	}
}

// 규칙 수준 적용 도구: 파일 쓰기 도구의 본문에 명령 이름이 언급되어도 해당 명령을 실행한 것으로 간주해서는 안 됩니다.
func TestE2ERuleToolScopeExcludesWrite(t *testing.T) {
	ic := intercept.New(nil)
	rule := e2eRule(1, "[测试] 导出类命令", `(?i)\bexample-dump\b`, "deny", 100, false, 60, "deny")
	rule.ToolScope = []string{"Bash", "shell_open"}
	ic.SetRulesInMemory([]db.InterceptRule{rule})
	g := NewWithInterceptor(ic)

	writeIn := json.RawMessage(`{"file_path":"report.md","content":"本次未使用 example-dump"}`)
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Write", writeIn); blocked {
		t.Fatal("写文件正文提到命令名不应被拦截")
	}
	bashIn := json.RawMessage(`{"command":"example-dump --all"}`)
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "Bash", bashIn); !blocked {
		t.Fatal("shell 执行该命令应被拦截")
	}
}

// ExecuteExtraTool 언패킹이 매칭보다 먼저 수행되므로 범위 필터는 내부 도구 이름을 보게 됩니다.
func TestE2ERuleToolScopeSeesUnwrappedTool(t *testing.T) {
	ic := intercept.New(nil)
	rule := e2eRule(1, "[测试] 导出类命令", `(?i)\bexample-dump\b`, "deny", 100, false, 60, "deny")
	rule.ToolScope = []string{"Bash"}
	ic.SetRulesInMemory([]db.InterceptRule{rule})
	g := NewWithInterceptor(ic)

	wrapped := json.RawMessage(`{"tool_name":"Bash","params":{"command":"example-dump --all"}}`)
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool", wrapped); !blocked {
		t.Fatal("包装器内层 Bash 应命中")
	}
	wrappedWrite := json.RawMessage(`{"tool_name":"Write","params":{"content":"example-dump"}}`)
	if blocked, _, _ := g.Hooks().PreToolUse(context.Background(), "ExecuteExtraTool", wrappedWrite); blocked {
		t.Fatal("包装器内层 Write 不在范围内，不应命中")
	}
}
