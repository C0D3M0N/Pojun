package server

import (
	"strings"
	"testing"
)

// tool_scope 정규화: 공백 제거, 순서 유지 중복 제거, 빈 항목 및 초과 항목 거부.
// 잘못된 항목을 조용히 버리면 작성자가 규칙이 도구를 제한했다고 오해하므로 항상 오류를 냅니다.
func TestNormalizeInterceptToolScope(t *testing.T) {
	cases := []struct {
		name    string
		in      []string
		want    []string
		wantErr bool
	}{
		{"空列表", []string{}, []string{}, false},
		{"单工具", []string{"Bash"}, []string{"Bash"}, false},
		{"去空白", []string{"  Bash\t"}, []string{"Bash"}, false},
		{"去重保序", []string{"Bash", "shell_open", "Bash"}, []string{"Bash", "shell_open"}, false},
		{"空项报错", []string{"Bash", "   "}, nil, true},
		{"单项超长报错", []string{strings.Repeat("x", maxInterceptToolScopeLen+1)}, nil, true},
		{"超数量上限报错", make([]string, maxInterceptToolScopeItems+1), nil, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := normalizeInterceptToolScope(c.in)
			if c.wantErr {
				if err == nil {
					t.Fatalf("期望报错，实际得到 %v", got)
				}
				return
			}
			if err != nil {
				t.Fatalf("未期望报错：%v", err)
			}
			if len(got) != len(c.want) {
				t.Fatalf("长度 %d，期望 %d", len(got), len(c.want))
			}
			for i := range c.want {
				if got[i] != c.want[i] {
					t.Fatalf("第 %d 项 %q，期望 %q", i, got[i], c.want[i])
				}
			}
		})
	}
}

// buildInterceptRuleInput의 presence 의미: 전달 안 함 ≠ 빈 배열 전달.
// 전자는 DB 값(ToolScopeSet=false)을 유지하고, 후자는 명시적으로 비운다.
func TestBuildInterceptRuleInputToolScopePresence(t *testing.T) {
	base := interceptRuleReq{
		Name: "r", MatchTarget: "tool_input", MatchType: "string",
		Pattern: "example-dump", Action: "deny",
	}

	// 미전달 → 변경 없음.
	in, err := buildInterceptRuleInput(base)
	if err != nil {
		t.Fatalf("未传 tool_scope 不应报错：%v", err)
	}
	if in.ToolScopeSet {
		t.Fatal("未传时不应置位 ToolScopeSet")
	}

	// 명시적 빈 배열 → 비우기(Set=true, scope 비어 있음).
	empty := []string{}
	req := base
	req.ToolScope = &empty
	in, err = buildInterceptRuleInput(req)
	if err != nil {
		t.Fatalf("空数组不应报错：%v", err)
	}
	if !in.ToolScopeSet || len(in.ToolScope) != 0 {
		t.Fatalf("空数组应置位并清空，实际 set=%v scope=%v", in.ToolScopeSet, in.ToolScope)
	}

	// 허용 목록 → 플래그 설정 및 정규화.
	list := []string{" Bash ", "Bash"}
	req = base
	req.ToolScope = &list
	in, err = buildInterceptRuleInput(req)
	if err != nil {
		t.Fatalf("合法列表不应报错：%v", err)
	}
	if !in.ToolScopeSet || len(in.ToolScope) != 1 || in.ToolScope[0] != "Bash" {
		t.Fatalf("列表应归一化为 [Bash]，实际 %v", in.ToolScope)
	}
}

// match_target=tool_name 규칙은 도구 이름으로 매칭되며, 도구 목록을 다시 제한하면 「누구에게 작용하는지」가 나타납니다.
// 두 가지 진실은 반드시 거부해야 합니다.
func TestBuildInterceptRuleInputRejectsScopeOnToolNameTarget(t *testing.T) {
	scope := []string{"Bash"}
	req := interceptRuleReq{
		Name: "r", MatchTarget: "tool_name", MatchType: "string",
		Pattern: "Bash", Action: "deny", ToolScope: &scope,
	}
	if _, err := buildInterceptRuleInput(req); err == nil {
		t.Fatal("tool_name 目标携带非空 tool_scope 应报错")
	}

	// 빈 배열은 허용됩니다(제한 없음과 동일). '범위 비우기'도 거부하지 않도록 합니다.
	empty := []string{}
	req.ToolScope = &empty
	if _, err := buildInterceptRuleInput(req); err != nil {
		t.Fatalf("tool_name 目标携带空 tool_scope 应允许：%v", err)
	}
}
