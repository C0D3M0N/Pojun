package intercept

import (
	"testing"

	"github.com/chu0119/pojun/db"
)

// 규칙 수준 적용 도구: 같은 텍스트가 파일 쓰기 도구의 본문에 있으면 데이터이고, shell 도구의
// 명령 필드에 있는 것만 명령임. 이 범위 레이어를 추가하기 전에는 tool_input이 전체 인자 JSON을 대상으로 매칭해 둘을 구분할 수 없었음
// 구분——명령을 대상으로 한 규칙 하나가 보고서 본문에 의해 트리거된다.
func TestRuleMatchesToolScope(t *testing.T) {
	mk := func(scope []string) db.InterceptRule {
		return db.InterceptRule{
			ID: 1, Name: "导出类命令", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "string",
			Pattern: "example-dump", Action: "deny",
			ToolScope: scope,
		}
	}
	cases := []struct {
		name     string
		scope    []string
		toolName string
		input    string
		want     bool
	}{
		{"限定 shell，shell 命中", []string{"Bash"}, "Bash", `{"command":"example-dump --all"}`, true},
		{"限定 shell，写文件不命中", []string{"Bash"}, "Write", `{"file_path":"r.md","content":"未使用 example-dump"}`, false},
		{"限定 shell，编辑不命中", []string{"Bash"}, "Edit", `{"file_path":"r.md","old_string":"example-dump"}`, false},
		{"空范围向后兼容：写文件仍命中", nil, "Write", `{"content":"example-dump"}`, true},
		{"空范围向后兼容：shell 也命中", []string{}, "Bash", `{"command":"example-dump"}`, true},
		{"多工具清单命中其一", []string{"Bash", "shell_open"}, "shell_open", `{"command":"example-dump"}`, true},
		{"多工具清单外的工具不命中", []string{"Bash", "shell_open"}, "Write", `{"content":"example-dump"}`, false},
		{"工具名大小写精确", []string{"Bash"}, "bash", `{"command":"example-dump"}`, false},
		{"未知工具名不 panic", []string{"Bash"}, "no-such-tool", `{}`, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ic := New(nil)
			ic.SetRulesInMemory([]db.InterceptRule{mk(c.scope)})
			if _, hit := ic.Match(c.toolName, []byte(c.input)); hit != c.want {
				t.Fatalf("命中=%v，期望 %v", hit, c.want)
			}
		})
	}
}

// 도구 범위에서 제외된 높은 우선순위 규칙이 낮은 우선순위의 동일 도구 규칙을 단락시켜서는 안 됩니다:
// shell만 대상으로 한 allow가 파일 쓰기 도구까지 면제해서는 안 됩니다.
func TestToolScopeDoesNotShortCircuitOtherRules(t *testing.T) {
	ic := New(nil)
	ic.SetRulesInMemory([]db.InterceptRule{
		{ID: 1, Name: "shell 专用放行", Enabled: true, Priority: 100,
			MatchTarget: "tool_input", MatchType: "string", Pattern: "example-dump",
			Action: "allow", ToolScope: []string{"Bash"}},
		{ID: 2, Name: "全局禁止", Enabled: true, Priority: 10,
			MatchTarget: "tool_input", MatchType: "string", Pattern: "example-dump",
			Action: "deny"},
	})
	d, hit := ic.Match("Write", []byte(`{"content":"example-dump"}`))
	if !hit || d.Action != "deny" {
		t.Fatalf("写文件应落到全局禁止规则，实际 hit=%v action=%q", hit, d.Action)
	}
	// shell이 높은 우선순위의 allow에 매칭되어도 의미는 같습니다.
	d2, hit2 := ic.Match("Bash", []byte(`{"command":"example-dump"}`))
	if !hit2 || d2.Action != "allow" {
		t.Fatalf("shell 应命中高优先级 allow，实际 hit=%v action=%q", hit2, d2.Action)
	}
}

// tool_name 대상도 마찬가지로 도구 범위의 제약을 받습니다(엔진은 match_target 때문에 다르게 취급하지 않음).
func TestToolScopeAppliesToToolNameTarget(t *testing.T) {
	ic := New(nil)
	ic.SetRulesInMemory([]db.InterceptRule{{
		ID: 1, Name: "仅 shell", Enabled: true, Priority: 10,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash",
		Action: "deny", ToolScope: []string{"Bash"},
	}})
	if _, hit := ic.Match("Bash", []byte(`{}`)); !hit {
		t.Fatal("Bash 应命中")
	}
	// toolName이 "Bash"여도 범위에 없으면 매칭되지 않는다—이 테스트 케이스는 필터링이 매칭보다 먼저임을 검증한다.
	ic2 := New(nil)
	ic2.SetRulesInMemory([]db.InterceptRule{{
		ID: 1, Name: "仅 shell", Enabled: true, Priority: 10,
		MatchTarget: "tool_name", MatchType: "string", Pattern: "Bash",
		Action: "deny", ToolScope: []string{"shell_open"},
	}})
	if _, hit := ic2.Match("Bash", []byte(`{}`)); hit {
		t.Fatal("不在 tool_scope 里的工具不应命中")
	}
}
