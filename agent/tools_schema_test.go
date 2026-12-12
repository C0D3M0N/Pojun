package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// 도구의 JSON Schema에서는 빈 필수 필드 이름을 허용하지 않습니다.
//
// 함정: `obj(props, required...)`의 두 번째 인자는 '필수 필드 이름' 목록이며, 전달
// `obj(props, "")`는 `{"required": [""]}`를 생성합니다——모델은 이름이 빈 값을 반드시 전달하도록 요구받습니다
// 문자열 필드라 매개변수 검증이 항상 실패해 도구가 사실상 무용지물이 됩니다.
//
// 이런 오류는 실제로 모델을 한 번 실행해야만 드러난다(모델은 빈 문자열 필드명을 전달할 수 없다), 그래서 여기서
// 모든 도구의 schema를 직접 스캔합니다.
func TestNoToolHasEmptyRequiredFieldName(t *testing.T) {
	ts := NewToolSet(nil, "")

	check := func(t *testing.T, tl actool.CoreTool) {
		t.Helper()
		schema := tl.InputSchema()
		if schema == nil {
			return
		}
		raw, ok := schema["required"]
		if !ok {
			return
		}
		list, ok := raw.([]string)
		if !ok {
			// required는 []any일 수 있습니다(map[string]any에서 조립할 때) — 하나씩 단언합니다.
			if anys, ok2 := raw.([]any); ok2 {
				for _, v := range anys {
					if s, ok3 := v.(string); ok3 && s == "" {
						t.Errorf("工具 %s 的 schema 里���空的必填字段名（required=%v）——模型永远传不出这个字段",
							tl.Name(), anys)
					}
				}
			}
			return
		}
		for _, r := range list {
			if r == "" {
				t.Errorf("工具 %s 的 schema 里有空的必填字段名（required=%v）——模型永远传不出这个字段",
					tl.Name(), list)
			}
		}
	}

	for _, tl := range ts.WorkerTools() {
		check(t, tl)
	}
	for _, tl := range ts.PlannerTools() {
		check(t, tl)
	}
	for _, tl := range ts.MainAgentTools() {
		check(t, tl)
	}
}

// 취약점 인텔리전스 도구는 반드시 worker/planner/mainagent 세 역할에 연결되어야 함——
// worker가 자산을 스캔할 때 사용해야 하고, planner가 todolist를 배치할 때 사용해야 하며, 사용자가 루프에서 '최근에 발생한
// 무엇이 고위험인지」도 사용해야 한다.
func TestRecentCriticalToolIsBoundToAllThreeRoles(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(tools []actool.CoreTool) bool {
		for _, tl := range tools {
			if tl.Name() == "search_recent_critical" {
				return true
			}
		}
		return false
	}
	if !has(ts.WorkerTools()) {
		t.Error("worker 未绑定 search_recent_critical——扫到资产时用不上「最近出了什么高危」")
	}
	if !has(ts.PlannerTools()) {
		t.Error("planner 未绑定 search_recent_critical——规划时排不出「有现成利用方向」")
	}
	if !has(ts.MainAgentTools()) {
		t.Error("mainagent 未绑定 search_recent_critical——人在环路上问不了")
	}
}
