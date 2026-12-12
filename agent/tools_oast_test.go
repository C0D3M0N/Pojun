package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// oast_token / oast_poll은 반드시 worker/planner/mainagent 세 목록에 등록해야 한다——
// worker가 payload 주입 후 역연결 증거를 폴링하고, planner가 목표 판정 시 대역 외 적중을 보고,
// 사람이 루프에 있는 경우에도 token을 주조해 블라인드 타이핑을 검증할 수 있어야 합니다(AGENTS.md '도구 구현 시 반드시 등록').
func TestOASTToolsRegisteredInAllToolSets(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(list []actool.CoreTool) bool {
		token, poll := false, false
		for _, c := range list {
			switch c.Name() {
			case "oast_token":
				token = true
			case "oast_poll":
				poll = true
			}
		}
		return token && poll
	}
	if !has(ts.WorkerTools()) {
		t.Error("worker 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.PlannerTools()) {
		t.Error("planner 工具集里没有 oast_token/oast_poll")
	}
	if !has(ts.MainAgentTools()) {
		t.Error("mainagent 工具集里没有 oast_token/oast_poll")
	}
}

// 도구 카탈로그 시드는 반드시 oast 두 도구를 포함해야 합니다(seed는 세 개 목록에서 펼쳐지며, 여기는 회귀 잠금입니다).
func TestOASTToolsSeededInCatalog(t *testing.T) {
	byKey := map[string]bool{}
	for _, s := range BuiltinToolSeeds() {
		byKey[s.Key] = true
	}
	if !byKey["oast_token"] || !byKey["oast_poll"] {
		t.Fatal("oast_token/oast_poll 未进入 BuiltinToolSeeds——工具目录将无法绑定到 agent")
	}
}
