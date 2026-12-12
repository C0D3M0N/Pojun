package agent

import (
	"context"
	"encoding/json"

	actool "github.com/Autumn-27/norma/tool"
)

// 이 파일은 '내장 도구'를 순수 코드에서 열거 가능하고 DB로 덮어쓸 수 있는 카탈로그로 바꾼다:
//   - BuiltinToolSeeds(): 세 실행 agent의 내장 도구 세트를 seed 레코드(key +)로 전개
//     설명 + 파라미터 schema + 기본 바인딩된 agent), 서버 시작 시 tools 테이블에 멱등하게 시딩하기 위함.
//   - ToolResolve 훅: 런타임에 DB의 tools 행을 기준으로 이미 조립된 도구에 'agent별 필터링 +
//     설명/schema 덮어쓰기 + 매개변수 기본값 주입」. key/handler는 여전히 코드 계층에 있고, DB는 「산문과 기본값」만 변경한다.
// handler(Call 동작)는 항상 코드에서 옵니다——DB로는 바꿀 수 없고, 모델이 보는 설명과 기본 인자만 바꿀 수 있습니다.

// ToolSeed는 내장 도구의 시드 가능한 스냅샷입니다: key는 CoreTool.Name()이고(handler와 단단히 결합되어,
// UI 읽기 전용), Desc/Schema는 코드의 도구 정의에서 가져오고, Agents는 코드가 기본적으로 이를 어떤 agent에게 주는지를 나타낸다.
type ToolSeed struct {
	Key    string         // = CoreTool.Name(), 기본 키, 변경 불가
	Desc   string         // 최상위 설명(UI에서 재정의 가능)
	Schema map[string]any // 매개변수 JSON-Schema(구조는 읽기 전용, description/default는 UI에서 수정 가능)
	Agents []string       // 기본으로 바인딩되는 agent key(worker/planner/mainagent)
}

// builtinToolsByAgent는 「읽기 전용 껍데기」 ToolSet(nil stores)로 각 실행 agent의
// 도메인 도구 집합입니다. 도구 생성자는 클로저를 Spec에 넣기만 하고, 생성 시점에 store를 역참조하지 않으므로 nil 안전합니다——
// 이 도구들은 여기서 Name()/Description()/InputSchema()를 읽는 데만 사용하며, 절대 Call하지 않습니다.
//
// 의도적으로 SDK 범용 도구 actool.DefaultTools()를【포함하지 않음】(Read/Write/Edit/MultiEdit/LS/Glob/
// Grep/Bash): 각 agent가 고정적으로 보유하며 '누구에게 바인딩되는가'의 선택이 없고, 설명은 대부분 Prompt()에
// 안에서(이 표는 Description()만 포함하므로 반만 포함된 오해를 유발). seed하지 않으면 → DB 행 없음 → ToolResolve
// 그대로 통과시키고 덮어쓰지 않아 동작은 이전과 동일합니다. pojun 자체의 도메인 도구만 테이블에 등록되어 관리할 수 있습니다.
func builtinToolsByAgent() map[string][]actool.CoreTool {
	ts := NewToolSet(nil, "")
	return map[string][]actool.CoreTool{
		"mainagent": ts.MainAgentTools(),
		"planner":   ts.PlannerTools(),
		"worker":    ts.WorkerTools(),
		// goals(목표 분해기)는 기본적으로 set_goals + set_constraints에 바인딩됩니다: 이를 통해 분해된 목표,
		// 추출된 작업 제약을 DB에 기록합니다. mainagent와 동일한 관리 도구를 공유하며, web에서 설명/schema를 수정하고 agent별로 체크할 수 있습니다.
		"goals": {ts.setGoals(), ts.setConstraints()},
		// auto는 기본적으로 취약점 보고 + 자산 관리 도구를 바인딩하며, 다른 도메인 도구는 UI에서 필요에 따라 선택할 수 있습니다.
		// 새 DB는 이 seed로 기록되고, 기존 DB는 seedAutoDefaultBindings로 마이그레이션됩니다.
		"auto": {ts.addFinding(), ts.insertAssets(), ts.addCompanyScope(), ts.listAssets(), ts.listCompanies()},
		// pentest(독립 침투 agent) 기본 바인딩: 자산 조회 / 자산 삽입 / 취약점 보고 / 취약점 조회 / 기업 조회.
		// 새 DB는 이 seed로 기록; 기존 DB는 seedPentestDefaultBindings로 마이그레이션.
		"pentest": {ts.listAssets(), ts.insertAssets(), ts.addFinding(), ts.listFindings(), ts.listCompanies(), ts.evidenceCheck(), ts.validateFinding(), ts.miniappAudit(), ts.oastToken(), ts.oastPoll()},
		// hostfix(AI 환경 수정, issue #104)는 기본으로 호스트 환경 3종에 바인딩; hostenv 페이지에서 원클릭
		// 명시적 트리거. 작업/주 대화 agent의 seed에 이들이 없음——범위를 좁히는 것이 승인 게이트를 대신함.
		"hostfix": ts.HostEnvTools(),
	}
}

// defaultUnbound: 이러한 system 도구는 평소처럼 카탈로그에 들어갑니다(web에서 보이고 agent별로 수동 체크 가능). 하지만
// 기본값은 【어떤 agent도 바인딩하지 않음】——ToolResolve는 빈 바인딩 도구를 모든 agent에 대해 일괄 폐기하므로 명시적 opt-in이 필요하다.
// 어떤 agent의 base 도구 세트에 여전히 남아 있는 이유(예: PlannerTools의 goal_met): 첫째는 seed가
// 이를 구성해 desc/schema를 얻는 것, 둘째는 사용자가 수동으로 다시 바인딩한 뒤 런타임 base에 이것이 있어야 ToolResolve가 유지할 수 있다는 것입니다.
//
// goal_met은 기본값이 【planner에 바인딩】으로 변경됨: 마무리 기준이 적용된 후(goal 한계 이익 상황 + 프롬프트 가드레일),
// 헛돌며 token을 태우는 비용이 잘못 마무리하는 비용보다 훨씬 큽니다(사용자 실측: 14억 token 작업, 마무리에 정량적 기준 없음
// 가 주원인입니다). 오판 방지책: goal_met의 reason에는 프롬프트 제약이 있어, 사람이 아카이브/수정 완료에서 재테스트를 시작해 판정을 뒤집을 수 있습니다.
var defaultUnbound = map[string]bool{}

// unseededTools는 tools 테이블에 들어가지 않는 '능력형' 도구다: 이들은 코드가 런타임 설정(현재
// profile의 비전 지원 여부)를 agent별로 조립할지 결정하며, DB 바인딩에 기대지 않음.
// 일단 테이블에 들어가면 ToolResolve의 '이 agent에 바인딩되지 않으면 버림' 규칙이 chat의 사용자 정의
// agent(auto/pentest/reporter/임의의 key)가 방금 추가한 view_image를 모두 버립니다—그런데 그
// key는 어떤 seed의 Agents에도 절대 나타나지 않는다. DB 행이 없음 = ToolResolve가 그대로 통과시킴,
// SDK DefaultTools와 동일한 처리 방식; 도구 자체는 비시각 구성에서 조치 가능한 오류를 제공합니다.
var unseededTools = map[string]bool{
	"view_image": true,
}

// BuiltinToolSeeds는 각 agent의 내장 도구 세트를 중복 제거해 seed 목록으로 병합합니다: 동명 도구(예: list_assets
// 여러 agent에 모두 있음) 하나로 합치고, Agents는 합집합을 취함; defaultUnbound에 있는 도구는 강제로 빈 값에 바인딩합니다.
func BuiltinToolSeeds() []ToolSeed {
	byAgent := builtinToolsByAgent()
	order := []string{"mainagent", "goals", "planner", "worker", "auto", "pentest", "hostfix"}

	type acc struct {
		tool   actool.CoreTool
		agents []string
	}
	m := map[string]*acc{}
	var keys []string
	for _, ak := range order {
		for _, t := range byAgent[ak] {
			if unseededTools[t.Name()] {
				continue
			}
			a, ok := m[t.Name()]
			if !ok {
				a = &acc{tool: t}
				m[t.Name()] = a
				keys = append(keys, t.Name())
			}
			a.agents = append(a.agents, ak)
		}
	}

	out := make([]ToolSeed, 0, len(keys))
	for _, k := range keys {
		a := m[k]
		agents := a.agents
		if defaultUnbound[k] {
			agents = []string{} // 카탈로그에 포함되고 수동으로 바인딩할 수 있지만 기본적으로 어떤 agent에도 제공하지 않습니다([] 저장, null 아님, 다른 도구와 일치)
		}
		out = append(out, ToolSeed{
			Key:    k,
			Desc:   a.tool.Description(),
			Schema: a.tool.InputSchema(),
			Agents: agents,
		})
	}
	return out
}

// ToolResolve, if set, post-processes an agent's fully-assembled tool list against
// the DB tools table: it drops tools not bound to this agent (or globally disabled)
// and wraps the rest so the model sees the DB-overridden description/schema and
// 기본 인자 get injected. Tools with no matching DB row (MCP/skill/host tools like
// traffic) pass through untouched. nil = tools unchanged. Wired in server/assembly.go.
var ToolResolve func(ctx context.Context, agentKey string, tools []actool.CoreTool) []actool.CoreTool

// DecorateTool wraps t so Description()/InputSchema() report the DB overrides and
// Call() injects scalar parameter defaults (from schema's "default" props) whenever
// the model omitted them. Name/Prompt/permission/scheduler flags delegate to t, so
// the tool's identity and handler are unchanged. Empty desc/schema fall back to t's.
func DecorateTool(t actool.CoreTool, desc string, schema map[string]any) actool.CoreTool {
	if desc == "" {
		desc = t.Description()
	}
	if len(schema) == 0 {
		schema = t.InputSchema()
	}
	return &overriddenTool{CoreTool: t, desc: desc, schema: schema}
}

// overriddenTool is a CoreTool decorator: it embeds the original (so all behavioral
// methods — Prompt/IsReadOnly/IsConcurrencySafe/CheckPermissions/Name — delegate)
// and overrides only the model-facing description/schema plus default injection.
type overriddenTool struct {
	actool.CoreTool
	desc   string
	schema map[string]any
}

func (o *overriddenTool) AcceptsRawInput() bool {
	if r, ok := o.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (o *overriddenTool) Description() string         { return o.desc }
func (o *overriddenTool) InputSchema() map[string]any { return o.schema }

func (o *overriddenTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	return o.CoreTool.Call(ctx, injectDefaults(in, o.schema), tc)
}

// injectDefaults fills scalar parameter defaults declared in the (possibly edited)
// schema into the input JSON whenever the model omitted the field or left it empty/
// null. Structure (names/types/required)는 그대로입니다 — 오직 기본값만 병합됩니다.
func injectDefaults(in json.RawMessage, schema map[string]any) json.RawMessage {
	defs := scalarDefaults(schema)
	if len(defs) == 0 {
		return in
	}
	m := map[string]json.RawMessage{}
	if len(in) > 0 {
		if err := json.Unmarshal(in, &m); err != nil {
			return in // non-object input: don't touch it
		}
	}
	changed := false
	for k, dv := range defs {
		if cur, ok := m[k]; !ok || isEmptyJSON(cur) {
			m[k] = dv
			changed = true
		}
	}
	if !changed {
		return in
	}
	b, err := json.Marshal(m)
	if err != nil {
		return in
	}
	return b
}

// scalarDefaults extracts properties[k]["default"] for scalar params (string/
// integer/number/boolean). Array/object defaults are skipped: merging them is
// ambiguous and not worth the surprise.
func scalarDefaults(schema map[string]any) map[string]json.RawMessage {
	props, _ := schema["properties"].(map[string]any)
	if len(props) == 0 {
		return nil
	}
	out := map[string]json.RawMessage{}
	for name, raw := range props {
		p, ok := raw.(map[string]any)
		if !ok {
			continue
		}
		dv, ok := p["default"]
		if !ok || dv == nil {
			continue
		}
		switch p["type"] {
		case "string", "integer", "number", "boolean":
			if b, err := json.Marshal(dv); err == nil {
				out[name] = b
			}
		}
	}
	return out
}

func isEmptyJSON(raw json.RawMessage) bool {
	s := string(raw)
	return s == "null" || s == `""`
}
