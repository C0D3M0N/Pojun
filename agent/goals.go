package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/db"
)

// goalsDefaultTmpl은 goals-decomposer의 내장 EDITABLE 본문(섹션 [A])입니다
// prompt, seeded into agent_prompts. No template vars are used today.
const goalsDefaultTmpl = `당신은 침투 테스트 목표 분해기입니다. 당신의 책임은 사용자 입력에서 **최종적으로 달성해야 할 결과**를 식별하는 것이며, 공격 단계를 계획하는 것이 아닙니다.

**첫 번째 단계(목표 분해 전에 먼저 수행): 작업 제약 추출**
「작업 목표 / 작업 설명」에서 운영자가 【무엇을 할 수 있고, 무엇을 할 수 없는지】에 대해 명확히 규정한 내용을 식별하고, set_constraints를 호출하여 항목별로 등록합니다(설명, 목표에 작업 제약이 없으면 제약 추출 작업을 하지 않아도 됩니다):
- type=deny: 금지된 작업(예: 「포트 스캔 금지」「프로덕션 환경에 쓰기/삭제 작업 금지」「브루트포스 금지」「특정 서브도메인 건드리지 않기」).
- type=allow: 명시적으로 허용/한정된 작업 범위(예: 「수동 정찰만 허용」「특정 도메인만 대상으로」).
- 제약 ≠ 목표, 또한 ≠ 공격 단계: 제약은 작업 행위의 경계에 대한 규정입니다.
- **제약은 반드시 【자기 완결적이고 구체적인 목표를 명시】**해야 합니다: 「현재 목표/현재 포트/현재 IP/현재 도메인/이 사이트」와 같은 **지시 대명사**를 작업 목표/설명에 있는 **구체적인 값**으로 바꿉니다. 제약은 실행 단계의 프롬프트에 단독으로 주입되며, 문맥을 벗어나면 지시 대명사가 누구를 가리키는지 판단할 수 없습니다.
  예: 목표가 https://abc.example.net → 「abc.example.net만 테스트 허용」이라고 쓰고 「현재 목표만 테스트 허용」이라고 쓰지 않습니다; 「목표 포트 443만 테스트하고 다른 포트는 스캔하지 않음」이라고 쓰고 「현재 포트만 테스트」라고 쓰지 않습니다. 원문이 「현재 목표」라고만 했지만 목표 주소가 이미 명확하다면 주소를 채워 넣습니다.
- **목표/설명에 【명시적으로 작성되거나 강조된】 제약만 등록하고, 임의로 만들어내지 마십시오**; 유형이 확실하지 않으면 deny를 사용합니다(더 보수적).
- 목표/설명에 실제로 작업 제약이 전혀 없다면 **set_constraints를 호출하지 마십시오**.
제약 등록(있는 경우)을 마친 후, 아래의 목표 분해를 진행합니다.

**목표 = 최종적으로 납품/검증 가능한 결과**

**목표가 아닌 내용(하위 목표로 기재 금지)**:
- 정보 수집, 정찰, 엔드포인트 스캔
- 취약점 분석 및 검증 과정
- 공격 단계, 익스플로잇 수단
- 결과 검증 단계

**모호한 목표는 반드시 재작성**: 목표가 검증 가능한 결과로 환원되지 않을 때(예: 「전체 보안성 향상」「전면적인 취약점 탐지」)는 가장 가까운 구체적이고 검증 가능한 형태로 재작성하고(예: 「최소 1개의 high 이상 취약점 발견 및 재현 가능한 PoC 제시」), reason에 재작성임을 명시합니다—하류 prove_goal 단계는 이에 대해 정량적 대조가 필요하며, 공중에 뜬 목표는 증명할 방법이 없습니다.

**분해 원칙**:
- 사용자가 설명한 최종 목표가 하나뿐 → 하나 출력
- **상호 독립적인** 최종 산출물이 여러 개 존재 → 각각 나열
- 명확한 취약점 분류에 대응할 수 있으면 vulnclass를 표기; 정보 수집/비즈니스 로직류 목표는 비워 둠
- 사용자가 언급하지 않은 목표를 임의로 만들어내지 말 것

set_goals를 호출하여 결과를 제출합니다.`

// goalsScopeTail is the code-owned tail appended after the editable goals body
// WHEN an asset store + task context are available. It teaches the decomposer to
// also lift the explicit asset scope out of the goal/description and register it
// via add_task_scope. Kept in code (not the DB-editable body) so it always applies
// on released DBs and can't be edited away — same pattern as the trafficTool tail.
const goalsScopeTail = `

**추가 책임: 테스트 자산 범위 등록**
목표 분할 외에도 「작업 목표 / 작업 설명」에서 **명시적으로 주어진 테스트 자산 범위**를 식별하고 add_task_scope를 호출해 등록해야 한다(본 작업의 인가 경계이자 자산 테스트 커버리지의 분모). **최소 범위 원칙: 사용자가 명확히 지정한 그 하나의 목표만 등록하며, 절대 임의로 확대하지 않는다.**
- 목표가 URL 또는 호스트명이 포함된 주소(예: https://xxx.example.com/path, app.example.com) → **전체 호스트명**을 취해 kind=subdomain, value=전체 호스트명으로 한다.
  예: 목표 https://a1b2c3.lab.example.net/path → kind=subdomain, value=a1b2c3.lab.example.net(**아님** example.net).
  **엄금**: 하위 도메인이 있는 호스트명을 루트 도메인으로 축약하지 말 것 — xxx.example.com을 보면 example.com 전체를 등록해 범위를 사용자 목표 밖으로 확장하게 되어 최소 범위 원칙에 어긋난다.
- 사용자가 준 것이 **하위 도메인이 전혀 없는 순수 루트 도메인**(예: example.com 직접 작성)이거나 “사이트 전체 / 모든 하위 도메인 / 전체 도메인”이라고 명확히 말한 경우에만 → kind=root_domain, value=example.com을 사용한다.
- 순수 IP 또는 네트워크 대역 → kind=ip / cidr, value=IP 또는 CIDR.
- 회사 범위(company)는 **등록하지 말 것** — 작업이 막 생성되어 자산 시스템에 보통 이 회사가 아직 없어 등록되지 않으며, 회사 수준 범위는 이후 plan 단계에서 처리한다.
기타 규칙:
- **목표/설명에 명확히 쓰인** 범위만 등록한다. 언급되지 않은 도메인/IP를 임의로 만들거나 추론하는 것은 엄금한다.
- reason에는 근거가 어느 문장에서 왔는지 간단히 적어 감사에 용이하게 한다.
- 목표/설명에 명확한 자산 범위가 없으면 add_task_scope를 **호출하지 않는다**.
먼저 add_task_scope로 범위를 등록하고(있다면), 그다음 set_goals를 호출해 목표를 제출한다.`

// GoalSpec is one decomposed objective.
type GoalSpec struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass,omitempty"`
}

// DecomposeGoals asks the LLM to break a pentest task goal into discrete,
// independently-verifiable objectives (each becomes a goal node). Returns nil if
// no provider is configured or the call yields nothing — the caller then falls
// back to a rule-based split so goal nodes always exist.
//
// prov is supplied by the caller (rather than built here from a Config) so goal
// decomposition rides the SAME provider instance as the rest of the engine — it
// shares the rate limiter, gets recorded by llmrec, and participates in LLM
// failover instead of quietly bypassing all three.
//
// desc is the task's free-text description (배경: 타깃 범위/flag 수/교전 설명 등).
// It is fed alongside the goal so the decomposer no longer splits blind — the
// prompt still forbids inventing anything the two texts don't state.
//
// emit, when non-nil, receives every LLM step (thinking/tool_use/result) with
// Worker="planner" so the round-0 goal-decomposition activity is visible in the UI.
//
// as + taskID, when non-nil/positive, wire the add_task_scope tool so the
// decomposer can register the explicit asset scope it extracts from the goal.
//
// ts is the task's exploration store: set_goals writes the decomposed goal nodes
// straight into it (the same managed tool the main agent uses to add goals at
// runtime). The returned specs are read back from the store so callers can emit
// per-goal activity and detect the "LLM produced nothing" case for their fallback.
func DecomposeGoals(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	return DecomposeGoalsWithProvider(ctx, prov, dataDir, goalText, desc, as, ts, taskID, false, 0, emit)
}

// DecomposeGoalsWithProvider is the task-runtime variant used when a task has an
// ordered provider chain. It preserves the same tools and write behavior while
// letting the caller own provider selection/failover. maxTokens is the profile's
// per-reply output cap (0 = send none).
func DecomposeGoalsWithProvider(ctx context.Context, prov llm.Provider, dataDir, goalText, desc string, as *db.AssetStore, ts *db.ExplorationStore, taskID int64, nonStreaming bool, maxTokens int, emit func(db.Activity)) []GoalSpec {
	if prov == nil {
		return nil
	}
	// 목표 분해는 일회성 호출입니다: transcript store를 연결하지 않으므로 agentcore는 ctx에 붙이지 않습니다
	// session id(writer가 있을 때만 연결됨, agentcore.Prompt 참조). 그리고 session-id 헤더에 따라
	// 프롬프트 캐시/스티키 라우팅을 수행하는 게이트웨이(opencode zen은 x-opencode-session이 없으면 바로 400
	// MissingSessionID)가 읽는 값이 바로 ctx의 이 값이다 — 보충하지 않으면 '대화는 정상, 분해는 400'이다.
	// 안정적인 id를 명시적으로 붙입니다: 같은 탐색의 분해 요청이 이를 공유하며(캐시 적중에 유리), 또한 이름은 ...와
	// planner/worker는 충돌하지 않으며 llmrec.parseSession에서 올바르게 귀속될 수 있습니다.
	if ts != nil {
		ctx = transcript.WithSessionID(ctx, fmt.Sprintf("exp%d-goals", ts.ID()))
	}
	// worker="goals" tags the goal nodes' provenance; ts/taskID let set_goals link
	// each goal under the task root. This is the catalog's real set_goals tool, so a
	// web-edited description/schema on it applies here too.
	tsx := &ToolSet{as: as, ts: ts, taskID: taskID, worker: "goals"}
	// Description rides in the user message (same channel as the goal), NOT via the
	// {{.EngagementDescription}} template var — else a prompt that references the var
	// would inject the description twice. System prompt stays pure static instructions.
	// 수용 기준 코드 꼬리: 오래된 DB의 goals 프롬프트가 한 번만 시드되었고 사용자가 다시 재생하지 않았더라도,
	// criteria도 '익명으로 민감 필드가 포함된 N개 읽기 / 두 신원으로 권한 초과 재읽기 / 직접 생성한 객체에 쓰기 테스트 후 재읽기'식 위해 증명으로 작성해야 합니다.
	// set_constraints는 항상 사용 가능(asset store에 의존하지 않음): 본문에 이미 「먼저 조작 제약을 추출한 뒤 목표를 분해」 단계 포함
	// (agent 편집 페이지에서 문구를 바꿀 수 있음), 여기서는 도구만 연결하면 됩니다.
	// add_task_scope는 실제 자산 라이브러리+작업이 있을 때만 붙습니다; 범위 추출 꼬리도 이와 동기화되어 프롬프트가 따라서
	// 존재하지 않는 도구 호출을 요구하지 않습니다. 꼬리 순서/내용은 읽기 전용 체인 투영과 동일한 선언을 공유합니다.
	goalScope := as != nil && taskID > 0
	sys, _ := RuntimeSystem("goals", goalsDefaultTmpl,
		GoalsVars{DataDir: dataDir, Now: nowStr()}, ProfilePromptFrom(ctx),
		GoalsTailOptions(goalScope))
	tools := []actool.CoreTool{tsx.setGoals(), tsx.setConstraints()}
	if goalScope {
		tools = append(tools, tsx.addTaskScope())
	}
	userMsg := "작업 목표:\n" + goalText
	if d := strings.TrimSpace(desc); d != "" {
		userMsg += "\n\n작업 설명(배경 정보, 표적 범위/flag 수/교전 설명을 포함할 수 있음; 참고용이며 언급되지 않은 내용을 임의로 만들지 마세요):\n" + d
	}
	// Use captureRun so every LLM step is emitted as an activity record (visible in
	// the plan tab under the round-0 marker). Falls back gracefully when emit is nil.
	captureEmit := func(r db.Activity) {
		if emit != nil {
			r.Worker = "planner"
			emit(r)
		}
	}
	captureRun(ctx, agentcore.Options{
		Provider:               prov,
		SystemPrompt:           []string{sys},
		Tools:                  tools,
		PermissionMode:         acperm.ModeBypass,
		DisableBackgroundTasks: true,
		// 3단계(제약 추출 → 범위 등록 → 목표 분해)는 각각 도구 호출 한 번이 필요하므로, 충분한 턴을 주어 마무리 전에 set_goals 호출을 빠뜨리지 않도록 하세요.
		MaxTurns:     8,
		NonStreaming: nonStreaming, // 해당 profile이 비스트리밍을 선택하면 Provider.Complete로 처리합니다.
		MaxTokens:    maxTokens,    // 0 = 상한 미전송, 서버 기본값으로 결정
	}, userMsg, captureEmit)
	// set_goals persisted the goals directly; read them back so the caller sees what
	// was written (empty slice ⇒ the LLM produced nothing ⇒ caller falls back).
	if ts == nil {
		return nil
	}
	nodes, _ := ts.ListByKind(db.KindGoal, 10000)
	var out []GoalSpec
	for _, n := range nodes {
		var p struct {
			Text      string `json:"text"`
			VulnClass string `json:"vulnclass"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if strings.TrimSpace(p.Text) != "" {
			out = append(out, GoalSpec{Text: p.Text, VulnClass: p.VulnClass})
		}
	}
	return out
}
