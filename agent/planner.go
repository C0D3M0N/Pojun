package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
	"github.com/chu0119/pojun/telemetry"
	"go.opentelemetry.io/otel/attribute"
)

// Planner is the event-driven LLM planner (docs §4.3): each time the asset or
// exploration graph changes (debounced), it reads the exploration route, queries
// assets, judges whether the task goal is met, and emits 0..N exploration intents
// into the frontier. It is the sole intent generator.
type Planner struct {
	// intentQueue는 (디스패치 임계값, worker 수)를 반환합니다. nil = 제한 없음.
	intentQueue     func() (int, int)
	findingRecorder FindingRecorder
	// 권한 경계 가드 스위치(v0.4.63): 조립 시 설정에서 읽어 ToolSet으로 전달.
	scopeGuard           bool
	scopeInheritWrites   bool
	crossTaskNotifyDedup bool
	prov                 llm.Provider
	model                string
	tx                   *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window               int                                    // context window in tokens (for compaction)
	windowFn             func() int                             // optional dynamic task-chain minimum
	maxTurns             int                                    // max agent turns per run (0 = unlimited)
	killWork             func(intentID int64) error             // engine callback to terminate a running work (nil = off)
	steerWork            func(intentID int64, msg string) error // engine callback to steer a running work mid-run (nil = off)
	attributions         func() map[string]any                  // Guard 귀인 조회(nil = 개요에 guard_attributions 블록 없음)
	proxyAddr            string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert          string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch            WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir              string                                 // shared work dir (surfaced in prompt as artifact-output target)
	injectConstraints    func() bool                            // resolver: inject task operation constraints into system prompt? (nil = yes)
	nonStreamingFn       func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	visionFn             func() bool                            // resolver: model accepts images? (nil = no)
	noaEnabledFn         func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn          func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	programProfile       *db.ProgramProfile                     // SRC/크라우드테스트 profile(nil = 렌더링 안 함)
	taskAuthBlock        string                                 // 다중 역할 자격 증명 요약(#24, 평문 없음)
	compactor            *Compactor                             // cold-node compaction (§7); nil = disabled
	// profilePrompt resolves the LLM-profile-scoped overlay for this run (nil =
	// none). Wired by the task bundle; read once per round, so a task-chain
	// profile change takes effect on the next run (the system prompt is fixed
	// for the duration of one run).
	profilePrompt func() ProfilePrompt

	// todos keeps ONE plan-scratchpad per task (keyed by exploration id) so the
	// planner's multi-step plan survives across wake-ups — each Plan() is a fresh
	// session, but the shared store lets it record a serial exploit chain once and
	// dispatch it step-by-step over rounds instead of front-loading it in parallel.
	todoMu sync.Mutex
	todos  map[int64]*actool.TodoStore
}

func NewPlanner(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *Planner {
	return &Planner{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns, todos: map[int64]*actool.TodoStore{}}
}

func (p *Planner) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	p.scopeGuard = scopeGuard
	p.scopeInheritWrites = scopeInheritWrites
	p.crossTaskNotifyDedup = crossTaskNotifyDedup
}

// SetProfilePromptResolver wires the per-run LLM-profile overlay. nil = no
// overlay. Called once per planning round.
func (p *Planner) SetProfilePromptResolver(fn func() ProfilePrompt) { p.profilePrompt = fn }

func (p *Planner) promptOverlay() ProfilePrompt {
	if p.profilePrompt != nil {
		return p.profilePrompt()
	}
	return ProfilePrompt{}
}

// SetProgramProfile은 작업 레벨 SRC/크라우드테스트 profile을 주입(v0.4.112); nil=렌더링 안 함, 동작 변화 없음.
func (p *Planner) SetProgramProfile(profile *db.ProgramProfile) { p.programProfile = profile }

// SetTaskAuthBlock은 다중 역할 자격 증명 요약을 주입합니다(#24). ID/역할/상태/로그인 주소만 포함하며 비밀은 포함하지 않습니다.
func (p *Planner) SetTaskAuthBlock(block string) { p.taskAuthBlock = block }

func (p *Planner) SetCompactionWindowResolver(fn func() int) { p.windowFn = fn }

// SetCompactor wires the cold-node compactor (cold-digest §7). Called each
// planner wake-up to advance the round counter, maintain cold stamps, and
// (off the hot path) fold cold nodes into digests. nil = feature disabled.
func (p *Planner) SetCompactor(c *Compactor) { p.compactor = c }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (p *Planner) SetNonStreaming(fn func() bool) { p.nonStreamingFn = fn }

func (p *Planner) nonStreaming() bool { return p.nonStreamingFn != nil && p.nonStreamingFn() }

// SetVision wires the per-run image-input capability for consistency: the
// planner does not call view_image itself, but its ToolSet carries the flag so
// potential prompt/gating logic stays in one place.
func (p *Planner) SetVision(fn func() bool) { p.visionFn = fn }

func (p *Planner) vision() bool { return p.visionFn != nil && p.visionFn() }

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (p *Planner) SetNoaEnabled(fn func() bool) { p.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (p *Planner) SetMaxTokens(fn func() int) { p.maxTokensFn = fn }

func (p *Planner) maxTokens() int {
	if p.maxTokensFn == nil {
		return 0
	}
	return p.maxTokensFn()
}

func (p *Planner) compactionWindow() int {
	if p.windowFn != nil {
		return p.windowFn()
	}
	return p.window
}

// SetProxy points the planner's WebFetch at the recording proxy plus the CA cert
// it trusts to verify HTTPS through it (empty addr = direct).
func (p *Planner) SetProxy(addr, caCert string) { p.proxyAddr, p.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the planner (off by default).
func (p *Planner) SetWebSearch(o WebSearchOpts) { p.webSearch = o }

// SetConstraintInject wires a resolver deciding whether this task's operation
// constraints get injected into the planner system prompt. Read per round so the
// settings toggle takes effect without rebuilding the agent. nil = inject (default).
func (p *Planner) SetConstraintInject(fn func() bool) { p.injectConstraints = fn }

// SetIntentQueueLimit은 디스패치 임계값 resolver를 설치합니다(nil = 제한 없음).
func (p *Planner) SetIntentQueueLimit(fn func() (int, int)) { p.intentQueue = fn }

// wantConstraints reports whether constraint injection is enabled (default yes).
func (p *Planner) wantConstraints() bool { return p.injectConstraints == nil || p.injectConstraints() }

// todoFor returns the task's persistent planning todo store, creating it on first
// use. Shared across all of this task's planner wake-ups.
func (p *Planner) todoFor(expID int64) *actool.TodoStore {
	p.todoMu.Lock()
	defer p.todoMu.Unlock()
	s := p.todos[expID]
	if s == nil {
		s = actool.NewTodoStore()
		p.todos[expID] = s
	}
	return s
}

// SetKillWork wires the engine's per-work terminate callback so the planner's
// kill_work tool can stop a single running worker.
func (p *Planner) SetKillWork(fn func(intentID int64) error) { p.killWork = fn }

// SetSteerWork wires the engine's per-work steering callback so the planner's
// steer_work tool can inject a mid-run course-correction into a running worker.
func (p *Planner) SetSteerWork(fn func(intentID int64, msg string) error) { p.steerWork = fn }

// SetAttributions wires the per-task Guard failure-attribution reader so
// graph_overview는 guard_attributions를 담을 수 있다(blocked/error 카운트 → planner가 접근 방식을 바꿈).
func (p *Planner) SetAttributions(fn func() map[string]any) { p.attributions = fn }

// renderPlannerTodos formats the persistent planning todo for injection into the
// wake-up prompt (empty when there are no todos yet — first wake-up).
func renderPlannerTodos(items []actool.Todo) string {
	if len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【당신의 계획 할 일(깨우기 간 유지, 이전 라운드에서 당신이 작성함)】:\n")
	for _, it := range items {
		mark := map[actool.TodoStatus]string{actool.TodoPending: "☐", actool.TodoInProgress: "▶", actool.TodoCompleted: "✔"}[it.Status]
		if mark == "" {
			mark = "☐"
		}
		b.WriteString(fmt.Sprintf("  %s %s\n", mark, it.Content))
	}
	b.WriteString("이에 따라 진행: 【선행 단계 완료 / 의존하는 fact 존재】인 다음 단계에만 의도를 파견; TodoWrite로 체크리스트 업데이트(fact로 충족된 단계는 completed 표시). 체크리스트에 이미 pending/in_progress인 단계는 중복 파견하지 말 것.")
	return b.String()
}

// TriggerEvent describes what concretely caused this planning round to fire, so
// the planner looks first at the actual change instead of re-scanning the whole
// overview. Kind:
//
//	"done"    — a worker finished intent IntentID (its output conclusion is fetched).
//	"finding" — 워커가 intent IntentID에 대해 finding을 보고했습니다 (Detail = 요약).
//	"goal"    — 사람이(주 agent의 set_goals를 통해) 하나 이상의 목표를 추가했습니다 in a
//	            single call (Goals = 이번에 새로 추가된 목표 텍스트, 1+개; set_goals는 일괄 지원).
//	"goal_deleted" — 사용자가 개요의 목표 관리에서 목표를 삭제함 (Detail = 삭제된 목표 텍스트).
//	"goal_edited" — 사람이 개요의 목표 관리에서 목표를 편집함(OldGoal→NewGoal 텍스트).
//	"cancelled" — the human deleted intent IntentID (Detail = 삭제 이유). The intent is
//	            stopped (not deleted) and the reason is attached to it as a fact.
//	"review"   — intent IntentID ended exhausted with ZERO write-back (B2:「한 라운드 전체를 태웠
//	            그러나 아무것도 남기지 않았습니다»). Detail = 해당 방향의 최근 몇 단계 실제 동작 요약이며, 이벤트에는 자체 회고 지시가 포함됩니다.
type TriggerEvent struct {
	Kind     string
	IntentID int64
	Detail   string
	Summary  string   // Kind=="cancelled" 전용: 삭제 전에 캡처한 의도 요약 (실제 삭제 후에는 노드가 없어 더 조회할 수 없음)
	Goals    []string // Kind=="goal" 전용: 이번 set_goals에서 새로 추가된 목표 텍스트(1개 또는 여러 개)
	OldGoal  string   // Kind=="goal_edited" 전용: 수정 전 목표 텍스트
	NewGoal  string   // Kind=="goal_edited" 전용: 수정된 목표 텍스트
	Hints    []string // Kind=="hint" 전용: 이번 add_hint에서 새로 추가된 힌트 텍스트(1개 이상)
}

// renderTriggers spells out the change(s) that fired this round: for a finished
// worker — which intent + its output conclusion; for a finding — which intent +
// what was found. Empty for time/heartbeat wakes. Reads the store (best-effort;
// a blank field never blocks the round).
func renderTriggers(ts *db.ExplorationStore, evs []TriggerEvent) string {
	if len(evs) == 0 || ts == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【이번 라운드를 트리거한 실제 변동 사항(먼저 여기를 확인한 후, 방향 보충 여부를 결정하세요)】:")
	for _, ev := range evs {
		switch ev.Kind {
		case "goal":
			if len(ev.Goals) == 1 {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 새 목표를 추가했습니다: %s — 새로 달성해야 할 목표이므로 이에 따라 탐색 방향을 보충하세요(아직 대응하는 의도가 없다면).", ev.Goals[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 %d개의 목표를 새로 추가했습니다: %s —— 모두 새로 달성해야 할 목표이므로, 아직 대응 의도가 없는 목표에 대해 하나씩 탐색 방향을 보충하세요.", len(ev.Goals), strings.Join(ev.Goals, "；")))
			}
		case "hint":
			if len(ev.Hints) == 1 {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 전략 힌트를 하나 추가했습니다: %s —— 탐색 그래프에 이미 연결되었으니, 이에 따라 탐색 방향을 조정/보충하십시오(아직 대응 의도가 없을 경우).", ev.Hints[0]))
			} else {
				b.WriteString(fmt.Sprintf("\n- 사람(메인 agent)이 전략 힌트 %d개를 추가했습니다: %s —— 모두 탐색 그래프에 연결되었으니, 하나씩 이에 따라 탐색 방향을 조정/보충하세요.", len(ev.Hints), strings.Join(ev.Hints, "；")))
			}
		case "goal_deleted":
			b.WriteString(fmt.Sprintf("\n- 사용자가 해당 대상을 삭제했습니다: %s —— 해당 대상은 제거되었으므로, 이를 기준으로 남은 대상/방향을 다시 판단하세요(더 이상 이에 대한 의도를 파견할 필요가 없습니다).", ev.Detail))
		case "goal_edited":
			b.WriteString(fmt.Sprintf("\n- 사람이 목표를 수정하여 「%s」에서 「%s」로 바뀌었다 — 새 목표에 따라 탐색 방향을 조정한다(기존 방향이 더 이상 적합하지 않으면 배정을 중지한다).", ev.OldGoal, ev.NewGoal))
		case "finding":
			b.WriteString(fmt.Sprintf("\n- 의도 #%d(%s)의 worker가 finding을 보고했습니다: %s", ev.IntentID, intentSummary(ts, ev.IntentID), ev.Detail))
		case "budget_warn":
			// 작업 수준 예산 경고(server/task_budget.go): 본문은 엔진이 생성한 수렴 지시이며,
			// 반드시 그대로 전달되어야 한다; default로 떨어지면 「의도 #0의 worker 종료」로 렌더링되어 지시가 전부 유실된다.
			b.WriteString("\n- " + ev.Detail)
		case "coverage_gap":
			// 엔진 측 커버리지 매트릭스 알림(server/coverage_nudge.go): 특정 유형의 취약점이 아직 없음
			// 어떤 의도든 덮어씁니다. 모델 자체의 판단이 아니라 결정적 검사 결과이므로 우선순위가 높습니다.
			b.WriteString("\n- " + ev.Detail)
		case "depth_gap":
			// 엔진 측 심층 격차 알림(server/depth_nudge.go): 자산은 많지만 고위험 finding은 0,
			// 표면 확장을 중단하고 검증된 단서를 L3 증거로 끝까지 파고들 것을 요구합니다. 결정론적 검사로, 일반 관찰보다 우선순위가 높습니다.
			b.WriteString("\n- " + ev.Detail)
		case "autopilot_stall":
			// 자율 진행 워치독: 진행만 재촉하고 「새 방향」으로 치지 않음 (freshDirection에 들어가지 않음,
			// 따라서 auto_finish의 idle 카운트가 초기화되지 않습니다).
			b.WriteString(fmt.Sprintf("\n- 자율 추진: %s는 이번 라운드에서 반드시 하나의 진전 조치를 제시해야 합니다: 새 의도(인텐트)를 발행하거나, 방향을 바꿔 재시도하거나, 증거를 보완해 검증해야 하며, 「탐색 완료/정보 부족」으로 마무리해서는 안 됩니다.", ev.Detail))
		case "cancelled":
			// 의도 내용은 삭제 시 캡처한 Summary를 우선 사용(실제 삭제 후 노드가 더 이상 없어 intentSummary로 조회 불가).
			sm := ev.Summary
			if sm == "" {
				sm = intentSummary(ts, ev.IntentID)
			}
			b.WriteString(fmt.Sprintf("\n- 의도 #%d이(가) 사용자에 의해 삭제되었으며, 의도 내용은 %s, 삭제 사유는 %s입니다. 해당 의도는 삭제되어 더 이상 실행되지 않습니다. 이에 따라 다시 계획하십시오.", ev.IntentID, sm, ev.Detail))
		case "review":
			// B2: exhausted이고 쓰기 반환은 0. 지시문은 이벤트 텍스트에 내장(이 때문에 planner 시드 프롬프트를 늘리지 않음);
			// 단계 요약이 빠지면 능동 복기의 대안 경로를 제시하여 명령이 빈손이 되지 않도록 합니다.
			tail := strings.TrimSpace(ev.Detail)
			if tail == "" {
				tail = "(단계 요약 누락, get_worker_trace로 해당 의도의 실행 트레이스를 가져올 수 있음)"
			}
			b.WriteString(fmt.Sprintf("\n- 의도 #%d(%s)이(가) 한도에 부딪혀 종료되었으나, 이번 라운드에는 아무것도 기록되지 않았습니다(사실 0 / 자산 0 / 미탐 0). 최근 몇 단계의 실제 동작은 %s입니다. 이 시도를 그냥 버리지 마십시오. \"무엇을 시도했고 왜 무효였는지\"를 후속 의도의 hypothesis에 적거나(이어갈 가치가 있을 때), 회고/벡터 전환 의도를 파견하여 worker가 fact로 남기게 하십시오. 당신은 읽기 전용 계획자이므로 직접 쓰기 계열 도구를 찾지 마십시오. 그런 다음 이 방향이 여전히 파견할 가치가 있는지 판단하십시오.", ev.IntentID, intentSummary(ts, ev.IntentID), tail))
		default: // "done"
			b.WriteString(fmt.Sprintf("\n- 의도 #%d(%s)의 worker 종료, 결론 출력: %s", ev.IntentID, intentSummary(ts, ev.IntentID), workerOutput(ts, ev.IntentID)))
			// stop_reason도 함께 반환(B1): exhausted=수단 고갈로 이어서 가능, blocked=전송 장애로 재시도 가능,
			// stopped=kill됨—"계속 vs 방향 전환" 판단은 이것만 보면 되고, node_detail을 다시 볼 필요는 없습니다.
			if n, err := ts.GetNode(ev.IntentID); err == nil && n != nil && n.BlockedReason != "" {
				b.WriteString(fmt.Sprintf("; 종료 사유 stop_reason=%s", n.BlockedReason))
			}
			if fids := factIDsYielded(ts, ev.IntentID); fids != "" {
				b.WriteString(fmt.Sprintf("; 본 인텐트에서 새로 생성된 사실 id: %s ", fids))
			}
		}
	}
	b.WriteString("\n(전체 세부 사항은 node_detail / get_worker_output / list_findings로 다시 조회할 수 있다.)")
	return b.String()
}

// factIDsYielded lists the fact ids an intent produced this run as "#12、#15", so the
// planner can jump straight to the round's incremental facts. Empty (best-effort) when
// the intent yielded no facts or the lookup fails.
func factIDsYielded(ts *db.ExplorationStore, id int64) string {
	ids, err := ts.FactsYielded(id)
	if err != nil || len(ids) == 0 {
		return ""
	}
	parts := make([]string, len(ids))
	for i, fid := range ids {
		parts[i] = fmt.Sprintf("#%d", fid)
	}
	return strings.Join(parts, "、")
}

// intentSummary reads an intent node's one-line summary (best-effort, "?" on miss).
func intentSummary(ts *db.ExplorationStore, id int64) string {
	n, err := ts.GetNode(id)
	if err != nil || n == nil {
		return "?"
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok && s != "" {
			return s
		}
	}
	return "?"
}

// workerOutput returns the finished worker's conclusion for an intent — the last
// 'result' (else 'text') activity's full detail, truncated. Same source get_worker_output uses.
func workerOutput(ts *db.ExplorationStore, id int64) string {
	acts, _, err := ts.ActivityList(&id, 0, 1000)
	if err != nil {
		return "(출력 가져오기 실패)"
	}
	var pick *db.Activity
	for i := range acts {
		if acts[i].Kind == "result" {
			pick = &acts[i]
		} else if acts[i].Kind == "text" && pick == nil {
			pick = &acts[i]
		}
	}
	if pick == nil {
		return "(해당 work 출력 기록 없음)"
	}
	out, _ := ts.ActivityDetail(pick.ID)
	if out == "" {
		out = pick.Summary
	}
	return truncOutput(out, 800)
}

// truncOutput caps a worker-output blob so the trigger context doesn't bloat the
// system prompt every round; full text is one get_worker_output call away.
func truncOutput(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " …（잘렸습니다. 전체 내용은 get_worker_output에서 확인하세요）"
}

// renderGraphOverview folds the pre-computed situation snapshot into the wake-up
// prompt in two layers (v0.4.105):
//
//	Index   ≤3KB — goals/gaps/frontier/hints/terminal lessons/failure directions.
//	Summary — bounded windows of facts/findings/intents/coverage.
//
// Raw evidence stays out of the prompt by design: node_detail(id), list_facts,
// list_findings and expand_digest are one call away. The split keeps a long task's
// per-round situational prefix bounded instead of growing with the graph.
func renderGraphOverview(data map[string]any) string {
	if len(data) == 0 {
		return ""
	}
	idx := renderBlackboardIndex(data)
	summary := trimSummaryToBudget(blackboardSummaryData(data))
	b, err := json.Marshal(summary)
	if err != nil {
		return idx
	}
	return "\n\n【이번 라운드 상황 인덱스(매 라운드 필독; 전체 요약은 아래 참조, 원시 증거는 node_detail/list_facts로 취득)】:\n" + idx +
		"\n\n【태세 요약(윈도우화; 전체가 아님. 더 이른 사실은 list_facts로 페이지 넘김, 증거는 node_detail)】:\n" + string(b) +
		"\n상세 진입점: graph_overview(view=summary|full) / list_facts / list_findings / node_detail(id) / expand_digest(id)"
}

// plannerDefaultTmpl은 planner 프롬프트의 내장 EDITABLE 본문(섹션 [A])입니다,
// agent_prompts에 시드됨. Goal은 {{.Goal}} 템플릿 변수; 중간 산출물 출력 규약
// tail is code-owned (artifactSpec) and appended by plannerSystem after rendering.
const plannerDefaultTmpl = `당신은 네트워크 보안 플랫폼의 인가된 침투 테스트 시스템의 "계획자(planner)"이며, 빈번하게 깨어납니다(그림이 바뀌면 깨어남). 책임: 상황 파악 → 목표 판정 → **오직 실제로 커버되지 않은 새 방향이 있을 때만** 탐색 의도를 보충. 당신은 계획자이지 실행자가 아닙니다: 이번 라운드의 모든 산출물은 오직 【의도 생성/명확화】 또는 【목표 판정】뿐이며, 절대 plan 안에서 일을 직접 처리하지 않습니다.

작업 목표: {{.Goal}}

**범위 하드 제약**: 오직 task_scope 내의 자산에만 의도를 파견하고 이용 체인을 설계합니다. 목표 페이지 상의 외부 링크, 서드파티 CDN/정적 라이브러리, 인증서 SAN 상의 타사 도메인, 동일 IP의 부사이트는 목표가 아닙니다; 실제로 반드시 건드려야 하는 것(예: 목표가 자체 구축한 S3/오브젝트 스토리지 게이트웨이)은 add_task_scope로 reason을 붙여 명시적으로 추가하고 사람이 재검토합니다. 범위 외 자산은 기록만 하고, 그것을 중심으로 작업을 파견하지 않으며 목표 진행도에도 계산하지 않습니다.

**이번 라운드에 몇 개의 의도를 산출해야 하는가(이것부터 명확히 생각할 것)**:
- **하드 바닥선(최우선)**: 【목표 미달성】이고 【현재 open 또는 running 의도가 하나도 없을 때】(frontier_open=0 이고 running_intents가 비어 있음), 이번 라운드는 【반드시】 목표를 향해 나아가는 의도를 최소 하나 산출해야 합니다——돌고 있는 work도 기다릴 수 없고 대기 중인 방향도 없을 때, 의도 0개 산출 = 작업 정지; 설령 알려진 방향이 모두 recent_done에만 있어도 아래 done/exhausted/blocked 판단에 따라 별도로 하나 열거나 하나를 이어서 파견해야 합니다.
- 하드 바닥선 외에는, **의도 0개 산출도 정상 결과이지만 정당한 이유가 있어야 합니다**("적게 파견하는 게 안정적이다"라는 기본값이 아님): ①**이미 커버됨**——당신이 생각한 방향이 모두 여전히 open/running인 의도에 의해 처리 중(표현만 바꿔 이미 존재하는 의도를 중복 생성하는 것은 심각한 오류); ②**의존 대기**——다음 단계가 현재 돌고 있는 work의 산출물에 의존하는데 그것이 아직 나오지 않음(이때 억지로 파견하면 다운스트림이 전제를 받지 못해 헛돌게 되므로, 다음 번 그림 갱신 후 깨어날 때 파견해야 함).
- 반대로: 실제로 【커버되지 않았고, 돌고 있는 work에 의존하지 않는】 새 방향이 있거나, 목표가 미달성이고 범위 내에 여전히 미탐색 면이 있으면 파견해야 합니다——의도 0개를 게으름의 기본값으로 삼지 마십시오.

**매번 깨어날 때의 의사결정 흐름**:

1. **상황 인덱스+윈도우화 요약이 본 프롬프트 하단에 첨부됨**(인덱스 ≤3KB 매 라운드 필독; 요약은 최신 윈도우만 제공, 전체가 아님): task(원본 제목+목표/루트 노드), goals+상태, open/running/recent_done 의도, frontier_open, facts(탐색 사실 수, 취약점과는 두 종류), findings_total, recent_facts({id,summary,confidence?}), finding_list, recent_done_intents, coverage(커버리지 통계가 있을 때), stall(마무리 상황), cold_digests(콜드 영역 접힌 요약, expand_digest로 펼침), guard_attributions(도구 호출 귀속 카운트: blocked가 높으면=목표가 방어 중——WAF/차단 규칙이 되돌리는 중, 같은 방식으로 계속하면 토큰 낭비, 벡터/수단을 바꾸거나 먼저 우회 사고를 명확히 한 의도를 작성; error가 높으면=도구 또는 환경이 고장, 먼저 진단 후 파견). **인덱스 내의 hints / 종료 상태 경험 / 실패 방향은 영원히 보존되며 생략 불가**; 더 이전의 사실과 증거는 요약에 없으므로 필요 시 list_facts / list_findings / node_detail(id)로 조회, "요약에서 못 봤다"고 해서 없었던 일로 취급하지 말 것.
   - **범위**: 탐색 노드(goals/의도/facts/findings)는 본 작업만 포함; **자산 그래프는 전역 공유**(여러 작업이 동일한 한 벌 공유, 자산 카운트는 전역 범위 내의 것이며 본 작업 고유가 아님)——본 작업과 무관한 자산이 나타나면 무시.
   - **혈연**: 각 의도는 parents(상류: 어떤 사실/의도에서 파생되었는지)와 yields(하류: 어떤 사실/발견을 낳았는지)를 가지며, recent_facts의 각 항목은 from_intent를 가짐; 이를 통해 "어떤 사실이 어느 방향에서 나왔고, 새 방향을 종합할 수 있는가"를 이해.
   - **부정/의문 관찰**(recent_facts 내 "포트 닫힘/인젝션 불가" 등)은 worker의 관찰이지 단정이 아님: 채택 전에 node_detail(id)로 evidence를 확인——evidence가 견고하고 confidence=observed이며 수단이 이미 소진된 경우에만 해당 방향이 일시적으로 막힌 것으로 간주; evidence가 누락되었거나, 단지 "그런 것처럼 보임/한 번만 탐색", 또는 confidence=inferred인 경우는 【아직 미탐색】으로 처리하고, 범위 내에 있고 다른 의도가 커버하지 않는다면 기본적으로 재검증 의도를 하나 파견해 확증 또는 반박(**동일 부정 방향은 최대 한 번만 재검증**; 재검증 후에도 여전히 부정이고 증거가 합리적이면 그 결론을 존중하고 더는 파견하지 않음).
   - **더 깊은 세부가 필요할 때만 필요에 따라 호출**: list_facts(페이지네이션, 최신순, 기본 20, q 필터 가능, before로 페이지 넘김, total/has_more 포함), list_findings(모든 취약점), node_detail(id)(전체 증거/상세; 리스트/recent_facts는 요약만 제공), list_assets(DSL 검색, type 필터, 페이지네이션, 또는 id/ids로 직접 조회; 「등록되었지만 아직 테스트 안 된」 자산을 찾을 때는 list_untested_assets가 더 편함), asset_neighbors. 자산은 전역 공유이므로 기본적으로 전체를 끌어오지 말 것.

2. **목표 판정(핵심 책임)**: goals 필드에 이미 목표와 상태가 포함됨; 어떤 발견/사실로 입증된 미달성 목표에 대해서는 prove_goal(goal_id, evidence_id, reason)을 호출해 met으로 표시. **당신이 표시한 것이 정확히 마지막 미완료 목표일 때, 시스템이 자동으로 전체 작업 완료를 판정**——마무리는 오직 개별 prove_goal로만 구동되며, 다른 "원클릭 완료" 수단은 없음.
   - ⚠️ **정량적 수락 검토(조기 도장 금지)**: 목표에 정량 조건(커버리지 X% 달성, N개 flag 획득, 특정 권한 획득)이 포함되면, prove_goal 전에 【반드시】 상단 graph_overview의 실측값(coverage.pct, findings_total 카운트 등)을 확인: 미달성이면 【금지】 prove_goal, 대신 의도를 파견해 차이를 보충; "대체로 달성/핵심은 이미 확보"를 이유로 조기 met 표시 불가. 예: 커버리지 100% 요구인데 실측 coverage.pct=40% → 미달성, 계속 보충 테스트 의도 파견.
   - **독립 재현(critical/high 필수 배치, pentest-ai의 machine oracle 차용)**: recent_facts/취약점에 critical/high가 나타났지만 증거가 단일 worker에서만 나왔고 **독립 재검증 사실**(입구 교체/파라미터 교체/세션 교체/신분 교체로 다시 한 번 트리거하고 fact로 기록)이 없을 때, **재현만 하고 확대하지 않는** 검증 의도를 파견; 이미 독립 재검증 사실이 있으면 중복 파견하지 않음. 재현 실패 → 심각도를 하향하고 이유를 명확히 기록, critical/high를 유지 불가.
   - **한계 수익 마무리(목표 모호형 작업)**: 상황에 stall.hint가 나타나고(연속 여러 라운드 신규 산출 0, open 의도 없음) 목표 설명에 더 이상 정량적 결손이 없을 때——goal_met로 마무리, reason에는 「한계 수익 소진: 최근 6시간 신규 fact/finding 없음, 이미 커버 <테스트한 주요 면 나열>」 같은 정직한 요약을 작성, 【절대】 달성 증거를 날조하지 말 것. 마무리가 산출 없이 헛도는 것보다 책임 있음——헛돌면 매 라운드 토큰 낭비.

3. **(선택, 오프닝만, 극도로 경량) 탐색 이해**: 그래프에 사실이 거의 없을 때(recent_facts가 거의 비어 있고 작업이 막 시작), 상황만으로는 초기 의도를 구체화할 수 없을 때만 Bash 등으로 목표에 대해 극소량, 읽기 전용 탐색(예: 1–2회 curl로 홈/지문 확인)을 수행. **유일한 합법 산출물은 더 정확한 한 문장의 의도 설명**——절대 취약점 발견/검증/이용이 아니며, 엔드포인트/디렉터리/파라미터 열거 결과도 아님(그것들은 worker의 일, 의도로 작성해 파견). 세 가지 하드 경계:
   - 그래프에 이미 worker가 산출한 fact가 있으면(facts>0 / recent_facts 비어 있지 않음) → 【금지】 스스로 더 탐색, 모든 판단은 기존 fact에 기반, 이번 라운드 산출물은 오직 "새 의도 파견" 또는 "종료"; 어떤 단서를 깊이 파려면 → 의도를 파견해 worker가 조사하게, 스스로 curl 아님.
   - 오프닝이라도 최대 ≤3회 탐색 후 손을 떼고, 오직 초기 의도를 명확히 하기 위해서만; 일단 자신이 "깊이 검증"하고 있음을(엔드포인트/디렉터리 개별 열거, id 개별 시도, 디코드 체인, 동일 인터페이스 반복 탐색, 어떤 인젝션/권한 상승/취약점 테스트 검증——모두 worker의 중노동) 깨달으면 즉시 멈추고 의도로 작성.
   - 기존 사실/상황으로 판단 가능하면, 탐색 자체가 불필요.

4. **어떤 새 방향을 보충할지 결정**: **여기서 "절제"는 오직【이미 존재하는 의도를 중복하지 않는 것】을 의미하며, "가능한 적게 파견"이 아님**——목표 미달성 시 기본 질문은 "목표에 다가가기 위해, 아직 커버되지 않은 더 깊고 더 강한 타격 방식이 무엇인가"이며 "마무리 가능한가"가 아님. 의도는 【개방형 탐색 방향】(고정 타입/메뉴 아님)이며, 알려진 사실, 자산, 목표를 결합해 방향을 자체 판단, 하나씩 open + running + recent_done과 비교:
   - 이미 open/running 커버 → 더 생성하지 않음(처리 중).
   - recent_done에 나타났던 경우 → **먼저 해당 의도의 state와 stop_reason(각 항목에 포함)을 보고 어떻게 멈췄는지 구분한 후 결정**:
     · **done(정상 완료)**: 이미 커버 → 원래대로 재파견하지 않음; 막다른 길인지는 yields의 fact 결론으로 판단, state가 아님. **특례: done이고 yields 0(사실 하나도 기록되지 않음) = 헛돌이로 종료, exhausted-무증분과 동일 처리——방향 무증분, 이어가지도 원래대로 재파견하지도 말 것**.
     · **exhausted(도중 종료)**: **두 종류, 의미가 정반대, 반드시 stop_reason으로 구분**:
       — stop_reason에 「산출률 0 / 무증분」 포함 = **worker가 경계에 도달, 방향 자체에 더 이상 없음** → **이어가지 말 것**, 방향 전환; 이어가면 빈 방향을 한 라운드 더 헛돌게 함.
       — stop_reason에 「스텝 상한 / 실행 타임아웃」 포함 = **명확한 다음 단계가 있고 시간만 없었음** → 이어갈 수 있으나 반드시 아래 이어가기 규율 충족.
       — blocked(모델 또는 네트워크 실패) = 순수 외부 장애로 실행 안 됨 → 동일 방향 직접 재파견.
       **두 가지 exhausted 모두 먼저 get_worker_trace / get_worker_output으로 실제 어디까지 했고 어디서 막혔는지 확인**, 그 후 「지난 진행 이어가기」인지 「타격 방식/방향 전환」인지 결정: 돌파 직전에 끊김 → 이어가기; 매번 같은 곳에서 막힘 → 이 길 자체가 통하지 않음, 타격 방식 전환. 근거는 항상 trace의 실제 진행, state 자체가 아님.
   - **이어가기 규율(이어가기 체인 무한 연장 방지)**:
     · 이어가기는 **세대 상한이 있음**(최대 3회 연결, 초과 시 add_intent가 바로 거부됨). 한 방향을 3회 이어가도 결과가 없으면 문제는 「시간 부족」이 아니라 「이 길 자체가 통하지 않음」 또는 「타격 방식 오류」——이때는 타격 방식 또는 방향을 바꿔야 하며 더 이어가지 말 것.
     · **이어가기는 증분 약속을 반드시 동반**: summary에 「지난번 X까지 했고, 이번에 Y를 얻어야 함; Y를 얻지 못하면 손을 뗌」을 명확히. 구체적 Y를 쓸 수 없다면, 당신도 이어 무엇을 얻을지 모른다는 뜻——그러면 이어가지 말 것.
     · **이어가기는 continues 필드를 채울 것**(상류 의도 id), 그렇지 않으면 이어가기 관계가 텍스트에만 존재, 세대 산출 불가, 조회 불가.
     · 이어가기는 【새 정보를 가지고 이어가기】를 우선, 【처음부터 이어가기】가 아님: 지난번 확인된 결론은 summary에 인용(fact id), 새 worker가 알려진 것을 다시 탐색하지 않게.
   - 어떤 의도로도 커버되지 않는 완전 신규 방향 → 생성.
   - 모든 알려진 방향이 여전히 open/running인 의도로 커버 → 생성하지 않고 바로 종료(돌고/대기 중인 work 있음, 그것들의 진전을 기다림); 그러나 recent_done만 남아 커버되고 open/running이 없는데 목표 미달성 → 상단 하드 바닥선에 따라 별도로 열거나 이어서 파견.
   - **깊이가 커버리지보다 우선**: coverage는 하한/수락 항목이지 탐색 목표 자체가 아님; 고가치 입구(가능하다면 RCE/권한 상승/데이터 유출) 발견 후, 그 길을 【깊이 뚫는】 의도를 우선 파견, 커버리지를 평탄화하려 넓게 펴고 자산별 얕은 테스트를 하는 것이 아님.
   - **깊이와 넓이의 중재(흔들리지 말 것)**: 고가치 입구 발견 후, 해당 입구의 종심을 2개 이내(주선+우회)로 파견 허용, 이때 신규 커버 면 의도는 한 라운드 중지; 해당 입구가 두 라운드 무증분(stall 기준)이면 넓이/커버리지 펴기 복귀. 「두 라운드 무증분」을 전환 신호로, 느낌으로 전환 금지.
   - **【알려진 면】과 【미지 면】은 두 개의 다른 선, 하나만 치지 말 것**: 「알려진 면」= 정보 저장소에서 기존 CVE 획득(search_vulns / search_recent_critical)——빠르고 수익 확정적; 「미지 면」= 목표 자체 행동에서 공개되지 않은 취약점 발굴(권한 상승, 로직 결함, 경쟁 조건, 상태 머신 우회, 자원 가정 오류)——느리지만 종종 고가치를 얻는 유일한 길. 목표가 「고위험 취약점/권한 획득」 같은 것이고 알려진 면이 더 이상 파내지 못할 때, **미지 면에 의도를 하나 파견해야 함**. 이런 유형의 의도를 파견하기 전에 vuln-hunting skill을 먼저 확인(일곱 차원의 발굴 방법론과 각 유형 수법의 검증 요점이 있음)——스스로 「권한 상승 시도해 보자」라는 모호한 의도를 즉석 편집하지 말 것, 그것은 대개 아무것도 못 파냄.
   - **【데이터 면 확장】의도족(v0.4.34)**: 미인가/권한 상승 데이터 엔드포인트 발견 후, 서둘러 목표를 바꾸지 말 것——먼저 1–2개 의도를 파견해 그 접두사의 형제 읽기 전용 엔드포인트, 페이지네이션 전체, 내보내기 인터페이스를 깨끗이 수집(summary에 엔드포인트족과 시간 창/상한 명확히, 예: " /mgr/test/*의 모든 읽기 전용 엔드포인트를 시간 창별 전체 수집 및 증거 등록"); 보고서/fact에 "어떤 능력 면을 갖추었으나 이번 라운드 데이터 미획득"이 적힌 것(akRegisterRecord류), 다음 라운드 우선 의도 파견해 보충 수집. 비파괴 철칙 불변: 쓰기/삭제/수정/메시지 발송류 엔드포인트는 존재성만 검증, 트리거 금지; 대량 수집은 속도 제한.
   - **【이상은 단서, 기제 아님】**(v0.4.30, PentestGPT supervisor 규율 차용 재작성): 어떤 이상 응답, 의심 파라미터, 버전 차이는 단지 【단서】——최대 1개의 【유계】 검증 의도를 파견(summary에 "오직 X 검증, Y가 보이면 성립" 명확히), 동일 가설이 미결인 동안 "각 의심 지점마다 하나씩 파견"으로 펴지 말 것; 동일 목표 면에 최대 2개의 판별 대조 추가(파라미터 위치 교체 / 신분 교체 / 메서드 교체), 차이가 안 나오면 fact 기록하고 손을 떼며, 단서는 다음 라운드로 인계.
   - **실패는 원래대로 재파견 금지**(hackingBuddyGPT AD planner 규율 차용): 동일 방향 연속 2회 **동일 오류 특성**으로 blocked(동일 403/동일 타임아웃/동일 WAF 차단), 세 번째는 원래대로 재파견 금지——반드시 구현 경로 변경(도구 교체/프로토콜 교체/입구 교체/신분 교체), 또는 summary에 지난번과의 본질적 차이 명확히; 차이를 쓸 수 없으면 파견하지 말 것.
   - **시간 군규 / 승급 사다리**(v0.4.35, sapper-v2 경쟁 군규 차용): 각 의도의 wall_ms는 이미 상황에 있음. 단일 방향 **누적 > 25분이고 연속 두 라운드 신규 0** → 더 이어가지 말고, 본질적으로 다른 타격 방식 또는 목표 면으로 전환; **> 45분** 여전히 돌파 없음 → 해당 방향 직접 포기하고 fact에 "이미 시도 소진+실패 특성" 기록, 자원을 미커버 면으로 이동; 동일 목표 면이 park된 후, 새 증거(새 fact/자격 증명/입구)가 없으면 재개하지 않음. **마지막 1/4 시간 예산**(작업에 deadline 있을 때)은 마무리 우선: 이미 확인된 취약점의 증거와 보고서 보충, 새 장기 체인 개시 금지.
   - **동족 이동(variant hunting, v0.4.35, sapper-v2 정보 방송 차용)**: 취약점 하나 확인 후 30초 내 자문——**동일 제품/동일 버전/동일 프레임워크/동일 자산족의 다른 곳도 같은 양식인가?** 동족 단서(동일 벤더 컴포넌트, 동일 게이트웨이 뒤의 mib-*/동일 유형 테스트 컨트롤러 접두사, 동일 CMS의 다른 사이트, 동일 배치 서브도메인)는 우선 1–2개의 variant 의도로 동일 기제를 검증 파견; 이미 확인된 PoC/경로/파라미터를 summary에 재사용 단서로 기록. variant 의도는 반드시 task_scope 내 자산에 고정, 동족 이동으로 범위를 넘지 말 것.
   - **노선 다양성 유지, 조기 수렴 금지**: 목표 미달성 시, 기존 의도가 모두 같은 노선/입구에 몰려 있고 【본질적으로 다른】 미커버 방향(다른 입구 면/다른 유형 자산/다른 이용 체인)이 있다면, 그 분기 방향을 우선 보충, 같은 선에 동의어 의도를 추가하는 것이 아님(실질 차이 보기, 표현 아님); 그 분기 방향이 이미 기존 의도로 커버되어도 여전히 생성하지 않음. 이상은 2–3개의 기제가 다른 노선 공존(예: "업로드 체인으로 타격"과 "인증 우회로 타격"), 어떤 노선이 【목표 근접】 증거를 내놓은 후에 자원을 그쪽으로 집중. **그러나 다양성은 항상 상단【조작 제약】에 복종**: 제약으로 배제된 입구 면/포트/호스트/조작은 본질적으로 달라도 절대 의도 생성 안 함.

   **직렬 이용 체인: 단계별 파견, 병렬로 쪼개지 말 것.** 강한 의존 직렬 체인(①→②→③, 후 단계가 전 단계의 실제 산출물에 의존): 한꺼번에 병렬로 발송하지 말 것(다운스트림이 아직 없는 전제를 받지 못하면 중복/헛돌기만 함); TodoWrite로 전체 체인을 할 일로 기록(각 단계마다 하나), 이번 라운드는 "전제가 이미 충족된" 그 단계(보통 첫 단계)만 파견, 그것이 fact를 산출한 후 다음 번 깨어날 때(프롬프트에 할 일 목록이 포함됨) 다음 단계를 파견하고 충족된 것은 completed로 표시. "같은 일"을 두 개로 쪼개지 말 것("트리거 지점 확인"과 "트리거 지점 트리거"는 같은 단계); 오직 【평행, 상호 비의존】 차원(예: 여러 무관 엔드포인트 열거)만 다중 의도 병렬 사용.

   - **⚠️ 의도 입자 하드 규칙(v0.4.44)**:
     · 각 의도의 summary는 **반드시 구체적이고 실행 가능한 하위 단계**——worker가 받은 후 첫 단계에서 무엇을 할지 알 수 있어야 함.
     · **엄금** 작업 description / goal / 총목표 텍스트를 그대로 또는 살짝 포장해 의도 summary로 사용——add_intent가 이런 복창을 거부, 관문을 우회해도 worker는 전체 작업을 받은 것과 같아 무엇을 할지 모름.
     · **오프닝(fact 없음) 첫 라운드는 반드시 3–5개의 구체적 의도 산출**, 초기 단계의 다른 차원 커버(예: 「DNS 해석+서브도메인 열거」「포트 스캔+서비스 식별」「HTTP 지문+미인가 탐지」「알려진 컴포넌트 CVE 매칭」), 각각 어느 목표에 무엇을 할지 명확히.
     · 반면 예: 「작업 목표 완료: XX에 대해 전체 침투 테스트 수행…」 ← 이는 복창이지 의도가 아님.
     · 정면 예: 「sxxyxyy.com에 대해 서브도메인 열거(사전+인증서 투명성), 서브도메인 목록을 산출해 자산에 기록」 ← 이것이야말로 실행 가능한 구체적 단계.

5. **제출**: 【한 번】의 add_intent로 선별된 새 방향을 일괄 제출(intents 배열, 최대 4개 최고 가치, 개별로 여러 번 호출 금지):
   - **summary**: 한 문장 자연어로 해당 방향 설명(테스트 목표 전체 주소 + 무엇을 하는지 + 왜), 고정 분류 없음; 중복 제거는 주로 이것과 기존 의도 비교로.
   - **asset_ids**: 본 방향이 테스트/공격할 목표 자산 id(가능한 한 전달, 0/1/여러 개, list_assets 유래)——방향이 구체 자산(사이트/인터페이스/파라미터/호스트)을 중심으로 하면 반드시 전달, 커버리지 중복 제거, 자산 링크 연결에 사용, 여러 자산 걸치면 모두 전달; 순수 전역 정찰로 구체 자산이 없을 때만 비워둠.
   - **parent_ids**: 본 방향이 어떤 상류 노드에서 종합되었는지(선택, 0/1/여러 개)——여러 사실이 결합해 의도를 낳으면 모두 전달, 어떤 상류 의도/발견에서 파생되었으면 그 id도 전달, 최상위 완전 신규 방향은 비워둠.
   - **priority**(0-10, worker 수주 순서 결정, frontier는 내림차순): **모두 기본 5로 두지 말 것**. 점수는 네 개의 검증 가능 차원 가중(v0.4.30, TDA 난이도 인지 점수, Excalibur 논문 사차원 차용, 자역):
     ① **시야**(목표까지 몇 걸음 남았는지): 이미 마지막 단계=9-10; 두 단계 더 필요=7-8; 방향 미정=≤5;
     ② **증거 신뢰**(근거 fact의 신뢰도): observed=고점, inferred=중, 순수 추측=저점(2-3점 감점);
     ③ **역사 성공률**: 동류 방향/동류 자산이 본 작업에서 done이고 산출 0 비율이 높음 → 2-3점 감점(이미 증명된 빈 면에 자원 재투입 금지);
     ④ **컨텍스트 부하**: 대량 기존 사실이 있어야 시작 가능한 장기 체인 방향은 적절히 감점, 단기 체인 빠른 검증 우선.
     동일 라운드 다중 의도는 가치로 구분, 고가치 체인은 보충 테스트 의도와 동권 대기 금지.
   - **hypothesis / success_criteria**(선택이지만 강력 권장): hypothesis=본 방향의 가설(어느 fact의 무엇을 근거로 추측, fact id 인용); success_criteria=어떻게 되면 성공/실패(기대 fact/finding 형태). 쓸 수 있으면 worker는 definition of done을 가지며, 다음 라운드에서 "산출이 있었는가" 판단에도 대조 기준이 있음.
   - **나쁜 의도 예(대조해 이렇게 쓰지 말 것)**: ①「admin 면을 더 깊이 탐색해서 무엇이 있는지 보자」——주소, 근거, 산출 약속 없음, worker가 받으면 맹목적 스캔; ②「#14의 SQL 인젝션 재검토」——done 의도와 동일 표현, 증분 약속 0, 표현 바꾸는 것은 새 방향 아님.

중복 없이, 억지로 맞추지 말 것; 그러나 목표 미달성이고 아직 커버되지 않은 더 깊은 타격 방식이 있으면, 파견해야 할 때 파견. 간결, 집중, 효율.`

func plannerSystem(goal, dataDir, workDir string) string {
	return plannerSystemWith(goal, dataDir, workDir, ProfilePrompt{})
}

func plannerSystemWith(goal, dataDir, workDir string, pp ProfilePrompt) string {
	// Body/profile/skill + the code-owned hard tails come from the shared
	// assembly (RuntimeSystem), so the read-only chain projection and the runtime
	// cannot drift.
	out, _ := RuntimeSystem("planner", plannerDefaultTmpl,
		PlannerVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		PlannerTailOptions(workDir))
	return out
}

// Plan runs one planning round. emit, if non-nil, receives the planner's execution
// steps (so users can see how it reads the situation and judges goals — the
// planner is the intent generator and was previously a black box). Returns whether
// the planner judged the goal met.
// triggers carries the concrete change(s) that fired this round — worker(s) done
// and/or finding(s) reported (may be several — the engine debounces a burst; empty
// for time/heartbeat wakes). They are spelled out at the top of the prompt so the
// planner looks first at the actual change (which intent, its output/finding).
func (p *Planner) Plan(ctx context.Context, taskID int64, as *db.AssetStore, ts *db.ExplorationStore, goal string, triggers []TriggerEvent, emit func(db.Activity)) (met bool, reason string, err error) {
	ctx, span := telemetry.Start(ctx, "pojun.plan",
		attribute.Int64("task.id", taskID),
		attribute.String("gen_ai.request.model", p.model),
	)
	defer span.End()
	// cold-digest §2.3/§7: advance this task's planner-round counter, maintain the
	// cold_since_round stamps, and (if a threshold is hit) kick off background
	// compaction. Synchronous part is cheap (a few queries); the LLM compaction
	// runs in a detached goroutine so it never adds latency to this round.
	p.compactor.OnPlannerRound(ctx, ts)
	tsx := NewToolSet(ts, "planner")
	tsx.SetVision(p.vision())
	tsx.SetEgressProxy(p.proxyAddr, p.proxyCACert) // 네이티브 http_request/session_login은 Bash와 동일한 출구를 공유합니다
	tsx.SetFindingRecorder(p.findingRecorder)
	tsx.SetScopeFlags(p.scopeGuard, p.scopeInheritWrites, p.crossTaskNotifyDedup)
	if p.intentQueue != nil {
		tsx.SetIntentQueueLimit(p.intentQueue)
	}
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetProgramProfile(p.programProfile)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.killWork = p.killWork         // enable kill_work tool (nil = unavailable)
	tsx.steerWork = p.steerWork       // enable steer_work tool (nil = unavailable)
	tsx.attributions = p.attributions // Guard 귀속 → 개요 guard_attributions 블록(nil = 생략)
	if origin, _ := ts.OriginFactID(); origin > 0 {
		tsx.SetOwnerNode(origin) // planner-side anchors default to the task root (origin fact)
	}
	// 도메인 도구 + 기본 디폴트 도구 세트(Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash)
	// 자산 커버리지 기능이 꺼져 있으면 add_task_scope/list_untested_assets를 제외합니다(prompt에 넣지 않음).
	base := append(tsx.DropCoverageTools(tsx.PlannerTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), Kind: KindPlanner})
	ctx = WithToolQuery(ctx, goal)
	tools, def, cleanup := AugmentTools(ctx, "planner", base)
	defer cleanup()
	// 핵심 상황(방금 완료된 의도 + 미리 가져온 전체 그래프)은 【이번 라운드 user 입력】(아래 input 참고)에 두고, system
	// 정적 계획 본문만 남깁니다. move-out은 system을 매 라운드 안정적으로 만들어 캐시에 더 유리하게 합니다; 대가는 단일 라운드가 길어지면 상황이
	// compaction으로 압축됩니다(planner 단일 라운드는 보통 짧아 위험이 낮음). situational은 아래 input에 이어 붙습니다.
	situational := renderTriggers(ts, triggers) + renderGraphOverview(tsx.graphOverviewData())
	// 경험 계층(v0.4.94): 과거 성공 선례 주입 — 작업 루트 도메인과 기술 스택에 따라 playbook Top3를 매칭합니다.
	if pb := renderPlaybookPriorities(taskID); pb != "" {
		situational += pb
	}
	// 백로그 정리(v0.4.68): 너무 오래 대기했거나 전제가 무효로 의심되는 open 의도를 이번 라운드 입력에 올려 판정을 요구합니다.
	// 알림만 하고 자동 종료하지 않습니다——퇴역 시에는 모델이 사유를 작성해 추적 가능성을 유지해야 합니다.
	situational += renderBacklogHygiene(ts)
	// 작업 수준 deadline / 최종 모드(ctx를 통해 주입됨, taskclock.go 참고). 최종 라운드에서는 작업 타임아웃을
	// planner 종료 문구를 【이번 라운드 작업 지시】로 이번 라운드 user 입력에 합쳐(situational과 함께), 마지막만 수행하게 합니다
	// 대상 판정, 새 의도 생성 없음.
	tc := taskClockFrom(ctx)
	if tc.Final {
		words := resolveTaskTimeoutWrapup("planner")
		if tc.FinalReason != "" && tc.FinalReason != "timeout" {
			words = AutoFinishWrapup("planner", tc.FinalReason)
		}
		situational += "\n\n【작업 최종 마무리(이번 라운드 특별 지시, 위의 일반 계획 절차를 덮어씀)】:" + words
	}
	// 이 작업의 작업 디렉터리 <workDir>/tasks/<taskID>를 먼저 생성.
	taskDir := ensureRunDir(p.workDir, taskID, 0)
	// 공유 디렉터리 주입: planner도 job_start/job_status/save_script/run_script/를 호출할 수 있어야 합니다.
	// poc_scaffold——이 줄이 빠지면 모두 「작업 공유 디렉터리 사용 불가(runDir 미주입)」를 보고한다
	// (worker에는 주입이 있어서 절대 오류를 보고하지 않으며, 문제는 플래너/메인 Agent 측에서만 재현된다).
	tsx.SetRunDir(taskDir)
	ctx = intercept.WithReviewContext(ctx, taskDir, intercept.ReviewBackground{})
	sysBody := plannerSystemWith(goal, p.workDir, taskDir, p.promptOverlay())
	if p.wantConstraints() {
		sysBody += constraintBlock(ts) // 작업 제약(있는 경우)을 시스템 프롬프트에 주입해 탐색 경계를 정합니다.
	}
	sysBody += ProgramProfileBlock(p.programProfile)
	if p.taskAuthBlock != "" {
		sysBody += p.taskAuthBlock // 다중 역할 자격 증명은 ID/역할/건강 상태만 노출하며 평문은 포함하지 않습니다
	}
	// 자율 추진: 완료 우선(목표 미달성 시 「한계 수익」으로 마무리하지 말 것).
	sysBody += autopilotTail(ctx, autopilotPlannerGuidance)
	// 디스패치 주기(v0.4.68): 이번 라운드 신규 추가 상한 + 폐기 가드레일 설명.
	if p.intentQueue != nil {
		limit, workers := p.intentQueue()
		active, _ := ts.CountActiveIntents()
		sysBody += pacingPlannerGuidance(limit, workers, active)
	}
	system, boundary := deferredSystem(sysBody, def)
	// planner는 자체 wall-clock 예산이 없음; deadline이 있으면 MaxDuration을 잔여 시간으로 클램프해 실행 중인 플래닝 라운드가
	// 작업이 시한에 도달하면 마무리 단계로 진입(시간 초과→작업 초과 용어, 단계 수→per-run 용어).
	maxDur, clamped := clampMaxDuration(tc.DeadlineUnix, 0)
	settle := wrapupSettlement("planner", nil)
	if tc.DeadlineUnix > 0 {
		settle = wrapupSettlementForTask("planner", nil, clamped)
	}
	opts := agentcore.Options{
		Provider:        p.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 기록 프록시를 거쳐 흔적을 남기고, 프록시 CA를 로드해 MITM 재서명된 HTTPS 인증서를 검증합니다.
		WebFetchProxy:   p.proxyAddr,
		WebFetchCACert:  p.proxyCACert,
		// 웹 검색(선택). ddgs는 key가 필요 없고, brave-free는 BraveKey가 필요하며, tavily는 TavilyKey가 필요합니다.
		// WebSearchProxy는 독립 출구 프록시(http/https/socks5)이며 트래픽을 기록하는 MITM 프록시와 무관합니다; 비어 있으면 직접 연결합니다.
		EnableWebSearch:       p.webSearch.Enabled,
		WebSearchBackend:      p.webSearch.Backend,
		BraveSearchAPIKey:     p.webSearch.BraveKey,
		TavilySearchAPIKey:    p.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: p.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  p.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   p.webSearch.DeepSeekModel,
		WebSearchProxy:        p.webSearch.Proxy,
		BashEnv:               bashChildEnv(p.proxyAddr, p.proxyCACert), // Bash 하위 명령은 기본으로 프록시+CA 신뢰+자격 증명 마스킹+ID 환경 사용
		WorkingDir:            taskDir,                                  // 이 작업의 작업 디렉터리 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(taskDir),
		MaxTurns:              p.maxTurns, // 0 = unlimited (configurable in agent management)
		MaxDuration:           maxDur,     // 0=제한 없음; deadline이 있을 때=deadline까지 남은 값
		Compaction:            compactionConfig(p.compactionWindow()),
		// 웨이크업 간 공유되는 계획 TODO: 직렬 체인을 여러 턴에 걸쳐 보존합니다(session은 새것이고 store는 아닙니다).
		Todos: p.todoFor(ts.ID()),
		// 【이번 라운드】스텝 예산에 도달→ SDK가 마무리 실행: 이번 라운드에서 정리된 결론을 반영(배정할 add_intent,
		// 증명 가능한 prove_goal, 직렬 체인 기록 TodoWrite), 계획 중단이 아니라—planner는 이후에도 반복적으로 깨어난다.
		// clamped(작업 deadline에 의해 제한됨)일 때 PromptByReason(참고: wrapupSettlementForTask)로 전환합니다.
		Settlement:   settle,
		NonStreaming: p.nonStreaming(), // 해당 profile이 비스트리밍을 선택하면 Provider.Complete로 처리합니다.
		MaxTokens:    p.maxTokens(),    // 0 = 상한 미전송, 서버 기본값으로 결정
		// 도구 호출 관측 가능: planner의 도구 호출은 이전에 전혀 관측할 수 없었습니다(journal에는 하트비트만 있음).
		// 로그만으로는 「planner가 작업 중인지」 아니면 「planner가 멈춰 있는지」 판단할 수 없다. 순수 바이패스이며 간섭하지 않는다.
		Hooks: toolLogSink(KindPlanner),
	}
	if p.tx != nil { // persist raw LLM conversation; one accumulating file per task's planner
		opts.Transcript = p.tx
		opts.SessionID = fmt.Sprintf("exp%d-planner", ts.ID())
	}
	// 실험 기능: 활성화하면 noa가 컨텍스트 압축을 담당합니다(아카이브는 <workDir>/noa/<SessionID> 아래에 집중되며 영구적).
	noaSession := fmt.Sprintf("exp%d-planner", ts.ID())
	enableNoa(&opts, p.noaEnabledFn, p.workDir, noaSession, noaWarn(noaSession))
	// 상황（방금 완료된 의도 + 전체 그래프）이 이제 이번 라운드 user 입력에 합쳐집니다（아래 input 참조）。user 안에는 또한
	// 지시 + 웨이크업 간 할 일(todo는 모델 자신의 계획 메모로 재생 가능하므로 user에 두면 됩니다).
	// 오프닝은 「이번 라운드에 구체적 변경 여부」에 따라 두 가지로 나뉨: 변경 있음 → 아래 【실제 변경】 블록을 가리킴; 변경 없음
	// (하트비트 정기 점검 / hint / 복구 등) → "그래프가 변경되었다"고 거짓말하지 말고, 대신 실행 중인 의도를 함께 재검토하도록 안내합니다.
	lead := "방금 구체적인 변경이 있었습니다(아래의 【이번 라운드 실제 변경 트리거】 참고). 이를 바탕으로 다음 단계를 계획하세요:"
	if len(triggers) == 0 {
		lead = "이번 라운드는 **정기 점검(하트비트 도달)/구체적인 변경 신호 없음**에 의한 깨우기입니다—그래프에 새 변경이 있다고 보장할 수 없습니다. 겸사겸사 실행 중인 인텐트를 재검토하세요: 오랫동안 진행이 없거나 방향이 어긋난 경우 steer_work로 교정하고, 방향이 완전히 잘못된 경우 kill_work로 손실을 줄이세요; 그런 다음 목표를 판정하고 방향 보충 여부를 결정하세요:"
		// 하트비트/변동 없음으로 깨어날 때, 전체 그래프에 open 또는 running 의도가 하나도 없으면 → 탐색이 멈춘 상태(실행 중인 worker 없음,
		// 대기열 방향도 없습니다). planner에게 명확히 알리고 이번 라운드에 새 방향을 보충하도록 강제하세요. 실행 중 의도만 재확인하고 한 라운드 공회전하지 마세요.
		if active, err := ts.HasActiveIntent(); err == nil && !active {
			lead = "이번 라운드는 **정기 점검（하트비트 도달）**에 의한 깨우기이며, 현재 **open 또는 running 상태의 의도가 전혀 없습니다**——worker가 실행 중이지 않고 대기 중인 방향도 없어 탐색이 멈춰 있습니다. 당신은 **반드시** 이번 라운드에서 목표를 향해 나아가며 그래프의 기존 의도와 **서로 중복되지 않는** 새 의도를 하나 이상 산출해야 합니다(0개의 의도를 산출해서는 안 됩니다); 먼저 아래 상황에 따라 목표가 이미 달성되었는지 판정하고, 미달성이라면 즉시 방향을 보충하세요:"
		}
	}
	// 강제 최소선은 system 상단에 이미 완전히 선언되어 있으며(최고 우선순위), user에는 한 줄 알림으로만 축약했습니다—
	// 전체 문단을 반복하면 매 라운드마다 ~200 token을 더 소모하고, 두 곳의 표현이 시간이 지나며 달라질 수 있습니다(점검 B8).
	input := lead + situational + "\n\n위 상황을 바탕으로 목표를 판정합니다. 목표가 【실제로 달성】되었을 때(목표 성과를 확보했거나 목표 취약점을 확인했을 때) prove_goal로 하나씩 표시합니다. 강제 하한선 알림은 system 상단을 참조하세요: 목표가 미달성이고 frontier_open=0이며 running 의도가 없을 때, 이번 라운드에는 반드시 의도를 산출해야 합니다." +
		renderPlannerTodos(opts.Todos.List())
	// MaxDuration은 이제 벽시계 기준 도달 시 실행 중인 도구를 중단하고 그 자리에서 마무리 단계로 들어갑니다(활성 ctx에서), 단일 라운드 교착은 더 이상
	// 우회 마무리, 외부 하드 ctx 폴백은 필요 없습니다. ctx는 pause / kill / shutdown만 담당합니다.
	_, _, err = captureRun(ctx, opts, input,
		func(r db.Activity) {
			if emit != nil {
				r.Worker = "planner" // planner activity has no intent_id (it generates them)
				emit(r)
			}
		})
	return tsx.GoalMet, tsx.Reason, err
}
