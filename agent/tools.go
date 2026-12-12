package agent

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/hosttools"
)

// compactIntents distills intents to {id, summary, state, asset_ids, parents,
// yields} so the planner sees both the direction and its LINEAGE — parents (the
// upstream nodes it derived from: facts/intents/findings) and yields (the facts/
// findings it produced) — without pulling full payloads. parentsOf/yieldsOf are
// built from the exploration edges in graph_overview. tokens (B7, optional) maps
// intent id → llm_usage 총 token, 각 의도에 「이 방향에 얼마나 소모했는지」 표시; nil = 표시 안 함.
func compactIntents(ns []*db.Node, parentsOf, yieldsOf map[int64][]int64, tokens map[int64]int64) []map[string]any {
	out := make([]map[string]any, 0, len(ns))
	for _, n := range ns {
		var p map[string]any
		_ = json.Unmarshal(n.Payload, &p)
		m := map[string]any{"id": n.ID, "summary": p["summary"], "state": n.State}
		if len(tokens) > 0 {
			if tok, ok := tokens[n.ID]; ok && tok > 0 {
				m["tokens"] = tok
			}
		}
		// stop_reason(B1): 종료 상태 의도 '왜 멈췄는가'. planner 프롬프트는 이를 구분에 사용하도록 요구한다
		// 「이어가기 vs 방향 전환」(exhausted=수단 고갈 시 이어가기 가능 / blocked=전송 장애 시 재시도 가능 /
		// stopped=kill됨), 이전에는 이 필드가 DB 컬럼에 있었지만 태세는 절대 전달하지 않음—planner 매 라운드
		// 추측하거나, 의도마다 node_detail 이미지 읽기를 1-3회 더 소비해야 합니다.
		if n.BlockedReason != "" {
			m["stop_reason"] = n.BlockedReason
		}
		// wall_ms(v0.4.27): 의도 월클록(runIntent 정산 시 payload 기록), planner가 직접 확인
		// 「이 방향에 얼마나 오래 태웠는지」, tokens와 함께 계속 파견할지 판단.
		if wm, ok := p["wall_ms"].(float64); ok && wm > 0 {
			m["wall_ms"] = int64(wm)
		}
		if n.Inherited {
			m["source_task_id"] = n.SourceTaskID
			m["inherited"] = true
		}
		// asset_ids is the structured "which assets this direction covers" signal for
		// dedup; fall back to legacy payload keys (target_ids plural, then target_id
		// single) so intents stored before the rename still surface their anchors.
		if tg, ok := p["asset_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_ids"]; ok && tg != nil {
			m["asset_ids"] = tg
		} else if tg, ok := p["target_id"]; ok && tg != nil && tg != "" {
			m["asset_ids"] = []any{tg}
		}
		if ps := parentsOf[n.ID]; len(ps) > 0 {
			m["parents"] = ps // 업스트림: 이 의도가 어떤 노드에서 파생되었는지(여러 사실이 함께 하나의 의도를 만들 수 있음)
		}
		if ys := yieldsOf[n.ID]; len(ys) > 0 {
			m["yields"] = ys // 다운스트림: 이 의도가 어떤 사실/발견을 생성했는가
		}
		out = append(out, m)
	}
	return out
}

// ToolSet exposes the PG-backed dual graph (asset + exploration) to an LLM agent.
// One ToolSet is created per planner/worker run; per-run signals live here.
type ToolSet struct {
	findingRecorder FindingRecorder
	// artifactRecorder는 host가 주입(v0.5.0 증거 첨부); nil=현재 환경은 아카이브를 지원하지 않음.
	artifactRecorder ArtifactRecorder
	// ── 인가 경계 가드(v0.4.63) ──
	// 세 스위치는 server가 구성 시 설정에서 읽음(scope_write_guard / scope_inherit_writes /
	// notify_cross_task_dedup), 변경 사항은 다음 인텐트부터 적용됩니다. 모두 끄면 = 소프트 제약의 이전 동작으로 돌아갑니다.
	ScopeWriteGuard      bool // 쓰기 앵커 가드: fact/finding은 자체 범위 자산에만 앵커링 가능(기본 켜짐)
	ScopeInheritWrites   bool // 상속/출처 작업 범위 자산도 기록 가능(기본 꺼짐; 자산 연계 근본 원인 스위치)
	CrossTaskNotifyDedup bool // 작업 간 동일 지문 취약점은 더 이상 중복 푸시하지 않음(기본 켜짐)
	// egressProxy / egressCA는 네이티브 HTTP 실행기(http_request/session_login)의 출구입니다:
	// Bash의 HTTP_PROXY와 동일한 출처입니다(MITM 또는 전역 프록시 기록). 트래픽 흔적이 일관되도록 보장합니다.
	egressProxy string
	egressCA    string
	// programProfile은 작업 수준 SRC/크라우드테스트 profile(v0.4.112): 네이티브 HTTP에만 사용되는
	// X-Bug-Bounty/RPS/dry-run 및 프롬프트 렌더링; nil=미설정, 동작 완전 동일.
	programProfile       *db.ProgramProfile
	programHandle        string
	dryRun               bool
	programAllowedHosts  []string
	programDeniedHosts   []string
	programWindowStart   string
	programWindowEnd     string
	programLoc           *time.Location
	programMaxConcurrent int
	// lastScopeWarnings는 최근 record_fact에서 source/foreign 자산에 대한 경고입니다,
	// 회신만 하고 쓰기는 차단하지 않습니다.
	lastScopeWarnings []string
	// lastLowNovelty는 이번 라운드 record_fact의 '낮은 새로움' 항목 수입니다(최근 사실과 매우 유사하거나
	// evidence가 전혀 없음). 이러한 쓰기 반영은 여전히 저장되지만, 의도 리스의 0 쓰기 타이머를 재설정하지 않습니다.
	lastLowNovelty int
	// runDir는 이번 실행의 전용 작업 디렉터리입니다(worker가 여기서 스크린샷/샘플을 생성),
	// save_evidence의 상대 경로 기준; Worker.Execute에 의해 주입됩니다.
	runDir string
	// vision은 이번 run의 모델이 이미지 입력을 지원하는지 여부입니다: view_image의 게이트이며, 또한 결정합니다
	// system prompt에 시각 설명을 추가할지 여부. 각 run은 현재 적용 중인 profile에 의해 해석된다.
	vision bool
	as     *db.AssetStore   // asset store (optional; nil = asset tools not available)
	cs     *db.CompanyStore // company store (optional)
	ts     *db.ExplorationStore
	// taskCredResolver resolves task-level named credentials (#24) without
	// exposing secrets to the model. nil = feature unavailable (tests/legacy).
	taskCredResolver TaskCredentialResolver
	// hostEnv는 「AI 환경 복구」의 호스트 작업 콜백(issue #104: hostfix agent 전용).
	// nil = 현재 프로세스에 미장착(도구가 조치 가능한 오류를 줌); 생성 단계에서 역참조하지 않으므로 seed 셸은 안전하다.
	hostEnv *HostEnvCallbacks
	worker  string
	taskID  int64 // PG tasks.id; 0 when unknown (tests / orchestrator cross-task reads)
	// coverageDisabled mirrors tasks.coverage_enabled=false. Stored inverted so the
	// zero value (all existing ToolSet constructions) means ENABLED — matching the
	// DB default (true). When true: graphOverviewData drops the coverage block, the
	// auto-scope hook (insertAssets) is skipped, and add_task_scope/list_untested_assets
	// are filtered out of the agent's tool list. The scope field stays regardless.
	coverageDisabled bool
	// ownerNode is the exploration node that writes attach to: assets this run
	// touches get anchored to it as lineage/provenance (NOT visibility — the asset
	// graph is global and shared). Worker = its claimed intent; planner = begin root.
	ownerNode int64
	GoalMet   bool
	Reason    string
	writes    WriteCounts
	// lastMissingAssets holds the asset ids referenced by the most recent
	// record_fact call that do NOT exist in the asset table. The tool result
	// reports them back so the model stops reusing a fabricated id.
	lastMissingAssets []int64
	// ── 디스패치 스로틀링(v0.4.68)──
	// intentQueue는 (임계값, worker 수)를 반환; nil = 제한 없음(테스트/주 agent 시나리오).
	intentQueue func() (int, int)
	// intentAdded는 이번 ToolSet 수명 주기 동안 새로 추가된 의도 수입니다(라운드마다 새 ToolSet을 하나씩 계획).
	intentAdded int
	// retiredThisRun은 이번 라운드 계획에서 은퇴한 의도 수입니다(가드레일: 라운드당 6개).
	retiredThisRun int
	// intentRequiresGate는 requires_intents 직렬 게이트의 적용 여부를 제어합니다(기본값 꺼짐).
	intentRequiresGate bool
	// killWork, if set, terminates a running work by intent id (engine callback,
	// wired by the planner). nil = the kill_work tool reports unavailable.
	killWork func(intentID int64) error
	// steerWork, if set, queues a mid-run course-correction for the work running an
	// intent id (engine callback, wired by the planner): the worker injects it before
	// its next tool call and re-plans, without being killed. nil = tool unavailable.
	steerWork func(intentID int64, msg string) error
	// enrich, if set, receives async auto-completion triggers (DNS resolve for a
	// domain, HTTP probe for a site). nil = no engine enrichment.
	enrich EnrichTrigger
	// notify, if set, wakes the task's planner after a graph change that should be
	// re-planned promptly (currently: a new hint). nil = no wake (the hint is still
	// stored and read on the next round triggered by other events). debounced.
	notify func()
	// notifyFinding, if set, wakes the task's planner when this run reports a finding,
	// carrying (intentID, summary) so the round can spell out which intent found what.
	// Wired for workers; nil elsewhere → falls back to notify (bare wake).
	notifyFinding func(intentID int64, summary string)
	// resumeTask, if set, revives the task after a graph change that should make a
	// stopped task run again (currently: set_goals adds a goal). It flips a terminal/
	// paused task back to running and (re)starts the engine loops — a plain notify()
	// can't, because the planner's terminal gate swallows wakes. Wired ONLY for the
	// main agent (human steering); nil for the goals decomposer and workers.
	resumeTask func()
	// notifyGoal이 설정되어 있으면 플래너를 깨우고 「사람이 N개 목표를 추가함: …」 트리거를 하나 기록한다
	// for a whole set_goals call (batch-aware — one call, one trigger, not one per goal)
	// so the next round spells out the added goals (instead of the planner having to
	// spot new open goals in the overview). Wired ONLY for the main agent; nil for the
	// goals decomposer (round-0 has no running planner to inform) and workers → those
	// fall back to the bare notify.
	notifyGoal func(texts []string)
	// notifyHint, if set, wakes the planner AND records ONE "사람이 전략 힌트 N개를 추가했습니다: …"
	// trigger for a whole add_hint call (batch-aware — one call, one trigger) so the next
	// round is told the round was fired by a new hint and spells the hint out, instead of
	// the planner having to spot it folded into the graph overview. Wired for the main
	// agent + cross-task orchestration; nil elsewhere → falls back to the bare notify.
	notifyHint func(texts []string)
	// attributions, if set, returns Guard failure-attribution stats (ok/blocked/error
	// counts + B6 recent samples, guard/guard.go AttributionStats) for graph_overview
	// 의 guard_attributions 블록 — planner는 이를 통해 「이 작업이 WAF/차단에 의해 N번 반려되었고,
	// 최근에 차단된 명령은 어느 것들인지」 그리고 전술 전환(v0.3.88 점검 N5 + B6 샘플 보완). nil = 블록 생략.
	attributions func() map[string]any
}

// SetAttributions wires the Guard failure-attribution reader (see ToolSet.attributions).
func (t *ToolSet) SetAttributions(fn func() map[string]any) { t.attributions = fn }

// SetNotifyGoal wires the goal-add trigger callback (see ToolSet.notifyGoal). Set only
// by the main-agent chat, so runtime-added goals are announced to the planner by name.
func (t *ToolSet) SetNotifyGoal(fn func([]string)) { t.notifyGoal = fn }

// SetNotifyHint wires the hint-add trigger callback (see ToolSet.notifyHint). Set by
// the main-agent chat and cross-task orchestration, so a runtime-added hint fires a
// planner round announced by name instead of a bare wake.
func (t *ToolSet) SetNotifyHint(fn func([]string)) { t.notifyHint = fn }

// SetResumeTask wires the task-revive callback (see ToolSet.resumeTask). Set only by
// the main-agent chat, so runtime-added goals can pull a finished task back to running.
func (t *ToolSet) SetResumeTask(fn func()) { t.resumeTask = fn }

// SetNotify wires the planner-wake callback (see ToolSet.notify). Set by callers
// that hold the task handle (main-agent chat, cross-task orchestration).
func (t *ToolSet) SetNotify(fn func()) { t.notify = fn }

// SetNotifyFinding wires the finding-wake callback (see ToolSet.notifyFinding).
func (t *ToolSet) SetNotifyFinding(fn func(int64, string)) { t.notifyFinding = fn }

// EnrichTrigger is the enrichment engine seen from the tool layer (see package
// enrich). Kept as an interface here to avoid coupling agent → enrich.
type EnrichTrigger interface {
	ResolveDomain(id int64, host string)
	ProbeSite(id int64, url string)
}

// WriteCounts breaks down what a worker persisted this run, by node kind, so the
// engine can log an accurate "wrote back" summary instead of lumping assets and
// findings under "facts" (record_fact → Facts, insert_assets → Assets,
// report_finding → Findings; each element of a batch counts once).
type WriteCounts struct {
	Facts    int
	Assets   int
	Findings int
}

// Total is every node persisted this run, regardless of kind — the
// "explored but persisted nothing" signal (Total == 0).
func (w WriteCounts) Total() int { return w.Facts + w.Assets + w.Findings }

// String renders the per-kind breakdown for logs, e.g. "사실1 자산25 취약점0".
func (w WriteCounts) String() string {
	return fmt.Sprintf("사실%d 자산%d 취약점%d", w.Facts, w.Assets, w.Findings)
}

// Writes reports what this run wrote back, split by node kind (so the engine can
// tell "explored but persisted nothing" apart from a completed intent, and log an
// honest breakdown instead of calling assets/findings "facts").
func (t *ToolSet) Writes() WriteCounts { return t.writes }

func NewToolSet(ts *db.ExplorationStore, worker string) *ToolSet {
	return &ToolSet{ts: ts, worker: worker}
}

// SetTaskID sets the PG task id on this ToolSet so that report_finding can
// dual-write to the standalone findings table (which survives task deletion).
func (t *ToolSet) SetTaskID(id int64) {
	t.taskID = id
	if t.programProfile != nil {
		ConfigureProgramRPS(id, t.programProfile.RPS)
	}
}

// SetProgramProfile은 작업 수준 SRC/공공 테스트 profile을 주입합니다(v0.4.112). nil/빈 profile
// 속도 제한과 신원 헤더를 지워 동작이 기준선으로 복귀. SetTaskID 이후 또는 동시에 호출해야 함; 만약 그보다 먼저라면
// SetTaskID, SetTaskID가 RPS 설정을 보완한다.
func (t *ToolSet) SetProgramProfile(p *db.ProgramProfile) {
	t.programProfile = p
	if p == nil || p.IsZero() {
		t.programHandle, t.dryRun = "", false
		t.programAllowedHosts, t.programDeniedHosts = nil, nil
		t.programWindowStart, t.programWindowEnd, t.programLoc = "", "", nil
		t.programMaxConcurrent = 0
		if t.taskID > 0 {
			ConfigureProgramRPS(t.taskID, 0)
		}
		return
	}
	t.programHandle, t.dryRun = strings.TrimSpace(p.Handle), p.DryRun
	t.programAllowedHosts, t.programDeniedHosts = p.AllowedHosts, p.DeniedHosts
	t.programWindowStart, t.programWindowEnd = p.WindowStart, p.WindowEnd
	t.programMaxConcurrent = p.MaxConcurrent
	t.programLoc = time.Local
	if strings.TrimSpace(p.Timezone) != "" {
		if loc, err := time.LoadLocation(strings.TrimSpace(p.Timezone)); err == nil {
			t.programLoc = loc
		}
	}
	if t.taskID > 0 {
		ConfigureProgramRPS(t.taskID, p.RPS)
	}
}

// SetArtifactRecorder는 증거 첨부 저장소를 주입(host 구현).
func (t *ToolSet) SetArtifactRecorder(r ArtifactRecorder) { t.artifactRecorder = r }

// SetTaskCredentialResolver는 작업 단위 다중 역할 자격 증명 리졸버를 주입합니다(#24).
func (t *ToolSet) SetTaskCredentialResolver(r TaskCredentialResolver) { t.taskCredResolver = r }

// SetRunDir는 이번 실행의 작업 디렉터리를 주입한다(save_evidence의 상대 경로 기준).
func (t *ToolSet) SetRunDir(dir string) { t.runDir = dir }

// SetScopeFlags(v0.4.63): 권한 경계 가드와 작업 간 중복 제거의 세 가지 스위치,
// server가 조립 시 설정에서 읽는다. 변경은 다음 의도부터 적용된다. 모두 끄기=소프트 제약의 이전 동작으로 복귀.
func (t *ToolSet) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	t.ScopeWriteGuard = scopeGuard
	t.ScopeInheritWrites = scopeInheritWrites
	t.CrossTaskNotifyDedup = crossTaskNotifyDedup
}

// SetCoverageEnabled records whether this task has the asset-coverage feature on
// (default enabled). Passing false makes graphOverviewData omit the coverage block
// and DropCoverageTools filter the two coverage-only tools out of the agent's tool
// list. It does NOT stop scope accumulation: insertAssets' auto-scope hook runs
// either way, because task_scope is the task's range boundary (the filter basis for
// asset queries), not merely a coverage denominator.
func (t *ToolSet) SetCoverageEnabled(enabled bool) { t.coverageDisabled = !enabled }

// CoverageDisabled reports whether the coverage feature is off for this task.
func (t *ToolSet) CoverageDisabled() bool { return t.coverageDisabled }

// coverageOnlyTools are the LLM tools that only make sense when asset coverage is
// on. When the feature is off they are filtered out of the agent's tool list so
// they neither pollute the prompt nor let the model build a disabled denominator.
// add_task_scope is deliberately NOT here: task_scope is the task's range boundary
// (the filter basis for asset queries), not merely a coverage denominator, so the
// agents that own 범위 정의 keep it either way — in lockstep with insertAssets'
// auto-scope hook, which also runs regardless of the switch.
var coverageOnlyTools = map[string]bool{"list_untested_assets": true}

// DropCoverageTools returns tools with the coverage-only ones removed when this
// task has the feature disabled; otherwise it returns tools unchanged.
func (t *ToolSet) DropCoverageTools(tools []actool.CoreTool) []actool.CoreTool {
	if !t.coverageDisabled {
		return tools
	}
	out := tools[:0:0]
	for _, tool := range tools {
		if coverageOnlyTools[tool.Name()] {
			continue
		}
		out = append(out, tool)
	}
	return out
}

// Cross-task reuse: exported accessors returning the per-task tool logic bound to
// THIS ToolSet's store. Host-side orchestration tools build a ToolSet for an
// arbitrary task, then Call these — so cross-task reads/hint reuse the exact
// same logic as the in-task tools. (readTool ignores ToolContext, so Call(…,nil)
// is safe; add_hint is a writeTool but also doesn't deref the context here.)
func (t *ToolSet) GraphOverviewTool() actool.CoreTool      { return t.graphOverview() }
func (t *ToolSet) ListFindingsTool() actool.CoreTool       { return t.listFindings() }
func (t *ToolSet) GetWorkerTraceTool() actool.CoreTool     { return t.getWorkerTrace() }
func (t *ToolSet) ListWorkerTracesTool() actool.CoreTool   { return t.listWorkerTraces() }
func (t *ToolSet) SearchWorkerTracesTool() actool.CoreTool { return t.searchAllWorkerTraces() }
func (t *ToolSet) NodeDetailTool() actool.CoreTool         { return t.nodeDetail() }
func (t *ToolSet) AddHintTool() actool.CoreTool            { return t.addHint() }

// SetEnrich wires the async enrichment engine (DNS/HTTP auto-completion).
func (t *ToolSet) SetEnrich(e EnrichTrigger) { t.enrich = e }

// SetOwnerNode sets the exploration node that writes anchor to (worker: its
// intent node; planner/main: the begin root). Assets created/referenced while
// ownerNode is set are anchored to it as lineage (not visibility).
func (t *ToolSet) SetOwnerNode(id int64) { t.ownerNode = id }

// anchorOwner records a lineage edge from this run's owner node to an asset
// (no-op if unset). Provenance only — the asset graph is global and shared, so
// this no longer affects which assets a task can read.
func (t *ToolSet) anchorOwner(assetID int64) {
	if t.ts != nil && t.ownerNode > 0 && assetID > 0 {
		_ = t.ts.Anchor(t.ownerNode, assetID)
	}
}

// pid parses an id that may arrive as a JSON number or string ("" / 0 → 0).
func pid(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var s string
	if json.Unmarshal(raw, &s) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
		return v
	}
	return 0
}

// pidList parses a list of ids (number|string), dropping zeros/invalids.
func pidList(raw []json.RawMessage) []int64 {
	var out []int64
	for _, r := range raw {
		if v := pid(r); v > 0 {
			out = append(out, v)
		}
	}
	return out
}

// maxIntentSummaryRunes는 의도 summary의 최대 길이(rune 수)입니다.
//
// 왜 제한하는가: 운영 환경에서 실측한 205개 의도의 summary는 평균 737자, 최장 2267자——
// 「한 문장으로 방향을 설명」하는 설계 의도를 훨씬 뛰어넘습니다. 지나치게 길면 두 가지 구체적인 문제가 생깁니다:
//
//  1. **planner의 판단이 왜곡됩니다**. planner는 summary로 '이 방향이 곧
//     찾았다」—summary가 길고 세부 사항이 많을수록 planner는 「정보가 이렇게 풍부하니,
//     분명 거의 다 왔으니 한 번 더 기회를 주자」. 그런데 실제 운영 측정에서는 exhausted(99)가 done(18)보다 훨씬 많았습니다,
//     연속 체인에 3세대(#635→#578→#660)가 나타났습니다. 긴 summary → 더 쉬운 연속 할당 → 의도가 더 길어짐
//     → summary가 더 길어짐, 이는 긍정적 피드백입니다.
//  2. **쓰기 반영이 밀려남**. summary가 길수록 worker가 문장 구성에 쓰는 token이 많아지고,
//     반면 detail 필드가 세부 사항을 넣는 곳입니다.
//
// 400자의 유래: 중국어 한 문장의 완전한 기술 설명은 대략 100-200자이고, 400자면 충분히 명확하게 작성할 수 있다.
// 「목표 + 무엇을 할지 + 왜 할 가치가 있는지 + 지난번에 어디까지 왔는지」— 이어지는 이전 컨텍스트도 함께 담을 수 있다.
// 이 길이를 초과하는 정보량에서 초과분은 대부분 반복 서술이다.
//
// 초과 시 처리는 **잘라내고 앞부분을 보존**하는 것(목표+무엇을 할지가 시작 부분에 있음)이며, 거부하는 것이 아닙니다——거부하면
// planner가 한 라운드를 헛되이 돌고 아무 의도도 얻지 못하면 비용이 더 큽니다. 잘라낸 뒤 끝에 표시를 덧붙여 planner가
// 여기서 잘린 것을 알고 있습니다.
const maxIntentSummaryRunes = 400

// clampIntentSummary는 지나치게 긴 summary를 상한까지 자르며, 앞부분은 유지합니다(목표+무엇을 할지가
// 시작), 끝에 잘림 표시를 덧붙인다.
func clampIntentSummary(s string) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= maxIntentSummaryRunes {
		return s
	}
	const marker = "…(summary가 너무 길어 잘렸으므로 세부 내용은 fact의 detail에 작성하세요)"
	limit := maxIntentSummaryRunes - utf8.RuneCountInString(marker)
	if limit < 0 {
		limit = 0
	}
	head := string([]rune(s)[:limit])
	return head + marker
}

// maxContinuationDepth는 같은 방향에서 허용되는 최대 연속 세대 수입니다.
//
// 3의 유래: 이어가는 것은 나쁜 일이 아닙니다—한 방향이 예산 때문에 끊겼지만 정말 명확한 다음 단계가 있을 때,
// 한 번 이어받는 건 맞습니다(실제 운영 중 205개 의도 중 26개가 이어받기). 문제는 **게이트가 없다**는 것입니다:
// 운영 환경에서 세 세대가 연속으로 나타났으며(#635 → #578 → #660), 각 세대는 컨텍스트를 처음부터 다시 구축하고 반복해서 읽었습니다
// 동일한 파일 묶음, 동일한 자산 묶음을 반복 스캔합니다.
//
// 3은 의미합니다: 한 방향은 최대 3회까지 이어질 수 있습니다(최초 탐색 + 3회 연속 = 4세대). 이 수에 도달해도
// 결과를 얻지 못했다면 문제는 「시간 부족」이 아니라 「이 경로 자체가 막혀 있음」 또는 「접근 방식이 잘못됨」에 있습니다,
// 방향을 바꿀 때이며, 계속 이어가면 안 됩니다.
//
// 의도적으로 2를 택하지 않음: 연속 두 번은 흔하고 합리적임(재시작으로 중단 + 예산으로 차단), 너무 빡빡하면
// 정당한 심층 조사를 잘못 차단합니다.
const maxContinuationDepth = 3

// continuationDepthOf는 의도 노드에 기록된 연속 세대 수를 읽습니다.
//
// 이전 인텐트(기능 출시 전 생성)의 payload에는 이 필드가 없으므로 1을 반환합니다(첫 프로브로 간주)—
// 이들은 원래 구조화된 연결 관계가 없으므로 대수 제한에 잘못 영향을 받아서는 안 됩니다.
func continuationDepthOf(n *db.Node) int {
	if n == nil {
		return 1
	}
	var p map[string]any
	if err := json.Unmarshal(n.Payload, &p); err != nil {
		return 1
	}
	switch v := p["continuation_depth"].(type) {
	case float64:
		if v >= 1 {
			return int(v)
		}
	case int:
		if v >= 1 {
			return v
		}
	}
	return 1
}

func obj(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		m["required"] = required
	}
	return m
}
func str(desc string) map[string]any { return map[string]any{"type": "string", "description": desc} }
func intp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}
func idp(desc string) map[string]any {
	return map[string]any{"type": "integer", "description": desc}
}

func readTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// rawWriteTool is writeTool plus the SDK RawInput opt-out: the handler repairs
// malformed-but-recoverable JSON itself (normalizeToolInput), so the harness must
// hand it the raw bytes instead of rejecting them at the schema gate first.
func rawWriteTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema, RawInput: true,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func writeTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, acperm.Context) acperm.Decision { return acperm.Allowed() },
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// readExpTool / writeExpTool build a domain tool whose handler dereferences the
// task-bound ExplorationStore. Two ToolSets carry a nil store: the catalog's
// seed-only shell (never called) and the server-level one behind buildDomainReg,
// which the tools table can bind to ANY agent — including ones that never run
// 작업 내(auto/pentest/reporter/사용자 정의 agent/우회 질문). 해당 위치에서는 거부
// keeps a mis-bound tool a bad tool call; without the guard it was a nil deref,
// and tool handlers run on the harness's own goroutine, so the panic is out of
// reach of every recover() in the server and kills the whole process.
func (t *ToolSet) readExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return readTool(name, desc, schema, t.needExploration(name, run))
}

func (t *ToolSet) writeExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return writeTool(name, desc, schema, t.needExploration(name, run))
}
func (t *ToolSet) rawWriteExpTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return rawWriteTool(name, desc, schema, t.needExploration(name, run))
}

// needExploration wraps a handler so it only runs with an exploration store.
// Tools that degrade more usefully than "unavailable" (report_finding points at
// add_task_hint, set_goals/set_constraints at the task itself) keep their own
// bespoke guard instead.
func (t *ToolSet) needExploration(name string, run func(context.Context, json.RawMessage) (actool.Result, error)) func(context.Context, json.RawMessage) (actool.Result, error) {
	return func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		if t.ts == nil {
			return actool.Errorf(name + " 작업 컨텍스트(탐색 그래프)가 필요합니다: 현재 agent가 특정 작업 내에서 실행 중이 아니어서 작업의 탐색 그래프를 가져올 수 없으므로 이 도구를 사용할 수 없습니다. 작업 내에서 사용하거나, task_id를 사용하는 교차 작업 읽기 도구(get_task_node_detail / list_task_findings / get_task_graph 등)로 전환하세요."), nil
		}
		return run(ctx, in)
	}
}

func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// --- read tools (planner + worker) ---

func (t *ToolSet) graphOverview() actool.CoreTool {
	return t.readExpTool("graph_overview",
		"(탐색 체인 그래프) 탐색 현황: 기본적으로 창 단위 요약 반환(index + 최신 사실/취약점/의도/커버리지 공백)."+
			"view=index는 ≤3KB의 의사결정 인덱스만; view=full은 전체 스냅샷; 원본 증거는 node_detail(id)를 사용하세요."+
			"hints는 인간/메인 agent의 전략적 힌트로, 의도를 생성할 때 반드시 포함해야 합니다. 계획 수립 시 먼저 확인하세요.",
		obj(map[string]any{
			"view": str("계층: summary(기본, 윈도우 단위 요약) / index(≤3KB 인덱스) / full(전체 스냅샷)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				View string `json:"view"`
			}
			_ = json.Unmarshal(in, &a)
			data := t.graphOverviewData()
			switch parseBlackboardView(a.View) {
			case BlackboardIndex:
				return actool.Text(renderBlackboardIndex(data)), nil
			case BlackboardFull:
				return jsonResult(data)
			default:
				return jsonResult(trimSummaryToBudget(blackboardSummaryData(data)))
			}
		})
}

// graphOverviewData computes the distilled situational snapshot shared by the
// graph_overview tool and the planner's wake-up prompt (which pre-injects it so
// the model needn't spend a turn calling the tool — every plan round starts with
// an empty context and always needs this first).
func (t *ToolSet) graphOverviewData() map[string]any {
	out := map[string]any{}
	// goals summary folded in so the planner needn't call list_goals each round.
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gm := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		if c, ok := p["criteria"].(string); ok && strings.TrimSpace(c) != "" {
			gm["criteria"] = c
		}
		gsum = append(gsum, gm)
	}
	out["goals"] = gsum
	// hints: 인간/주 agent가 add_hint로 그래프에 붙인 전략 힌트; folded in so the
	// planner reads them every round when generating intents (그렇지 않으면 쓰기만 하고 읽지 않습니다).
	hints, _ := t.ts.ListByKind(db.KindHint, 50)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hint := map[string]any{"id": h.ID, "state": h.State, "text": p["text"]}
		if findingTrafficBindingEnabled() && p["traffic_refs"] != nil {
			hint["traffic_refs"] = p["traffic_refs"]
		}
		hsum = append(hsum, hint)
	}
	out["hints"] = hsum
	// v0.4.100 터미널 상태 경험: 각 터미널 상태 의도마다 엔진이 결정적으로 lesson 한 건을 기록합니다(모델 자술 아님).
	// planner는 매 라운드 최근 창을 직접 보므로, 지난번 실패 이유를 알기 위해 더 이상 get_worker_trace를 호출할 필요가 없습니다.
	if t.ts != nil {
		if rs, err := t.ts.RecentReflections(8); err == nil && len(rs) > 0 {
			out["recent_lessons"] = compactReflections(rs)
		}
	}
	// lineage from the exploration edges: an intent's parents (what it
	// derived_from — possibly several facts combined) and its yields (the
	// facts/findings it produced). factFrom maps a fact → the intent that
	// produced it. This is the relationship layer the flat lists lacked.
	edges, _ := t.ts.Edges(5000)
	parentsOf := map[int64][]int64{}
	yieldsOf := map[int64][]int64{}
	factFrom := map[int64]int64{}
	for _, e := range edges {
		switch e.Rel {
		case db.RelDerivedFrom, db.RelSpawns: // upstream: derived_from (fact/finding/intent→intent) or spawns (origin fact→goal, legacy begin→intent)
			parentsOf[e.To] = append(parentsOf[e.To], e.From)
		case db.RelYields: // intent --yields--> fact/finding
			yieldsOf[e.From] = append(yieldsOf[e.From], e.To)
			factFrom[e.To] = e.From
		}
	}
	// cold-digest §6: members folded into an active digest are shown via cold_digests
	// (below), not the flat recent_* lists. `covered` maps member id → its digest id.
	// §6 render-time revival check: a covered member that has become hot again (a new
	// intent derived from it) must reappear this round — so `hidden` folds a member out
	// only when it is covered AND still cold.
	covered, _ := t.ts.CoveredMembers()
	// Render-time hot set (ancestor of a live intent / fact under a live intent).
	// §6 revival check: a covered member that revived (now hot) must NOT stay folded
	// — hidden() only folds a member out when it is covered AND still cold. Computed
	// every round (cheap for real graph sizes); nil map degrades safely.
	var hotAtRender map[int64]bool
	if cg, _, err := loadColdGraph(t.ts); err == nil {
		hotAtRender = cg.hotSet()
	}
	hidden := func(id int64) bool { _, c := covered[id]; return c && !hotAtRender[id] }
	// B7: 의도 수준 token(llm_usage는 session 접미사 i<n>로 기록). 한 번에 전체 그래프를 가져와,
	// open/running/recent_done의 각 의도에 tokens 표시 —— planner/휴먼 인 더 루프가 바로 확인
	// 「어느 방향에 얼마나 소모했는가」는 계속 파견할지 판단하는 가장 직접적인 회계다.
	tokByIntent, _ := t.ts.TokenByIntent()
	tokens := make(map[int64]int64, len(tokByIntent))
	for _, it := range tokByIntent {
		tokens[it.IntentID] = it.InputTokens + it.OutputTokens
	}
	const openIntentsCap = 30
	fr, _ := t.ts.Frontier(openIntentsCap) // priority DESC, id ASC —— 우선순위가 가장 높은 상위 N개; 실제 총수는 frontier_open 참조
	out["open_intents"] = compactIntents(fr, parentsOf, yieldsOf, tokens)
	all, _ := t.ts.ListByKind(db.KindIntent, 300)
	var running, recentDone []*db.Node
	for _, n := range all {
		switch n.State {
		case "running":
			running = append(running, n)
		case "done", "blocked", "exhausted":
			if hidden(n.ID) {
				continue // in a cold_digest and still cold — shown via cold_digests (§6.2)
			}
			recentDone = append(recentDone, n) // 최신 우선(all은 id 내림차순); 접힌 항목은 제외되고, 출력 시 최신 N개만 잘림
		}
	}
	out["running_intents"] = compactIntents(running, parentsOf, yieldsOf, tokens)
	// done_intents_total: 종료된 의도(done/blocked/exhausted)의 총수, recent_done_intents와
	// 평행 명명——후자는 단지 그것의 최신 창 잘림 뷰입니다. 두 키를 나란히 두면 자기 설명적입니다: "보이는 것은 N/전체",
	// planner가 중복 제거 시 '표시되지 않음'을 '할당된 적 없음'으로 여기지 않도록 하며, 프롬프트에 따로 설명할 필요가 없습니다.
	if dt, err := t.ts.CountFinishedIntents(); err == nil {
		out["done_intents_total"] = dt
	}
	// frontier_open: 열린 의도 실제 총수(open_intents는 그중 우선순위가 가장 높은 앞 N개의 잘린 뷰일 뿐).
	if fo, err := t.ts.CountOpenIntents(); err == nil {
		out["frontier_open"] = fo
	} else {
		out["frontier_open"] = len(fr)
	}
	// findings (confirmed vulns) and facts (worker exploration results) are
	// now distinct node kinds. recent_facts surfaces fact summaries (esp.
	// negative results) so the planner sees them in one call; full content
	// via node_detail(id).
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000) // newest first
	out["findings_total"] = len(vulnNodes)             // 취약점 총수 확인(목표 판정에서 이를 봄); 상세는 finding_list(최신 윈도) 참조
	out["facts"] = len(factNodes)                      // 탐색 사실/결론 수(부정 결론 포함)
	// findings는 작업에서 가장 가치 있는 산출물 → 개요에는 최신 창(≤10개, vulnNodes는 id 내림차순이라 최신이 앞)을 포함,
	// planner가 매 라운드 목표를 판단할 때 최근 확인된 취약점을 한눈에 보게 하고, 전체/더 이전 것은 list_findings로 가져오게 함.
	// 각 항목에는 {id, summary, from_intent?}만 남깁니다: from_intent는 이 취약점을 생성한 의도입니다.
	// evidence/assets/vulnclass/severity/state 등은 여전히 list_findings / node_detail(id)로 가져올 수 있습니다.
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		m := map[string]any{"id": n.ID, "summary": fp["summary"]}
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 이 취약점은 어느 의도에서 발생했는가
		}
		findingList = append(findingList, m)
	}
	out["finding_list"] = findingList
	// recent_facts: 접히지 않은 사실 중 최신 윈도(≤N, factNodes는 id 내림차순으로 최신이 앞). 이미 접힌
	// digest이면서 아직 cold(hidden)인 항목은 cold_digests로 가고 여기서 반복하지 않습니다. 각 항목 {id, summary, from_intent?,
	// confidence?}; evidence 등 상세는 node_detail(id)로. 더 이전 것은 list_facts로 찾는다.
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		if hidden(n.ID) {
			continue // 이미 digest에 포함되었고 여전히 콜드 상태 —— cold_digests 참조
		}
		m := compactNode(n)
		if from := factFrom[n.ID]; from > 0 {
			m["from_intent"] = from // 이 사실은 어떤 의도에서 생성되었는가
		}
		// confidence를 개요에 포함: 어떤 결론이 단지 inferred인지 기획자가 한눈에 보도록(특히 부정 결론
		// 확정으로 보지 말 것); evidence가 길어서 node_detail(id)에 남김.
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	// recent_done_intents: 접히지 않은 종료된 인텐트 중 가장 최신 윈도(≤N, recentDone은 id 내림차순으로 정렬됨).
	// 더 이른 것은 done_intents_total 카운트 + node_detail(id)를 본다.
	const recentDoneCap = 12
	if len(recentDone) > recentDoneCap {
		recentDone = recentDone[:recentDoneCap]
	}
	out["recent_done_intents"] = compactIntents(recentDone, parentsOf, yieldsOf, tokens)
	// 마무리 상황(한계 이익): 최근 N라운드 계획 후, 전체 작업에서 새로운 fact/finding 산출이 있었는지.
	// 연속 ≥3 라운드 동안 새로운 산출물이 없고 frontier가 비어 있음 → goal_met로 마무리하도록 안내(예산 보호:
	// 이때 계속 파견하면 높은 확률로 token만 소모하고 산출물이 없습니다). 프로그램이 계산해 여기에 두므로 planner는 직접 세지 않아도 됩니다.
	if t.ts != nil && t.taskID > 0 {
		out["stall"] = t.stallOverview()
	}
	// Guard 귀인(ok/blocked/error 카운트): blocked가 높음=대상이 방어 중(WAF/차단 규칙), 계속
	// 같은 방식은 토큰을 태웁니다; error가 높음=도구/환경이 고장난 것. nil(미배선, 예: 테스트 구성)=블록 생략.
	if t.attributions != nil {
		if att := t.attributions(); len(att) > 0 {
			out["guard_attributions"] = att
		}
	}
	// 호스트 도구 점검: 로컬 PATH에서 Bash로 직접 호출 가능한 도구(사용 가능/누락+설치 안내),
	// 의도에 맞는 수단 선택은 가용 자산 기준이다——바이너리 배포 형태에서는 시스템에 있는 것을 그대로 쓸 수 있다.
	out["tools"] = hosttools.Summary()
	// cold-digest §6.1: 콜드 영역의 digest body를 접고, 최신 멤버 시간 내림차순으로 상위 N개를 가져옵니다. 잘린 더 오래된 digest
	// id만 그대로 제공(여전히 expand_digest로 확장 가능), 콜드 영역의 유일한 출구가 무한히 길어지는 것을 방지합니다.
	const coldDigestsCap = 15
	if cds, more := coldDigestsRecent(t.ts, coldDigestsCap); len(cds) > 0 {
		out["cold_digests"] = cds // [{id, body, member_count}] —— 직접 body를 읽음 (§6.1)
		if len(more) > 0 {
			out["cold_digests_more"] = more // 잘린 더 오래된 digest의 id; expand_digest(id)로 펼치세요.
		}
	}
	// the original task (root) so the planner always has it, not just the
	// decomposed goals.
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	// Direct source tasks are a live, read-only blackboard view. Keep their
	// summaries in a separate field so their intents never enter this task's
	// frontier or get mistaken for locally claimable work.
	out["related_tasks"] = t.relatedTaskOverviews()
	// coverage: 대략적인 자산 테스트 커버리지 참고——범위(task_scope) 내 자산 중 fact가 건드린
	// 비율 + by_type(유형별 총수/테스트됨). 미테스트 구체 자산을 보려면 agent가 필요에 따라 list_untested_assets를 호출해 스스로 판단합니다. 작업 컨텍스트에만 있습니다.
	// 자산 커버리지 기능이 꺼져 있을 때(coverageDisabled): host_count(대상 호스트 수에 대한 인지 정보)만 유지하고,
	// denominator/tested/pct/by_type/note 등의 커버리지 측정값은 버리고, 컨텍스트를 오염시키지 않으며 유도하지도 않습니다.
	// 숨겨진 add_task_scope/list_untested_assets.
	if t.as != nil && t.ts != nil && t.taskID > 0 {
		{
			m := map[string]any{}
			if !t.coverageDisabled {
				if cov, err := t.as.TaskCoverageWithSources(t.taskID); err == nil {
					m["denominator"] = cov.Denominator
					m["tested"] = cov.Tested
					m["by_type"] = cov.ByType
					m["note"] = "coverage 자산 테스트 커버리지(인터페이스 등 각종 관련 자산 포함), 대략적 추정치이며 참고용: 현재 작업과 직접 연관된 작업의 scope, 사실 앵커를 포함; 연관 scope는 읽기 전용. 컨테이너형 자산/대량 열거로 인해 낮게 나올 수 있으므로 이를 근거로 이미 테스트를 완료했다고 판단하지 마세요; add_task_scope로 이 작업 범위를 증보할 수 있고, list_untested_assets로 미테스트 자산을 볼 수 있습니다【일반적으로 list_untested_assets를 호출하지 않고 작업 진행에 따라 처리하면 됩니다】;"
					if cov.Denominator == 0 {
						m["pct"] = nil
						m["status"] = "범위 미확정"
					} else {
						m["pct"] = cov.Pct
					}
				}
			}
			if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
				// 호스트 총수만 제공하고 더 이상 host 목록을 graph_overview에 펼쳐 넣지 않습니다(대규모 작업에서는 그것이 매 라운드
				// 모두 반복 포함하는 대량 문자열은 계획 결정에 가치 제한적); 구체 호스트는 필요 시 list_assets로 조회.
				m["host_count"] = len(hosts)
			}
			// v0.4.100 커버리지 매트릭스: asset × dimension의 단일 진실 소스. planner의 할당,
			// 엔진 nudge, autopilot 리필, 리포트 모두 여기서 데이터를 가져와 세 가지 기준이 생기지 않게 함.
			if !t.coverageDisabled {
				if cm := t.coverageMatrix(); cm != nil && cm.Assets > 0 {
					cmv := map[string]any{
						"assets":          cm.Assets,
						"tested":          cm.Tested,
						"in_progress":     cm.InProgress,
						"untested_assets": cm.UntestedAssets,
						"findings":        cm.Findings,
						"by_dimension":    cm.ByDimension,
					}
					if len(cm.TopGaps) > 0 {
						cmv["top_gaps"] = cm.TopGaps
					}
					m["matrix"] = cmv
				}
			}
			if len(m) > 0 {
				out["coverage"] = m
			}
		}
	}
	return out
}

// workerOverviewData는 워커 시작 시의 간략 상황 스냅샷입니다. 작업 5 실측
// worker가 전체 token의 76.8%를 차지하고, 단일 의도당 평균 ≈300만 input——각 worker 시작은 모두 전체
// planner 수준 상황 재구성(콜드 그래프×2, 전체 혈통 edges, 의도 token 원장, 커버리지 CTE 계산 후 즉시 삭제,
// cold_digests 전체 body), 이를 그대로 시작 메시지에 주입하는 것이 가장 큰 고정 낭비임. worker는 오직
// 「다른 사람이 무엇을 발견했는지」를 중복 제거 및 연상에 사용: goals/hints/카운트/최신 findings/facts/루트 작업/
// host 도구 인벤토리. 계획 전용 필드(frontier, running/recent_done intents, cold 접기,
// stall, guard 귀인, related_tasks, lineage, TokenByIntent, coverage)는 모두 포함하지 않음
// worker 뷰——매번 시작할 때의 재구성 계산을 아끼고 주입 접두사도 최소로 줄입니다.
func (t *ToolSet) workerOverviewData() map[string]any {
	out := map[string]any{}
	goals, _ := t.ts.ListByKind(db.KindGoal, 100)
	gsum := make([]map[string]any, 0, len(goals))
	for _, g := range goals {
		var p map[string]any
		_ = json.Unmarshal(g.Payload, &p)
		gm := map[string]any{"id": g.ID, "state": g.State, "text": p["text"]}
		if c, ok := p["criteria"].(string); ok && strings.TrimSpace(c) != "" {
			gm["criteria"] = c
		}
		gsum = append(gsum, gm)
	}
	out["goals"] = gsum
	hints, _ := t.ts.ListByKind(db.KindHint, 20)
	hsum := make([]map[string]any, 0, len(hints))
	for _, h := range hints {
		var p map[string]any
		_ = json.Unmarshal(h.Payload, &p)
		hsum = append(hsum, map[string]any{"id": h.ID, "state": h.State, "text": p["text"]})
	}
	out["hints"] = hsum
	vulnNodes, _ := t.ts.ListByKind(db.KindFinding, 1000)
	factNodes, _ := t.ts.ListByKind(db.KindFact, 1000)
	out["findings_total"] = len(vulnNodes)
	out["facts"] = len(factNodes)
	const findingListCap = 10
	findingList := make([]map[string]any, 0, findingListCap)
	for _, n := range vulnNodes {
		if len(findingList) >= findingListCap {
			break
		}
		var fp map[string]any
		_ = json.Unmarshal(n.Payload, &fp)
		findingList = append(findingList, map[string]any{"id": n.ID, "summary": fp["summary"]})
	}
	out["finding_list"] = findingList
	const recentFactsCap = 20
	recentFacts := make([]map[string]any, 0, recentFactsCap)
	for _, n := range factNodes {
		if len(recentFacts) >= recentFactsCap {
			break
		}
		m := compactNode(n)
		var fp map[string]any
		if json.Unmarshal(n.Payload, &fp) == nil {
			if c, ok := fp["confidence"].(string); ok && c != "" {
				m["confidence"] = c
			}
		}
		recentFacts = append(recentFacts, m)
	}
	out["recent_facts"] = recentFacts
	out["tools"] = hosttools.Summary()
	if t.as != nil && t.taskID > 0 {
		if hosts, err := t.as.HostsByTaskWithSources(t.taskID); err == nil {
			out["host_count"] = len(hosts)
		}
	}
	if description, goal, err := t.ts.Root(); err == nil {
		out["task"] = map[string]any{"description": description, "goal": goal}
	}
	return out
}

func inheritedMap(m map[string]any, sourceTaskID int64) map[string]any {
	m["source_task_id"] = sourceTaskID
	m["inherited"] = true
	return m
}

const (
	relatedOverviewTotalTextRunes      = 48_000
	relatedOverviewMaxTextPerSource    = 8_000
	relatedOverviewMaxGoalsPerSource   = 8
	relatedOverviewMaxHintsPerSource   = 6
	relatedOverviewMaxFactsPerSource   = 12
	relatedOverviewMaxFindingsPerTask  = 6
	relatedOverviewMaxIntentsPerTask   = 8
	relatedOverviewMaxScopePerSource   = 12
	relatedOverviewMaxDigestsPerSource = 6
)

// overviewTextBudget bounds inherited prompt text while preserving a fair slice
// for every direct source. Full evidence remains available through the on-demand
// read tools, so truncation here does not discard persisted blackboard data.
type overviewTextBudget struct {
	remaining int
	truncated bool
}

func relatedOverviewBudgetForSources(sourceCount int) int {
	if sourceCount <= 0 {
		return 0
	}
	if sourceCount > db.MaxTaskSourceCount {
		sourceCount = db.MaxTaskSourceCount
	}
	perSource := relatedOverviewTotalTextRunes / sourceCount
	if perSource > relatedOverviewMaxTextPerSource {
		perSource = relatedOverviewMaxTextPerSource
	}
	return perSource
}

func (b *overviewTextBudget) take(value any, fieldLimit int) string {
	var text string
	switch value := value.(type) {
	case string:
		text = strings.TrimSpace(value)
	case nil:
		return ""
	default:
		text = strings.TrimSpace(fmt.Sprint(value))
	}
	if text == "" {
		return ""
	}
	if b.remaining <= 0 || fieldLimit <= 0 {
		b.truncated = true
		return ""
	}
	runes := []rune(text)
	limit := fieldLimit
	if limit > b.remaining {
		limit = b.remaining
	}
	if len(runes) > limit {
		b.truncated = true
		if limit == 1 {
			text = "…"
		} else {
			text = string(runes[:limit-1]) + "…"
		}
		runes = []rune(text)
	}
	b.remaining -= len(runes)
	return text
}

func recentTerminalIntents(store *db.ExplorationStore, limit int) []*db.Node {
	if limit <= 0 {
		return []*db.Node{}
	}
	const batch = 300
	cursor := int64(0)
	out := make([]*db.Node, 0, limit)
	for len(out) < limit {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil || len(page) == 0 {
			break
		}
		for _, intent := range page {
			switch intent.State {
			case "done", "blocked", "exhausted", "stopped":
				out = append(out, intent)
			}
			if len(out) >= limit {
				break
			}
		}
		if !more {
			break
		}
		cursor = page[len(page)-1].ID
	}
	return out
}

// relatedTaskOverviews distills persistent blackboard state from direct source
// tasks. It intentionally reads each source's local store methods, never its own
// related sources, so inheritance is one level only.
func (t *ToolSet) relatedTaskOverviews() []map[string]any {
	sources, err := t.ts.DirectSourceStores()
	if err != nil {
		return []map[string]any{}
	}
	if len(sources) > db.MaxTaskSourceCount {
		sources = sources[:db.MaxTaskSourceCount]
	}
	perSourceTextBudget := relatedOverviewBudgetForSources(len(sources))
	out := make([]map[string]any, 0, len(sources))
	for _, source := range sources {
		ts := source.Store
		// §2 cross-task: render the source task's OWN folded view — fold out the
		// members it has already folded, and surface its cold_digests read-only.
		hidden := hiddenMembersFor(ts)
		budget := overviewTextBudget{remaining: perSourceTextBudget}
		item := map[string]any{
			"source_task_id": source.Task.TaskID,
			"inherited":      true,
			"task": map[string]any{
				"description": budget.take(source.Task.Description, 800),
				"goal":        budget.take(source.Task.Goal, 800),
				"status":      source.Task.Status,
			},
		}
		stats, statsErr := ts.Stats()

		edges, _ := ts.Edges(5000)
		parentsOf := map[int64][]int64{}
		yieldsOf := map[int64][]int64{}
		factFrom := map[int64]int64{}
		for _, edge := range edges {
			switch edge.Rel {
			case db.RelDerivedFrom, db.RelSpawns:
				parentsOf[edge.To] = append(parentsOf[edge.To], edge.From)
			case db.RelYields:
				yieldsOf[edge.From] = append(yieldsOf[edge.From], edge.To)
				factFrom[edge.To] = edge.From
			}
		}

		goals, _ := ts.ListByKind(db.KindGoal, relatedOverviewMaxGoalsPerSource)
		goalSummary := make([]map[string]any, 0, len(goals))
		for _, goal := range goals {
			var payload map[string]any
			_ = json.Unmarshal(goal.Payload, &payload)
			goalSummary = append(goalSummary, inheritedMap(map[string]any{
				"id": goal.ID, "state": goal.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["goals"] = goalSummary

		hints, _ := ts.ListByKind(db.KindHint, relatedOverviewMaxHintsPerSource)
		hintSummary := make([]map[string]any, 0, len(hints))
		for _, hint := range hints {
			var payload map[string]any
			_ = json.Unmarshal(hint.Payload, &payload)
			hintSummary = append(hintSummary, inheritedMap(map[string]any{
				"id": hint.ID, "state": hint.State, "text": budget.take(payload["text"], 400),
			}, source.Task.TaskID))
		}
		item["hints"] = hintSummary

		facts, _ := ts.ListByKind(db.KindFact, relatedOverviewMaxFactsPerSource)
		findings, _ := ts.ListByKind(db.KindFinding, relatedOverviewMaxFindingsPerTask)
		intentNodes, _ := ts.ListByKind(db.KindIntent, 300)
		terminalIntent := make(map[int64]bool, len(intentNodes))
		for _, intent := range intentNodes {
			terminalIntent[intent.ID] = inheritedIntentSummaryState(intent.State)
		}
		item["facts"] = len(facts)
		item["findings"] = len(findings)
		if statsErr == nil {
			item["facts"] = stats[db.KindFact]
			item["findings"] = stats[db.KindFinding]
			if stats[db.KindGoal] > len(goals) || stats[db.KindHint] > len(hints) ||
				stats[db.KindFact] > len(facts) || stats[db.KindFinding] > len(findings) {
				budget.truncated = true
			}
		}
		recentFindings := make([]map[string]any, 0, len(findings))
		for _, finding := range findings {
			entry := inheritedMap(compactFinding(finding), source.Task.TaskID)
			entry["summary"] = budget.take(entry["summary"], 400)
			recentFindings = append(recentFindings, entry)
		}
		item["recent_findings"] = recentFindings
		recentFacts := make([]map[string]any, 0, len(facts))
		for _, fact := range facts {
			if hidden(fact.ID) {
				continue // folded into this source's cold_digests — shown there (§2/§6.2)
			}
			m := inheritedMap(compactNode(fact), source.Task.TaskID)
			m["summary"] = budget.take(m["summary"], 400)
			if from := factFrom[fact.ID]; from > 0 && terminalIntent[from] {
				m["from_intent"] = from
			}
			var payload map[string]any
			if json.Unmarshal(fact.Payload, &payload) == nil {
				if confidence, ok := payload["confidence"].(string); ok && confidence != "" {
					m["confidence"] = confidence
				}
			}
			recentFacts = append(recentFacts, m)
		}
		item["recent_facts"] = recentFacts

		recentDoneRaw := recentTerminalIntents(ts, relatedOverviewMaxIntentsPerTask)
		recentDone := recentDoneRaw[:0] // in-place filter: drop this source's folded intents (§2)
		for _, intent := range recentDoneRaw {
			if hidden(intent.ID) {
				continue
			}
			recentDone = append(recentDone, intent)
		}
		for _, intent := range recentDone {
			intent.Inherited = true
			intent.SourceTaskID = source.Task.TaskID
		}
		intentResults := compactIntents(recentDone, parentsOf, yieldsOf, nil)
		for i, intent := range recentDone {
			intentResults[i]["summary"] = budget.take(intentResults[i]["summary"], 400)
			acts, _, err := ts.ActivityPageForTerminalIntent(intent.ID, 0, 20)
			if err != nil {
				continue
			}
			var resultSummary, textFallback string
			for _, activity := range acts {
				switch activity.Kind {
				case "result":
					resultSummary = activity.Summary
				case "text":
					textFallback = activity.Summary
				}
			}
			if resultSummary == "" {
				resultSummary = textFallback
			}
			if resultSummary != "" {
				intentResults[i]["result_summary"] = budget.take(resultSummary, 800)
			}
		}
		item["recent_intent_results"] = intentResults
		// §2 cross-task: the source task's folded cold region, read-only, newest-member
		// first & capped like the current task's. Members (and overflow digests) are
		// resolvable via expand_digest(id)/node_detail(id), which search source tasks.
		if cds, more := coldDigestsRecent(ts, relatedOverviewMaxDigestsPerSource); len(cds) > 0 {
			for _, cd := range cds {
				cd["inherited"] = true
				cd["source_task_id"] = source.Task.TaskID
			}
			item["cold_digests"] = cds
			if len(more) > 0 {
				item["cold_digests_more"] = more // 잘린 더 오래된 digest 의 id; expand_digest(id) 로 확장
			}
		}
		if statsErr == nil {
			item["node_stats"] = stats
		}

		if t.as != nil {
			if scopeRows, err := t.as.ListTaskScope(source.Task.TaskID); err == nil && len(scopeRows) > 0 {
				scopeCount := len(scopeRows)
				if len(scopeRows) > relatedOverviewMaxScopePerSource {
					scopeRows = scopeRows[:relatedOverviewMaxScopePerSource]
					budget.truncated = true
				}
				scope := make([]map[string]any, 0, len(scopeRows))
				for _, row := range scopeRows {
					entry := map[string]any{"kind": row.Kind, "source": budget.take(row.Source, 300)}
					switch {
					case row.Domain != "":
						entry["value"] = budget.take(row.Domain, 400)
					case row.Net != "":
						entry["value"] = budget.take(row.Net, 400)
					case row.Value != "":
						entry["value"] = budget.take(row.Value, 400)
					case row.CompanyID != nil:
						entry["company_id"] = *row.CompanyID
					}
					scope = append(scope, entry)
				}
				item["asset_scope"] = scope
				item["asset_scope_count"] = scopeCount
			}
			if coverage, err := t.as.TaskCoverage(source.Task.TaskID, source.Task.ExplorationID); err == nil {
				item["asset_coverage"] = map[string]any{
					"denominator": coverage.Denominator,
					"tested":      coverage.Tested,
					"pct":         coverage.Pct,
					"by_type":     coverage.ByType,
				}
			}
		}
		if budget.truncated {
			item["summary_truncated"] = true
		}
		out = append(out, item)
	}
	return out
}

func inheritedIntentSummaryState(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// compactNode distills any exploration node to id + summary + state, dropping the
// big detail/evidence (fetch that on demand via node_detail).
func compactNode(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	return m
}

// compactFinding is compactNode plus the vuln-specific vulnclass/severity.
func compactFinding(n *db.Node) map[string]any {
	var p map[string]any
	_ = json.Unmarshal(n.Payload, &p)
	m := map[string]any{"id": n.ID, "state": n.State, "summary": p["summary"]}
	if n.Inherited {
		inheritedMap(m, n.SourceTaskID)
	}
	if vc, ok := p["vulnclass"]; ok && vc != nil && vc != "" {
		m["vulnclass"] = vc
	}
	if sv, ok := p["severity"]; ok && sv != nil && sv != "" {
		m["severity"] = sv
	}
	return m
}

func (t *ToolSet) listFindings() actool.CoreTool {
	return t.readExpTool("list_findings", "본 작업 및 직접 연관 작업의 【확인된 취약점】을 나열합니다(간결: id+task_id+intent_id+vulnclass+severity+요약+상태). 연관 작업 항목은 source_task_id/inherited=true를 가지며 읽기 전용입니다. 여기에는 취약점만 포함됩니다; 일반 탐색 사실은 list_facts, 상세는 node_detail(id)를 사용하세요.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			f, _ := t.ts.ListByKindWithSources(db.KindFinding, 500)
			if err := t.ts.PopulateFindingTrafficIDs(f); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			intentOf, _ := t.ts.FindingIntentsWithSources() // finding id -> 이를 생성한 intent id
			taskID := t.taskID
			if taskID <= 0 {
				taskID, _ = t.ts.TaskID()
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				m := compactFinding(n)
				if n.FindingID > 0 {
					m["finding_id"], m["finding_node_id"], m["traffic_count"] = n.FindingID, n.ID, n.TrafficCount
				}
				if n.Inherited {
					m["task_id"] = n.SourceTaskID
				} else {
					m["task_id"] = taskID
				}
				if iid, ok := intentOf[n.ID]; ok {
					m["intent_id"] = iid
				}
				out = append(out, m)
			}
			return jsonResult(out)
		})
}

// factsPageSize is the default page size for list_facts. Facts pile up on long
// tasks; returning all of them at once (the old behaviour) could blow up the
// context, so default to the newest page and let the agent page/filter for more.
const factsPageSize = 20

func (t *ToolSet) listFacts() actool.CoreTool {
	return t.readExpTool("list_facts", "본 작업 및 직접 연관 작업의 【탐색 사실/결론】을 페이지 단위로 나열하며, 최신이 앞(간결: id+요약+상태, 요약이 너무 길면 잘리며, 전체 내용은 node_detail(id) 사용). 매개변수는 모두 선택: limit(기본 20, 최대 100), before(커서, 이전 페이지에서 반환된 next_before를 전달해 더 오래된 페이지를 가져옴; 생략/0=최신 페이지), q(요약 키워드로 필터). 반환 {facts, total, has_more, next_before}: total은 필터 후 총개수, has_more=true이면 next_before로 계속 페이지 넘김. 연관 작업 항목은 source_task_id/inherited=true를 가지며 읽기 전용. 취약점은 list_findings 참고.",
		obj(map[string]any{
			"limit":  intp("반환 개수, 기본 20, 최대 100"),
			"before": intp("페이지 커서: id가 해당 값보다 작은 더 오래된 사실만 반환; 생략 또는 0 = 최신 페이지"),
			"q":      str("사실 요약 키워드로 필터링(대소문자 구분 안 함); 생략 = 필터링 안 함"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Limit  int    `json:"limit"`
				Before int64  `json:"before"`
				Q      string `json:"q"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = factsPageSize
			}
			if limit > 100 {
				limit = 100
			}
			f, hasMore, total, err := t.ts.ListByKindPageWithSources(db.KindFact, a.Before, limit, strings.TrimSpace(a.Q))
			if err != nil {
				return actool.Result{}, err
			}
			out := make([]map[string]any, 0, len(f))
			for _, n := range f {
				out = append(out, compactFact(n))
			}
			res := map[string]any{"facts": out, "total": total, "has_more": hasMore}
			if hasMore && len(f) > 0 {
				res["next_before"] = f[len(f)-1].ID // 다시 전달하면 다음 페이지(더 오래된 것)를 가져옵니다.
			}
			return jsonResult(res)
		})
}

// factSummaryMax caps a fact summary in list_facts output. Facts carry one-line
// conclusions, but nothing enforces brevity; a runaway summary must not bloat a
// whole page. Full text stays available via node_detail(id).
const factSummaryMax = 160

// compactFact is compactNode with the summary rune-capped for list_facts, so a
// page of facts stays bounded regardless of how long any single summary grew.
func compactFact(n *db.Node) map[string]any {
	m := compactNode(n)
	if s, ok := m["summary"].(string); ok && len([]rune(s)) > factSummaryMax {
		m["summary"] = string([]rune(s)[:factSummaryMax]) + "…"
		m["summary_truncated"] = true
	}
	return m
}

func (t *ToolSet) nodeDetail() actool.CoreTool {
	return t.readExpTool("node_detail", "id로 본 작업 또는 직접 연관 작업의 【탐색 그래프 노드】 전체 내용을 가져옵니다. 상속 노드는 source_task_id/inherited=true를 가지며 읽기 전용입니다. list_facts/list_findings/graph_overview가 반환한 탐색 노드 id로만 제한됩니다; 자산은 list_assets/asset_neighbors를 사용하세요.",
		obj(map[string]any{"id": idp("탐색 그래프 노드 id(자산 id 아님)")}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				ID json.RawMessage `json:"id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ID)
			if id <= 0 {
				return actool.Errorf("id 필수"), nil
			}
			n, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == nil {
				return actool.Errorf(fmt.Sprintf("탐색 노드 %d을(를) 찾을 수 없습니다. 자산을 조회하려면 list_assets / asset_neighbors를 사용하세요(자산과 탐색 노드는 서로 다른 id 공간이므로 자산 id를 node_detail에 전달할 수 없습니다).", id)), nil
			}
			if err := t.ts.PopulateFindingTrafficIDs([]*db.Node{n}); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(n) // full payload incl. detail / evidence, plus explicit finding IDs
		})
}

// --- planner write tools ---

// intentItem은 add_intent 일괄/단건의 탐색 방향 하나입니다.
type intentItem struct {
	Summary   string            `json:"summary"`
	Dimension string            `json:"dimension,omitempty"` // 공격 체인 연속 점프: 임의 그래프의 차원(injection/authz/…) 계승
	AssetIDs  []json.RawMessage `json:"asset_ids"`
	ParentIDs []json.RawMessage `json:"parent_ids"`
	Priority  int               `json:"priority"`
	// Continues는 이 의도가 [이어받는] 업스트림 의도 id이다(0/1/여러 개).
	//
	// 왜 필요한가: 연결 체인이 이전에는 summary의 **자연어**에만 존재했다(「연결이 예산에
	// 끊긴 의도 #432」「백엔드 재시작으로 두 번 중단된 #635/#578을 이어받음). 실측 온라인 205
	// 의도 중 26개가 이어짐(12.7%)이며, #660의 summary에는 「두 번 이어짐」이라고 바로 적혀 있습니다.
	//
	// 텍스트 형태로 이어지는 방식에는 두 가지 단점이 있습니다:
	//  1. **대수를 계산할 수 없음**. #660은 #635를 잇고, #635는 #578을 잇지만, 그래프에서 #660의 parent
	//     #14(하나의 fact)임 — 연결 관계가 데이터 계층에서 전혀 표현되지 않아, 「이 체인은 이미 연결되었
	//     「몇 세대」는 답할 수 없음. 반면 연속 세대 수는 무한 재파견을 막는 핵심 관문임.
	//  2. **조회할 수 없음**. 「#578에서 이어지는 모든 의도」를 찾으려면 summary 텍스트를 전체 테이블 스캔해야 함.
	//
	// 구조화 이후: 연속 대수는 계산·조회·제한할 수 있습니다. parent_ids 의미는 그대로입니다(오직 연결만 가능
	// fact/finding, 의도는 확인된 지식에 기반해야 합니다)—continues는 **추가** 연결입니다
	// 표시일 뿐 parent_ids를 대체하지 않음.
	Continues []json.RawMessage `json:"continues"`
	// Hypothesis 이 방향의 가설(선택): 어느 fact의 무엇에 근거한 추측인지, fact id를 인용한다.
	// worker가 받은 후 'definition of done'의 검증 목표로 사용(v0.3.95 B3).
	Hypothesis string `json:"hypothesis"`
	// SuccessCriteria가 어떻게 성공/실패로 계산되는지(선택 사항): 기대하는 fact/finding 형태.
	SuccessCriteria string `json:"success_criteria"`
	// RequiresIntents는 엄격한 직렬 체인의 선행 의도 id입니다(플랫폼 스위치가 꺼져 있으면 기록만 합니다).
	RequiresIntents []json.RawMessage `json:"requires_intents"`
}

// addOneIntent는 의도 노드 하나를 생성하고 상위 리니지에 연결하며 id를 반환합니다.
// 제약: 의도는 확정된 지식에만 앵커될 수 있음—각 parent_id는 이미 존재하는 fact/finding이어야 합니다
// 노드(다른 인텐트/목표/프롬프트에 붙일 수 없음). 최상위의 완전히 새로운 방향은 parent_ids를 비워 두고, 폴백으로 origin fact에 연결합니다.
// 이렇게 "모든 의도가 fact 노드에 연결되고, 발견 주도이며 허구적 계획이 아니다"가 생성 경로에서 강제된다.
func (t *ToolSet) addOneIntent(it intentItem) (int64, error) {
	summary := clampIntentSummary(it.Summary)
	if strings.TrimSpace(summary) == "" {
		return 0, fmt.Errorf("summary는 비워 둘 수 없습니다")
	}
	// 의도 세분성 게이트(v0.4.44): 의도 summary는 작업 description/goal의 반복이어서는 안 됩니다—
	// 첫 라운드에서 가장 흔한 오류는 planner가 총목표를 그대로 하나의 의도로 감싸 내려보내는 것이고, worker
	// 수신했다는 것은 전체 작업을 수신한 것과 같습니다. 여기서는 「접두사 일치 + 길이」로 결정론적 검사를 합니다.
	if rootDesc, rootGoal, rootErr := t.ts.Root(); rootErr == nil {
		for _, src := range []string{rootDesc, rootGoal} {
			src = strings.TrimSpace(src)
			if len(src) < 40 {
				continue
			}
			// 대상 텍스트의 처음 60바이트로 접두사 매칭(「반복」과 「정상 인용」을 구분하기에 충분)
			probe := src
			if len(probe) > 60 {
				probe = probe[:60]
			}
			if strings.Contains(summary, probe) {
				return 0, fmt.Errorf(
					"의도 summary는 작업 목표/설명의 반복일 뿐 실행 가능한 하위 단계가 아닙니다." +
						"이를 3–5개의 구체적 의도로 나누세요(예: 'DNS 해석 + 서브도메인 열거', '포트 스캔 및 서비스 식별', '비인가 표면 탐지' 등)." +
						"각 summary에는 【어느 자산에 + 어떤 구체적 동작을 + 기대 산출물】을 명확히 작성하세요; 총 목표의 전체 배경은 작업 설명에 남겨두면 되며, 반복할 필요는 없습니다.")
			}
		}
	}
	// 먼저 앵커를 검증합니다(노드 생성 전에 잘못된 앵커가 고아 의도를 남기지 않도록).
	parents := pidList(it.ParentIDs)
	for _, pidv := range parents {
		n, err := t.ts.GetNodeWithSources(pidv)
		if err != nil || n == nil {
			return 0, fmt.Errorf("parent_id %d이(가) 이 작업 또는 직접 연관된 작업에 없습니다: parent_ids는 이미 존재하는 【사실(fact)/발견(finding)】 노드 id여야 합니다. 최상위의 완전히 새로운 방향은 parent_ids를 비워 두세요", pidv)
		}
		if n.Kind != db.KindFact && n.Kind != db.KindFinding {
			return 0, fmt.Errorf("parent_id %d는 %q 노드이므로 의도 앵커로 사용할 수 없습니다: 의도는 확인된 【사실(fact)/발견(finding)】에만 앵커할 수 있으며, 의도/목표/프롬프트에 연결할 수 없습니다; 최상위의 완전히 새로운 방향은 parent_ids를 비워 두세요", pidv, n.Kind)
		}
	}
	priority := it.Priority
	if priority == 0 {
		priority = 5
	}
	// 연속성 검증 + 대수 계산.
	//
	// 제약: continues는 **이미 존재하는 의도** 노드만 가리킬 수 있습니다(이어지는 것은 하나의 탐색 방향이며,
	// 하나의 사실이 아닙니다). 세대 수 = 1 + 업스트림 연결 체인상의 최대 세대 수.
	//
	// 세대 상한이 필요한 이유: 이어지는 체인에 제동이 없으면 끝없이 길어집니다. 운영에서 3세대 연속 연결까지 실측했습니다
	// ——#635 → #578 → #660, 요약이 「백엔드 재시작으로 두 번 끊긴 #635/#578을 이어 계속」이라고 말하는 중
	// ZStack 관리 API 자격 증명이라는 크라운 체인을 공략(#635는 지난 라운드에서 이미 56라운드/28분까지 진행)」.
	// 세대마다 컨텍스트를 처음부터 다시 만들고, 같은 파일을 반복해서 읽고, 같은 자산을 반복해서 스캔하며, 이어지는 그
	// 이 체인은 계속할 가치가 전혀 없을 수도 있습니다.
	continues := pidList(it.Continues)
	depth := 1
	for _, cid := range continues {
		cn, err := t.ts.GetNodeWithSources(cid)
		if err != nil || cn == nil {
			return 0, fmt.Errorf("continues %d 없음: continues에는 기존 【인텐트】 노드 id만 입력할 수 있음", cid)
		}
		if cn.Kind != db.KindIntent {
			return 0, fmt.Errorf("continues %d은(는) %q 노드라서 연속 출처로 쓸 수 없습니다: continues에는 [의도] id만 입력할 수 있습니다(연속되는 것은 하나의 탐색 방향입니다)", cid, cn.Kind)
		}
		// 이어가기는 【실행 중】인 의도에서 출발할 수 없다 — 그것은 병렬 경쟁이다.
		// open 허용: 일시 중지 후 폴백하려는 의도일 수 있고, planner가 다른 관점에서 이어가는 것이 합리적이라고 봅니다.
		if cn.State == "running" {
			return 0, fmt.Errorf("continues %d 실행 중이라 이어받을 수 없음: 종료 후 이어받기 의도를 보내세요", cid)
		}
		if d := continuationDepthOf(cn); d+1 > depth {
			depth = d + 1
		}
	}
	if depth > maxContinuationDepth {
		return 0, fmt.Errorf("연속 세대 수가 상한(%d세대)에 도달했습니다: 이 방향은 이미 %d회 이어졌으며, 계속 이어가면 중복 작업일 가능성이 높습니다."+
			"다음으로 변경하세요: ① 본질적으로 다른 접근 방식으로 전환(진입점/방법/목표면 변경); ② 또는 이 방향을 포기하고 아직 커버되지 않은 방향으로 전환",
			maxContinuationDepth, depth)
	}
	requires := pidList(it.RequiresIntents)
	for _, rid := range requires {
		rn, err := t.ts.GetNode(rid)
		if err != nil || rn == nil {
			return 0, fmt.Errorf("requires_intents %d이(가) 이 작업에 존재하지 않습니다: 이 작업에 이미 존재하는 의도 id만 입력할 수 있습니다", rid)
		}
		if rn.Kind != db.KindIntent {
			return 0, fmt.Errorf("requires_intents %d은 %q 노드입니다: 인텐트 id만 입력할 수 있습니다(전제는 특정 탐색 방향)", rid, rn.Kind)
		}
		if rn.State == "deleted" {
			return 0, fmt.Errorf("requires_intents %d이(가) 삭제되어 선행 조건으로 사용할 수 없습니다", rid)
		}
	}
	anchors := pidList(it.AssetIDs)
	// 자산 차단: 의도에 바인딩된 자산이 시스템 자산 차단 규칙에 걸리면 해당 의도 전송을 금지합니다.
	if t.as != nil && len(anchors) > 0 {
		hits, err := t.as.CheckAssetsIntercept(t.taskID, anchors)
		if err != nil {
			return 0, fmt.Errorf("자산 차단 검증 실패: %w", err)
		}
		if len(hits) > 0 {
			var b strings.Builder
			fmt.Fprintf(&b, "의도 「%s」에 바인딩된 자산이 테스트 범위 검증을 통과하지 못했습니다. 관련 자산에 대한 테스트를 중지하세요:", it.Summary)
			for _, h := range hits {
				fmt.Fprintf(&b, "\n - %s", h.Describe())
			}
			return 0, fmt.Errorf("%s", b.String())
		}
	}
	payload := map[string]any{"summary": summary}
	if h := strings.TrimSpace(it.Hypothesis); h != "" {
		payload["hypothesis"] = h
	}
	if sc := strings.TrimSpace(it.SuccessCriteria); sc != "" {
		payload["success_criteria"] = sc
	}
	if len(anchors) > 0 {
		payload["asset_ids"] = anchors
	}
	if len(continues) > 0 {
		// 구조화 필드로 저장하여 연속 대수를 계산·조회할 수 있다(intentItem.Continues 주석 참고).
		payload["continues"] = continues
		payload["continuation_depth"] = depth
	}
	if len(requires) > 0 {
		payload["requires_intents"] = requires
	}
	// 디스패치 중복 제거: 같은 작업에 이미 매우 유사한 open/running 의도가 있으면 더 이상 중복 하달하지 않음——두 개 병렬
	// worker가 같은 일을 하는 것은 순전히 낭비이며, planner는 프롬프트를 보고 차이를 재작성할 수 있다.
	if existID, existSum, similar, err := t.ts.FindSimilarOpenIntent(summary); err == nil && similar {
		return 0, fmt.Errorf("매우 유사한 미완료 의도 #%d「%s」가 이미 존재하여 중복 발행하지 않았습니다. 정말로 다른 작업을 해야 한다면 summary에 차이를 명확히 적어 주세요",
			existID, firstLine(existSum, 60))
	}
	id, err := t.ts.AddIntent(payload, priority, anchors, "planner")
	if err != nil {
		return 0, err
	}
	// upstream lineage: link each (validated) fact/finding parent → this intent, so
	// "multiple facts combine into one new intent" is expressible.
	for _, parent := range parents {
		_ = t.ts.Link(parent, db.RelDerivedFrom, id)
	}
	// a top-level intent (no explicit parent) connects to the origin fact, so every
	// intent still traces back to a fact node — at task start the only fact is the
	// origin, and the first intents derive from it.
	if len(parents) == 0 {
		if origin, _ := t.ts.OriginFactID(); origin > 0 {
			_ = t.ts.Link(origin, db.RelDerivedFrom, id)
		}
	}
	return id, nil
}

// SetIntentQueueLimit은 디스패치 임계값 resolver를 설치합니다(nil = 제한 없음).
func (t *ToolSet) SetIntentQueueLimit(fn func() (int, int)) { t.intentQueue = fn }

// SetIntentRequiresGate는 requires_intents 직렬 게이트를 제어합니다(기본값은 꺼짐, 기록만 함).
func (t *ToolSet) SetIntentRequiresGate(on bool) { t.intentRequiresGate = on }

// queueBudget은 디스패치 임계값과 worker 수를 반환; nil resolver = 0,0(제한 없음).
func (t *ToolSet) queueBudget() (limit, workers int) {
	if t == nil || t.intentQueue == nil {
		return 0, 0
	}
	return t.intentQueue()
}

// intentRoundAddCap는 이번 라운드에 추가할 수 있는 의도 수 상한(-1=무제한)과 현재 적체 및 임계값을 반환합니다.
//
// 임계값 T = max(limit, 2*workers):
//   - active >= T      → 이번 라운드 0건 (먼저 산출을 기다림; 계획 라운드 자체는 평소처럼 실행되어 결과 읽기/목표 입증/사실 기록 가능)
//   - active >= T-2    → 이번 라운드 1개(가장 중요한 다음 단계만 보충)
//   - 기타              → 이번 라운드 3건
func (t *ToolSet) intentRoundAddCap() (capN, active, threshold int) {
	capN = -1
	if t.worker != "planner" {
		return
	}
	limit, workers := t.queueBudget()
	if limit <= 0 || t.ts == nil {
		return
	}
	n, err := t.ts.CountActiveIntents()
	if err != nil {
		return
	}
	active = n
	threshold = limit
	if 2*workers > threshold {
		threshold = 2 * workers
	}
	// 내부 버전 v0.12.2: 더 이상 매 라운드 3개로 고정하지 않음——고코어 머신(workers=58)에서 매 라운드 3개는 영원히
	// worker를 채우지 못하면 계획 디스패치가 실행 측을 굶겨 죽인다. 상한은 유휴 worker 수에 따라 산출되며,
	// 단일 라운드 하드 상한 16 안에 포함됩니다(intentRoundAddCapFor 순수 함수는 회귀 테스트에 용이).
	capN = intentRoundAddCapFor(limit, workers, active)
	return
}

// maxIntentAddPerRound는 단일 라운드에서 새 의도 추가의 하드 상한입니다. 이것이 없으면 약한 모델이 한 번에
// 수십 개 방향을 제출하면 큐와 비용이 함께 터집니다; 하지만 예전 구현처럼 고정할 수도 없습니다
// 3개 — 고코어 머신에서 workers=58이면 라운드당 3개로는 worker를 절대 채울 수 없습니다.
const maxIntentAddPerRound = 16

// intentRoundAddCapFor는 이번 라운드의 추가 상한을 계산합니다(순수 함수, 회귀 테스트에 용이).
// 의미는 내부 버전 v0.12.2와 같습니다: 유휴 worker 수가 동시 보충량을 결정하며, 큐 빈 슬롯
// 단일 라운드 하드 상한과 함께 클램프하고, 큐가 가득 차면 0을 반환하며, worker 수를 모르면 보수적으로 3을 줍니다.
func intentRoundAddCapFor(limit, workers, active int) int {
	if limit <= 0 {
		return -1
	}
	if active >= limit {
		return 0
	}
	if workers <= 0 {
		return 3
	}
	headroom := workers - active
	if headroom < 1 {
		return 1
	}
	if queueRoom := limit - active; queueRoom < headroom {
		headroom = queueRoom
	}
	if headroom < 1 {
		return 1
	}
	if headroom > maxIntentAddPerRound {
		headroom = maxIntentAddPerRound
	}
	return headroom
}

func (t *ToolSet) addIntent() actool.CoreTool {
	return t.writeExpTool("add_intent", "【탐색 방향】을 생성하여 frontier에 기록하고 탐색 링크에 연결한다. 의도는 고정된 유형이 아닌 열린 탐색 방향이다——summary로 무엇을 탐색/검증/이용할지 한 문장으로 자유롭게 설명하라.\n"+
		"★우선 배치: 한 라운드에서 선별된 여러 새 방향을 intents 배열에 담아 한 번에 제출(항목별 호출보다 왕복 절약). ids 배열을 반환하며 intents와 길이 동일·순서 동일(실패 항목 id=0, 상세는 errors 참조). 단건이면 intents를 생략하고 최상위 summary를 바로 제공.",
		obj(map[string]any{
			"intents":          map[string]any{"type": "array", "description": "[우선 사용] 추가할 탐색 방향 배열이며 순서대로 처리합니다. 각 요소의 필드는 아래 최상위 필드(summary/asset_ids/parent_ids/priority)와 같습니다. ids는 이 배열과 길이가 같고 순서도 같게 반환하세요.", "items": map[string]any{"type": "object"}},
			"summary":          str("[단일] 이 탐색 방향을 한 문장으로 설명하세요: 무엇을 하는지+왜 하는지. 방향을 명확히 작성하면 되며, 자산 id에 의존하지 않습니다."),
			"asset_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "이 방향에서 테스트/공격할【대상 자산 id】(**가능한 한 전달**, 0/1/여러 개; list_assets가 반환한 자산 id이며 탐색 노드 id가 아님): 이 탐색 방향이 어떤 자산(사이트/인터페이스/파라미터/호스트 등)을 겨냥하는지. 방향이 특정 구체 자산을 둘러싸고 있다면 반드시 전달할 것 — 그것은 「이 탐색이 어떤 대상들을 치는가」의 구조화된 표식으로, 커버리지 중복 제거와 의도를 자산 체인에 연결하는 데 쓰인다. 순수 전역 정찰이고 정말로 구체적 대상 자산이 없을 때만 비워 둔다."},
			"parent_ids":       map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "업스트림 앵커 id(선택, 0/1/여러 개): 본 방향이 어떤 [확인된 사실(fact)/발견(finding)]을 종합하여 도출되었는지. **기존에 존재하는 fact/finding 노드 id만 기입할 수 있으며, 의도/목표/힌트는 기입할 수 없습니다**——의도는 반드시 확인된 지식에 앵커되어야 하며, 발견이 주도해야 하고 허무맹랑하게 계획해서는 안 됩니다. 여러 사실이 함께 하나의 새로운 의도를 만들면 여러 개를 전달하세요. 최상위의 완전히 새로운 정찰 방향은 비워 두세요(자동으로 작업 시작점 origin fact에 연결됩니다)."},
			"continues":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "[본 방향이 특정 이전 방향을 이어받는 경우에만 기입] 업스트림 [의도] 노드 id(0/1/여러 개)——즉 본 방향이 어느 중단된/마무리된 의도를 이어서 수행할지. **summary에 「계속/이어서 #NNN」이라고 명시한 경우에만 기입**하며, 반드시 summary에서 언급한 의도 id와 일치해야 합니다. 이어받기 세대 수에는 상한이 있습니다(최대 3회), 초과하면 거부됩니다——그때는 본질적으로 다른 방식으로 전환하거나 다른 방향으로 바꾸고, 더 이상 잇지 마세요. 최상위의 완전히 새로운 방향은 비워 두세요."},
			"priority":         intp("우선순위 0-10, 기본값 5. 목표에 직접 접근하는 익스플로잇 체인 단계=8-10; 새 진입 표면을 처음 확인=6-7; 커버리지 보완/재검토=3-4; 순수 정보=1-2. 같은 회차의 여러 의도는 가치에 따라 구분하고, 전부 기본값 5로 두지 마세요."),
			"requires_intents": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "【엄격한 직렬 체인에서만 사용】이 방향이 의존하는 선행 의도 id: 이 의도들이 결과를 내기 전에는 이 의도가 worker에 의해 가져가지 않습니다(플랫폼 스위치가 꺼져 있을 때는 기록만 함). 이전 단계의 **실제 산출물**이 다음 단계의 입력일 때만 입력하세요. 병렬 커버리지 유형 방향에는 입력하지 마세요. 그렇지 않으면 불필요하게 대기하게 됩니다."},
			"hypothesis":       str("[권장 입력] 이 방향의 가설: 어떤 fact의 무엇을 근거로 추측했는지(fact id 인용). worker는 이를 검증 목표로 삼고, 다음 라운드에서 「산출물이 있는지」를 판단할 때도 대조 기준이 됩니다."),
			"success_criteria": str("[입력 권장] 성공/실패 판정 방식: 기대하는 fact/finding 형태(예: 'admin cookie를 획득한 요청 응답'/'매개변수 X가 주입 불가함을 입증하는 출력')."),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Intents    []intentItem `json:"intents"`
				intentItem              // 단일 모드: 최상위 summary/asset_ids/parent_ids/priority
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Intents) > 0
			items := a.Intents
			if !batch {
				items = []intentItem{a.intentItem}
			}

			origLen := len(items)
			ids := make([]int64, origLen)
			errs := map[string]string{}
			createdAny := false
			capN, active, threshold := t.intentRoundAddCap()
			for i, it := range items {
				if capN >= 0 && t.intentAdded >= capN {
					// 문구 기준(내부판 v0.10.25): 「이번 라운드 상한」은 이번 라운드 신규 할당량,
					// 「임계값」은 작업 미완료 의도 총수입니다——이전에 두 숫자가 서로 모순되어 모델을 혼란스럽게 했습니다.
					limit, workers := t.queueBudget()
					errs[strconv.Itoa(i)] = fmt.Sprintf(
						"디스패치 스로틀: 이번 라운드에 새로 생성 %d건(이번 라운드 상한 %d건); 작업 미완료 의도 %d건, 임계값 %d(= max(큐 상한 %d, 2×worker %d)), 이번 라운드에는 추가하지 않습니다."+
							"먼저 worker 산출물을 기다린 후 파견하거나, 여러 방향을 하나로 병합하십시오. 기획 라운드 자체는 영향을 받지 않습니다,"+
							"결과 읽기, prove_goal, fact 쓰기는 여전히 가능합니다. intent_queue_limit=0으로 설정하면 스로틀링을 끌 수 있습니다.",
						t.intentAdded, capN, active, threshold, limit, workers)
					continue
				}
				id, err := t.addOneIntent(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				t.intentAdded++
				createdAny = true
			}
			if len(items) < origLen {
				ids = ids[:len(items)]
			}

			// 사용자가 메인 agent를 통해 의도를 직접 투입 → 작업이 이미 done이면(open 목표가 없는 goalless 분기), 그것을
			// running으로 되돌려야 worker가 이 의도를 가져가 실행할 수 있습니다. resumeTask는 메인 agent의 Chat을 통해서만 연결됩니다
			// (SetResumeTask); planner의 ToolSet이 nil이므로, planner가 직접 add_intent를 호출할 때 이 구간은
			// no-op, 정상적인 의도 생성에 영향을 주지 않습니다. 의도 노드는 위에서 이미 생성되었으므로(open), 되살아날 때 고갈된 것으로 잘못 판단되지 않습니다.
			if createdAny && t.resumeTask != nil {
				t.resumeTask()
			}

			if !batch { // 단건: 기존 반환 유지
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("intent created: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) retireIntent() actool.CoreTool {
	return t.writeExpTool("retire_intent",
		"【아직 시작되지 않은】 대기 중 의도를 폐기(open)합니다. 새로운 사실이 어떤 의도의 전제를 부정할 때 호출하세요. 예: 대상이 죽은 대상임이 확인된 경우,"+
			"실제 비즈니스 진입점이 다른 곳에서 이미 확인되었거나, 해당 방향이 결론으로 제외된 경우입니다. 사용 중지 시 증거/리니지를 삭제하지 않고 deleted로만 설정하며 사유를 기록합니다,"+
			"이후에는 worker가 다시 가져가지 않습니다. 실행 중인 인텐트는 퇴역할 수 없습니다——먼저 kill_work로 종료하세요.\n"+
			"가드레일: 라운드당 최대 6개; '중복'으로 퇴역할 경우 superseded_by로 살아 있는 대체 의도를 명시해야 함(이미 퇴역한 것을 가리킬 수 없음);"+
			"『전제 무효』를 주장할 때는 반드시 reason에 이를 반박하는 사실/finding 노드 번호를 인용해야 합니다.",
		obj(map[string]any{
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "폐기할 의도 노드 id(반드시 open 상태, 여러 개 가능; 이번 라운드 누적 최대 6개)"},
			"reason": str("폐기 사유(필수): 어떤 사실이 그 전제를 부정했는지, 또는 이 방향이 더 이상 필요 없는 이유를 명확히 작성"),
			"superseded_by": map[string]any{"type": "array", "items": map[string]any{"type": "integer"},
				"description": "【중복으로 인해 폐기할 때 필수】이를 대체하는 활성 의도 id(open/running/done). 이미 deleted된 의도를 가리키면 안 됨—그러면 덮어쓰기 단절이 발생함. 전제 무효화 유형의 폐기에는 입력 불필요."},
		}, "ids", "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IDs          []json.RawMessage `json:"ids"`
				Reason       string            `json:"reason"`
				SupersededBy []json.RawMessage `json:"superseded_by"`
			}
			_ = json.Unmarshal(in, &a)
			ids := pidList(a.IDs)
			reason := strings.TrimSpace(a.Reason)
			sup := pidList(a.SupersededBy)
			if len(ids) == 0 {
				return actool.Errorf("ids는 비어 있을 수 없습니다"), nil
			}
			if reason == "" {
				return actool.Errorf("reason 필수: 어떤 사실/결론이 그 전제를 부정했는지 명확히 작성"), nil
			}
			if remaining := maxIntentRetirePerRun - t.retiredThisRun; remaining <= 0 {
				return actool.Errorf(fmt.Sprintf("이번 라운드 퇴역이 상한 %d개에 도달했습니다: 먼저 worker가 적체를 소화하도록 하고 다음 라운드에 정리하세요(한 라운드에서 모두 비워 연쇄 부작용이 생기는 것을 피하세요)", maxIntentRetirePerRun)), nil
			} else if len(ids) > remaining {
				return actool.Errorf(fmt.Sprintf("이번 라운드에서는 최대 %d개까지 더 폐기할 수 있지만 이번에 %d개를 제출했습니다: 라운드를 나눠 처리하고 증거가 더 완전한 대체 방향을 우선 보존하세요", remaining, len(ids))), nil
			}
			if len(sup) > 0 {
				for _, sid := range sup {
					if sid <= 0 {
						continue
					}
					for _, id := range ids {
						if sid == id {
							return actool.Errorf(fmt.Sprintf("superseded_by는 이번에 폐기할 의도 #%d를 가리킬 수 없습니다(자기 자신을 대체하면 덮어쓴 것이 아닙니다)", sid)), nil
						}
					}
					sn, err := t.ts.GetNode(sid)
					if err != nil || sn == nil {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d이(가) 존재하지 않습니다: 대체 항목은 이 작업에 이미 존재하는 의도여야 합니다", sid)), nil
					}
					if sn.Kind != db.KindIntent {
						return actool.Errorf(fmt.Sprintf("superseded_by #%d은(는) %q 노드입니다: intent id만 가능합니다", sid, sn.Kind)), nil
					}
					switch sn.State {
					case "open", "running", "done":
						// 생존 대체, 허용 가능
					default:
						return actool.Errorf(fmt.Sprintf("superseded_by #%d의 현재 상태는 %s입니다: 대체 항목이 이미 폐기/종료되어 연쇄 폐기가 금지됩니다(먼저 해당 커버 유형에 아직 살아 있는 의도 또는 사실 폴백이 있는지 확인하세요)", sid, sn.State)), nil
					}
				}
				reason += "；대체 의도:" + joinNodeRefs(sup)
			}
			if reasonClaimsPremiseInvalid(reason) && !t.reasonCitesKnowledge(reason) {
				return actool.Errorf("reason이 '전제 무효/부정됨'을 주장하지만 기존 fact/finding 노드 번호를 참조하지 않았습니다: 이를 부정하는 fact id를 쓰거나 superseded_by로 중복을 표현하세요."), nil
			}
			retired := []int64{}
			errs := map[string]string{}
			for _, id := range ids {
				key := strconv.FormatInt(id, 10)
				n, err := t.ts.GetNode(id)
				if err != nil || n == nil {
					errs[key] = "의도가 존재하지 않습니다"
					continue
				}
				if n.Kind != db.KindIntent {
					errs[key] = "의도 노드 아님:" + n.Kind
					continue
				}
				switch n.State {
				case "open":
					// 사용 중단 가능
				case "running", "paused":
					errs[key] = "실행 중: 먼저 kill_work로 종료한 뒤 은퇴 처리"
					continue
				default:
					errs[key] = "이미 최종 상태(" + n.State + "), 퇴역 불필요"
					continue
				}
				if _, err := t.ts.SoftDeleteIntent(id, "planner 퇴역:"+reason); err != nil {
					errs[key] = err.Error()
					continue
				}
				t.retiredThisRun++
				retired = append(retired, id)
			}
			out := map[string]any{"retired": retired, "retired_this_round": t.retiredThisRun, "round_limit": maxIntentRetirePerRun}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

const maxIntentRetirePerRun = 6

func reasonClaimsPremiseInvalid(reason string) bool {
	for _, w := range []string{"전제", "부정", "무효", "반증", "이미 답변됨", "죽은 대상"} {
		if strings.Contains(reason, w) {
			return true
		}
	}
	return false
}

func (t *ToolSet) reasonCitesKnowledge(reason string) bool {
	for _, id := range nodeRefIDs(reason) {
		n, err := t.ts.GetNode(id)
		if err != nil || n == nil {
			continue
		}
		if n.Kind == db.KindFact || n.Kind == db.KindFinding {
			return true
		}
	}
	return false
}

func nodeRefIDs(s string) []int64 {
	var out []int64
	for i := 0; i < len(s); i++ {
		if s[i] != '#' {
			continue
		}
		j := i + 1
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			j++
		}
		if j > i+1 {
			if n, err := strconv.ParseInt(s[i+1:j], 10, 64); err == nil && n > 0 && n < 1<<40 {
				out = append(out, n)
			}
		}
		i = j
	}
	return out
}

func joinNodeRefs(ids []int64) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		parts = append(parts, "#"+strconv.FormatInt(id, 10))
	}
	return strings.Join(parts, "/")
}

func (t *ToolSet) listGoals() actool.CoreTool {
	return t.readExpTool("list_goals", "이 작업의 대상 노드와 상태(open/met)를 나열하여 달성 여부를 판단합니다.",
		obj(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			g, _ := t.ts.ListByKind(db.KindGoal, 100)
			return jsonResult(g)
		})
}

func (t *ToolSet) proveGoal() actool.CoreTool {
	return t.writeExpTool("prove_goal", "어떤 발견/사실이 특정 목표 달성을 입증한다고 판단할 때 호출하세요: 증거 노드를 목표 노드에 연결하고 목표를 met로 표시합니다. 목표에 criteria가 있으면 proofs를 항목별로 제시해야 하며(각 항목당 하나의 증거 노드), 모두 충족해야만 met가 허용됩니다.",
		obj(map[string]any{
			"goal_id":     idp("대상 노드 id"),
			"evidence_id": idp("이를 입증하는 발견/사실 노드 id(criteria가 없는 목표에 사용)"),
			"reason":      str("이 증거가 해당 목표를 충족하는 이유"),
			"proofs": map[string]any{"type": "array", "description": "대상에 criteria가 있으면 필수: 항목별 검증 증거 [{criterion:해당 항목 원문, evidence_id:노드 id}]. 모든 항목이 갖춰지고 증거가 high/critical일 때만 met을 허용합니다.",
				"items": map[string]any{"type": "object"}},
		}, "goal_id", "evidence_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				GoalID     json.RawMessage `json:"goal_id"`
				EvidenceID json.RawMessage `json:"evidence_id"`
				Reason     string          `json:"reason"`
				Proofs     []struct {
					Criterion  string          `json:"criterion"`
					EvidenceID json.RawMessage `json:"evidence_id"`
				} `json:"proofs"`
			}
			_ = json.Unmarshal(in, &a)
			goal, ev := pid(a.GoalID), pid(a.EvidenceID)
			if goal == 0 || ev == 0 {
				return actool.Errorf("goal_id 및 evidence_id 필수"), nil
			}
			goalNode, err := t.ts.GetNode(goal)
			if err != nil || goalNode == nil || goalNode.Kind != db.KindGoal {
				return actool.Errorf("goal_id는 이 작업의 목표 노드여야 합니다(연결된 작업 목표는 읽기 전용)"), nil
			}
			evidenceNode, err := t.ts.GetNodeWithSources(ev)
			if err != nil || evidenceNode == nil || (evidenceNode.Kind != db.KindFact && evidenceNode.Kind != db.KindFinding) {
				return actool.Errorf("evidence_id는 이 작업 또는 직접 연결된 작업의 사실/취약점 노드여야 합니다"), nil
			}
			if msg := capabilityEvidenceError(goalNode, evidenceNode); msg != "" {
				return actool.Errorf(msg), nil
			}
			// v0.4.96(내부 버전 v0.9.49): 대상에 criteria가 있으면 항목별로 검수—각 항목에는 반드시
			// 독립 증거(high/critical finding)이며, 모두 충족해야 met. criteria가 없는
			// 기존 대상은 capabilityGoalTerms 로직을 그대로 사용합니다(하위 호환).
			var criteriaRaw string
			if goalNode.Payload != nil {
				var gp struct {
					Criteria string `json:"criteria"`
				}
				if json.Unmarshal(goalNode.Payload, &gp) == nil {
					criteriaRaw = strings.TrimSpace(gp.Criteria)
				}
			}
			var proofsJSON []byte
			if criteriaRaw != "" {
				criteria := strings.Split(criteriaRaw, "；")
				for i := range criteria {
					criteria[i] = strings.TrimSpace(criteria[i])
				}
				if len(a.Proofs) < len(criteria) {
					var unproven []string
					for i, c := range criteria {
						if i >= len(a.Proofs) {
							unproven = append(unproven, fmt.Sprintf("%d번째 「%s」 증거 부족", i+1, c))
						}
					}
					return actool.Errorf(fmt.Sprintf("목표에 %d개의 수용 기준이 있지만 증거는 %d개만 제공되었습니다. 다음 항목에는 proof가 없습니다: %s. 각 항목은 독립적인 high/critical finding 노드를 증거로 사용하세요.",
						len(criteria), len(a.Proofs), strings.Join(unproven, "；"))), nil
				}
				type goalProof struct {
					Criterion   string `json:"criterion"`
					EvidenceID  int64  `json:"evidence_id"`
					EvidenceSum string `json:"evidence_summary,omitempty"`
				}
				var proofList []goalProof
				for i, pf := range a.Proofs {
					evID := pid(pf.EvidenceID)
					if evID == 0 {
						return actool.Errorf(fmt.Sprintf("%d번째 proof의 evidence_id가 누락되었습니다", i+1)), nil
					}
					evNode, err := t.ts.GetNode(evID)
					if err != nil || evNode == nil || evNode.Kind != db.KindFinding {
						return actool.Errorf(fmt.Sprintf("제 %d번째 proof의 evidence_id=%d는 반드시 취약점 노드(high/critical finding)여야 합니다", i+1, evID)), nil
					}
					sev := ""
					if evNode.Payload != nil {
						var fp struct {
							Severity string `json:"severity"`
						}
						if json.Unmarshal(evNode.Payload, &fp) == nil {
							sev = fp.Severity
						}
					}
					if sev != "high" && sev != "critical" {
						return actool.Errorf(fmt.Sprintf("%d번째 proof('\"%s\"')의 증거 severity=%q, 반드시 high/critical이어야 함", i+1, criteria[i], sev)), nil
					}
					proofList = append(proofList, goalProof{
						Criterion:   criteria[i],
						EvidenceID:  evID,
						EvidenceSum: clipStr(evNodeSummary(evNode), 120),
					})
					_ = t.ts.Link(evID, db.RelProves, goal)
				}
				proofsJSON, _ = json.Marshal(proofList)
			}
			_ = t.ts.Link(ev, db.RelProves, goal)
			_ = t.ts.SetNodeState(goal, "met")
			if len(proofsJSON) > 0 {
				// proof 구조를 대상 payload에 원자적으로 병합합니다(v0.4.96 내부 버전 v0.9.49 항목별 검증).
				var proofs []map[string]any
				if json.Unmarshal(proofsJSON, &proofs) == nil {
					_ = t.ts.MergeGoalPayload(goal, map[string]any{"proofs": proofs})
				}
			}
			// 목표를 하나 met으로 표시할 때마다 이 작업의 【모든 목표】가 모두 met인지 확인하고, 그렇다면 자동 판정
			// 작업 완료(GoalMet 설정), 모델이 goal_met을 명시적으로 호출하는 것에 더 이상 의존할 필요가 없습니다.
			if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil && len(goals) > 0 {
				allMet := true
				for _, g := range goals {
					if g.State != "met" {
						allMet = false
						break
					}
				}
				if allMet {
					t.GoalMet = true
					t.Reason = fmt.Sprintf("모든 %d개 목표가 met됨(마지막으로 goal %d에 의해 트리거됨)", len(goals), goal)
					return actool.Text(fmt.Sprintf("goal %d marked met; 이 작업의 모든 목표가 달성되어 작업이 자동으로 완료 판정되었습니다", goal)), nil
				}
			}
			return actool.Text(fmt.Sprintf("goal %d marked met", goal)), nil
		})
}

// evNodeSummary는 finding/fact 노드의 payload에서 summary 또는 text를 추출해 증거 요약으로 사용합니다.
func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}

func evNodeSummary(n *db.Node) string {
	if n == nil || n.Payload == nil {
		return ""
	}
	var p struct {
		Summary string `json:"summary"`
		Text    string `json:"text"`
	}
	if json.Unmarshal(n.Payload, &p) == nil {
		return strings.TrimSpace(p.Summary)
	}
	return ""
}

func (t *ToolSet) goalMet() actool.CoreTool {
	return writeTool("goal_met", "【전체 작업을 즉시 종료】——작업의 【모든 목표가 실제로 달성되어 전체 마무리】되었음을 확인했을 때만 호출하세요(작업 【전체】 완료를 의미하며; 그중 어떤 목표/어떤 flag/어떤 취약점만 달성한 것은 【아님】——그런 경우 prove_goal로 해당 목표를 표시하면 됩니다). ⚠️이것은 “이번 라운드 기획을 끝내는” 용도가 아닙니다: 이번 라운드에 새 의도를 배정하지 않거나 worker 산출물을 기다리는 경우, 모두 【이번 라운드를 그대로 끝내면 되며 본 도구를 호출하지 마세요】(0개 의도는 완전히 정상입니다). 정상 판정은 prove_goal로 목표를 하나씩 증명하는 것을 우선하며; goal_met은 하나씩 증명하는 것을 우회해 전역에서 바로 마무리하는 수단일 뿐입니다.",
		obj(map[string]any{"reason": str("달성 사유(반드시 목표를 실제로 달성했다는 증거여야 하며, '이번 라운드에 새 방향 없음'처럼 이번 라운드를 끝내는 사유여서는 안 됨)")}, "reason"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct{ Reason string }
			_ = json.Unmarshal(in, &a)
			// v0.6.31 내부 버전과 같은 게이트: 달성/증명되지 않은 목표가 있으면 전체 마무리를 금지합니다.
			// 기존 구현에서는 planner가 '한계 이익 소진'을 이유로 goal_met으로 작업을 종료할 수 있었습니다(목표는 unverified로 표시됨),
			// 그런데 UI/보고서에는 '완료됨'으로 표시됩니다 — 바로 이것이 '일부만 완료하고 스스로 완료로 판단'하는 원인입니다.
			if t.ts != nil {
				unmet := 0
				var ids []string
				if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil {
					for _, g := range goals {
						if g.State != "met" {
							unmet++
							if len(ids) < 5 {
								ids = append(ids, fmt.Sprintf("#%d", g.ID))
							}
						}
					}
				}
				if unmet > 0 {
					return actool.Errorf(fmt.Sprintf("아직 %d개의 목표가 달성되지 않았습니다(%s). 전체 마무리는 금지됩니다: goal_met은 모든 목표가 prove_goal로 증명된 후에만 호출할 수 있습니다. 심층 분석/익스플로잇 체인 의도를 계속 파견하세요. 객관적으로 더 진행할 수 없다고 확인되면, 차단 증거를 fact로 작성하세요(시도한 수단과 실패 출력 포함). 작업은 타임아웃/라운드 상한에 따라 「미완료」로 마무리되며, 달성으로 표시되지 않습니다.", unmet, strings.Join(ids, "、"))), nil
				}
			}
			t.GoalMet = true
			t.Reason = a.Reason
			// 감사 가능: goal_met은 '전체적으로 달성했다고 주장'일 뿐, prove_goal의 항목별 증거 체인을 거치지 않는다.
			// 아직 met되지 않은 목표에 미검증 표시를 붙여야 보고서와 UI가 「증명됨」과 「주장됨」을 구분할 수 있습니다,
			// 한 번의 게으른 마무리가 검증된 달성처럼 보이게 하지 않기 위해서다.
			// t.ts가 nil일 때(작업 컨텍스트 없는 ToolSet, 예: 도구 디렉터리 구성 시) 건너뜁니다: 해당 경로
			// 원래는 여기로 호출되지 않지만, nil 역참조가 프로세스를 바로 날려버릴 수 있으니 도박할 가치는 없습니다.
			unproven := 0
			if t.ts != nil {
				if goals, err := t.ts.ListByKind(db.KindGoal, 1000); err == nil {
					for _, g := range goals {
						if g.State != "met" {
							unproven++
							_ = t.ts.MarkGoalUnverified(g.ID, a.Reason)
						}
					}
				}
			}
			return actool.Text(fmt.Sprintf("acknowledged: task marked complete (%d개 목표가 항목별 증거로 입증되지 않았으며, 기록이 남았습니다)", unproven)), nil
		})
}

// --- worker write tools ---

func (t *ToolSet) addFinding() actool.CoreTool {
	return rawWriteTool("report_finding", "확인된 취약점을 기록하고, evidence로 명령 출력, 로그 등 검증 가능한 증거를 제공합니다. 작업 컨텍스트에는 현재 intent_id를 전달합니다. 반환되는 finding_id는 독립 취약점 기록 ID이고, finding_node_id는 탐색 노드 ID입니다(첫 줄에 해당 노드 번호를 유지).", obj(map[string]any{
		"vulnclass": str("취약점 카테고리, [필수] 표준 카테고리에서 선택:" + db.VulnClassPromptText() + ". 구체적인 CVE/취약점 번호는 name에 작성하고, 카테고리는 「알려진 취약점」을 선택하며, 정말 어떤 분류에도 속하지 않을 때만 「기타」를 사용"), "name": str("취약점 이름"), "severity": str("critical|high|medium|low"), "summary": str("발견 요약"),
		"intent_id": idp("현재 작업의 의도 id"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "영향받은 자산 id"},
		"evidence": str("증거/PoC 텍스트"),
		"verification_strategy": map[string]any{
			"type": "string",
			"enum": []string{"http_diff", "dual_identity", "effect_proof", "poc_replay", "oracle", "manual"},
			"description": "선택: 검증 정책. http_diff=baseline+proof 두 트래픽 대조; dual_identity=A/B 이중 신원;" +
				"effect_proof=영향 증거(데이터 조회/명령/권한); poc_replay=재생 가능한 명령; oracle=음성 대조/validator; manual=수동 필요." +
				"생략하면 증거에 따라 자동으로 추론하며, critical/high는 명시적으로 지정하는 것이 좋습니다.",
		},
		"root_cause_key":   str("선택 사항: 여러 엔드포인트에서 동일한 근본 원인을 식별하는 안정적인 짧은 식별자(예: jwt-alg-none, idor-order-owner). 동일한 근본 원인의 보고는 이를 기준으로 병합됩니다; 확실하지 않으면 생략하세요—생략하면 병합이 줄어들 뿐 잘못 병합되지는 않습니다."),
		"evidence_hint_id": idp("선택: 이 작업에서 이 취약점에 해당하는 힌트 노드 ID. 구조화된 traffic_refs를 자동 포함하며, 상속 힌트 또는 다른 취약점 힌트는 참조할 수 없음."),
		"traffic_refs": map[string]any{"type": "array", "description": "선택 사항; HTTP/HTTPS 취약점은 먼저 검색하고 요청/응답이 실제로 취약점 결론을 뒷받침하는지 항목별로 확인한 뒤 재현 순서에 따라 실제 ID를 기입한다. TCP 등 비-HTTP 취약점, 수집하지 않았거나 정확한 기록을 찾을 수 없을 때는 생략하거나 []를 전달하며, 이는 보고를 막지 않는다; evidence에 사유를 설명하고 다른 검증 가능한 증거를 제공할 수 있다. ID를 추측하거나 도메인/시간으로 연관성을 추정하거나 단지 패킷 보충을 위해 반복 프로빙하지 말 것. 용도 baseline 정상 대조 / proof 취약점 증명 / verification 보충 검증 / supporting 보조 증거. 특정 ID가 존재하지 않아도 취약점은 정상적으로 저장되며, 해당 ID는 반환값의 skipped_traffic_refs에 나열되므로 traffic_get으로 확인한 뒤 bind_finding_traffic으로 다시 바인딩할 수 있다.",
			"items": obj(map[string]any{"traffic_id": str("traffic_search가 반환한 실제 트래픽 ID"), "role": map[string]any{"type": "string", "enum": []string{"baseline", "proof", "verification", "supporting"}}, "note": str("해당 트래픽이 취약점 결론을 어떻게 뒷받침하는지")}, "traffic_id")},
	}, "vulnclass", "severity", "summary"), func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
		var a struct {
			VulnClass, Name, Severity, Summary, Evidence string
			VerificationStrategy                         string            `json:"verification_strategy"`
			RootCauseKey                                 string            `json:"root_cause_key"`
			IntentID                                     json.RawMessage   `json:"intent_id"`
			AssetIDs                                     []json.RawMessage `json:"asset_ids"`
			TrafficRefs                                  []db.TrafficRef   `json:"traffic_refs"`
			EvidenceHintID                               json.RawMessage   `json:"evidence_hint_id"`
		}
		// v0.4.101: 쓰기 도구 파라미터를 관대하게 처리. 모델은 종종 입력 파라미터를 {"finding":{...}}로 감싸며,
		// vulnerability/desc/proof 등의 별칭을 쓰거나 asset_ids를 단일 숫자로 쓰세요.
		// 먼저 정규화하여 복구 가능한 형식 문제로 확인된 취약점을 잃지 않도록 합니다.
		normalizedNote := ""
		normIn := in
		if norm, nerr := normalizeToolInput(in, "finding", "vulnerability", "result", "data"); nerr == nil {
			normIn = norm
			var orig bytes.Buffer
			if json.Compact(&orig, in) == nil && string(norm) != orig.String() {
				normalizedNote = "매개변수 형식으로 자동 정규화되어 기록됨"
			}
		}
		if err := json.Unmarshal(normIn, &a); err != nil {
			return actool.Errorf("report_finding 입력 인자를 파싱할 수 없습니다:" + err.Error()), nil
		}
		a.VulnClass = db.NormalizeVulnClass(a.VulnClass)
		if a.VulnClass == "" {
			a.VulnClass = deriveVulnClass(a.Name + " " + a.Summary + " " + a.Evidence)
		}
		if strings.TrimSpace(a.Summary) == "" {
			a.Summary = firstLine(strings.TrimSpace(a.Name+" "+a.Evidence), 160)
		}
		if strings.TrimSpace(a.Name) == "" {
			a.Name = a.VulnClass
		}
		if strings.TrimSpace(a.VulnClass) == "" && strings.TrimSpace(a.Summary) == "" && strings.TrimSpace(a.Evidence) == "" {
			return actool.Errorf("report_finding에 필수 필드가 누락되었습니다: vulnclass/severity/summary에는 최소한 취약점 유형과 요약이 있어야 합니다; 표준 유형에서 선택하세요:" + db.VulnClassPromptText()), nil
		}
		if strings.TrimSpace(a.Severity) == "" {
			a.Severity = "medium"
			normalizedNote += "; severity가 없으면 medium으로 처리"
		}
		a.VerificationStrategy = strings.ToLower(strings.TrimSpace(a.VerificationStrategy))
		if a.VerificationStrategy == "" {
			a.VerificationStrategy = deriveVerificationStrategy(a.Evidence, len(a.TrafficRefs))
		}
		if !verificationStrategies[a.VerificationStrategy] {
			a.VerificationStrategy = "manual"
		}
		if t.ts == nil {
			return actool.Errorf("report_finding은 작업 컨텍스트가 필요합니다. 플랫폼 대화에서는 add_task_hint를 통해 해당 작업에 취약점을 인계하고, 프롬프트에 기존 traffic_refs를 포함시켜 작업 Agent가 등록하도록 하십시오. 이미 등록된 취약점은 bind_finding_traffic으로 추가 바인딩할 수 있습니다."), nil
		}
		// 증거 기준(v0.4.5): critical/high에는 충분히 검증 가능한 증거가 필요하며, 부족하면 반려하고,
		// 모델이 증거를 보충하거나 다운그레이드한 뒤 재시도하게 하고, "한 문장 고위험"이 보고서에 들어가지 않도록.
		if msg := validateFindingEvidence(a.Severity, a.Evidence); msg != "" {
			return actool.Errorf(msg), nil
		}
		// 기계적 검증 자격 증명 확인(v0.4.52): critical/high에는 HTTP 상태 코드/curl 출력/이 반드시 첨부되어야 한다
		// 도구 적중 결과 등 기계적으로 재현 가능한 검증 근거. 순수 버전 매칭은 통과하지 못한다.
		if msg := validateMechanicalEvidence(a.Severity, a.Evidence); msg != "" {
			return actool.Errorf(msg), nil
		}
		// 증거 문자 단위 재검증(v0.4.29, P0b #2, PentestGPT 메커니즘 자체 개발): 먼저 경고 후 차단.
		// 증거에는 이번 run의 실제 도구 출력에서 글자 그대로 출처를 찾을 수 있는 줄이 최소 한 줄 있어야 합니다—
		// 「none」이고 레벨=block일 때는 critical/high만 반려합니다(오탐 비용이 가장 높은 두 등급).
		verifyNote := ""
		if ledger, mode := ToolOutputsFromContext(ctx); ledger != nil && mode != EvidenceVerifyOff && strings.TrimSpace(a.Evidence) != "" {
			matched, total := ledger.VerifyEvidence(a.Evidence)
			switch evidenceVerdict(matched, total) {
			case "none":
				if mode == EvidenceVerifyBlock && (a.Severity == "critical" || a.Severity == "high") {
					return actool.Errorf(fmt.Sprintf(
						"증거 문자 단위 재검증 실패: evidence 내 어떤 행도 이번 도구 출력에서 출처를 찾을 수 없습니다(유효 내용 %d행 비교 완료)."+
							"critical/high는 이 세션의 실제 명령 출력을 반드시 포함해야 합니다: 도구 출력의 핵심 줄을 evidence(명령 + 출력 특징)에 그대로 붙여넣으세요."+
							"또는 medium으로 강등한 뒤 다시 보고하거나, record_fact로 전환해 검증 대기 단서로 기록하세요.", total)), nil
				}
				verifyNote = fmt.Sprintf("⚠️ 증거 출처 확인: 0/%d개 행만 이번 도구 출력에서 그대로 찾을 수 있습니다——보고서 독자가 재검토할 수 없으므로 명령과 출력 원문을 추가로 붙여 넣는 것을 권장합니다.", total)
			case "partial":
				verifyNote = fmt.Sprintf("⚠️ 증거 출처 확인: 이번 도구 출력에서 %d/%d줄만 그대로 찾을 수 있으며 나머지는 전언입니다. 핵심 결론은 원문을 인용하세요.", matched, total)
			}
		}
		// 전체 검증 / SRC 증거 무결성 검토(읽기 전용, 차단하지 않음): 13개 검사 + src_ready + missing,
		// 영수증에 기록해 모델 자체 점검에 사용; 고/위험 취약점의 누락은 자동 연속 점프 의도로 이어져 보완됩니다.
		review := ReviewEvidence(a.Severity, a.VulnClass, a.Evidence)
		// Auto-binding off: ignore the evidence params instead of rejecting the call.
		// stripTrafficParameters already removes them from the advertised schema, but
		// models routinely emit fields anyway — failing here would discard a confirmed
		// finding over a stray parameter. The success path below reports evidence_status
		// "not_bound"와 "닫혔으며 페이지에서 수동으로 연결할 수 있음" 주석, 이것이 호출자에게 필요한 것입니다.
		if !findingTrafficBindingEnabled() {
			a.TrafficRefs, a.EvidenceHintID = nil, nil
		}
		if len(a.EvidenceHintID) > 0 && pid(a.EvidenceHintID) <= 0 {
			return actool.Errorf("evidence_hint_id는 유효한 프롬프트 노드 ID여야 합니다. 인계 프롬프트가 없으면 생략하세요."), nil
		}
		// 취약점 자산 자동 앵커링(v0.4.40, record_fact 와 동일 전략): 모델이 asset_ids 를 주지 않으면
		// 경우, summary/evidence 텍스트에서 태스크 자산을 역조회해 보완합니다——귀속 체인은 finding이
		// 자산/의도에 연결되어야 보고서와 자산별 집계에 누락이 없습니다.
		if len(a.AssetIDs) == 0 {
			if auto := t.autoAnchorFact(map[string]any{
				"summary":  a.Summary,
				"detail":   a.Evidence,
				"evidence": a.Evidence,
			}); len(auto) > 0 {
				for _, id := range auto {
					if raw, err := json.Marshal(id); err == nil {
						a.AssetIDs = append(a.AssetIDs, raw)
					}
				}
			}
		}
		refs, err := t.findingRefsFromHint(pid(a.EvidenceHintID), a.TrafficRefs)
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		// 권한 경계 가드(v0.4.63): finding의 asset_ids는 자체 범위 자산에만 속할 수 있습니다.
		if msg := t.scopeGuardError(pidList(a.AssetIDs)); msg != "" {
			return actool.Errorf(msg), nil
		}
		input := db.RecordFindingInput{TaskID: t.taskID, ExplorationID: t.ts.ID(), IntentID: pid(a.IntentID), VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity, Summary: a.Summary, Evidence: a.Evidence, VerificationStrategy: a.VerificationStrategy, RootCauseKey: a.RootCauseKey, Worker: t.worker, AssetIDs: pidList(a.AssetIDs), CrossTaskNotifyDedup: t.CrossTaskNotifyDedup}
		var recorded *db.RecordedFinding
		if t.findingRecorder != nil {
			recorded, err = t.findingRecorder.Record(ctx, input, refs)
		} else if len(refs) > 0 {
			return actool.Errorf("트래픽 증거 저장소를 사용할 수 없음; 취약점 미등록"), nil
		} else {
			recorded, err = t.ts.RecordFinding(ctx, input)
		}
		if err != nil {
			return actool.Errorf(err.Error()), nil
		}
		if t.notifyFinding != nil {
			iid := input.IntentID
			if iid <= 0 {
				iid = t.ownerNode
			}
			t.notifyFinding(iid, a.Summary)
		} else if t.notify != nil {
			t.notify()
		}
		t.writes.Findings++
		// Keep the first line's node-ID contract for existing reporter triggers.
		for i := range recorded.Traffic.Bindings {
			recorded.Traffic.Bindings[i].Snapshot.ReqHead = ""
			recorded.Traffic.Bindings[i].Snapshot.RespHead = ""
		}
		result := struct {
			*db.RecordedFinding
			EvidenceStatus     string             `json:"evidence_status"`
			EvidenceNote       string             `json:"evidence_note,omitempty"`
			EvidenceVerifyNote string             `json:"evidence_verify_note,omitempty"`
			ChainIntentID      int64              `json:"chain_intent_id,omitempty"`
			SRCReview          any                `json:"src_review,omitempty"`
			ChainNote          string             `json:"chain_note,omitempty"`
			VerificationAudit  *VerificationAudit `json:"verification_audit,omitempty"`
		}{RecordedFinding: recorded, EvidenceStatus: "bound", EvidenceVerifyNote: verifyNote, SRCReview: review}
		if normalizedNote != "" {
			result.EvidenceNote = normalizedNote
		}
		trafficN := 0
		if recorded.Traffic != nil {
			trafficN = len(recorded.Traffic.Bindings)
		}
		audit := auditFindingPayload(&db.DBFinding{
			ID: recorded.FindingID, VulnClass: a.VulnClass, Name: a.Name, Severity: a.Severity,
			Summary: a.Summary, Evidence: a.Evidence,
		}, map[string]any{"verification_strategy": a.VerificationStrategy}, trafficN)
		result.VerificationAudit = &audit
		if audit.Status == "fail" && (a.Severity == "critical" || a.Severity == "high") {
			result.EvidenceNote = strings.TrimSpace(result.EvidenceNote + " 독립 검토 미통과:" + strings.Join(audit.Missing, "、"))
		}
		if len(recorded.CrossTaskDupTasks) > 0 {
			ids := make([]string, 0, len(recorded.CrossTaskDupTasks))
			for _, tid := range recorded.CrossTaskDupTasks {
				ids = append(ids, strconv.FormatInt(tid, 10))
			}
			result.EvidenceNote = (func(prev string) string {
				if prev != "" {
					return prev + " "
				}
				return ""
			})(result.EvidenceNote) + fmt.Sprintf(
				"◎ 교차 작업 알림: 동일 지문 취약점이 작업 %s에 이미 있어 이번 푸시는 교차 작업 중복 제거로 억제되었습니다(취약점 기록은 이 작업에 보존되며 페이지에서 확인 가능)."+
					"이는 일반적으로 해당 자산이 다른 작업의 범위에 속함을 의미합니다——본 작업의 인가 경계를 확인하고, 다른 작업의 자산을 계속 깊게 조사하지 마세요.", strings.Join(ids, "/"))
		}
		if len(recorded.Traffic.Bindings) == 0 {
			result.EvidenceStatus = "not_bound"
			result.EvidenceNote = "취약점이 저장되었지만 트래픽이 바인딩되지 않았습니다. TCP/패킷 없음 상황은 정상적으로 계속할 수 있습니다. 이미 검증된 HTTP 트래픽이 있으면 사용 가능한 bind_finding_traffic 또는 취약점 페이지로 추가 바인딩한 뒤 증거 인계를 완료하세요. 취약점을 중복 생성하지 마세요."
			if !findingTrafficBindingEnabled() {
				result.EvidenceNote = "취약점이 저장되었습니다. Agent 자동 트래픽 바인딩이 꺼져 있으므로 페이지에서 수동으로 트래픽을 연결할 수 있습니다."
			}
		}
		if recorded.Duplicate {
			// 지문 적중: 증거가 기존 기록에 병합되었습니다. 하드 게이트의 의미를 반드시 명확히 해야 하며, 그렇지 않으면 모델이
			// '중복'을 실패로 이해하고 다른 표현으로 다시 보고함.
			result.EvidenceNote = "★ 이 취약점은 이전에 이미 보고되었습니다(finding_id=" + strconv.FormatInt(recorded.FindingID, 10) +
				", 이번 증거는 원본 기록에 【병합】되었습니다——실패가 아니므로 report_finding을 다시 할 필요가 없고, 제목/범주를 바꿔 다시 보고하지 마세요." +
				"다른 방향을 계속 탐색하면 됩니다; 원래 기록의 severity가 변경되었다면 이번 병합에서 이미 업데이트되었습니다."
			if len(recorded.Traffic.Bindings) == 0 {
				result.EvidenceStatus = "merged"
			}
		}
		// 일부 참조가 연결되지 않음(트래픽 ID 없음/본문을 읽을 수 없음): 취약점은 DB에 저장됐지만, 모델이
		// 어떤 증거가 적용되지 않았는지 알아야 한다. 그렇지 않으면 증거가 모두 갖춰졌다고 여겨 보고서에서 이 부분이 빠진다.
		// 중복 분기 뒤에 둔다: 두 메시지를 모두 남겨야 한다(먼저 병합을 말하고, 이어서 적용되지 않은 참조를 보충).
		if len(recorded.SkippedRefs) > 0 {
			ids := make([]string, 0, len(recorded.SkippedRefs))
			for _, r := range recorded.SkippedRefs {
				ids = append(ids, r.TrafficID)
			}
			result.EvidenceStatus = "partially_bound"
			result.EvidenceNote += " ⚠ 다음 트래픽 참조가 적용되지 않았습니다(ID가 존재하지 않거나 본문을 읽을 수 없음):" + strings.Join(ids, ", ") +
				". 적용된 참조는 정상적으로 바인딩되었습니다. 이 ID가 실제로 존재한다면 traffic_get으로 실제 ID를 확인한 뒤 bind_finding_traffic으로 추가 바인딩하세요."
		}
		// 공격 체인 자동 연속 점프(v0.4.63 레드팀 배치에서 하향): 새로 생성된 finding만 연속 점프; 중복 보고(병합됨)는 배정하지 않음.
		if !recorded.Duplicate {
			if cid, note := t.dispatchChainIntent(a.VulnClass, a.Name, a.Summary, a.Severity,
				pidList(a.AssetIDs), recorded.NodeID, pid(a.IntentID), review.Missing); cid > 0 || note != "" {
				result.ChainIntentID = cid
				result.ChainNote = note
			}
		}
		// 경험 계층(v0.4.94): validator PASS의 critical/high 보고 → playbook 저장 +
		// 동일 클러스터 엔드포인트 변형 의도군(결정적 디스패치, planner의 variant hunting 규율 위에 하한을 추가).
		if !recorded.Duplicate && (a.Severity == "critical" || a.Severity == "high") {
			marker := ValidateMarkerFromEvidence(a.Evidence)
			if marker != "" {
				if CapturePlaybookFn != nil && t.taskID > 0 && recorded.FindingID > 0 {
					if pbID, err := CapturePlaybookFn(t.taskID, recorded.FindingID, marker); err == nil && pbID > 0 {
						result.EvidenceNote += fmt.Sprintf(" ✅ 성공 경로가 playbook #%d로 정리됨(동일 유형 목표는 자동 참조).", pbID)
					}
				}
				if n, vnote := DispatchVariantIntents(t, a.VulnClass, a.Severity, a.Evidence,
					recorded.NodeID, pid(a.IntentID), pidList(a.AssetIDs)); n > 0 && vnote != "" {
					result.EvidenceNote += " " + vnote
				}
			}
		}
		// 소급 귀속(v0.4.47): 같은 의도 디렉터리의 finding_id가 빈 모든 증거를 일괄 귀속합니다.
		if bindIntent := pid(a.IntentID); bindIntent > 0 && t.taskID > 0 {
			if n, err := t.ts.RetroBindIntentEvidence(t.taskID, bindIntent, recorded.FindingID); err == nil && n > 0 {
				result.EvidenceNote += fmt.Sprintf(" ✨ 이 의도에 해당하는 과거 증거 %d개를 자동 귀속했습니다.", n)
			}
		}
		raw, _ := json.Marshal(result)
		return actool.Text(fmt.Sprintf("finding recorded: %d\n%s", recorded.NodeID, raw)), nil
	})
}

// recordFact writes a general exploration RESULT/conclusion (not a vuln, not a
// new asset) into the EXPLORATION graph, chained to the intent that produced it.
// This is the home for observations and — importantly — negative results
// ("port closed", "param not injectable", "no login found"). Such conclusions
// must NOT be stuffed into the asset graph via upsert_asset.
// factItem은 record_fact 일괄/단건의 사실 한 건입니다.
type factItem struct {
	Summary    string            `json:"summary"`
	Detail     string            `json:"detail"`
	Evidence   string            `json:"evidence"`   // 핵심 증거 한 줄(명령+핵심 출력 행)로 결론을 뒷받침하고 사후 확인을 용이하게 함
	Confidence string            `json:"confidence"` // observed(직접 확인) | inferred(현상 기반 추론)
	IntentID   json.RawMessage   `json:"intent_id"`
	AssetIDs   []json.RawMessage `json:"asset_ids"`
}

// recordOneFact는 fact 노드를 하나 작성해 의도(intent→yields→fact)에 연결합니다. defaultIntent는
// 배치 시 기본 의도(intent_id가 없을 때 사용).
func (t *ToolSet) recordOneFact(it factItem, defaultIntent int64) (int64, error) {
	if strings.TrimSpace(it.Summary) == "" {
		return 0, fmt.Errorf("summary는 비워 둘 수 없습니다")
	}
	payload := map[string]any{"summary": it.Summary}
	if it.Detail != "" {
		payload["detail"] = it.Detail
	}
	if e := strings.TrimSpace(it.Evidence); e != "" {
		payload["evidence"] = e
	}
	if c := strings.TrimSpace(it.Confidence); c != "" {
		payload["confidence"] = c
	}
	intent := pid(it.IntentID)
	if intent <= 0 {
		intent = defaultIntent
	}
	if intent > 0 {
		node, err := t.ts.GetNode(intent)
		if err != nil || node == nil || node.Kind != db.KindIntent {
			return 0, fmt.Errorf("intent_id는 반드시 본 작업의 의도여야 합니다(연관 작업 의도는 읽기 전용)")
		}
	}
	// a fact is its OWN node kind (distinct from a vuln finding).
	assetIDs := pidList(it.AssetIDs)
	missing := t.missingAssetIDs(assetIDs)
	// 오버라이드 정산(v0.4.27): 모델이 asset_ids를 주지 않으면 사실 텍스트에서 작업 자산을 역조회해 자동 앵커링합니다.
	// 작업 5에서 실측한 493개 endpoint 중 30%만 테스트된 주된 원인은 테스트하지 않았기 때문이 아닙니다——worker가 Bash curl을 대량 사용했습니다
	// 탐지 후 record_fact에 asset_ids가 없으면 커버리지 대사가 불가능해 플래너가 오도되어 계속 표면 스캔을 하게 된다.
	// 앵커는 provenance 엣지: 자동 앵커링은 커버리지 통계와 lineage 표시에만 영향을 주고 사실 내용은 바꾸지 않음.
	if len(assetIDs) == 0 {
		if auto := t.autoAnchorFact(payload); len(auto) > 0 {
			assetIDs = auto
		}
	}
	// 권한 경계 가드(v0.4.63): fact 앵커링은 자체 범위 자산에만 적용되어야 합니다.
	if msg := t.scopeGuardError(assetIDs); msg != "" {
		return 0, fmt.Errorf("%s", msg)
	}
	id, err := t.ts.AddNode(db.KindFact, payload, 5, "confirmed", t.worker, assetIDs)
	if err != nil {
		return 0, err
	}
	if intent > 0 {
		_ = t.ts.Link(intent, db.RelYields, id) // chain: intent -> fact
	}
	t.writes.Facts++
	// 사실은 이미 기록되었지만, 앵커에서 존재하지 않는 자산을 가리키는 엣지는 버려졌습니다. 이 사실을 모델에 알리세요,
	// 다음번에 해당 asset id가 존재하지 않음을 알게 됩니다. 그렇지 않으면 계속 같은 가짜 id를 사용하고,
	// 그러면 planner가 보는 자산 체인에서 마땅히 연결되어야 할 자산이 빠지게 됨.
	if len(missing) > 0 {
		t.lastMissingAssets = append(t.lastMissingAssets, missing...)
	}
	return id, nil
}

// missingAssetIDs returns the subset of ids that do NOT exist in the asset
// table. Used to tell the model "this asset id is not real" instead of silently
// dropping the anchor.
func (t *ToolSet) missingAssetIDs(ids []int64) []int64 {
	if len(ids) == 0 || t.as == nil {
		return nil
	}
	found, err := t.as.GetByIDs(ids)
	if err != nil {
		return nil
	}
	have := make(map[int64]bool, len(found))
	for _, a := range found {
		if a != nil {
			have[a.ID] = true
		}
	}
	var missing []int64
	for _, id := range ids {
		if !have[id] {
			missing = append(missing, id)
		}
	}
	return missing
}

// scopeGuardError는 쓰기 반영에 고정된 권한 경계 게이트(v0.4.63, 작업 간 자산 연계
// 방어선의 ④번째 계층 강화): fact/finding의 asset_ids에는 「자체 범위」 자산만 허용——
//
//	own    : 이 작업 자체의 scope와 일치하거나, 이 작업이 발견/등록한 경우(task_ids에 이 작업 포함) → 통과;
//	source: 출처/상속 작업의 scope만 일치 → 기본 거부(상속 범위는 읽기 전용; 실제 승인된 경우
//	         add_task_scope로 명시적으로 포함하거나 scope_inherit_writes를 활성화);
//	foreign: 완전히 범위를 벗어남 → 일률적으로 거부.
//
// 빈 문자열을 반환하면 통과를 의미합니다. 비어 있지 않으면 모델에 주는 중국어 교정 힌트입니다(자산 태그 포함, 스스로 교정하도록).
// 조회 실패 시 fail-open(빈 문자열 반환)——게이트 장애로 정상 작업이 전부 막히면 안 되며, 호출자가 로그를 기록합니다.
func (t *ToolSet) scopeGuardError(ids []int64) string {
	if !t.ScopeWriteGuard || t.as == nil || t.taskID <= 0 || len(ids) == 0 {
		return ""
	}
	own, source, foreign, err := t.as.ClassifyAssetsForTask(t.taskID, ids)
	if err != nil {
		return "" // fail-open: 분류 조회 장애가 정상 작업을 막지 않으며, 호출자 로그로 대체합니다
	}
	_ = own
	if t.ScopeInheritWrites {
		source = nil
	}
	if len(source) == 0 && len(foreign) == 0 {
		return ""
	}
	label := func(ids []int64) string {
		assets, err := t.as.GetByIDs(ids)
		if err != nil {
			return ""
		}
		parts := make([]string, 0, len(assets))
		for i, a := range assets {
			if a == nil {
				continue
			}
			name := a.Domain
			if name == "" {
				name = a.URL
			}
			if name == "" {
				name = a.IP
			}
			if name == "" {
				name = a.AppName
			}
			if name == "" {
				name = a.RootDomain
			}
			if i >= 6 {
				parts = append(parts, fmt.Sprintf("…등 %d개", len(assets)))
				break
			}
			parts = append(parts, fmt.Sprintf("#%d %s", a.ID, name))
		}
		return strings.Join(parts, "、")
	}
	var b strings.Builder
	b.WriteString("범위 가드: 다음 자산은 이 작업의 자체 범위에 속하지 않으므로 쓰기/보고를 금지합니다:")
	if len(source) > 0 {
		b.WriteString(fmt.Sprintf("\n· 출처/상속 작업 범위(읽기 전용, 기본적으로 쓰기 불가): %s", label(source)))
	}
	if len(foreign) > 0 {
		b.WriteString(fmt.Sprintf("\n· 완전 범위 초과: %s", label(foreign)))
	}
	b.WriteString("\n처리 방식(둘 중 하나): ① 이 결론의 asset_ids를 자체 범위 자산으로 변경하거나, asset_ids를 삭제하여 시스템이 결론 자체만 기록하게 하세요;" +
		"② 해당 자산이 실제로 이 작업의 권한 범위 내에 있다면, 먼저 add_task_scope로 이 작업 범위에 명시적으로 포함시킨 후 다시 시도하세요." +
		"교차 도메인 귀속 결론은 먼저 두 도메인 각각에서 증거를 수집해 재검증해야 합니다(본 도메인 재검증 200/내용 일치). 검증하지 않은 것은 모두 inferred로 작성하고 observed로 표시해서는 안 됩니다.")
	return b.String()
}

var (
	factURLRe  = regexp.MustCompile(`https?://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]+`)
	factHostRe = regexp.MustCompile(`(?i)\b([a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.)+[a-z]{2,}\b`)
)

// autoAnchorFact infers anchors for a fact that came in without asset_ids:
// pull URLs/hosts out of the fact text, match them against task-owned assets,
// cap the result (a fact name-dropping 20 hosts must not mark 20 assets tested).
// Best effort — any failure just yields no anchors, the fact is written anyway.
func (t *ToolSet) autoAnchorFact(payload map[string]any) []int64 {
	if t.as == nil || t.taskID <= 0 {
		return nil
	}
	parts := make([]string, 0, 3)
	for _, k := range []string{"summary", "detail", "evidence"} {
		if s, ok := payload[k].(string); ok && s != "" {
			parts = append(parts, s)
		}
	}
	if len(parts) == 0 {
		return nil
	}
	text := strings.Join(parts, "\n")
	hostSet := map[string]bool{}
	var hosts []string
	for _, m := range factHostRe.FindAllString(text, 16) {
		h := strings.ToLower(m)
		if !hostSet[h] && net.ParseIP(h) == nil && strings.Contains(h, ".") {
			hostSet[h] = true
			hosts = append(hosts, h)
		}
		if len(hosts) >= 12 {
			break
		}
	}
	urlSet := map[string]bool{}
	var urls []string
	for _, m := range factURLRe.FindAllString(text, 16) {
		m = strings.TrimRight(m, ".,;，。；）)】")
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			m = fmt.Sprintf("%s://%s%s", u.Scheme, strings.ToLower(u.Host), u.EscapedPath())
		}
		if !urlSet[m] {
			urlSet[m] = true
			urls = append(urls, m)
		}
		if len(urls) >= 12 {
			break
		}
	}
	if len(hosts) == 0 && len(urls) == 0 {
		return nil
	}
	ids, err := t.as.ResolveHostAssets(t.taskID, hosts, urls, 6)
	if err != nil {
		return nil
	}
	return ids
}

func (t *ToolSet) recordFact() actool.CoreTool {
	return t.rawWriteExpTool("record_fact", "탐색【사실/결론】을 탐색 그래프에 기록하고, 그것을 생성한 의도(intent_id)에 연결한다. 탐색 결과를 기록하는 데 사용한다 — 핑거프린트/열거 등【긍정 결론】과 '포트 닫힘'/'파라미터 인젝션 불가'/'로그인 진입점 미발견' 등【부정 결론】을 포함한다.\n"+
		"⚠️한 번의 탐색에서 나온 여러 관찰은 【하나의 사실로 요약】해야 하며, 여러 개로 나누지 말고, 하나의 사실로 합칠 수 있으면 최대한 하나의 사실로 표현하세요: summary=이번 결론에 대한 한 문장 요약, detail=관련 세부 사항（여러 구체 항목 포함 가능）. 예: 핑거프린트 의도→하나의 사실 {summary:'X 사이트의 기술 스택과 응답 특성을 식별함', detail:'nginx 1.25 / Vue3 / 200 / title=.. / body_len=..'}, 상태 코드, 핑거프린트, 제목을 각각 한 건씩 기록하는 것이 아니라. 하나의 의도는 보통 하나의 사실만 산출하며, 너무 잘게 나누면 그래프가 무한히 팽창합니다.\n"+
		"★facts 배열은 한 번에 여러 개의 【서로 다른】 결론을 작성하는 데 사용한다(각 항목은 intent_id를 생략할 수 있으며, 기본값은 최상위 intent_id이다). ids 배열을 반환하며, facts와 길이가 같고 순서도 같다.\n"+
		"⚠️ 도구 출력에서 【실제로 본】 결론만 작성하고, 추측으로 보충하지 마세요. evidence와 confidence는 부정확한 결론이 그래프를 오염시키는 것을 방지하기 위해 사용됩니다:\n"+
		"  · evidence=이 결론을 뒷받침하는 【한 줄】 핵심 증거(명령+가장 잘 증명하는 출력 한두 줄), **반드시 간결하게**——세부 내용은 이미 detail에 있으므로 여기에 긴 출력을 다시 붙여 넣지 말 것.\n"+
		"  · confidence=observed(출력에서 직접 확인) | inferred(현상으로부터 추론).\n"+
		"  · **부정적 결론**(주입 불가/포트 닫힘/진입점 미발견 등)은 \"관찰 + 시험적 해석\"만 작성하세요——실제로 무엇을 보았는지 진술하고, 해당 방향을 포기할지는 기획자가 전역을 종합해 결정합니다; 반드시 evidence를 제공하고, 수단이 소진되지 않았거나 증거가 약한 경우(한 번만 탐색했거나 그렇게 보인다는 경우 포함)는 inferred로 표시하며, 확실히 모두 소진했고 직접 보았을 때만 observed로 표시하세요.",
		obj(map[string]any{
			"facts":      map[string]any{"type": "array", "description": "【서로 다른 결론이 여러 개일 때 사용】fact 배열이며, 요소 필드는 아래 최상위 필드와 같습니다(summary/detail/evidence/confidence/intent_id/asset_ids). intent_id를 생략하면 최상위 intent_id를 사용합니다. 반환되는 ids는 이 배열과 길이가 같고 순서도 같아야 합니다.", "items": map[string]any{"type": "object"}},
			"summary":    str("이번 탐색 결론에 대한 【한 문장 요약】(detail의 요약)"),
			"intent_id":  idp("이 사실을 생성한 의도 id(당신이 받은 의도; 일괄 처리 시 각 항목의 기본값)"),
			"detail":     str("본 사실 관련 세부 사항: 이번 탐색에서 관찰한 여러 사실을 모두 여기에 작성하십시오"),
			"evidence":   str("[한 줄] 핵심 증거: 명령 + 결론을 가장 잘 입증하는 출력 한두 줄. 반드시 간결하게, 긴 출력을 붙여 넣지 마세요(세부 내용은 detail에)."),
			"confidence": str("observed(출력에서 직접 확인) | inferred(현상에서 추론). 부정 결론은 반드시 사실대로 표시하세요."),
			"asset_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "관련 자산 id(선택 사항, 0/1/여러 개): 이 사실이 어떤 자산과 관련되는지"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Facts    []factItem `json:"facts"`
				factItem            // 단건 모드 + 배치 기본 intent_id
			}
			// v0.4.101: 내결함성(외부 fact/data 래핑, desc/detail_text 별칭, asset_ids 스칼라).
			normIn := in
			if norm, nerr := normalizeToolInput(in, "fact", "result", "data"); nerr == nil {
				normIn = norm
			}
			if err := json.Unmarshal(normIn, &a); err != nil {
				return actool.Errorf("record_fact 입력 인수를 해석할 수 없습니다:" + err.Error()), nil
			}
			batch := len(a.Facts) > 0
			items := a.Facts
			// 단일 모드: summary가 없으면 detail/evidence의 첫 줄에서 대체하며(배치 의미는 변경하지 않음).
			if !batch && strings.TrimSpace(a.factItem.Summary) == "" {
				if d := strings.TrimSpace(a.factItem.Detail); d != "" {
					a.factItem.Summary = firstLine(d, 160)
				} else if e := strings.TrimSpace(a.factItem.Evidence); e != "" {
					a.factItem.Summary = firstLine(e, 160)
				}
			}
			// 1회 최대 10건(v0.4.44): worker가 한 번 호출에 수십 건의 조각난 사실을 쓰는 것을 방지,
			// 그래프가 넘치게 됩니다. 한도를 초과하면 잘라내고 반환값으로 모델에 알립니다.
			if len(items) > 10 {
				items = items[:10]
			}
			if !batch {
				items = []factItem{a.factItem}
			}
			defaultIntent := pid(a.factItem.IntentID) // 최상위 intent_id = 배치 기본값

			ids := make([]int64, len(items))
			errs := map[string]string{}
			t.lastMissingAssets = nil
			for i, it := range items {
				id, err := t.recordOneFact(it, defaultIntent)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			missing := t.lastMissingAssets

			if !batch { // 단건: 기존 반환 유지
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(factRecordText(ids[0], missing)), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			if len(missing) > 0 {
				out["skipped_asset_ids"] = missing
				out["note"] = fmt.Sprintf("다음 asset id가 존재하지 않아 앵커를 건너뛰었습니다(사실 자체는 기록됨): %v", missing)
			}
			return jsonResult(out)
		})
}

// factRecordText renders the record_fact single-item result. Missing asset ids
// are reported explicitly: silently dropping the anchor would leave the model
// convinced it linked the fact to an asset, and it would keep reusing the same
// fabricated id on every later write-back.
func factRecordText(id int64, missing []int64) string {
	if len(missing) == 0 {
		return fmt.Sprintf("fact recorded: %d", id)
	}
	return fmt.Sprintf("fact recorded: %d (참고: asset id %v가 존재하지 않아 앵커는 건너뛰었습니다. 사실 자체는 저장되었습니다. 실제 id는 list_assets로 확인하세요)", id, missing)
}

type hintItem struct {
	Text        string            `json:"text"`
	AssetIDs    []json.RawMessage `json:"asset_ids"`
	TrafficRefs []db.TrafficRef   `json:"traffic_refs"`
}

// addOneHint는 탐색 그래프에 hint 노드(active/human)를 달고, 자산을 앵커링할 수 있으며 id를 반환합니다.
func (t *ToolSet) addOneHint(it hintItem) (int64, error) {
	if len(it.TrafficRefs) > 0 && !findingTrafficBindingEnabled() {
		return 0, fmt.Errorf("Agent 자동 트래픽 바인딩이 꺼져 있어 traffic_refs가 포함된 안내가 저장되지 않았습니다. 시스템 설정에서 켜거나 텍스트만 인계할 수 있습니다.")
	}
	if strings.TrimSpace(it.Text) == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	var anchors []int64
	for _, raw := range it.AssetIDs {
		if tid := pid(raw); tid > 0 {
			anchors = append(anchors, tid)
		}
	}
	refs, err := db.NormalizeTrafficRefs(it.TrafficRefs)
	if err != nil {
		return 0, err
	}
	payload := map[string]any{"text": it.Text}
	if len(refs) > 0 {
		payload["traffic_refs"] = refs
	}
	// planner 깨우기는 여기서 항목별로 하지 않음—addHint가 전체 배치 작성 후 힌트 텍스트와 함께 한 번만 트리거함,
	// 한 번의 add_hint로 여러 힌트가 각각 planner의 트리거 행을 도배하는 것을 방지.
	return t.ts.AddNode(db.KindHint, payload, 0, "active", "human", anchors)
}

type goalItem struct {
	Text      string `json:"text"`
	VulnClass string `json:"vulnclass"`
	// Criteria는 목표의 인수 기준입니다(여러 항목은 「；」로 구분, v0.4.96 내부 버전 v0.9.49 동기화).
	// 비어 있지 않으면 prove_goal은 proof를 항목별로 제시해야만 met이 허용됩니다. 비어 있음 = 기존 목표는 capabilityGoalTerms 경로로 처리됩니다.
	Criteria string `json:"criteria,omitempty"`
}

// addOneGoal은 goal 노드(open)를 탐색 그래프에 추가: 작업 루트(origin fact,rel spawns)에 연결.
// origin은 t.worker(기본값 system)를 사용: goals 분해기가 기록한 것은 "goals", 메인 agent 런타임 기록은
// "human". planner 깨우기는 setGoals가 전체 배치를 쓴 뒤 일괄 처리하며(아래 참조), 여기서는 저장만 담당합니다.
func (t *ToolSet) addOneGoal(it goalItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	payload := map[string]any{"text": text}
	if vc := db.NormalizeVulnClass(it.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	if strings.TrimSpace(it.Criteria) != "" {
		payload["criteria"] = strings.TrimSpace(it.Criteria)
	}
	origin := t.worker
	if origin == "" {
		origin = "system"
	}
	id, err := t.ts.AddNode(db.KindGoal, payload, 0, "open", origin, nil)
	if err != nil {
		return 0, err
	}
	if of, _ := t.ts.OriginFactID(); of > 0 && id > 0 {
		_ = t.ts.Link(of, db.RelSpawns, id) // goals descend from the task root (origin fact)
	}
	return id, nil
}

// setGoals는 【이 작업】에 탐색 목표(goal 노드)를 추가합니다. 목표 분해기의 제출 도구이자 메인
// agent 런타임에 대상을 보완하는 도구 — 동일한 관리형 도구로, web에서 설명/schema를 수정하고 agent별로 바인딩할 수 있습니다.
func (t *ToolSet) setGoals() actool.CoreTool {
	return writeTool("set_goals",
		"【본 과업】에 새로운 탐색 목표(goal)를 추가한다. 목표=최종적으로 납품 가능/검증 가능한 결과이며, 공격 단계나 정찰 동작이 아니다.\n"+
			"★우선 일괄 처리: 여러 대상은 goals 배열에 넣어 한 번에 제출하면 ids가 이와 같은 길이와 순서로 반환됩니다(실패 항목 id=0, 자세한 내용은 errors 참조). 단일 항목은 goals를 생략하고 최상위 text를 직접 제공하십시오.\n"+
			"vulnclass 선택 사항: 해당 취약점 클래스, 표준 카테고리:"+db.VulnClassPromptText()+"; 비즈니스 로직 유형 목표는 비워 두세요. 목표 달성 여부는 시스템이 판정해 met으로 표시하며, 이 도구는 추가만 담당합니다.",
		obj(map[string]any{
			"goals":     map[string]any{"type": "array", "description": "[이것을 우선 사용] 추가할 대상 배열이며, 순서대로 처리합니다. 각 요소: text(필수, 독립적으로 검증 가능한 최종 목표) + vulnclass(선택). 반환되는 ids는 이 배열과 길이가 같고 같은 순서입니다.", "items": map[string]any{"type": "object"}},
			"text":      str("[단일 항목] 독립적으로 검증 가능한 하나의 최종 목표"),
			"vulnclass": str("[단일 항목] 대응 취약점 유형(명확한 경우), 표준 범주:" + db.VulnClassPromptText() + ";비즈니스 로직 목표는 비워 둘 수 있습니다"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_goals가 활성화되지 않음: ExplorationStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Goals    []goalItem `json:"goals"`
				goalItem            // 단일 항목 모드: 최상위 text/vulnclass
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Goals) > 0
			items := a.Goals
			if !batch {
				items = []goalItem{a.goalItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneGoal(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// planner를 깨웁니다(전체 배치를 한 번에). notifyGoal 우선: set_goals 한 번에 '사람이 추가한' 한 건을 기록합니다.
				// N개 대상:…」이 트리거되고 항목별로 도배하지 않습니다; 분해기/worker에 이 콜백이 없으면 → 순수 notify로 폴백합니다(분해기
				// round-0에서는 notify조차 연결되지 않아 무동작이다. 이때 planner가 아직 시작되지 않았기 때문이다).
				switch {
				case t.notifyGoal != nil:
					t.notifyGoal(addedTexts)
				case t.notify != nil:
					t.notify()
				}
				// 메인 agent 실행 중 새 목표 추가 → 완료/일시정지된 작업을 running으로 되돌려 계속 실행(종료 상태 게이트는
				// 일반 notify를 삼키므로 반드시 명시적으로 되살려야 한다). mainagent만 이 콜백을 연결했고; 분해기/worker는 nil이다.
				if t.resumeTask != nil {
					t.resumeTask()
				}
			}

			if !batch { // 단건: 원래 반환 유지
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("goal added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

type constraintItem struct {
	Text string `json:"text"`
	Type string `json:"type"` // allow | deny
}

// addOneConstraint는 task_constraints에 작업 제약을 하나 기록합니다. origin은 t.worker(기본값 system)를 사용합니다:
// 분해기는 "goals"를 쓰고, 메인 agent는 "human"을 씁니다.
func (t *ToolSet) addOneConstraint(it constraintItem) (int64, error) {
	text := strings.TrimSpace(it.Text)
	if text == "" {
		return 0, fmt.Errorf("text는 비어 있을 수 없습니다")
	}
	kind := strings.TrimSpace(strings.ToLower(it.Type))
	if kind == "" {
		kind = "deny" // 기본은 금지로 처리: 유형이 표시되지 않으면 더 보수적으로
	}
	if kind != "allow" && kind != "deny" {
		return 0, fmt.Errorf("type은 allow 또는 deny여야 합니다")
	}
	return t.ts.AddConstraint(kind, text, t.worker)
}

// setConstraints는 【본 작업】에 새 작업 제약을 추가합니다(allow=허용할 작업 / deny=금지할 작업). 이는 목표이자
// 분해기 round-0의 제약 추출 제출 도구이자, 메인 agent 런타임에서 제약을 보충하는 도구——동일한 관리형 도구이며, web에서
// 클라이언트에서 설명/schema를 변경하고, agent에 따라 바인딩한다. 제약은 planner/worker의 시스템 프롬프트에 주입되어 탐색 범위를 제한한다.
func (t *ToolSet) setConstraints() actool.CoreTool {
	return writeTool("set_constraints",
		"【본 작업】에 새 운영 제약을 추가하여 탐색 경계를 규정한다: type=allow(허용되는 작업) 또는 deny(금지되는 작업).\n"+
			"제약=『어떤 작업을 할 수 있는/없는지』에 대한 규정(예: 『현재 포트만 테스트하고 다른 포트는 스캔하지 않음』 『프로덕션 DB에 쓰기 작업 금지』 『수동 정찰만 허용』)이며, 목표도 아니고 공격 단계도 아니다.\n"+
			"★배치 우선: 여러 건을 constraints 배열에 넣어 한 번에 제출, 반환되는 ids는 이와 같은 길이·같은 순서(실패 항목 id=0, 상세는 errors 참조). 단건이면 constraints를 생략하고 최상위 text/type을 직접 제공.\n"+
			"작업 목표/설명에 【명시된】 제약만 등록하고 추측하지 마세요; 유형이 확실하지 않으면 deny(더 보수적)를 사용하세요.",
		obj(map[string]any{
			"constraints": map[string]any{"type": "array", "description": "【우선 이것을 사용】추가할 제약 조건 배열이며, 순서대로 처리합니다. 각 요소는 text(필수, 제약 조건 하나) + type(allow|deny)입니다. ids는 이 배열과 길이가 같고 같은 순서로 반환합니다.", "items": map[string]any{"type": "object"}},
			"text":        str("[단건] 작업 제약 한 건의 내용"),
			"type":        str("[단일] allow(허용) 또는 deny(금지); 기본값은 deny로 처리"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("set_constraints가 활성화되지 않음: ExplorationStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Constraints    []constraintItem `json:"constraints"`
				constraintItem                  // 단일 모드: 최상위 text/type
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Constraints) > 0
			items := a.Constraints
			if !batch {
				items = []constraintItem{a.constraintItem}
			}
			ids := make([]int64, len(items))
			errs := map[string]string{}
			for i, it := range items {
				id, err := t.addOneConstraint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
			}
			if !batch { // 단일 항목: 단순 반환 유지
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("constraint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) addHint() actool.CoreTool {
	return t.writeExpTool("add_hint", "인간/메인 agent의 전략적 힌트를 탐색 그래프에 연결합니다. 플래너가 다음에 의도를 생성할 때 이를 읽습니다.\n"+
		"★일괄 우선: 여러 프롬프트를 hints 배열에 넣어 한 번에 제출하세요(개별 호출보다 왕복이 절약됩니다). ids 배열을 반환하며, hints와 길이가 같고 순서도 같습니다(실패 항목 id=0, 상세는 errors 참조). 단일 항목이면 hints를 생략하고 최상위 text를 바로 제공하세요.",
		obj(map[string]any{
			"hints":        map[string]any{"type": "array", "description": "[우선 사용] 추가할 프롬프트 배열입니다. 순서대로 처리하세요. 각 요소의 필드는 아래 최상위 필드(text/asset_ids/traffic_refs)와 동일합니다. 반환되는 ids는 이 배열과 길이가 같고 순서도 같아야 합니다.", "items": obj(map[string]any{"text": str("프롬프트 내용"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": HintTrafficSchema()})},
			"text":         str("[단일] 프롬프트 내용, 예: '인증 후 엔드포인트 중점 발굴'"),
			"traffic_refs": HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "앵커된 자산 id(선택 사항, 0/1/여러 개)"},
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Hints    []hintItem `json:"hints"`
				hintItem            // 단일 항목 모드: 최상위 text/asset_ids
			}
			_ = json.Unmarshal(in, &a)
			batch := len(a.Hints) > 0
			items := a.Hints
			if !batch {
				items = []hintItem{a.hintItem}
			}

			ids := make([]int64, len(items))
			errs := map[string]string{}
			var addedTexts []string
			for i, it := range items {
				id, err := t.addOneHint(it)
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				ids[i] = id
				addedTexts = append(addedTexts, strings.TrimSpace(it.Text))
			}
			if len(addedTexts) > 0 {
				// planner를 깨웁니다(전체 배치 한 번). notifyHint 우선: add_hint 한 번에 ‘사람이 새로 추가함’ 한 건을 기록합니다
				// N개의 전략 힌트: …」 트리거로 planner가 "이번 라운드는 추가된 hint에 의해 트리거됨"을 분명히 하고 힌트 내용을 보도록 합니다;
				// 해당 콜백이 연결되지 않으면 순수 notify로 폴백(bare wake, hint는 여전히 그래프에 접혀 있어 자체적으로 읽을 수 있음).
				switch {
				case t.notifyHint != nil:
					t.notifyHint(addedTexts)
				case t.notify != nil:
					t.notify()
				}
			}

			if !batch { // 단건: 기존 반환 유지
				if e, bad := errs["0"]; bad {
					return actool.Errorf(e), nil
				}
				return actool.Text(fmt.Sprintf("hint added: %d", ids[0])), nil
			}
			out := map[string]any{"ids": ids}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		})
}

// killWorkTool lets the planner terminate a single running work (by intent id).
func (t *ToolSet) killWorkTool() actool.CoreTool {
	return t.writeExpTool("kill_work", "실행 중인 의도(work) 하나를 종료. 방향을 벗어났거나 무의미한 탐색을 중단하는 데 사용; 종료된 의도는 stopped로 표시되며 자동 재할당되지 않음. 먼저 get_worker_output으로 무엇을 하는지 확인한 뒤 결정할 것.",
		obj(map[string]any{"intent_id": idp("종료할 의도 id(= work 핸들)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.killWork == nil {
				return actool.Errorf("kill_work 현재 사용할 수 없습니다"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 반드시 본 작업의 의도여야 합니다(연관 작업 의도는 읽기 전용)"), nil
			}
			if err := t.killWork(id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("의도 %d의 work에 종료 신호 전송됨", id)), nil
		})
}

// steerWorkTool lets the planner inject a mid-run course-correction into a running
// work WITHOUT killing it: the message reaches the worker before its next tool call,
// which re-plans its next step (already-gathered context is kept). For in-intent
// nudges ("X 중단, Y에 집중"); 전체 방향이 틀렸다면 kill_work + 새 인텐트를 사용하세요.
func (t *ToolSet) steerWorkTool() actool.CoreTool {
	return t.writeExpTool("steer_work", "실행 중인 의도(work)에 실시간으로 교정 지시를 주입하여 중단시키지 않고 기존 진행 상황을 잃지 않게 합니다: worker는 다음 동작 전에 당신의 지시를 받고 그에 따라 조정합니다. '더 이상 X로 가지 말고 Y에 집중' 같은【의도 내】교정에 사용하세요; 방향 자체가 완전히 틀렸다면 kill_work로 바꾼 뒤 새 의도를 내려야 합니다. 먼저 get_worker_output으로 무엇을 하고 있는지 확인하는 것을 권장합니다.",
		obj(map[string]any{
			"intent_id": idp("교정할 의도 id(= work 핸들)"),
			"message":   str("worker에 대한 교정 지시로, 무엇을 멈추고 무엇으로 전환할지 명확히 지정"),
		}, "intent_id", "message"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.steerWork == nil {
				return actool.Errorf("steer_work 현재 사용 불가"), nil
			}
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Message  string          `json:"message"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			node, err := t.ts.GetNode(id)
			if err != nil || node == nil || node.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 반드시 본 작업의 의도여야 합니다(연관 작업 의도는 읽기 전용)"), nil
			}
			if strings.TrimSpace(a.Message) == "" {
				return actool.Errorf("message는 필수입니다"), nil
			}
			if err := t.steerWork(id, a.Message); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("의도 %d의 work에 교정 지시를 주입했습니다(다음 단계에 적용)", id)), nil
		})
}

// getWorkerOutput returns a work's final (또는 중단 시점까지의) conclusion text by intent id.
func (t *ToolSet) getWorkerOutput() actool.CoreTool {
	return t.readExpTool("get_worker_output", "본 작업 또는 직접 연관된 작업의 특정 의도(work)의 최종 출력 결론을 가져옵니다. 연관 작업 결과는 source_task_id/inherited=true를 가지며 읽기 전용입니다. 정상 종료 시 해당 요약을 반환하고, 종료(stopped)/비정상 work는 중지 시점까지의 마지막 출력을 반환합니다.",
		obj(map[string]any{"intent_id": idp("의도 id(= work 핸들)")}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			intentNode, err := t.ts.GetNodeWithSources(id)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id가 본 작업 또는 직접 연관 작업에 속하지 않음"), nil
			}
			acts, _, err := t.ts.ActivityListWithSources(id, 0, 1000)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			var chosen, fallback *db.Activity
			for i := range acts {
				switch acts[i].Kind {
				case "result":
					chosen = &acts[i]
					fallback = &acts[i]
				case "text":
					fallback = &acts[i]
				}
			}
			pick := chosen
			if pick == nil {
				pick = fallback
			}
			if pick == nil {
				if intentNode.Inherited {
					return jsonResult(inheritedMap(map[string]any{
						"intent_id": id, "final_text": "(해당 work에는 아직 출력이 없습니다)",
					}, intentNode.SourceTaskID))
				}
				return actool.Text("(해당 work에는 아직 출력이 없습니다)"), nil
			}
			detail, _ := t.ts.ActivityDetailWithSources(pick.ID)
			if detail == "" {
				detail = pick.Summary
			}
			result := map[string]any{
				"intent_id": id, "final_text": detail,
				"summary": pick.Summary, "is_error": pick.IsError,
			}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// traceSteps renders summary-only trace rows, re-truncating each summary to 100
// chars — the stored summary is capped at 200 for the UI transcript; the trace
// tools want it tighter since a whole work's step list is many rows.
func traceSteps(acts []db.Activity) []map[string]any {
	steps := make([]map[string]any, 0, len(acts))
	for i := range acts {
		step := map[string]any{
			"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
			"is_error": acts[i].IsError, "summary": firstLine(acts[i].Summary, 100),
		}
		if acts[i].Inherited {
			inheritedMap(step, acts[i].SourceTaskID)
		}
		steps = append(steps, step)
	}
	return steps
}

// getWorkerTrace exposes a work's execution PROCESS (not just its final output):
// list step summaries, keyword-search within one work, or pull full detail of a
// few specific steps. Thinking steps are excluded everywhere.
func (t *ToolSet) getWorkerTrace() actool.CoreTool {
	return t.readExpTool("get_worker_trace",
		"특정 의도(work)의 【실행 과정】을 확인합니다(get_worker_output이 최종 결론만 제공하는 것과 구별됩니다). 세 가지 사용법:\n"+
			"① intent_id만 전달 → 해당 work의 각 단계 요약 스트림 반환(summary≤100자, step_id 포함; 동작 개요만이며 전체 출력은 미포함);\n"+
			"② intent_id + q → 키워드가 적중한 단계 요약만 반환(요약과 전체 출력 모두에서 검색; 여전히 summary만 제공, 내용을 보려면 ③ 사용);\n"+
			"③ intent_id + step_ids → 해당 단계들의 전체 내용(detail)을 반환한다. 한 번에 최대 5개까지 가져오며, 초과하면 앞의 5개만 반환하고 notice/omitted_step_ids에 가져오지 않은 항목을 알린다.\n"+
			"일반적인 흐름: 먼저 ①/②로 의심되는 단계의 step_id를 찾고, ③으로 전체 출력을 가져옵니다. thinking 단계는 포함하지 않습니다. 작업에 직접 연결된 과거 trace를 지원합니다. 결과에는 source_task_id/inherited=true가 포함되며 읽기 전용입니다.",
		obj(map[string]any{
			"intent_id": idp("의도 id(= work 핸들)"),
			"q":         str("키워드: 요약/전체 출력에서 키워드와 일치하는 단계만 반환(선택 사항; step_ids와 상호 배타적)"),
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "전체 내용을 가져올 step_id (①/②에서 반환됨; 한 번에 최대 5개까지 가져오며, 더 많이 전달하면 앞의 5개만 반환하고 나머지는 omitted_step_ids에 나열됨)"},
			"limit":     intp("요약 스트림/검색의 반환 상한(선택 사항)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage   `json:"intent_id"`
				Q        string            `json:"q"`
				StepIDs  []json.RawMessage `json:"step_ids"`
				Limit    int               `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			intentNode, nodeErr := t.ts.GetNodeWithSources(id)
			if nodeErr != nil {
				return actool.Errorf(nodeErr.Error()), nil
			}
			if intentNode == nil || intentNode.Kind != db.KindIntent {
				return actool.Errorf("intent_id가 본 작업 또는 직접 연관 작업에 속하지 않음"), nil
			}
			// ③ detail drill-down by step ids, thinking excluded by the store.
			if len(a.StepIDs) > 0 {
				// Dedup + drop invalid ids first so garbage/duplicates don't eat into
				// the per-call cap. detail is returned in full (untruncated), so the
				// cap bounds one tool result; over the cap we serve the first N and
				// tell the model exactly which ids were deferred, instead of erroring
				// and forcing it to re-plan the call.
				const maxStepIDs = 5
				var ids []int64
				seen := make(map[int64]bool)
				for _, raw := range a.StepIDs {
					if v := pid(raw); v > 0 && !seen[v] {
						seen[v] = true
						ids = append(ids, v)
					}
				}
				var omitted []int64
				if len(ids) > maxStepIDs {
					omitted = append(omitted, ids[maxStepIDs:]...)
					ids = ids[:maxStepIDs]
				}
				acts, err := t.ts.ActivityByIDsWithSources(ids)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				steps := make([]map[string]any, 0, len(acts))
				for i := range acts {
					if acts[i].NodeID == nil || *acts[i].NodeID != id || acts[i].Inherited != intentNode.Inherited ||
						(acts[i].Inherited && acts[i].SourceTaskID != intentNode.SourceTaskID) {
						continue
					}
					step := map[string]any{
						"step_id": acts[i].ID, "kind": acts[i].Kind, "tool": acts[i].Tool,
						"is_error": acts[i].IsError, "detail": acts[i].Detail,
					}
					if acts[i].Inherited {
						inheritedMap(step, acts[i].SourceTaskID)
					}
					steps = append(steps, step)
				}
				result := map[string]any{"intent_id": id, "steps": steps, "returned_step_ids": ids}
				if len(omitted) > 0 {
					// returned_step_ids/omitted_step_ids let the model decide programmatically
					// whether another call is worth it; the notice states the same in prose.
					result["omitted_step_ids"] = omitted
					result["notice"] = fmt.Sprintf(
						"한 번에 최대 %d개 단계의 전체 내용을 가져올 수 있으며, 이번에는 앞의 %d개(%v)를 반환했고 가져오지 않은 %d개는 %v입니다."+
							"이 내용으로 충분히 위치를 특정할 수 있으면 남은 단계를 더 가져올 필요는 없습니다. 계속해야 할 경우에는 이 step_id로 한 번 더 호출하세요.",
						maxStepIDs, len(ids), ids, len(omitted), omitted)
				}
				if intentNode.Inherited {
					inheritedMap(result, intentNode.SourceTaskID)
				}
				return jsonResult(result)
			}
			// ①/② summary stream, optionally keyword-filtered; 100-char summaries.
			var acts []db.Activity
			var err error
			if strings.TrimSpace(a.Q) != "" {
				acts, err = t.ts.ActivityTraceSearchWithSources(id, a.Q, a.Limit)
			} else {
				acts, err = t.ts.ActivityTraceWithSources(id, a.Limit)
			}
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			result := map[string]any{"intent_id": id, "steps": traceSteps(acts)}
			if intentNode.Inherited {
				inheritedMap(result, intentNode.SourceTaskID)
			}
			return jsonResult(result)
		})
}

// searchAllWorkerTraces keyword-searches EVERY work's process in this task — for
// finding what a worker saw but never wrote back as a fact. Returns only matching
// summaries (≤100 chars), each tagged with its intent_id for follow-up drill-down.
func (t *ToolSet) searchAllWorkerTraces() actool.CoreTool {
	return t.readExpTool("search_all_worker_traces",
		"【일반적으로 권장하지 않음: 시스템이 대부분의 정보를 이미 제공함】[이 작업의 다른 work 실행 과정]에서 키워드(q)로 검색—어떤 worker가 보았지만 fact에 기록하지 않은 것(경로/token/오류 등)을 찾을 때 사용."+
			"자신의 이 의도에 해당하는 단계는 자동 제외되었습니다(이미 당신 컨텍스트에 있는 내용입니다)."+
			"일치한 단계의 요약(summary≤100자)만 반환하며, 각 항목에는 intent_id가 포함됩니다. 이를 바탕으로 get_worker_trace(intent_id, step_ids=[...])를 다시 사용해 전체 내용을 가져옵니다.",
		obj(map[string]any{
			"q":     str("키워드 (모든 work 단계의 요약+전체 출력에서 검색)"),
			"limit": intp("반환 상한, 기본 100 (선택)"),
		}, "q"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Q) == "" {
				return actool.Errorf("q 필수"), nil
			}
			// 호출자 자신의 해당 의도 단계는 제외합니다(worker의 자체 trace는 이미 그 컨텍스트에 있습니다).
			acts, err := t.ts.ActivityTraceSearchAllWithSources(t.ownerNode, a.Q, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			hits := make([]map[string]any, 0, len(acts))
			for i := range acts {
				var intent int64
				if acts[i].NodeID != nil {
					intent = *acts[i].NodeID
				}
				hit := map[string]any{
					"intent_id": intent, "step_id": acts[i].ID, "worker": acts[i].Worker,
					"kind": acts[i].Kind, "tool": acts[i].Tool, "is_error": acts[i].IsError,
					"summary": firstLine(acts[i].Summary, 100),
				}
				if acts[i].Inherited {
					inheritedMap(hit, acts[i].SourceTaskID)
				}
				hits = append(hits, hit)
			}
			return jsonResult(map[string]any{"query": a.Q, "hits": hits})
		})
}

// listWorkerTraces gives planner/mainagent a lightweight index of the works in
// this task — intent_id + one-line summary + state — so they can DISCOVER which
// works to inspect via get_worker_trace during cross-work review. Registered in
// MainAgentTools only: workers get their per-intent context from the engine and
// must not wander the graph (tools_insert.go WorkerTools 주석). Excludes
// still-open intents (not yet run → no process to inspect).
func (t *ToolSet) listWorkerTraces() actool.CoreTool {
	return t.readExpTool("list_worker_traces",
		"[일반적으로 권장하지 않음: 시스템이 이미 대부분의 정보를 제공함] 이 작업에서 [이미 실행한 work(의도)] 인덱스 나열: intent_id + 한 줄 방향(summary) + 상태."+
			"당신(mainagent/planner 관점)은 보통 graph_overview에서 전역을 이미 볼 수 있습니다. work별 실행 과정을 하나씩 복기해야 할 때는, 이를 사용해 먼저 살펴볼 만한 work가 무엇인지 찾아낸 뒤——get_worker_trace(intent_id)로 그 단계를 보고, get_worker_trace(intent_id, step_ids=[...])로 상세를 가져오세요."+
			"실행된 항목만 나열(running/done/exhausted/blocked/stopped), 아직 실행되지 않은 open은 제외.",
		obj(map[string]any{
			"q":     str("summary 키워드로 필터링(선택 사항)"),
			"limit": intp("반환 상한, 기본 50 (선택 사항)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Q     string `json:"q"`
				Limit int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			limit := a.Limit
			if limit <= 0 {
				limit = 50
			}
			all, err := t.ts.ListByKindWithSources(db.KindIntent, 500)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Q))
			out := make([]map[string]any, 0, limit)
			for _, n := range all {
				if n.Inherited && n.State == "running" {
					continue
				}
				switch n.State {
				case "running", "done", "exhausted", "blocked", "stopped": // has run → has a process
				default:
					continue
				}
				var p map[string]any
				_ = json.Unmarshal(n.Payload, &p)
				summary, _ := p["summary"].(string)
				if q != "" && !strings.Contains(strings.ToLower(summary), q) {
					continue
				}
				item := map[string]any{"intent_id": n.ID, "summary": summary, "state": n.State}
				if n.Inherited {
					inheritedMap(item, n.SourceTaskID)
				}
				out = append(out, item)
				if len(out) >= limit {
					break
				}
			}
			return jsonResult(map[string]any{"works": out})
		})
}

// PlannerTools is the read + intent-generation + goal-judgement tool set.
func (t *ToolSet) PlannerTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		// cold-digest §6.1: restore folded cold nodes (digest body → members → detail).
		t.expandDigest(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.listGoals(), t.addIntent(), t.retireIntent(), t.proveGoal(), t.goalMet(),
		t.killWorkTool(), t.steerWorkTool(),
		// report_finding: 계획 상황 판단 중 자체적으로 취약점이 확인되면 바로 등록할 수 있습니다(worker와 같은 도구).
		t.addFinding(),
		// list_companies: 기업 목록 + scope + 자산 수 조회(company_id 획득 / 소속 범위 이해).
		t.listCompanies(),
		// list_assets: 계획 시 DSL로 전체 자산 라이브러리를 검색합니다(list_untested_assets의 "범위 내 미테스트" 관점과 함께,
		// "도메인/지문/포트/상태 코드 등의 조건으로 전체 라이브러리에서 조회"하는 기능을 추가).
		t.listAssets(),
		// add_company_scope: 계획 시 도메인/IP/CIDR/ICP/키워드를 특정 회사의 자산 범위에 포함할 수 있습니다(일치하는 자산 자동 클레임).
		t.addCompanyScope(),
		// add_task_scope: 전체 루트 도메인/전체 회사/특정 서브도메인/IP를 이 작업의 테스트 범위(커버리지 분모)에 능동적으로 포함한다.
		t.addTaskScope(),
		// list_untested_assets: 필요 시 이 작업 범위 내 미테스트 자산을 조회하고(유형+페이지네이션), 보충 테스트 여부를 스스로 결정합니다.
		t.listUntestedAssets(),
		// 화이트박스 진입점(v0.9.86): 플래너가 먼저 저장소 맵을 보고 방향을 정하며, 스캔을 직접 실행하지 않습니다.
		t.repoMap(),
		// 출하 전 점검(v0.9.86): planner/main 사용 가능, worker는 제공하지 않음.
		t.triageFindingTool(),
		// search_vulns / get_vuln: 대상 구성 요소를 식별한 뒤 공개된 알려진 취약점(NVD+KEV)을 조회하고,
		// 계획 단계에서 '바로 이용 가능한 방향'을 todolist에 넣습니다.
		t.searchVulns(), t.getVuln(), t.getPoc(), t.scanWithNuclei(), t.netContext(),
		// search_experience(v0.4.103): 필요 시 최종 상태 경험과 작업 간 playbook을 검색합니다.
		t.searchExperience(),
		// kb_search / kb_get / kb_mark_used: 작업 간 실전 지식 베이스(내장/수동 채택 항목).
		t.kbSearch(), t.kbGet(), t.kbMarkUsed(),
		// listener_*: 콜백 수신기(레드팀 C2 프런트엔드) — start/stop은 ask 승인을 거치고, sessions는 읽기 전용.
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		// oast_token / oast_poll: 대역 외 콜백 감지(블라인드 SSRF/XXE/무응답 인젝션의 확정적 증거).
		// 리스너는 서버 측에서 시작할 때 켜집니다(loopback에만 바인딩), token 발행/폴링에는 승인이 필요 없습니다.
		t.oastToken(), t.oastPoll(),
		// auth_request: 자산에 등록된 자격 증명으로 인증된 요청을 구성합니다(측면 이동/권한 초과 검증의 전제).
		t.authRequest(),
		// diff_responses: 두 응답의 구조적 차이 비교(권한 초과/열거 가능/상태 머신 세 부류의 공통 기반).
		t.diffResponses(),
		// api_contract: 대상이 노출한 API 계약 파일을 읽어 크롤러보다 정확한 인터페이스 목록을 얻습니다.
		t.apiContractTool(),
		// search_recent_critical: 【시간】 기준으로 최근 공개된 고위험 취약점을 조회한다(구성 요소 이름/CVE 번호를 미리 알 필요 없음).
		t.searchRecentCritical(),
		// evidence_check（v0.4.71）: 기획 단계에서 고/위험 취약점 증거가 피해 결론을 뒷받침하기에 충분한지 재검토합니다.
		t.evidenceCheck(),
		t.auditFindingTool(),
		t.validateFinding(),
		t.readOutput(),
	}
}

// stallOverview는 이 작업의 "한계 수익" 상황을 계산한다: 최근 산출 라운드가 몇 번째 라운드인지,
// 지금까지 몇 라운드 동안 새 fact/finding 없음(산출물 0이면 정지). activity의 round/result를 읽는다
// 파이프라인은 SQL에서 한 번에 계산되며, per-turn 오버헤드는 탐색 그래프 EXPLAIN의 통제 가능 범위에 있습니다.
// nil을 반환하는 것도 의미가 있다: 작업이 아직 초기라 마무리를 논할 규모가 아니다.
func (t *ToolSet) stallOverview() map[string]any {
	rounds, recentNew, openCnt, err := t.ts.StallOverview()
	if err != nil {
		return nil
	}
	out := map[string]any{"planner_rounds": rounds}
	if rounds < 5 {
		// 앞선 몇 라운드는 아직 기반을 다지는 중이라 한계 수익을 논하기엔 너무 이릅니다
		return out
	}
	out["new_facts_findings_6h"] = recentNew
	out["open_intents_now"] = openCnt
	// 힌트 플래그: 신규 산출물 0 + open 없음 → 마무리 권장
	if recentNew == 0 && openCnt == 0 {
		out["hint"] = "최근 6시간 동안 새로운 fact/finding이 없고 open 의도도 없음 — 한계 수익이 소진되었을 수 있습니다. 대상이 정말로 최선을 다했다면," +
			"goal_met으로 마무리(reason에 한계 효용 소진을 솔직히 요약); 미검증 방향이 남아 있으면 계속 의도 발행."
	}
	return out
}
