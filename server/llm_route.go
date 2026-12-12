package server

import (
	"encoding/json"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// Read-only LLM route projection. Two independent layers are shown side by side
// and never conflated:
//
//  1. Task chain (explicit user order, quota-only advancement, DB cursor is the
//     only authority).
//  2. Provider pool (is_default / priority DESC / id ASC, circuit breaker, used
//     only by the global path and — when enabled — bound-profile fallback).
//
// The view never builds a provider, never selects from the pool, and never reads
// or echoes a key/base_url/proxy. Static availability is "configuration is
// complete", not "the endpoint works".
//
// A task-scoped view additionally reports last_used: the newest llm_usage row for
// the lane that actually serves the agent. That ledger is the only source of
// "what was really used" — it covers one task's planner/worker/mainagent lanes
// only, and it stores profile_name, never effort. The same profile can run at a
// different effort without any profile_name change, so effort CANNOT be
// recovered from it; see lastUsedNote.

type llmRouteProfile struct {
	ID                 int64  `json:"id"`
	Name               string `json:"name"`
	Format             string `json:"format"`
	Model              string `json:"model"`
	Priority           int    `json:"priority"`
	PoolExclude        bool   `json:"pool_exclude"`
	HasKey             bool   `json:"has_key"`
	Availability       string `json:"availability"`
	AvailabilityReason string `json:"availability_reason,omitempty"`
	Effort             string `json:"effort,omitempty"`
	EffortSource       string `json:"effort_source,omitempty"`
}

// llmRouteLastUsed is the newest llm_usage row for the lane that actually serves
// this agent on the requested task. It is observed history, not configuration:
// the fields are what the ledger recorded, not what the chain is set to.
type llmRouteLastUsed struct {
	Worker      string `json:"worker"`
	ProfileName string `json:"profile_name,omitempty"`
	Model       string `json:"model,omitempty"`
	Status      string `json:"status,omitempty"`
	At          string `json:"at,omitempty"`
}

type llmRouteLayer struct {
	Layer     string           `json:"layer"` // pin | agent_binding | task_chain | global_profile | environment
	AppliesTo string           `json:"applies_to,omitempty"`
	Hit       bool             `json:"hit"`
	Profile   *llmRouteProfile `json:"profile,omitempty"`
	Reason    string           `json:"reason,omitempty"`
}

type llmRouteChainEntry struct {
	ProfileID   int64            `json:"profile_id"`
	Position    int              `json:"position"`
	Status      string           `json:"status"`
	IsCursor    bool             `json:"is_cursor"`
	LastError   string           `json:"last_error,omitempty"`
	ExhaustedAt *time.Time       `json:"exhausted_at,omitempty"`
	Profile     *llmRouteProfile `json:"profile,omitempty"`
}

type llmRoutePool struct {
	Enabled      bool                  `json:"enabled"`
	BindFallback bool                  `json:"bind_fallback"`
	Order        string                `json:"order"`
	Wraps        string                `json:"wraps"`
	Members      []LLMPoolMemberStatus `json:"members"`
	Note         string                `json:"note"`
}

type llmRoutePolicy struct {
	Trigger           string `json:"trigger"`
	DoesNotTrigger    string `json:"does_not_trigger"`
	AdvanceRule       string `json:"advance_rule"`
	SameProviderRetry string `json:"same_provider_retry"`
	PoolSelection     string `json:"pool_selection"`
}

type llmRouteTransition struct {
	ID        int64            `json:"id"`
	TaskID    string           `json:"task_id"`
	CreatedAt string           `json:"created_at"`
	Kind      string           `json:"kind"`
	Mode      string           `json:"mode"`
	Reason    string           `json:"reason,omitempty"`
	Summary   string           `json:"summary,omitempty"`
	IsError   bool             `json:"is_error"`
	Previous  *llmAuditProfile `json:"previous,omitempty"`
	Next      *llmAuditProfile `json:"next,omitempty"`
}

type llmRouteHistory struct {
	Scope          string               `json:"scope"`
	State          string               `json:"state"` // ok | no_records | error
	Error          string               `json:"error,omitempty"`
	Items          []llmRouteTransition `json:"items"`
	HasMore        bool                 `json:"has_more"`
	EarliestCursor int64                `json:"earliest_cursor,omitempty"`
	SnapshotCursor int64                `json:"snapshot_cursor,omitempty"`
	RetentionNote  string               `json:"retention_note,omitempty"`
}

type llmRouteRole struct {
	AgentKey     string `json:"agent_key"`
	Source       string `json:"source"`
	Available    bool   `json:"available"`
	Availability string `json:"availability,omitempty"`
	Reason       string `json:"reason,omitempty"`
	ProfileID    *int64 `json:"profile_id,omitempty"`
	Name         string `json:"name,omitempty"`
	Format       string `json:"format,omitempty"`
	Model        string `json:"model,omitempty"`
	Effort       string `json:"effort,omitempty"`
	EffortSource string `json:"effort_source,omitempty"`
}

type llmRouteAgent struct {
	Key     string `json:"key"`
	Name    string `json:"name"`
	Kind    string `json:"kind"`
	Binding *int64 `json:"binding"`
}

type llmRouteTaskRef struct {
	ID             string `json:"id"`
	Name           string `json:"name,omitempty"`
	Status         string `json:"status,omitempty"`
	CreatedAt      int64  `json:"created_at,omitempty"`
	FailoverState  string `json:"failover_state,omitempty"`
	FailoverReason string `json:"failover_reason,omitempty"`
}

type agentLLMRoute struct {
	Scope          string                  `json:"scope"` // task | static
	Agent          llmRouteAgent           `json:"agent"`
	Task           *llmRouteTaskRef        `json:"task,omitempty"`
	Precedence     []llmRouteLayer         `json:"precedence"`
	Roles          map[string]llmRouteRole `json:"roles"`
	Chain          []llmRouteChainEntry    `json:"chain"`
	ActiveProfile  *int64                  `json:"active_profile_id,omitempty"`
	LastUsed       *llmRouteLastUsed       `json:"last_used,omitempty"`
	FailoverState  string                  `json:"failover_state,omitempty"`
	FailoverReason string                  `json:"failover_reason,omitempty"`
	Pool           llmRoutePool            `json:"pool"`
	Policy         llmRoutePolicy          `json:"failover_policy"`
	History        llmRouteHistory         `json:"history"`
	HistoryNote    string                  `json:"history_note,omitempty"`
	Tasks          []llmRouteTaskRef       `json:"tasks"`
	ObservedAt     string                  `json:"observed_at"`
	Warnings       []string                `json:"warnings"`
}

// lastUsedNote is the human-readable boundary of the last_used projection. It
// must not claim more than the ledger proves: three lanes, no effort dimension.
const lastUsedNote = "최근 실제 사용된 구성은 llm_usage 기록에서 가져오며, 해당 작업의 planner/worker/mainagent 세 레인만 포함합니다. 동일 구성의 effort가 다르면 profile_name에 반영되지 않으므로 해당 테이블에서 effort를 복원할 수 없습니다."

func (s *Server) pgAgentLLMRoute(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	limit := 50
	if raw := strings.TrimSpace(r.URL.Query().Get("limit")); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n <= 0 {
			writeErr(w, 400, "limit은 양의 정수여야 합니다")
			return
		}
		if n > 200 {
			n = 200
		}
		limit = n
	}
	var before int64
	if raw := strings.TrimSpace(r.URL.Query().Get("before")); raw != "" {
		n, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || n < 0 {
			writeErr(w, 400, "before는 음수가 아닌 정수여야 합니다")
			return
		}
		before = n
	}

	var task *Task
	if raw := strings.TrimSpace(r.URL.Query().Get("task_id")); raw != "" {
		id, err := parseTaskID(raw)
		if err != nil {
			writeErr(w, 400, "task_id는 양의 정수여야 합니다")
			return
		}
		t, found := s.m.Task(strconv.FormatInt(id, 10))
		if !found || t == nil {
			// Archived tasks are removed from the manager, so their activity and
			// cursor are gone; 404 is the honest answer rather than an empty view.
			writeErr(w, 404, "작업이 존재하지 않거나 보관되었습니다")
			return
		}
		task = t
	}

	route, err := s.buildAgentLLMRoute(pg, a, task, limit, before)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, route)
}

func (s *Server) buildAgentLLMRoute(pg *db.DB, a *db.Agent, task *Task, limit int, before int64) (*agentLLMRoute, error) {
	warnings := []string{}
	profiles, err := pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	presence, err := pg.ProfileKeyPresence()
	if err != nil {
		warnings = append(warnings, "LLM 구성의 키 상태를 읽지 못해 가용성이 부정확할 수 있습니다")
		presence = map[int64]bool{}
	}
	byID := make(map[int64]*db.LLMProfile, len(profiles))
	var globalID *int64
	for _, p := range profiles {
		byID[p.ID] = p
		if p.IsDefault {
			id := p.ID
			globalID = &id
		}
	}
	overrides, err := pg.EffortOverrides(a.Key)
	if err != nil {
		warnings = append(warnings, "해당 Agent의 effort 오버라이드를 읽지 못해 설정 자체의 강도를 표시합니다")
		overrides = map[int64]db.AgentProfileEffort{}
	}
	overrideVals := make(map[int64]string, len(overrides))
	for id, ov := range overrides {
		overrideVals[id] = ov.ReasoningEffort
	}

	profileView := func(agentKey string, p *db.LLMProfile) *llmRouteProfile {
		if p == nil {
			return nil
		}
		avail, reason := staticProfileAvailability(p, presence[p.ID])
		effort, source := ResolveEffort(agentKey, p, overrideVals)
		return &llmRouteProfile{
			ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model,
			Priority: p.Priority, PoolExclude: p.PoolExclude, HasKey: presence[p.ID],
			Availability: avail, AvailabilityReason: reason,
			Effort: effort, EffortSource: string(source),
		}
	}

	// Task chain + cursor (same statement → one snapshot).
	var chain []llmRouteChainEntry
	var activeID *int64
	var lastUsed *llmRouteLastUsed
	failoverState, failoverReason := "default", ""
	if task != nil {
		taskNum, _ := parseTaskID(task.ID)
		legacy, active, _, rows, err := pg.TaskLLMContext(taskNum)
		_ = legacy
		if err != nil {
			warnings = append(warnings, "작업 LLM 설정 체인 읽기 실패")
		}
		activeID = active
		for _, row := range rows {
			chain = append(chain, llmRouteChainEntry{
				ProfileID: row.ProfileID, Position: row.Position, Status: row.Status,
				IsCursor:  active != nil && row.ProfileID == *active && row.Status == "ready",
				LastError: sanitizeRouteError(row.LastError), ExhaustedAt: row.ExhaustedAt,
				Profile: profileView(a.Key, byID[row.ProfileID]),
			})
		}
		if len(chain) == 0 {
			chain = []llmRouteChainEntry{}
		}
		// Derive state from the same DB snapshot the chain came from (not the
		// in-memory mirror), so the two halves of this response cannot disagree.
		if len(chain) > 0 {
			var latest *llmRouteChainEntry
			activeReady := false
			for i := range chain {
				if activeID != nil && chain[i].ProfileID == *activeID && chain[i].Status == "ready" {
					activeReady = true
				}
				if chain[i].ExhaustedAt != nil && (latest == nil || chain[i].ExhaustedAt.After(*latest.ExhaustedAt)) {
					latest = &chain[i]
				}
			}
			if !activeReady {
				failoverState = "chain_exhausted"
			} else {
				failoverState = "ready"
			}
			if latest != nil {
				failoverReason = sanitizeRouteError(latest.LastError)
			}
		}
		// Last actual use, read from the always-on llm_usage ledger (separate
		// statement from the chain snapshot above). Only the three task lanes are
		// queried: the ledger has no other lane for this task, and it records
		// profile_name/model — never effort.
		usage, usageErr := pg.LatestTaskUsageProfile(task.ID, []string{"planner", "worker", "mainagent"})
		if usageErr != nil {
			// Do not swallow: silently reporting "no calls" is a different fact
			// from "the read failed".
			warnings = append(warnings, "최근 실제 사용 기록을 불러오지 못했습니다")
			lastUsed = nil
		} else {
			var pick *db.TaskUsageProfile
			if p, ok := usage[a.Key]; ok {
				// The agent's own lane, when it is one of the three.
				pick = &p
			} else if a.Key != "planner" && a.Key != "worker" && a.Key != "mainagent" {
				// Custom / non-lane agents have no row of their own; their calls
				// run on the worker lane.
				if p, ok := usage["worker"]; ok {
					pick = &p
				}
			} else if p, ok := usage["planner"]; ok {
				// Lane agent without its own row: planner is the lane whose
				// calls dominate non-intent traffic.
				pick = &p
			}
			if pick != nil {
				lastUsed = &llmRouteLastUsed{
					Worker:      pick.Worker,
					ProfileName: pick.ProfileName,
					Model:       pick.Model,
					Status:      pick.Status,
					At:          pick.At.UTC().Format(time.RFC3339),
				}
			}
		}
	} else {
		chain = []llmRouteChainEntry{}
	}

	// Precedence, top to bottom.
	// A layer is "hit" only when the runtime could actually use it: the profile
	// exists AND its static availability is ok. A binding to a keyless or malformed
	// profile falls through at runtime, so claiming a hit would be a lie.
	hitOf := func(p *db.LLMProfile) bool {
		if p == nil {
			return false
		}
		avail, _ := staticProfileAvailability(p, presence[p.ID])
		return avail == "ok"
	}
	precedence := []llmRouteLayer{}
	if pin := s.m.CompactorProfileID(); pin > 0 {
		pp := byID[pin]
		precedence = append(precedence, llmRouteLayer{
			Layer: "pin", AppliesTo: "compactor", Hit: hitOf(pp), Profile: profileView("", pp),
			Reason: "컨텍스트 압축기만 고정합니다. 해당 Agent의 주 호출에는 영향을 주지 않으며, effort는 설정 자체 값을 따릅니다",
		})
	} else {
		precedence = append(precedence, llmRouteLayer{Layer: "pin", AppliesTo: "compactor", Hit: false, Reason: "압축기 전용 설정이 설정되지 않았습니다"})
	}
	if a.LLMProfileID != nil {
		pp := byID[*a.LLMProfileID]
		reason := ""
		if !hitOf(pp) {
			reason = "바인딩된 설정은 현재 사용할 수 없어 런타임에 작업 체인/전역으로 폴백됩니다"
		}
		precedence = append(precedence, llmRouteLayer{Layer: "agent_binding", Hit: hitOf(pp), Profile: profileView(a.Key, pp), Reason: reason})
	} else {
		precedence = append(precedence, llmRouteLayer{Layer: "agent_binding", Hit: false, Reason: "이 Agent에는 LLM 구성이 연결되어 있지 않습니다"})
	}
	if task != nil && len(chain) > 0 {
		pp := byID[ptrValue(activeID)]
		hit := activeID != nil && hitOf(pp)
		reason := ""
		if !hit {
			if activeID == nil {
				reason = "작업 구성 체인이 소진되었습니다(커서가 비어 있음)"
			} else {
				reason = "커서가 가리키는 구성은 현재 사용할 수 없습니다"
			}
		}
		precedence = append(precedence, llmRouteLayer{Layer: "task_chain", Hit: hit, Profile: profileView(a.Key, pp), Reason: reason})
	} else {
		precedence = append(precedence, llmRouteLayer{Layer: "task_chain", Hit: false, Reason: "작업에 구성 체인이 설정되지 않음"})
	}
	if globalID != nil {
		pp := byID[*globalID]
		reason := ""
		if !hitOf(pp) {
			reason = "활성화 구성은 현재 사용할 수 없습니다"
		}
		precedence = append(precedence, llmRouteLayer{Layer: "global_profile", Hit: hitOf(pp), Profile: profileView(a.Key, pp), Reason: reason})
	} else {
		precedence = append(precedence, llmRouteLayer{Layer: "global_profile", Hit: false, Reason: "활성화된 LLM 구성이 없습니다"})
	}
	envHit := globalID == nil && s.llmOn
	envReason := "활성화된 구성이 있으면 사용되지 않습니다"
	switch {
	case envHit:
		envReason = "환경 변수/내장 구성 사용"
	case globalID == nil:
		envReason = "활성 구성이 없고 환경 변수 LLM이 설정되지 않았습니다"
	}
	precedence = append(precedence, llmRouteLayer{Layer: "environment", Hit: envHit, Reason: envReason})

	// Per-role resolution (static only; no provider is built).
	roles := map[string]llmRouteRole{}
	for _, role := range []string{"mainagent", "planner", "worker", "goals", "chat"} {
		cl, aid := len(chain), activeID
		if role == "chat" {
			// 대화는 작업 위에서 실행되지 않습니다: 세션 pin → Agent 바인딩 → 전역, 작업 구성 체인을 읽지 않습니다.
			cl, aid = 0, nil
		}
		roles[role] = s.staticRoleRoute(pg, role, cl, aid, byID, presence, globalID)
	}

	route := &agentLLMRoute{
		Scope:      "static",
		Agent:      llmRouteAgent{Key: a.Key, Name: a.Name, Kind: map[bool]string{true: "builtin", false: "custom"}[a.Builtin], Binding: a.LLMProfileID},
		Task:       taskRef(task),
		Precedence: precedence, Roles: roles, Chain: chain, ActiveProfile: activeID,
		LastUsed:      lastUsed,
		FailoverState: failoverState, FailoverReason: failoverReason,
		Pool: s.routePool(),
		Policy: llmRoutePolicy{
			Trigger:           "'할당량 소진'(provider가 할당량 부족을 명확히 반환)인 경우에만 작업 구성 체인을 진행",
			DoesNotTrigger:    "429/401/403, 네트워크 오류, 5xx는 작업 체인을 진행시키지 않습니다(같은 체인에서는 재시도 정책에 따라 처리).",
			AdvanceRule:       "position이 더 크고 status=ready인 최소 position으로 전진; 후보가 없으면 커서를 비우고 체인 소진으로 표시",
			SameProviderRetry: "동일 provider 재시도 및 thinking 다운그레이드는 로그만 기록하고 감사 이벤트는 기록하지 않음",
			PoolSelection:     "provider 풀은 별도로 경로를 선택합니다: 활성 설정이 우선이며, 그다음 priority DESC / id ASC; 서킷 브레이커 쿨다운 중인 멤버는 건너뜁니다. 작업 체인은 이 풀을 통과하지 않습니다",
		},
		Tasks:      s.routeTaskRefs(20),
		ObservedAt: time.Now().UTC().Format(time.RFC3339),
		Warnings:   warnings,
	}
	route.History = s.routeHistory(task, limit, before)
	if task != nil {
		route.Scope = "task"
		route.HistoryNote = lastUsedNote
		// Static snapshot and history are separate reads; say so when the two
		// disagree rather than pretending they are one transaction.
		if len(route.History.Items) > 0 {
			// Items are newest-first: the cursor must agree with the LATEST event.
			// An exhausted event (Next==nil) expects an empty cursor; a non-empty
			// cursor after it is just as inconsistent as a wrong profile id.
			last := route.History.Items[0]
			mismatch := false
			if last.Next == nil {
				mismatch = route.ActiveProfile != nil
			} else {
				mismatch = route.ActiveProfile == nil || last.Next.ID != *route.ActiveProfile
			}
			if mismatch {
				route.Warnings = append(route.Warnings, "커서가 마지막 리다이렉트 기록과 불일치: 동시 수정이 있거나 이후 태스크 구성 체인을 편집했을 수 있음")
			}
		}
	}
	if route.History.State == "error" {
		route.Warnings = append(route.Warnings, "라우팅 감사 읽기 실패; 정적 계층은 여전히 유효하지만 런타임 이력은 사용할 수 없습니다")
	}
	return route, nil
}

func (s *Server) staticRoleRoute(pg *db.DB, role string, chainLen int, activeID *int64, byID map[int64]*db.LLMProfile, presence map[int64]bool, globalID *int64) llmRouteRole {
	out := llmRouteRole{AgentKey: role, Source: "none"}
	var p *db.LLMProfile
	if a, err := pg.GetAgentByKey(role); err == nil && a != nil && a.LLMProfileID != nil {
		out.Source, p = "agent_binding", byID[*a.LLMProfileID]
	} else if chainLen > 0 {
		if activeID == nil {
			out.Source, out.Available, out.Reason = "task_chain", false, "작업 구성 체인이 소진되었습니다"
			return out
		}
		out.Source, p = "task_chain", byID[*activeID]
	} else if globalID != nil {
		out.Source, p = "global_profile", byID[*globalID]
	} else {
		out.Source, out.Available = "environment", s.llmOn
		if !s.llmOn {
			out.Reason = "사용 가능한 전역 LLM이 구성되지 않았습니다"
		}
		return out
	}
	if p == nil {
		out.Reason = "파싱된 LLM 설정이 존재하지 않습니다"
		return out
	}
	avail, reason := staticProfileAvailability(p, presence[p.ID])
	out.ProfileID = &p.ID
	out.Name, out.Format, out.Model = p.Name, p.Format, p.Model
	out.Availability, out.Reason = avail, reason
	out.Available = avail == "ok"
	out.Effort, out.EffortSource = s.resolveEffort(role, p)
	return out
}

func staticProfileAvailability(p *db.LLMProfile, hasKey bool) (string, string) {
	if p == nil {
		return "invalid_config", "설정이 존재하지 않습니다"
	}
	if !hasKey {
		return "missing_key", "API Key가 설정되지 않아 런타임에서 사용할 수 없습니다"
	}
	if strings.TrimSpace(p.Model) == "" {
		return "invalid_config", "모델 미입력"
	}
	switch p.Format {
	case "openai", "anthropic", "openai-responses":
	default:
		return "invalid_config", "알 수 없는 인터페이스 형식"
	}
	if p.BaseURL != "" {
		if u, err := url.Parse(p.BaseURL); err != nil || u.Scheme == "" || u.Host == "" {
			return "invalid_config", "Base URL을 파싱할 수 없음"
		}
	}
	return "ok", "구성 완료(연결성 미검증)"
}

func (s *Server) routePool() llmRoutePool {
	members := s.poolMemberStatuses()
	for i := range members {
		members[i].LastError = sanitizeRouteError(members[i].LastError)
	}
	enabled := s.m != nil && s.m.LLMPoolEnabled()
	bindFallback := s.m != nil && s.m.LLMPoolBindFallback()
	wraps := "global"
	if enabled && bindFallback {
		wraps = "global+binding"
	}
	return llmRoutePool{
		Enabled: enabled, BindFallback: bindFallback,
		Order: "활성 구성 우선, 이후 priority DESC / id ASC; 서킷 브레이커 쿨다운 중인 멤버는 건너뜁니다",
		Wraps: wraps, Members: members,
		Note: "pool은 전역 활성화 경로에만 사용됩니다(bind_fallback 활성화 시 바인딩 경로도 지원). 작업 구성 체인은 이를 거치지 않으며 priority/pool_exclude는 작업 체인 순서에 영향을 주지 않습니다",
	}
}

func (s *Server) routeTaskRefs(limit int) []llmRouteTaskRef {
	if s.m == nil {
		return []llmRouteTaskRef{}
	}
	all := s.m.List()
	out := make([]llmRouteTaskRef, 0, limit)
	// Manager.List() puts pinned tasks first; the selector promises the newest
	// tasks, so pinned-but-old entries must not crowd out recent ones.
	for _, t := range all {
		if t == nil {
			continue
		}
		out = append(out, *taskRef(t))
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].CreatedAt > out[j].CreatedAt })
	if len(out) > limit {
		out = out[:limit]
	}
	return out
}

func taskRef(t *Task) *llmRouteTaskRef {
	if t == nil {
		return nil
	}
	return &llmRouteTaskRef{
		ID: t.ID, Name: t.Name, Status: t.Status, CreatedAt: t.CreatedAt,
		FailoverState: t.LLMFailoverState, FailoverReason: sanitizeRouteError(t.LLMFailoverReason),
	}
}

func (s *Server) routeHistory(task *Task, limit int, before int64) llmRouteHistory {
	const note = "할당량 소진으로 인한 자동 전환, 수동 전환 및 체인 소진만 기록합니다. 동일 provider 재시도, thinking 다운그레이드, 풀 내 이동은 감사에 기록하지 않습니다. 기록이 없다고 전환한 적이 없다는 뜻은 아닙니다."
	if task != nil {
		return s.historyForTask(task, limit, before, note)
	}
	return s.recentHistory(limit, before, note)
}

func (s *Server) historyForTask(t *Task, limit int, before int64, note string) llmRouteHistory {
	out := llmRouteHistory{Scope: "task", State: "no_records", Items: []llmRouteTransition{}, RetentionNote: note}
	if t.Store == nil {
		out.State, out.Error = "error", "작업에 사용 가능한 탐색 스토리지가 없습니다"
		return out
	}
	maxID, err := t.Store.ActivityMaxID()
	if err != nil {
		out.State, out.Error = "error", sanitizeRouteError(err.Error())
		return out
	}
	out.SnapshotCursor = maxID
	items, hasMore, err := t.Store.ActivityPage(db.ActivitySessionFilter{Kinds: []string{"llm_switch", "llm_failover"}}, before, limit)
	if err != nil {
		out.State, out.Error = "error", sanitizeRouteError(err.Error())
		return out
	}
	out.Items = transitionsFrom(items, t.ID)
	// ActivityPage returns ascending id order; the view (and the cross-task
	// branch below) presents newest first so "load earlier" prepends older rows.
	for i, j := 0, len(out.Items)-1; i < j; i, j = i+1, j-1 {
		out.Items[i], out.Items[j] = out.Items[j], out.Items[i]
	}
	out.HasMore = hasMore
	if len(out.Items) > 0 {
		out.EarliestCursor = out.Items[len(out.Items)-1].ID
		out.State = "ok"
	}
	return out
}

// recentHistory merges the same two event kinds across the most recent live
// tasks. It is explicitly a cross-task view of task-level transitions — there is
// no process-wide pool-transition audit to show.
//
// has_more is reported as a LOWER BOUND: each task contributes its own newest
// page, so when any task still holds an older page an older global event may
// exist. Saying true (when any task had more) is honest; the cursor to fetch it
// is the merged newest-first list's oldest id, which the client passes back.
func (s *Server) recentHistory(limit int, before int64, note string) llmRouteHistory {
	out := llmRouteHistory{Scope: "recent_tasks", State: "no_records", Items: []llmRouteTransition{}, RetentionNote: note}
	tasks := s.m.List()
	// Manager.List() puts pinned tasks first; trim by creation time so an old
	// pinned task cannot crowd out a newer one (same rule as routeTaskRefs).
	sort.SliceStable(tasks, func(i, j int) bool { return tasks[i].CreatedAt > tasks[j].CreatedAt })
	if len(tasks) > 20 {
		tasks = tasks[:20]
	}
	all := []llmRouteTransition{}
	anyMore := false
	for _, t := range tasks {
		if t.Store == nil {
			continue
		}
		items, more, err := t.Store.ActivityPage(db.ActivitySessionFilter{Kinds: []string{"llm_switch", "llm_failover"}}, before, limit)
		if err != nil {
			out.State, out.Error = "error", sanitizeRouteError(err.Error())
			return out
		}
		anyMore = anyMore || more
		all = append(all, transitionsFrom(items, t.ID)...)
	}
	sort.Slice(all, func(i, j int) bool { return all[i].ID > all[j].ID })
	if len(all) > limit {
		all = all[:limit]
	}
	out.Items = all
	out.HasMore = anyMore
	// Cross-task merging is approximate: each task contributes its own newest
	// page. has_more=true there means "some task has older rows", not "the exact
	// next page is one click away".
	out.RetentionNote = note + " 작업 간 병합은 근사 뷰로 처리: 각 작업은 자신의 최근 페이지 하나만 가져옴; “더 이전 로드”는 현재 가장 오래된 이벤트를 커서로 하여 한 번 더 가져오며, 엄격한 연속성은 보장하지 않음."
	if len(all) > 0 {
		out.EarliestCursor = all[len(all)-1].ID
		out.State = "ok"
	}
	return out
}

func transitionsFrom(items []db.Activity, taskID string) []llmRouteTransition {
	out := make([]llmRouteTransition, 0, len(items))
	for _, a := range items {
		var meta llmActivityMetadata
		_ = json.Unmarshal(a.Metadata, &meta)
		tr := meta.LLMTransition
		out = append(out, llmRouteTransition{
			ID: a.ID, TaskID: taskID, CreatedAt: a.CreatedAt.UTC().Format(time.RFC3339),
			Kind: a.Kind, Mode: tr.Mode, Reason: sanitizeRouteError(tr.Reason), Summary: sanitizeRouteError(a.Summary),
			IsError: a.IsError || a.Kind == "llm_failover", Previous: tr.Previous, Next: tr.Next,
		})
	}
	return out
}

func ptrValue(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}

// sanitizeRouteError truncates and masks the shapes that commonly carry secrets
// in provider error strings. Matching is done case-insensitively on the ORIGINAL
// text (a lowercased copy's indices do not map back once Unicode case folding
// changes byte length).
func sanitizeRouteError(in string) string {
	if in == "" {
		return ""
	}
	out := in
	for _, rule := range routeSecretPatterns {
		out = rule.re.ReplaceAllString(out, rule.repl)
	}
	if r := []rune(out); len(r) > 500 {
		out = string(r[:500]) + "…"
	}
	return out
}

var routeSecretPatterns = []struct {
	re   *regexp.Regexp
	repl string
}{
	// Ordered rules; every one must handle the quoted-key form too: provider
	// error bodies are usually JSON ({"api_key":"..."}), so a rule that only
	// accepts bare `key=value` leaves the secret in place.
	{regexp.MustCompile(`(?i)bearer\s+["']?[^\s"',;}]+`), "Bearer ***"},
	{regexp.MustCompile(`(?i)basic\s+[A-Za-z0-9+/=]{8,}`), "Basic ***"},
	{regexp.MustCompile(`(?i)sk-[A-Za-z0-9_-]+`), "sk-***"},
	{regexp.MustCompile(`(?i)(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd)["']?\s*[=:]\s*["']?[^\s&"',;}]+`), "$1=***"},
	{regexp.MustCompile(`(?i)(api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|secret|password|passwd)%3d[^&\s"']*`), "$1%3D***"},
	{regexp.MustCompile(`://[^/@\s]+@`), "://***@"},
}
