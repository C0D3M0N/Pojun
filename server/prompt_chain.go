package server

import (
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/skill"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/traffic"
)

// The read-only prompt assembly view. It deliberately projects configuration +
// cached MCP metadata only: no provider is built, no MCP server is dialed, and
// runtime-only segments are listed by name/gate with no fabricated body.

// errInvalidPromptProfileID is returned for a malformed ?profile_id= value, so
// the handler can answer 400 instead of a server error.
var errInvalidPromptProfileID = errors.New("profile_id 형식 오류")

type promptChainSegment struct {
	Key         string `json:"key"`
	Title       string `json:"title"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	SourceLabel string `json:"source_label"`
	Editable    bool   `json:"editable"`
	Gate        string `json:"gate,omitempty"`
	Present     bool   `json:"present"`
	Available   bool   `json:"available"`
	Reason      string `json:"reason,omitempty"`
	Order       int    `json:"order"`
	Chars       int    `json:"chars"`
	Text        string `json:"text"`
}

type promptChainLLM struct {
	// ProfileID is the resolved profile (preview/binding/global), even when its
	// prompt is inactive; PromptActive reports the overlay separately.
	ProfileID   *int64 `json:"profile_id"`
	Name        string `json:"name"`
	Model       string `json:"model"`
	Format      string `json:"format"`
	Source      string `json:"source"`
	SourceLabel string `json:"source_label"`
	// PromptScope says where the effective prompt comes from. The effective
	// fields below (PromptMode/PromptChars) describe the override when one is
	// present, otherwise the profile default.
	//   agent_override           — 이 Agent 재정의(재정의는 항상 적용되며 상속 스위치 제한을 받지 않음)
	//   agent_disabled           — 이 Agent가 명시적으로 꺼짐(오버라이드 행이 존재하고 본문이 비어 있음)
	//   profile_default          — 재정의 없음, 구성 기본값이 적용됩니다.
	//   profile_default_inactive — 오버라이드 없음, 구성 기본값은 존재하지만 적용되지 않음(상속 스위치/Key 없음/모드 잘못됨)
	//   none                     — 오버라이드가 없고 구성에 기본값이 설정되지 않음
	PromptScope string `json:"prompt_scope"`
	// PromptMode/PromptChars describe the effective prompt (override or default).
	PromptMode  string `json:"prompt_mode"`
	PromptChars int    `json:"prompt_chars"`
	// PromptText is the effective prompt body (override or default), raw and
	// without assembly separators. The chain page's override editor edits this;
	// the segment projection below carries the assembled form instead.
	PromptText string `json:"prompt_text"`
	// PromptApplyInherited is the default layer's flag. An override is never
	// gated by it, so this is context, not an "is it active" answer.
	PromptApplyInherited bool `json:"prompt_apply_inherited"`
	PromptActive         bool `json:"prompt_active"`
	// Default layer, for the override editor's context: what this agent would
	// inherit when no override row exists.
	DefaultPromptMode  string `json:"default_prompt_mode"`
	DefaultPromptChars int    `json:"default_prompt_chars"`
	// Effort is the reasoning effort this agent would send on this profile
	// (override → profile → unset), from the same resolver the runtime uses. The
	// chain view must not invent a second rule.
	Effort       string `json:"effort,omitempty"`
	EffortSource string `json:"effort_source,omitempty"`
}

type promptChainTool struct {
	Key         string `json:"key"`
	Description string `json:"description"`
	Deferred    bool   `json:"deferred"`
	Gate        string `json:"gate,omitempty"`
}

type promptChainExcluded struct {
	Key    string `json:"key"`
	Reason string `json:"reason"`
}

type promptChainTools struct {
	Builtin       []promptChainTool     `json:"builtin"`
	Custom        []promptChainTool     `json:"custom"`
	Traffic       []promptChainTool     `json:"traffic"`
	Shell         []promptChainTool     `json:"shell"`
	DeferredNames []string              `json:"deferred_names"`
	Excluded      []promptChainExcluded `json:"excluded"`
	Total         int                   `json:"total"`
}

type promptChainMCP struct {
	ID          int64        `json:"id"`
	Name        string       `json:"name"`
	Transport   string       `json:"transport"`
	Enabled     bool         `json:"enabled"`
	Mode        string       `json:"mode"`  // global | skill_gated | excluded
	Skill       string       `json:"skill"` // skill that unlocks it, when gated
	Health      string       `json:"health"`
	LastCheckAt string       `json:"last_check_at,omitempty"`
	LastError   string       `json:"last_error,omitempty"`
	ToolCount   int          `json:"tool_count"`
	CacheStale  bool         `json:"cache_stale"`
	Tools       []db.MCPTool `json:"tools"`
}

type promptChainSkill struct {
	Name string `json:"name"`
	// 완전한 설명으로 문자를 자르지 않습니다; 모델 측 퀵 인덱스 행은 첫 번째 의미 단위만 취하고, 페이지는 별도로 행 단위로 잘라 표시합니다.
	Description string `json:"description"`
	InIndex     bool   `json:"in_index"`
	// 퀵 레퍼런스 블록에서의 실제 상태: described(설명 있음) / name_only(예산 소진으로 이름만 남음) /
	// absent(빠른 참조 블록에 없음). 모델이 보는 텍스트와 페이지에 표시되는 텍스트는 동일합니다.
	IndexState string   `json:"index_state"`
	MCPGated   []string `json:"mcp_gated"`
}

type promptChainTotals struct {
	Segments  int `json:"segments"`
	Chars     int `json:"chars"`
	EstTokens int `json:"est_tokens"`
}

type agentPromptChain struct {
	AgentKey   string               `json:"agent_key"`
	AgentKind  string               `json:"agent_kind"`
	LLM        promptChainLLM       `json:"llm"`
	Segments   []promptChainSegment `json:"segments"`
	Tools      promptChainTools     `json:"tools"`
	MCP        []promptChainMCP     `json:"mcp"`
	Skills     []promptChainSkill   `json:"skills"`
	Totals     promptChainTotals    `json:"totals"`
	Warnings   []string             `json:"warnings"`
	StaticOnly bool                 `json:"static_only"`
	// 독립 프롬프트 상한. LLM 설정 목록과 같은 소스이며, 페이지는 이를 기준으로 카운터와 사전 검증을 렌더링합니다.
	PromptMaxRunes int `json:"prompt_max_runes"`
}

func (s *Server) pgAgentPromptChain(w http.ResponseWriter, r *http.Request) {
	pg, a, ok := s.agentByKey(w, r)
	if !ok {
		return
	}
	chain, err := s.buildAgentPromptChain(pg, a, r.URL.Query().Get("profile_id"))
	if err != nil {
		if errors.Is(err, errInvalidPromptProfileID) {
			writeErr(w, 400, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, chain)
}

func (s *Server) buildAgentPromptChain(pg *db.DB, a *db.Agent, profileParam string) (*agentPromptChain, error) {
	warnings := []string{}
	var previewID *int64
	if strings.TrimSpace(profileParam) != "" {
		id, err := strconv.ParseInt(strings.TrimSpace(profileParam), 10, 64)
		if err != nil || id <= 0 {
			return nil, errInvalidPromptProfileID
		}
		previewID = &id
	}

	// A failed prompt read must not look like "no prompt configured": keep the
	// view usable but say the overlay state is untrustworthy.
	readPrompt := func(id int64) db.PromptInfo {
		pi, err := pg.ProfilePrompt(id)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("LLM 설정 #%d의 독립 프롬프트를 읽지 못해 관련 상태를 신뢰할 수 없습니다", id))
			return db.PromptInfo{}
		}
		return pi
	}

	// Resolve the profile the configuration page can honestly show: an explicit
	// preview override, the agent's binding, or the global active profile. Task
	// chain selection only exists at run time and is reported as such.
	var (
		profile   *db.LLMProfile
		source    = "none"
		profileID *int64
	)
	switch {
	case previewID != nil:
		p, err := pg.ProfileByID(*previewID)
		if err != nil || p == nil {
			source = "preview_override"
			warnings = append(warnings, "미리보기에 지정한 LLM 구성이 존재하지 않습니다")
			break
		}
		profile, source, profileID = p, "preview_override", previewID
	case a.LLMProfileID != nil:
		p, err := pg.ProfileByID(*a.LLMProfileID)
		if err != nil || p == nil {
			source = "agent_binding"
			warnings = append(warnings, "Agent에 바인딩된 LLM 구성이 존재하지 않습니다")
			break
		}
		profile, source, profileID = p, "agent_binding", a.LLMProfileID
	default:
		if p, err := pg.ActiveProfile(); err == nil && p != nil {
			profile, profileID, source = p, &p.ID, "global_profile"
		}
	}

	// Two layers: the profile default (llm_profiles.prompt, gated by
	// prompt_apply_inherited on inherited paths) and this agent's override row
	// (agent_profile_prompts; empty body = explicitly disabled, always winning).
	var (
		defaultStored db.PromptInfo
		override      db.AgentPromptInfo
		overrideOK    bool
	)
	if profileID != nil {
		defaultStored = readPrompt(*profileID)
		ov, ok, err := pg.AgentProfilePrompt(a.Key, *profileID)
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("Agent × 구성 #%d의 프롬프트 재정의 읽기 실패, 관련 상태를 신뢰할 수 없음", *profileID))
		} else if ok {
			override, overrideOK = ov, true
		}
	}

	pp := agent.ProfilePrompt{}
	effective := db.PromptInfo{}
	scope := "none"
	if overrideOK {
		effective = db.PromptInfo{Text: override.Text, Mode: override.Mode}
		if strings.TrimSpace(override.Text) == "" {
			scope = "agent_disabled"
		} else {
			scope = "agent_override"
			pp = profileOverlayFromInfo(*profileID, effective, "agent_override")
		}
	} else if profileID != nil {
		effective = defaultStored
		defaultApplies := false
		switch source {
		case "preview_override", "agent_binding":
			defaultApplies = true
		case "global_profile":
			// A global profile without an API key cannot serve a run, so
			// inheritedProfileID() will not load its prompt either.
			defaultApplies = profile != nil && profile.APIKey != "" && defaultStored.ApplyInherited
		}
		if defaultApplies {
			pp = profileOverlayFromInfo(*profileID, defaultStored, source)
		}
		switch {
		case pp.Active():
			scope = "profile_default"
		case strings.TrimSpace(defaultStored.Text) != "":
			scope = "profile_default_inactive"
		}
		// Preserve the historical "global_profile_inactive" source whenever the
		// global default layer is not what would be injected. Override/disabled
		// states keep source=global_profile: the profile IS resolved, and the
		// prompt scope explains who wins.
		if source == "global_profile" && scope != "profile_default" &&
			scope != "agent_override" && scope != "agent_disabled" {
			source = "global_profile_inactive"
		}
	}

	// Direct DB edits can leave a non-empty body with an empty mode; the runtime
	// normalizes that to prepend, so the projection must not claim "no mode".
	if pp.Active() && effective.Mode == "" {
		effective.Mode = "prepend"
	}

	sourceLabel := promptChainSourceLabel(source)
	// 과거 레이블은 "상속 발효"라고 표시하며, 이는 기본 계층을 설명합니다 —
	// not an (agent × profile) override or an explicit disable.
	switch {
	case source == "global_profile" && scope == "agent_override":
		sourceLabel = "전역 활성화 설정 · 이 Agent 재정의"
	case source == "global_profile" && scope == "agent_disabled":
		sourceLabel = "전역 활성화 구성 · 본 Agent 꺼짐"
	}

	llm := promptChainLLM{
		ProfileID:            profileID,
		Source:               source,
		SourceLabel:          sourceLabel,
		PromptScope:          scope,
		PromptMode:           effective.Mode,
		PromptChars:          utf8.RuneCountInString(effective.Text),
		PromptText:           effective.Text,
		PromptApplyInherited: defaultStored.ApplyInherited,
		DefaultPromptMode:    defaultStored.Mode,
		DefaultPromptChars:   utf8.RuneCountInString(defaultStored.Text),
		PromptActive:         pp.Active(),
	}
	if profile != nil {
		llm.Name, llm.Model, llm.Format = profile.Name, profile.Model, profile.Format
		llm.Effort, llm.EffortSource = s.resolveEffort(a.Key, profile)
	}

	def := agent.DefaultPromptFor(a.Key)
	segments, renderWarning := agent.PreviewSystemSegments(a.Key, def, pp)
	if renderWarning != "" {
		warnings = append(warnings, renderWarning)
	}
	if !pp.Active() {
		synthetic := agent.PromptSegment{
			Key: "profile_prompt", Title: "독립 프롬프트(LLM 구성)", Source: "profile_prompt",
			Available: true, Present: false, Reason: promptInactiveReason(profile, effective, defaultStored, source, scope, previewID),
		}
		// Keep the configured text in the read-only projection so the detail can
		// show what the user wrote. It stays out of totals: Present is false.
		if effective.Text != "" {
			synthetic.Text = effective.Text
		}
		segments = append([]agent.PromptSegment{synthetic}, segments...)
	}

	// Body source label (DB template version vs built-in fallback).
	cur, _ := pg.CurrentPrompt(a.ID)
	bodyLabel := "내장 기본 본문"
	if cur != "" {
		bodyLabel = "DB 템플릿 본문"
		if vers, err := pg.ListPromptVersions(a.ID); err == nil && len(vers) > 0 {
			bodyLabel = fmt.Sprintf("DB 템플릿 본문 v%d", vers[0].Version)
		}
	}
	if renderWarning != "" {
		bodyLabel = "내장 기본 본문(렌더링 폴백)"
	}

	workDir := "<태스크 작업 디렉터리>"
	runDir := "<이번 의도 작업 디렉터리>"
	if a.Role == "assistant" {
		workDir, runDir = "<세션 작업 디렉터리>", "<세션 작업 디렉터리>"
	}
	// The static view must not advance proxy-pool selection or echo credentials.
	proxyAddr := ""
	if a.Key == "worker" {
		proxyAddr = s.m.ProxyDisplayAddr()
	}
	// Build the tails through the SAME constructors the runtime builders use, so
	// this projection cannot drift from the live assembly on which fields an
	// agent's tails interpolate. Inputs are the preview's stand-ins (placeholder
	// dirs, display-only proxy); that approximation is the irreducible part.
	var tailOpts agent.TailOptions
	switch a.Key {
	case "planner":
		tailOpts = agent.PlannerTailOptions(workDir)
	case "worker":
		caCert := ""
		if s.m.TrafficEnabled() {
			caCert = "<ca.pem>"
		}
		tailOpts = agent.WorkerTailOptions(proxyAddr, caCert, runDir)
	case "mainagent":
		tailOpts = agent.MainAgentTailOptions(workDir)
	case "goals":
		// The static view has no task context here, so the scope tail stays gated.
		tailOpts = agent.GoalsTailOptions(false)
	default:
		tailOpts = agent.ChatTailOptions(workDir)
	}
	segments = append(segments, agent.StaticTailSegments(a.Key, tailOpts)...)
	if proxyAddr != "" {
		warnings = append(warnings, "정적 뷰의 아웃바운드 프록시 주소는 마스킹되었거나 런타임 자리표시자일 수 있습니다. 실제 아웃바운드는 실행 시점을 기준으로 합니다.")
	}
	segments = append(segments, promptChainRuntimeSegments(a.Key)...)
	if a.Key != "goals" {
		segments = append(segments, promptChainTailRuntimeSegments()...)
	}

	out := make([]promptChainSegment, 0, len(segments))
	totalChars := 0
	for i, seg := range segments {
		label := promptChainSegmentLabel(seg, pp, scope, bodyLabel)
		chars := utf8.RuneCountInString(seg.Text)
		if seg.OriginalChars > 0 {
			chars = seg.OriginalChars
		} else if strings.HasPrefix(seg.Text, "\n\n") {
			chars = utf8.RuneCountInString(strings.TrimPrefix(seg.Text, "\n\n"))
		}
		if seg.Present && seg.Available {
			totalChars += chars
		}
		out = append(out, promptChainSegment{
			Key: seg.Key, Title: seg.Title, Kind: promptChainKind(seg),
			Source: seg.Source, SourceLabel: label, Editable: seg.Editable,
			Gate: seg.Gate, Present: seg.Present, Available: seg.Available,
			Reason: seg.Reason, Order: i + 1, Chars: chars, Text: seg.Text,
		})
	}

	tools, err := s.promptChainTools(pg, a)
	if err != nil {
		return nil, err
	}
	mcp, err := s.promptChainMCP(pg, a)
	if err != nil {
		return nil, err
	}
	skills := s.promptChainSkills(pg, a)

	if a.LLMProfileID == nil {
		warnings = append(warnings, "이 Agent에는 LLM 구성이 바인딩되지 않았습니다: 런타임에는 작업 체인/전역으로 해석되며, 구성 기본 프롬프트는 '상속 시에도 적용'이 켜져 있을 때만 주입되고, 이 Agent의 재정의는 해당 스위치의 제한을 받지 않습니다.")
	}
	if profile != nil && profile.APIKey == "" {
		warnings = append(warnings, "이 LLM 구성에 API Key가 설정되지 않아 실행 시 다른 구성으로 폴백될 수 있습니다")
	}
	if a.LLMProfileID != nil && s.m.LLMPoolBindFallback() {
		warnings = append(warnings, "장애 조치 폴백 활성화됨: 프롬프트는 바인딩 설정을 따르고, 실제 서비스 제공자는 다른 설정으로 전환될 수 있음(프롬프트는 따라 전환되지 않음)")
	}
	if !s.m.TrafficEnabled() {
		if len(tools.Traffic) > 0 {
			warnings = append(warnings, "트래픽 캡처가 꺼져 있습니다: traffic_* 도구는 런타임에 나타나지 않습니다")
		}
	}
	for _, m := range mcp {
		if m.Health == "never_checked" && m.Mode != "excluded" {
			warnings = append(warnings, fmt.Sprintf("MCP「%s」는 아직 확인되지 않음: 도구 목록은 캐시에서 오며 런타임에는 비어 있을 수 있음", m.Name))
		}
	}

	return &agentPromptChain{
		AgentKey: a.Key, AgentKind: map[bool]string{true: "builtin", false: "custom"}[a.Builtin],
		LLM: llm, Segments: out, Tools: tools, MCP: mcp, Skills: skills,
		Totals: promptChainTotals{
			Segments: len(out), Chars: totalChars, EstTokens: (totalChars + 1) / 2,
		},
		Warnings: warnings, StaticOnly: true, PromptMaxRunes: maxProfilePromptRunes,
	}, nil
}

func promptChainSourceLabel(source string) string {
	switch source {
	case "agent_binding":
		return "Agent 명시적 바인딩"
	case "global_profile":
		return "전역 활성화 구성 · 상속 적용"
	case "global_profile_inactive":
		return "전역 활성화 구성 · 적용되지 않음"
	case "preview_override":
		return "지정된 구성 미리보기"
	default:
		return "미바인딩 · 런타임 시 해석"
	}
}

func promptInactiveReason(profile *db.LLMProfile, eff, def db.PromptInfo, source, scope string, previewID *int64) string {
	switch {
	case previewID != nil && profile == nil:
		return "미리보기에 지정한 LLM 구성이 존재하지 않습니다"
	case source == "agent_binding" && profile == nil:
		return "Agent에 바인딩된 LLM 구성이 존재하지 않습니다"
	case profile == nil:
		return "현재 LLM 구성이 파싱되지 않았습니다"
	case scope == "agent_disabled":
		return "이 Agent는 해당 구성의 독립 프롬프트를 껐습니다(주입하지 않음). 이 페이지에서 복원할 수 있습니다"
	case scope == "agent_override":
		return "이 Agent의 오버라이드 모드가 유효하지 않아 주입되지 않았습니다"
	case scope == "profile_default_inactive":
		if source == "global_profile_inactive" && profile.APIKey == "" {
			return "전역 활성화 구성에 API Key가 없으면 런타임에 해당 독립 프롬프트를 로드하지 않습니다"
		}
		if def.Text == "" {
			return "이 LLM 설정에는 별도의 프롬프트가 설정되어 있지 않습니다"
		}
		if !def.ApplyInherited {
			return "전역 활성화 설정에 별도 프롬프트가 지정되었지만 '상속 시에도 적용'이 활성화되지 않았습니다"
		}
		if !validProfilePromptMode(def.Mode) {
			return "독립 프롬프트 모드가 유효하지 않아 주입되지 않았습니다."
		}
		return "독립 프롬프트가 적용되지 않았습니다"
	case strings.TrimSpace(eff.Text) == "":
		return "이 LLM 설정에는 별도의 프롬프트가 설정되어 있지 않습니다"
	default:
		return "해당 Agent에는 현재 적용 중인 독립 프롬프트가 없습니다"
	}
}

func promptChainSegmentLabel(seg agent.PromptSegment, pp agent.ProfilePrompt, scope, bodyLabel string) string {
	switch seg.Key {
	case "profile_prompt":
		switch scope {
		case "agent_override":
			return "본 Agent 적용 범위"
		case "agent_disabled":
			return "이 Agent가 종료되었습니다"
		}
		switch pp.Source {
		case "agent_binding":
			return "LLM 구성 · 명시적 바인딩"
		case "global_profile":
			return "LLM 설정 · 상속 적용됨"
		case "preview_override":
			return "LLM 설정 · 지정 미리보기"
		default:
			return "LLM 설정 · 미적용"
		}
	case "body":
		return bodyLabel
	case "skill_index":
		return "호스트 주입 · Skill 바인딩"
	}
	switch seg.Source {
	case "code":
		return "코드 고정 · 읽기 전용"
	case "host":
		return "호스트 주입"
	case "runtime":
		return "런타임 주입"
	case "finding_guidance":
		return "최종 도구 세트에 따라 파생"
	case "deferred":
		return "조건부 주입 · 두 번째 system 섹션"
	default:
		return seg.Source
	}
}

func promptChainKind(seg agent.PromptSegment) string {
	switch seg.Key {
	case "profile_prompt", "body", "skill_index":
		return seg.Key
	case "host_tools":
		return "host"
	case "finding_guidance", "deferred_tools":
		return seg.Key
	}
	if seg.Source == "code" {
		return "code_tail"
	}
	return seg.Key
}

func promptChainRuntimeSegments(agentKey string) []agent.PromptSegment {
	mk := func(key, title, gate string) agent.PromptSegment {
		return agent.PromptSegment{
			Key: key, Title: title, Source: "runtime", Gate: gate,
			Present: false, Available: false,
			Reason: "작업 실행 시 당시 사실에 따라 주입; 정적 보기에서는 주입 지점만 표시하고 본문은 표시하지 않음",
		}
	}
	switch agentKey {
	case "planner":
		return []agent.PromptSegment{
			mk("runtime_constraints", "작업 운영 제약", "작업에 조작 제약이 설정되어 있습니다"),
			mk("runtime_program_profile", "Program Profile", "작업에 SRC/크라우드테스트 프로필이 설정됨"),
			mk("runtime_autopilot", "자율 진행 힌트", "작업 autopilot 활성화"),
			mk("runtime_pacing", "디스패치 스로틀링 안내", "작업에 의도 큐 상한이 있음"),
		}
	case "worker":
		return []agent.PromptSegment{
			mk("runtime_constraints", "작업 운영 제약", "작업에 조작 제약이 설정되어 있습니다"),
			mk("runtime_program_profile", "Program Profile", "작업에 SRC/크라우드테스트 프로필이 설정됨"),
			mk("runtime_task_auth", "작업 로그인 자격 증명", "태스크에 로그인 자격 증명이 설정됨(본문은 여기서 절대 표시되지 않음)"),
			mk("runtime_artifact_guidance", "산출물 첨부 규칙", "매 worker run마다 주입"),
			mk("runtime_sqlmap", "sqlmap 전용 힌트", "매 worker run마다 주입"),
			mk("runtime_intent", "의도 및 자산 스냅샷", "worker run마다 수령한 의도에 따라 주입합니다"),
			mk("runtime_facts", "기존 사실", "그래프에 이미 관련 fact가 있습니다"),
			mk("runtime_lessons", "최종 상태 경험", "동일 자산/동일 차원의 종료 상태 경험과 일치했습니다"),
			mk("runtime_autopilot", "자율 진행 힌트", "작업 autopilot 활성화"),
			mk("runtime_launch", "시작 명령", "매 worker run 끝에 추가"),
		}
	case "mainagent":
		return []agent.PromptSegment{
			mk("runtime_program_profile", "Program Profile", "작업에 SRC/크라우드테스트 프로필이 설정됨"),
		}
	case "goals":
		return nil
	default:
		return nil
	}
}

func promptChainTailRuntimeSegments() []agent.PromptSegment {
	return []agent.PromptSegment{
		{
			Key: "finding_guidance", Title: "증거 규율", Source: "finding_guidance",
			Gate: "최종 도구 세트에 따라 결정됨", Present: false, Available: false,
			Reason: "report_finding 등의 도구가 있을 때 주입됩니다. 런타임 파생 세그먼트에 속합니다",
		},
		{
			Key: "deferred_tools", Title: "지연 도구 블록", Source: "deferred",
			Gate: "전역에서 표시되는 MCP 도구 또는 지연 사용자 정의 도구가 있습니다", Present: false, Available: false,
			Reason: "지연 도구가 있을 때는 독립적인 두 번째 system 세그먼트로 주입됩니다; 정적 뷰는 MCP에 연결하지 않습니다.",
		},
	}
}

func (s *Server) promptChainTools(pg *db.DB, a *db.Agent) (promptChainTools, error) {
	rows, err := pg.ListTools()
	if err != nil {
		return promptChainTools{}, err
	}
	trafficKeys := map[string]bool{}
	for _, t := range traffic.SeedToolMetas() {
		trafficKeys[t.Name()] = true
	}
	out := promptChainTools{
		Builtin: []promptChainTool{}, Custom: []promptChainTool{}, Traffic: []promptChainTool{},
		Shell: []promptChainTool{}, DeferredNames: []string{}, Excluded: []promptChainExcluded{},
	}
	capture := s.m.TrafficEnabled()
	for _, row := range rows {
		if !row.Enabled {
			out.Excluded = append(out.Excluded, promptChainExcluded{Key: row.Key, Reason: "비활성화됨"})
			continue
		}
		if !contains(row.Agents, a.Key) {
			out.Excluded = append(out.Excluded, promptChainExcluded{Key: row.Key, Reason: "해당 Agent가 바인딩되지 않았습니다"})
			continue
		}
		item := promptChainTool{Key: row.Key, Description: row.Description, Deferred: row.Deferred}
		switch {
		case trafficKeys[row.Key]:
			if !capture {
				item.Gate = "트래픽 캡처가 활성화되지 않았습니다"
			}
			out.Traffic = append(out.Traffic, item)
		case row.Kind == "shell":
			item.Gate = "Bash 설명에만 포함되며 직접 호출할 수 없음"
			out.Shell = append(out.Shell, item)
		case row.Kind == "builtin" || row.Kind == "":
			out.Builtin = append(out.Builtin, item)
		default:
			out.Custom = append(out.Custom, item)
			if row.Deferred {
				out.DeferredNames = append(out.DeferredNames, row.Key)
			}
		}
	}
	out.Total = len(out.Builtin) + len(out.Custom) + len(out.Traffic) + len(out.Shell)
	return out, nil
}

func (s *Server) promptChainMCP(pg *db.DB, a *db.Agent) ([]promptChainMCP, error) {
	visibleIDs, _ := pg.AgentVisible(a.ID, "mcp")
	visible := map[int64]bool{}
	for _, id := range visibleIDs {
		visible[id] = true
	}
	viewSkills, _ := pg.AgentSkillNames(a.ID)
	byDir := map[string]skill.Skill{}
	if reg, err := skill.LoadDir(s.skillDir); err == nil && reg != nil {
		for _, sk := range reg.List() {
			if sk.Dir != "" {
				byDir[filepath.Base(sk.Dir)] = sk
			}
		}
	}
	gated := map[string]string{}
	for _, name := range viewSkills {
		sk, ok := byDir[name]
		if !ok {
			continue
		}
		for _, srv := range sk.MCPs {
			if _, exists := gated[srv]; !exists {
				gated[srv] = name
			}
		}
	}
	servers, err := pg.ListMCP()
	if err != nil {
		return nil, err
	}
	out := make([]promptChainMCP, 0, len(servers))
	for _, srv := range servers {
		mode := "excluded"
		if srv.Enabled {
			if _, ok := gated[srv.Name]; ok {
				mode = "skill_gated"
			} else if visible[srv.ID] {
				mode = "global"
			}
		}
		item := promptChainMCP{
			ID: srv.ID, Name: srv.Name, Transport: srv.Transport, Enabled: srv.Enabled,
			Mode: mode, Skill: gated[srv.Name], ToolCount: srv.ToolCount,
			Health: "never_checked", Tools: []db.MCPTool{},
		}
		if srv.LastCheckAt != nil {
			item.LastCheckAt = srv.LastCheckAt.UTC().Format(time.RFC3339)
			if srv.LastOK != nil && *srv.LastOK {
				item.Health = "ok"
			} else {
				item.Health = "failed"
			}
		}
		item.LastError = srv.LastError
		if mode != "excluded" {
			if tools, err := pg.MCPToolsDetailed(srv.ID); err == nil && tools != nil {
				item.Tools = tools
			}
			item.CacheStale = item.Health == "failed" && len(item.Tools) > 0
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Server) promptChainSkills(pg *db.DB, a *db.Agent) []promptChainSkill {
	names, _ := pg.AgentSkillNames(a.ID)
	out := make([]promptChainSkill, 0, len(names))
	if len(names) == 0 {
		return out
	}
	block := ""
	if agent.SkillIndexBlock != nil {
		block = agent.SkillIndexBlock(a.Key)
	}
	byDir := map[string]skill.Skill{}
	if reg, err := skill.LoadDir(s.skillDir); err == nil && reg != nil {
		for _, sk := range reg.List() {
			if sk.Dir != "" {
				byDir[filepath.Base(sk.Dir)] = sk
			}
		}
	}
	for _, name := range names {
		desc := ""
		mcps := []string{}
		if sk, ok := byDir[name]; ok {
			// 데이터 계층은 전체 텍스트를 전달하고(TrimSpace), 더 이상 첫 문장 + 120자로 자르지 않습니다. 표시 계층이 어떻게 생략할지 스스로 결정합니다.
			desc = strings.TrimSpace(sk.Description)
			if sk.MCPs != nil {
				mcps = sk.MCPs
			}
		}
		described := strings.Contains(block, "- "+name+"：")
		inIndex := described || strings.Contains(block, "- "+name+"\n")
		state := "absent"
		if described {
			state = "described"
		} else if inIndex {
			state = "name_only"
		}
		out = append(out, promptChainSkill{
			Name: name, Description: desc, MCPGated: mcps,
			InIndex: inIndex, IndexState: state,
		})
	}
	return out
}
