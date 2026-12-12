package agent

import (
	"strings"

	"github.com/chu0119/pojun/hosttools"
)

// PromptSegment is one ordered piece of a system prompt, exposed for the
// read-only assembly view. Text is the exact chunk joined into the final prompt
// (including its leading separator); JoinPromptSegments concatenates chunks
// verbatim, so renderSystemWith and the preview stay byte-identical.
type PromptSegment struct {
	Key       string `json:"key"`
	Title     string `json:"title"`
	Source    string `json:"source"`
	Editable  bool   `json:"editable"`
	Gate      string `json:"gate,omitempty"`
	Present   bool   `json:"present"`
	Available bool   `json:"available"`
	Reason    string `json:"reason,omitempty"`
	Text      string `json:"text"`
	// OriginalChars is the content length when Text was dropped from the request
	// (replace mode). Zero when Text is the content. The read-only chain projects
	// it so a removed body reports its original size instead of 0.
	OriginalChars int `json:"-"`
}

// JoinPromptSegments concatenates segment texts without inserting separators:
// code-owned tails already carry their own "\n\n" prefix, matching the historical
// string concatenation byte for byte.
func JoinPromptSegments(parts []PromptSegment) string {
	var b strings.Builder
	for _, p := range parts {
		b.WriteString(p.Text)
	}
	return b.String()
}

// TailOptions supplies the few runtime values the static code-owned tails
// interpolate. Empty strings become visible placeholders, so a preview never
// claims a path that the production run does not use.
//
// The concrete values each runtime builder uses live in tail_options.go
// (PlannerTailOptions / WorkerTailOptions / MainAgentTailOptions /
// ChatTailOptions); the builders and the anti-drift tests call those
// constructors, so the struct literal is written once, not per site.
type TailOptions struct {
	WorkDir string
	RunDir  string
	// ProxyAddr may be a masked/placeholder value in read-only previews; the
	// runtime passes the real egress address.
	ProxyAddr        string
	CAEnabled        bool
	IncludeHostTools bool
	GoalScope        bool
}

// DefaultPromptFor returns the built-in editable body used when an agent has no
// saved DB prompt. Custom chat agents fall back to the assistant starter prompt.
func DefaultPromptFor(agentKey string) string {
	if t, ok := koreanPromptSeeds[agentKey]; ok {
		return t
	}
	if t, ok := BuiltinPromptSeeds()[agentKey]; ok {
		return t
	}
	switch agentKey {
	case "reporter":
		return ReporterDefaultPrompt
	case "retester":
		return RetesterDefaultPrompt
	}
	return DefaultAssistantPrompt
}

// PreviewSystemSegments renders the editable body (DB template if present,
// otherwise the built-in default), the skill index and the profile overlay with
// sample values. The returned warning is non-empty when the selected template
// failed and a fallback was used. Runtime-only tails are not included here;
// callers append StaticTailSegments and their own runtime placeholders.
func PreviewSystemSegments(agentKey, def string, pp ProfilePrompt) ([]PromptSegment, string) {
	return renderSystemSegments(agentKey, def, PreviewVarsFor(agentKey), pp)
}

// RuntimeSystemSegments assembles the exact segment list a runtime turn joins for
// an agent: the editable body (with any ProfilePrompt overlay), the skill index,
// and the code-owned static tails. The runtime builders call this, and the
// read-only chain projection renders the same inputs through
// StaticTailSegments, so preview and runtime cannot drift. The returned warning
// is non-empty when the selected template failed and a fallback was used.
//
// Runtime-only injections (task constraints, Program Profile, task auth, intent
// context, facts/lessons, autopilot, launch instruction, finding guidance,
// deferred tools) are appended by callers and are not part of this function.
func RuntimeSystemSegments(agentKey, def string, vars any, pp ProfilePrompt, o TailOptions) ([]PromptSegment, string) {
	segs, warning := renderSystemSegments(agentKey, def, vars, pp)
	return append(segs, StaticTailSegments(agentKey, o)...), warning
}

// RuntimeSystem is RuntimeSystemSegments' joined form — the system prompt before
// any runtime-only injection.
func RuntimeSystem(agentKey, def string, vars any, pp ProfilePrompt, o TailOptions) (string, string) {
	segs, warning := RuntimeSystemSegments(agentKey, def, vars, pp, o)
	return JoinPromptSegments(segs), warning
}

// PreviewVarsFor returns the sample template variables for an agent. Exported so
// tests can rebuild a runtime assembly with exactly the values the preview shows.
func PreviewVarsFor(agentKey string) any {
	switch agentKey {
	case "goals":
		// EngagementDescription is registered in the catalog but the runtime
		// passes it empty (the description rides in the user message instead).
		return GoalsVars{EngagementDescription: "", DataDir: "<데이터 디렉터리>", Now: nowStr()}
	case "planner":
		return PlannerVars{Goal: "<작업 목표>", Scope: "", AssetSummary: "", DataDir: "<데이터 디렉터리>", Now: nowStr()}
	case "worker":
		return WorkerVars{ProxyAddr: "<아웃바운드 프록시>", WorkerName: "", DataDir: "<데이터 디렉터리>", Now: nowStr()}
	case "mainagent":
		return MainVars{Goal: "<작업 목표>", AssetSummary: "", FindingsSummary: "", DataDir: "<데이터 디렉터리>", Now: nowStr()}
	default:
		return chatVars{DataDir: "<데이터 디렉터리>", Now: nowStr()}
	}
}

// StaticTailSegments returns the code-owned, non-editable tail segments for an
// agent, in the exact order the runtime builders append them. It shares the same
// constants/functions as the runtime, so the preview cannot silently drift.
// Runtime-only tails (constraints, Program Profile, task auth, intent, facts,
// lessons, autopilot, launch instruction) are represented separately by callers.
func StaticTailSegments(agentKey string, o TailOptions) []PromptSegment {
	workDir := o.WorkDir
	if workDir == "" {
		workDir = "<태스크 작업 디렉터리>"
	}
	runDir := o.RunDir
	if runDir == "" {
		runDir = "<이번 의도 작업 디렉터리>"
	}
	code := func(key, title string, text string) PromptSegment {
		return PromptSegment{Key: key, Title: title, Source: "code", Present: true, Available: true, Text: text}
	}
	conditional := func(key, title, gate, reason string) PromptSegment {
		return PromptSegment{Key: key, Title: title, Source: "code", Gate: gate, Present: false, Available: true, Reason: reason}
	}

	switch agentKey {
	case "planner":
		return []PromptSegment{
			code("artifact_spec", "중간 산출물 출력 규약", artifactSpec(workDir)),
			code("coverage_matrix", "취약점 커버리지 매트릭스", coverageMatrixPlannerGuidance),
			code("scope_verify", "권한 경계와 재검토 우선", scopeVerifyPlannerGuidance),
			code("exec_face_planner", "실행 플레인 오케스트레이션", execFacePlannerGuidance),
			code("engagement_framing", "교전 범위 설정", engagementFraming),
			code("impact_orchestration", "오케스트레이션 영향", impactOrchestrationGuidance),
			code("blackboard", "계획 블랙보드", blackboardPlannerGuidance),
			code("untrusted_output", "신뢰할 수 없는 도구 출력 경계", untrustedOutputGuidance),
		}

	case "worker":
		traffic := conditional("traffic_tools", "트래픽 도구 설명", "트래픽 캡처를 활성화해야 합니다", "트래픽 캡처가 꺼져 있어 런타임에 traffic_* 도구가 나타나지 않습니다")
		if o.CAEnabled {
			traffic.Present, traffic.Reason, traffic.Text = true, "", workerTrafficBlock(true)
		}
		egress := conditional("egress_proxy", "출구 프록시 설명", "아웃바운드 프록시 구성 필요", "출구 프록시가 설정되지 않았습니다")
		if strings.TrimSpace(o.ProxyAddr) != "" {
			egress.Present, egress.Reason, egress.Text = true, "", workerEgressBlock(o.ProxyAddr)
		}
		out := []PromptSegment{
			traffic,
			egress,
			code("artifact_spec", "중간 산출물 출력 규약", workerArtifactSpec(runDir)),
			code("scanner_first", "스캐너 우선", scannerFirstGuidance),
			code("tool_opsec", "도구 특성 통일", toolOpsecGuidance),
			code("skill_routing", "스킬 라우팅", skillRoutingGuidance),
			code("exec_face_worker", "실행 표면", execFaceWorkerGuidance),
			code("engagement_framing", "교전 범위 설정", engagementFraming),
			code("impact_verification", "영향 검증", impactVerificationGuidance),
			code("untrusted_output", "신뢰할 수 없는 도구 출력 경계", untrustedOutputGuidance),
			code("honeypot_guard", "허니팟 역공격 방어", honeypotCountermeasureGuidance),
		}
		out = append(out, hostToolsSegment(o))
		return out

	case "mainagent":
		out := []PromptSegment{
			code("artifact_spec", "중간 산출물 출력 규약", artifactSpec(workDir)),
			code("engagement_framing", "교전 범위 설정", engagementFraming),
			code("impact_orchestration", "오케스트레이션 영향", impactOrchestrationGuidance),
			code("src_task_book", "SRC 작업 지시서", srcTaskBookGuidance),
			code("untrusted_output", "신뢰할 수 없는 도구 출력 경계", untrustedOutputGuidance),
			code("honeypot_guard", "허니팟 역공격 방어", honeypotCountermeasureGuidance),
		}
		out = append(out, hostToolsSegment(o))
		return out

	case "goals":
		out := []PromptSegment{
			code("goals_verification", "인수 기준", goalsVerificationTail),
		}
		scope := conditional("goals_scope", "범위 추출", "자산 라이브러리와 작업 컨텍스트가 존재합니다", "자산 라이브러리/작업 컨텍스트가 없으면 주입하지 않으며 add_task_scope도 연결하지 않습니다")
		if o.GoalScope {
			scope.Present, scope.Reason, scope.Text = true, "", goalsScopeTail
		}
		return append(out, scope)

	default: // conversational agents: pentest / reporter / retester / auto / custom
		out := []PromptSegment{
			code("chat_workdir", "파일 출력 규약", chatWorkDirSpec(workDir)),
		}
		switch agentKey {
		case "pentest":
			out = append(out,
				code("engagement_framing", "교전 범위 설정", engagementFraming),
				code("impact_verification", "영향 검증", impactVerificationGuidance),
				code("impact_orchestration", "오케스트레이션 영향", impactOrchestrationGuidance),
				code("src_report_annex", "SRC 보고서 부록", srcReportAnnex),
				code("honeypot_guard", "허니팟 역공격 방어", honeypotCountermeasureGuidance),
			)
		case "reporter":
			out = append(out,
				code("engagement_framing", "교전 범위 설정", engagementFraming),
				code("src_report_annex", "SRC 보고서 부록", srcReportAnnex),
			)
		case "retester":
			out = append(out, code("engagement_framing", "교전 범위 설정", engagementFraming))
		}
		return out
	}
}

func hostToolsSegment(o TailOptions) PromptSegment {
	seg := PromptSegment{
		Key: "host_tools", Title: "로컬 사용 가능 도구", Source: "host",
		Gate: "호스트 도구 목록이 비어 있지 않음", Available: true,
	}
	if !o.IncludeHostTools {
		seg.Reason = "호스트 도구 목록을 요청하지 않았습니다"
		return seg
	}
	if t := hosttools.SummaryText(); t != "" {
		seg.Present = true
		seg.Text = "\n\n【로컬에서 사용 가능한 도구】\n" + t
		return seg
	}
	seg.Reason = "호스트에 추가 도구가 설치되어 있지 않습니다."
	return seg
}
