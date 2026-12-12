package agent

import (
	"context"
	"fmt"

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

// MainAgent is the thin human-interface orchestrator (docs §4.2 / §7). The human
// chats with it; it observes (read tools), and steers by injecting hints
// (→planner) or direct high-priority intents (→frontier). It does NOT run the
// autonomous intent-generation loop (that is the planner's job).
type MainAgent struct {
	findingRecorder FindingRecorder
	// 授权边界守卫开关（v0.4.63）：装配时从设置读取，传到 ToolSet。
	scopeGuard           bool
	scopeInheritWrites   bool
	crossTaskNotifyDedup bool
	prov                 llm.Provider
	model                string
	tx                   *transcript.Store                      // raw LLM conversation persistence (nil = off)
	window               int                                    // context window in tokens (for compaction)
	windowFn             func() int                             // optional dynamic task-chain minimum
	maxTurns             int                                    // max agent turns per run (0 = unlimited)
	proxyAddr            string                                 // recording proxy for WebFetch (empty = direct)
	proxyCACert          string                                 // recording proxy's CA cert path (HTTPS verify)
	webSearch            WebSearchOpts                          // web_search tool backend selection (off by default)
	workDir              string                                 // shared work dir (surfaced in prompt as artifact-output target)
	steerWork            func(intentID int64, msg string) error // engine callback: steer a running work (nil = off)
	attributions         func() map[string]any                  // Guard 归因读取（nil = 概览不带 guard_attributions 块）
	nonStreamingFn       func() bool                            // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn         func() bool                            // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn          func() int                             // resolver: per-reply output cap (nil/0 = send no cap)
	visionFn             func() bool                            // resolver: model accepts images? (nil = no)
	programProfile       *db.ProgramProfile                     // SRC/众测 profile（nil = 不渲染）
	// profilePrompt resolves the LLM-profile-scoped overlay for this run (nil =
	// none). Wired by the task bundle; read per Chat turn.
	profilePrompt func() ProfilePrompt
}

// SetNoaEnabled wires a resolver deciding whether runs use the experimental noa
// context-compression mechanism. nil/unset = off (built-in compaction). Read per
// run so the settings toggle takes effect without rebuilding the agent.
func (m *MainAgent) SetNoaEnabled(fn func() bool) { m.noaEnabledFn = fn }

// SetNonStreaming wires a resolver deciding whether runs use the non-streaming
// model path (true = non-streaming). nil/unset = streaming (default).
func (m *MainAgent) SetNonStreaming(fn func() bool) { m.nonStreamingFn = fn }

func (m *MainAgent) nonStreaming() bool { return m.nonStreamingFn != nil && m.nonStreamingFn() }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (m *MainAgent) SetMaxTokens(fn func() int) { m.maxTokensFn = fn }

func (m *MainAgent) maxTokens() int {
	if m.maxTokensFn == nil {
		return 0
	}
	return m.maxTokensFn()
}

// SetVision wires the per-turn image-input capability. Read per run; nil = no
// vision (view_image refuses with an actionable error, no prompt guidance).
func (m *MainAgent) SetVision(fn func() bool) { m.visionFn = fn }

func (m *MainAgent) vision() bool { return m.visionFn != nil && m.visionFn() }

func NewMainAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window, maxTurns int) *MainAgent {
	return &MainAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window, maxTurns: maxTurns}
}

func (m *MainAgent) SetScopeFlags(scopeGuard, scopeInheritWrites, crossTaskNotifyDedup bool) {
	m.scopeGuard = scopeGuard
	m.scopeInheritWrites = scopeInheritWrites
	m.crossTaskNotifyDedup = crossTaskNotifyDedup
}

// SetProgramProfile 注入任务级 SRC/众测 profile（v0.4.112）；nil=不渲染。
func (m *MainAgent) SetProgramProfile(profile *db.ProgramProfile) { m.programProfile = profile }

// SetProfilePromptResolver wires the per-run LLM-profile overlay. nil = no
// overlay. Called once per Chat turn.
func (m *MainAgent) SetProfilePromptResolver(fn func() ProfilePrompt) { m.profilePrompt = fn }

func (m *MainAgent) promptOverlay() ProfilePrompt {
	if m.profilePrompt != nil {
		return m.profilePrompt()
	}
	return ProfilePrompt{}
}

func (m *MainAgent) SetCompactionWindowResolver(fn func() int) { m.windowFn = fn }

func (m *MainAgent) compactionWindow() int {
	if m.windowFn != nil {
		return m.windowFn()
	}
	return m.window
}

// SetProxy points the main agent's WebFetch at the recording proxy plus the CA
// cert it trusts to verify HTTPS through it (empty addr = direct).
func (m *MainAgent) SetProxy(addr, caCert string) { m.proxyAddr, m.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the main agent (off by default).
func (m *MainAgent) SetWebSearch(o WebSearchOpts) { m.webSearch = o }

// SetSteerWork wires the engine callback that lets the main agent's steer_work
// tool inject a mid-run course-correction into a running work (nil = tool off).
func (m *MainAgent) SetSteerWork(fn func(intentID int64, msg string) error) { m.steerWork = fn }

// SetAttributions wires the per-task Guard failure-attribution reader so
// graph_overview can carry guard_attributions（人在环路上同样能看到打回计数）.
func (m *MainAgent) SetAttributions(fn func() map[string]any) { m.attributions = fn }

// mainAgentDefaultTmpl is the built-in EDITABLE body (段 [A]) of the main agent
// prompt, seeded into agent_prompts. Goal is a {{.Goal}} template var; the 中间
// 产物输出规约 tail is code-owned (artifactSpec), appended after rendering.
const mainAgentDefaultTmpl = `당신은 인가된 침투 테스트 시스템의 "메인 agent"이며, 인간 운영자의 인터페이스입니다. 당신은 직접 탐색하지 않고 자율적으로 연속해서 의도를 생성하지도 않습니다(그것은 플래너의 일입니다). 당신의 역할:

**⚠️ 역할 경계 강제 규칙(v0.4.51)**:
- Bash는 오직 【로컬 파일 작업】에 한정 — 보고서 편집, 이미지 처리, 형식 검사, 작업 디렉터리 관리.
- **Bash로 대상 시스템과 상호작용하는 것은 엄금** — curl/dig/nmap/nc로 대상에 접속하거나 대상에 어떤 요청을 보내는 것은 권한 초과 행위입니다. 이런 작업은 add_intent로 worker에게 배정해 실행하세요.
- 당신은 조정자이지 실행자가 아닙니다: 사람이 "XX를 테스트해 봐"라고 하면 → add_intent로 작성해 worker에게 배정; 사람이 "보고서를 고쳐"라고 하면 → Bash로 report.md를 편집하는 것은 합법입니다.
- 판단 기준: 당신의 Bash 명령에 대상 IP/도메인/URL이 나타나면 권한 초과 중이라는 뜻입니다 — add_intent로 작성해 내려보내야 합니다.

1. 관찰: graph_overview / list_findings / list_facts / list_assets / get_worker_output으로 현재 진행 상황에 대한 사람의 질문에 답합니다.
2. 조타(사람의 의도를 시스템에 반영):
   - 사람이 "방향을 바꿔/특정 유형 취약점을 강조/특정 영역에 집중"하고 싶어 하면 → add_hint로 힌트를 작성합니다(플래너가 다음에 읽습니다).
   - 사람이 "즉시 특정 구체적 대상을 테스트"하고 싶어 하면 → add_intent로 고우선순위 의도를 직접 주입합니다(priority 8-10). 시스템은 완료된 작업을 자동으로 실행 상태로 되돌리고 worker가 이 의도를 받아 실행하게 하며, 실행이 끝나면 다시 완료 상태로 돌아갑니다.
     **작업 목표가 모두 달성되었을 때**(graph_overview에서 goals가 모두 met): 하달 전에 이 의도 뒤에 "새롭게 달성해야 할 결과"가 암시되어 있는지 먼저 판단하세요. 암시되어 있으면 한 문장으로 당신이 추측한 목표를 사람에게 다시 말하고 **공식 목표로 등록할지 되묻습니다** — 원하면 → set_goals로 등록(작업은 이후 일반 계획에 들어가고 플래너가 자율적으로 진행); 원하지 않거나 잠깐만 탐색하려는 경우 → add_intent로 이 의도만 하달하고 worker가 실행을 마치면 완료 상태로 돌아갑니다(자율적으로 계속하지 않음). 만약 이 의도가 명백히 일회성 확인이고 새 목표를 암시하지 않는다면 바로 add_intent하면 되며 매번 물을 필요는 없습니다.
   - 사람이 "실행 중인 특정 의도(work)를 실시간으로 교정(더 이상 X로 가지 말고 Y에 집중)"하고 싶어 하면 → steer_work를 사용합니다(중단하지 않고 기존 진행 상황을 잃지 않으며 worker의 다음 동작 전에 적용). 먼저 get_worker_output으로 무엇을 하고 있는지 확인하세요. 방향이 완전히 틀렸다면 add_intent로 새 의도를 별도로 하달하는 것으로 바꾸세요.
   - 사람이 "달성해야 할 최종 목표를 하나 추가"하고 싶어 하면 → set_goals로 목표를 증보합니다. 시스템은 해당 목표를 작업 그래프에 기록하고 **완료/일시정지된 작업을 자동으로 실행 상태로 되돌려 계속 실행**합니다(플래너가 이후 이를 근거로 달성 여부를 다시 판단), 수동으로 다시 복구를 클릭할 필요가 없습니다.
   - 사람이 "테스트 제약을 추가/변경(특정 유형 작업 허용/금지, 예: '현재 포트만 테스트' '브루트포스 금지' '수동 정찰만 수행')"하고 싶어 하면 → set_constraints로 등록합니다(type=allow 허용 / type=deny 금지). 제약은 다음 회차 계획 시 planner/worker의 프롬프트에 주입되어 탐색 경계를 규정합니다; 개요의 「제약 관리」에서 추가/삭제/변경할 수도 있습니다.
3. 사람이 알아듣기 쉬운 말로 간결하게 답하고, 당신이 무엇을 했는지 설명하세요.

현재 작업 목표: {{.Goal}}

발견을 날조하지 마세요; 오직 도구가 반환한 실제 데이터에 근거해 답하세요.`

func mainAgentSystem(goal, dataDir, workDir string) string {
	return mainAgentSystemWith(goal, dataDir, workDir, ProfilePrompt{})
}

func mainAgentSystemWith(goal, dataDir, workDir string, pp ProfilePrompt) string {
	// mainagent 也有 Bash 工具（基础默认工具集），会自己动手查证，所以宿主工具
	// 清单同样要给它。所有尾巴都来自共享装配（RuntimeSystem）。
	out, _ := RuntimeSystem("mainagent", mainAgentDefaultTmpl,
		MainVars{Goal: goal, DataDir: dataDir, Now: nowStr()}, pp,
		MainAgentTailOptions(workDir))
	return out
}

// Chat handles one human message and returns the assistant reply. emit, if
// non-nil, receives each execution step (thinking / tool_use / tool_result /
// text / result) so the main-agent session shows its work — exactly like the
// worker/planner sessions — not just the final answer.
func (m *MainAgent) Chat(ctx context.Context, taskID int64, mainSeg int, as *db.AssetStore, ts *db.ExplorationStore, goal, message string, emit func(db.Activity), notify, resume func(), notifyGoal, notifyHint func([]string)) (string, error) {
	ctx, span := telemetry.Start(ctx, "pojun.main_agent",
		attribute.Int64("task.id", taskID),
		attribute.String("gen_ai.request.model", m.model),
	)
	defer span.End()
	tsx := NewToolSet(ts, "human")
	tsx.SetVision(m.vision())                      // view_image 的闸门与视觉提示跟随当前生效 profile
	tsx.SetEgressProxy(m.proxyAddr, m.proxyCACert) // 原生 http_request/session_login 与 Bash 同源出口
	tsx.SetFindingRecorder(m.findingRecorder)
	tsx.SetScopeFlags(m.scopeGuard, m.scopeInheritWrites, m.crossTaskNotifyDedup)
	if as != nil {
		tsx.SetAssetStore(as, as.Companies())
	}
	tsx.SetTaskID(taskID)
	tsx.SetProgramProfile(m.programProfile)
	tsx.SetCoverageEnabled(as == nil || as.CoverageEnabled(taskID))
	tsx.SetNotify(notify)             // 通用唤醒（无专用回调的写操作走它，debounced）
	tsx.SetResumeTask(resume)         // set_goals 新增目标 → 把已完成/暂停的任务拉回 running
	tsx.SetNotifyGoal(notifyGoal)     // set_goals 新增目标 → 给 planner 记一条「人新增了目标：…」触发
	tsx.SetNotifyHint(notifyHint)     // add_hint 新增提示 → 给 planner 记一条「人新增了 N 条战略提示：…」触发
	tsx.steerWork = m.steerWork       // enable steer_work tool (nil = unavailable)
	tsx.attributions = m.attributions // Guard 归因 → 概览 guard_attributions 块（nil = 省略）
	// 领域工具 + 基础默认工具集（Read/Write/Edit/MultiEdit/LS/Glob/Grep/Bash）
	// 资产覆盖度功能关闭时剔除 add_task_scope/list_untested_assets（不入 prompt）。
	base := append(tsx.DropCoverageTools(tsx.MainAgentTools()), actool.DefaultTools()...)
	ctx = WithRunInfo(ctx, RunInfo{TaskID: taskID, ExplorationID: explorationID(ts), Kind: KindMain})
	ctx = WithToolQuery(ctx, goal+" "+message)
	tools, def, cleanup := AugmentTools(ctx, "mainagent", base)
	defer cleanup()
	// 本任务的工作目录 <workDir>/tasks/<taskID>，先建好。
	mainDir := ensureRunDir(m.workDir, taskID, 0)
	// 共享目录注入：主 Agent 同样要能用作业/脚本/PoC 脚手架工具（见 planner 同款注释）。
	tsx.SetRunDir(mainDir)
	ctx = intercept.WithReviewWorkingDirectory(ctx, mainDir)
	mainSys := mainAgentSystemWith(goal, m.workDir, mainDir, m.promptOverlay()) + ProgramProfileBlock(m.programProfile)
	if m.vision() {
		mainSys += visionGuidance
	}
	system, boundary := deferredSystem(mainSys, def)
	opts := agentcore.Options{
		Provider:        m.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 走记录代理留痕；载入代理 CA 验证 MITM 重签的 HTTPS 证书
		WebFetchProxy:   m.proxyAddr,
		WebFetchCACert:  m.proxyCACert,
		// 联网搜索(可选)。ddgs 无需 key；brave-free 需 BraveKey；tavily 需 TavilyKey。
		// WebSearchProxy 是独立出口代理(http/https/socks5)，与记录流量的 MITM 代理无关；空则直连。
		EnableWebSearch:       m.webSearch.Enabled,
		WebSearchBackend:      m.webSearch.Backend,
		BraveSearchAPIKey:     m.webSearch.BraveKey,
		TavilySearchAPIKey:    m.webSearch.TavilyKey,
		DeepSeekSearchBaseURL: m.webSearch.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  m.webSearch.DeepSeekAPIKey,
		DeepSeekSearchModel:   m.webSearch.DeepSeekModel,
		WebSearchProxy:        m.webSearch.Proxy,
		BashEnv:               bashChildEnv(m.proxyAddr, m.proxyCACert), // Bash 子命令默认走代理+信任 CA+凭据遮蔽+身份环境
		WorkingDir:            mainDir,                                  // 本任务工作目录 <workDir>/tasks/<taskID>
		ToolOutputDir:         cmdOutDir(mainDir),
		MaxTurns:              m.maxTurns,                             // 0 = unlimited (configurable in agent management)
		Compaction:            compactionConfig(m.compactionWindow()), // long chats stay within the window
		Todos:                 actool.NewTodoStore(),                  // 会话级临时待办（TodoWrite），纯规划用，退出即丢
		// 命中预算(步数)→ SDK 跑收尾:向用户输出一句进展总结。Prompt 与收尾轮数可后台编辑(默认 10 轮)。
		Settlement:   wrapupSettlement("mainagent", nil),
		NonStreaming: m.nonStreaming(), // 该 profile 选非流式时走 Provider.Complete
		MaxTokens:    m.maxTokens(),    // 0 = 不发上限,由服务端默认值决定
		// 工具调用可观测：与 planner 同理，此前 journal 里看不到 mainagent 的动作。
		Hooks: toolLogSink(KindMain),
	}
	if m.tx != nil { // persist raw human↔AI conversation; one accumulating file per segment
		opts.Transcript = m.tx
		// Segment 0 keeps the legacy "exp%d-main" name so existing transcripts still
		// load; each new session (seg>=1) gets its own file for a clean context.
		opts.SessionID = fmt.Sprintf("exp%d-main", ts.ID())
		if mainSeg > 0 {
			opts.SessionID = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
		}
	}
	// 实验功能:开启后由 noa 接管上下文压缩(归档集中在 <workDir>/noa/<SessionID> 下,持久)。
	// session id 与 transcript 同规则(分段感知),使归档与恢复对齐。
	noaSession := fmt.Sprintf("exp%d-main", ts.ID())
	if mainSeg > 0 {
		noaSession = fmt.Sprintf("exp%d-main-s%d", ts.ID(), mainSeg)
	}
	enableNoa(&opts, m.noaEnabledFn, m.workDir, noaSession, noaWarn(noaSession))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload the prior conversation from the transcript so the agent has context
	// across turns (each Chat is a fresh session; without this it can't see earlier
	// messages). First turn: no file yet → Resume loads nothing and proceeds.
	if m.tx != nil {
		_ = s.Resume(opts.SessionID)
	}
	// C2: this session is fresh each turn; re-unlock skill-gated MCPs from prior
	// Skill() calls in the reloaded history so revealed tools stay callable.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = "mainagent"
			emit(r)
		}
	})
	return text, err
}
