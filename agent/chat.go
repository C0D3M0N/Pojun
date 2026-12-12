package agent

import (
	"context"
	"os"
	"path/filepath"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/guard"
	"github.com/chu0119/pojun/intercept"
)

// ChatAgent is the generic, task-independent conversational runner behind the chat
// page. It generalizes MainAgent.Chat: any agent (built-in OR a custom one, by
// key) can be chatted with, multi-turn history resumed from the transcript. It is
// a PURE ASSISTANT — base tools are the SDK DefaultTools (Bash/Read/Write/Edit/
// LS/Glob/Grep) plus whatever skills/MCP the key is made visible; NO pentest
// graph/task context is injected (that stays exclusive to MainAgent).
type ChatAgent struct {
	prov           llm.Provider
	model          string
	workDir        string
	tx             *transcript.Store
	window         int
	proxyAddr      string
	proxyCACert    string
	webSearch      WebSearchOpts
	guard          *guard.Guard // optional; nil disables intercept hooks for chat
	nonStreamingFn func() bool  // resolver: use non-streaming (Complete) path? (nil = streaming)
	noaEnabledFn   func() bool  // resolver: use experimental noa compaction? (nil = off)
	maxTokensFn    func() int   // resolver: per-reply output cap (nil/0 = send no cap)
	visionFn       func() bool  // resolver: model accepts images? (nil = no)
}

func NewChatAgent(prov llm.Provider, model, workDir string, tx *transcript.Store, window int) *ChatAgent {
	return &ChatAgent{prov: prov, model: model, workDir: workDir, tx: tx, window: window}
}

// SetNonStreaming wires a resolver deciding whether chat runs use the
// non-streaming model path (true = non-streaming). nil/unset = streaming.
func (c *ChatAgent) SetNonStreaming(fn func() bool) { c.nonStreamingFn = fn }

func (c *ChatAgent) nonStreaming() bool { return c.nonStreamingFn != nil && c.nonStreamingFn() }

// SetNoaEnabled wires a resolver deciding whether chat runs use the experimental
// noa context-compression mechanism. nil/unset = off (built-in compaction). Read
// per run so the settings toggle takes effect without rebuilding the agent.
func (c *ChatAgent) SetNoaEnabled(fn func() bool) { c.noaEnabledFn = fn }

// SetMaxTokens wires a resolver for the per-reply output cap. nil/unset or 0 =
// send no cap and let the endpoint decide. Read per run, like nonStreaming.
func (c *ChatAgent) SetMaxTokens(fn func() int) { c.maxTokensFn = fn }

func (c *ChatAgent) maxTokens() int {
	if c.maxTokensFn == nil {
		return 0
	}
	return c.maxTokensFn()
}

// SetVision wires the image-input capability. When on, chat gains the view_image
// tool so uploaded/screenshot images can be inspected; when off the request-side
// guard strips images and no vision guidance is added.
func (c *ChatAgent) SetVision(fn func() bool) { c.visionFn = fn }

func (c *ChatAgent) vision() bool { return c.visionFn != nil && c.visionFn() }

// SetProxy points the chat agent's WebFetch/Bash at the recording proxy plus the
// CA cert it trusts (empty addr = direct). Kept for parity with the other agents.
func (c *ChatAgent) SetProxy(addr, caCert string) { c.proxyAddr, c.proxyCACert = addr, caCert }

// SetWebSearch selects the web_search backend for the chat agent (off by default).
func (c *ChatAgent) SetWebSearch(o WebSearchOpts) { c.webSearch = o }

// SetGuard attaches a guard (with user-configured intercept rules) to this chat
// agent. Must be called before Chat; safe to call multiple times.
func (c *ChatAgent) SetGuard(g *guard.Guard) { c.guard = g }

// chatWorkDirSpec returns a working-directory notice appended to every chat
// agent's system prompt. Mirrors artifactSpec but without pentest-specific
// wording ("payload", "응답 본문 캡처") that would be odd in a general assistant.
func chatWorkDirSpec(workDir string) string {
	return "\n\n**파일 출력 규약**: 파일을 작성해야 할 때는 항상 작업 디렉터리에 작성 " + workDir + "(이것은 기본 CWD이며 상대 경로는 여기에 위치합니다. 이 절대 경로도 사용할 수 있습니다) — /tmp 또는 다른 절대 경로를 쓰지 마세요."
}

// chatSystem renders the DB-managed prompt body for agentKey, falling back to
// the agent's built-in default (DefaultPromptFor), matching the static chain.
func chatSystem(agentKey, dataDir, workDir string) string {
	return chatSystemWith(agentKey, dataDir, workDir, ProfilePrompt{})
}

func chatSystemWith(agentKey, dataDir, workDir string, pp ProfilePrompt) string {
	// 실행/보고 유형 대화 에이전트의 꼬리(workdir 규약, 교전 프레이밍, 영향 검증/오케스트레이션, SRC
	// 보고서 부록) 모두 StaticTailSegments에서 일괄 선언되며 RuntimeSystem을 통해 런타임과 공유됩니다,
	// 페이지 투영과 실제 조립을 각각 따로 작성하지 않도록 합니다.
	out, _ := RuntimeSystem(agentKey, DefaultPromptFor(agentKey),
		chatVars{DataDir: dataDir, Now: nowStr()}, pp, ChatTailOptions(workDir))
	return out
}

// chatVars carries the runtime variables a custom agent's prompt may reference.
// DataDir (server data root) + Now (server wall-clock, refreshed each turn) are the
// universal ones; any other {{.X}} fails to render and falls back to
// DefaultPromptFor(agentKey), matching the static chain preview.
type chatVars struct{ DataDir, Now string }

// Chat runs ONE turn of a conversation with the agent identified by agentKey,
// resuming prior history keyed by sessionID. maxTurns is the per-turn agent step
// budget (0 = unlimited). maxDuration is the wall-clock run budget per turn
// (0 = unlimited); the timer resets each time Chat is called, so a new user
// message always starts a fresh countdown. webSearch gates network search for
// THIS agent (the global backend/key still come from the chat agent's config,
// but each agent decides on/off). emit receives each execution step (thinking /
// tool_use / tool_result / text / result), tagged with the agent key as the
// worker lane.
func (c *ChatAgent) Chat(ctx context.Context, agentKey, sessionID, message string, maxTurns int, maxDuration time.Duration, webSearch bool, emit func(db.Activity)) (string, error) {
	// gate the global web-search opts by this agent's own flag.
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}

	// Per-session working directory: <workDir>/sessions/<sessionID>/
	// Isolates file writes across conversations, mirroring how workers use i<intentID>/.
	sessionWorkDir := filepath.Join(c.workDir, "sessions", sessionID)
	_ = os.MkdirAll(sessionWorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, sessionWorkDir)

	// Pure assistant: DefaultTools as the base; AugmentTools layers in the key's
	// visible skills/MCP and lets the DB tools table filter/override. DefaultTools
	// have no tools-table rows, so they always pass through.
	base := actool.DefaultTools()
	if c.vision() {
		// view_image needs only runDir+vision (no exploration store); its paths
		// are locked to this conversation's session directory.
		tsx := NewToolSet(nil, "human")
		tsx.SetRunDir(sessionWorkDir)
		tsx.SetVision(true)
		base = append(base, tsx.viewImage())
	}
	ctx = WithRunInfo(ctx, RunInfo{SessionID: sessionID, Kind: KindChat})
	tools, def, cleanup := AugmentTools(ctx, agentKey, base)
	defer cleanup()

	chatSys := chatSystemWith(agentKey, c.workDir, sessionWorkDir, ProfilePromptFrom(ctx))
	if c.vision() {
		chatSys += visionGuidance
	}
	system, boundary := deferredSystem(chatSys, def)
	opts := agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           tools,
		DeferredTools:   def.Deferred,
		UnlockSet:       def.Unlock,
		PermissionMode:  permission.ModeBypass,
		EnableWebFetch:  true, // 기록 프록시를 거쳐 흔적을 남기고, 프록시 CA를 로드해 MITM 재서명된 HTTPS 인증서를 검증합니다.
		WebFetchProxy:   c.proxyAddr,
		WebFetchCACert:  c.proxyCACert,
		// 웹 검색(선택). ddgs는 key가 필요 없고, brave-free는 BraveKey가 필요하며, tavily는 TavilyKey가 필요합니다.
		// WebSearchProxy는 독립 출구 프록시(http/https/socks5)이며 트래픽을 기록하는 MITM 프록시와 무관합니다; 비어 있으면 직접 연결합니다.
		EnableWebSearch:       ws.Enabled,
		WebSearchBackend:      ws.Backend,
		BraveSearchAPIKey:     ws.BraveKey,
		TavilySearchAPIKey:    ws.TavilyKey,
		DeepSeekSearchBaseURL: ws.DeepSeekBaseURL,
		DeepSeekSearchAPIKey:  ws.DeepSeekAPIKey,
		DeepSeekSearchModel:   ws.DeepSeekModel,
		WebSearchProxy:        ws.Proxy,
		BashEnv:               bashChildEnv(c.proxyAddr, c.proxyCACert), // Bash 하위 명령은 기본으로 프록시+CA 신뢰+자격 증명 마스킹+ID 환경 사용
		WorkingDir:            sessionWorkDir,
		MaxTurns:              maxTurns,
		MaxDuration:           maxDuration,
		Compaction:            compactionConfig(c.window),
		Todos:                 actool.NewTodoStore(),
		// large tool output spills to cmd-output/ under the session dir.
		// 잘림 상한은 SDK 기본값(tool.Capture의 30000자)을 사용합니다.
		ToolOutputDir: filepath.Join(sessionWorkDir, "cmd-output"),
		// 히트 예산(스텝 수)→ SDK가 마무리 실행: 한 문장 요약 출력. Prompt와 마무리 라운드 수는 이 agent key 기준으로 백엔드에서 편집 가능
		// (사용자 지정 agent별로 각각 하나; 비워 두거나 0이면 공통 기본값: 10라운드).
		Settlement:   wrapupSettlement(agentKey, nil),
		NonStreaming: c.nonStreaming(), // 해당 profile이 비스트리밍을 선택하면 Provider.Complete로 처리합니다.
		MaxTokens:    c.maxTokens(),    // 0 = 상한 미전송, 서버 기본값으로 결정
	}
	if c.guard != nil {
		// 로그 계층은 인터셉트 체인 바깥에 씌워집니다(먼저 기록 후 전달), 순수 바이패스입니다.
		opts.Hooks = wrapToolLog(c.guard.Hooks(), KindChat, "")
	} else {
		opts.Hooks = toolLogSink(KindChat)
	}
	if c.tx != nil { // persist raw human↔AI conversation; one accumulating file per thread
		opts.Transcript = c.tx
		opts.SessionID = sessionID
	}
	// 실험 기능: 활성화하면 noa가 컨텍스트 압축을 담당합니다(아카이브는 <workDir>/noa/<SessionID> 아래에 집중되며 영구적).
	enableNoa(&opts, c.noaEnabledFn, c.workDir, "chat-"+sessionID, noaWarn("chat-"+sessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	// reload prior conversation so the agent has context across turns (each Chat is
	// a fresh session). First turn: no file yet → Resume loads nothing and proceeds.
	if c.tx != nil {
		_ = s.Resume(sessionID)
	}
	// re-unlock skill-gated MCPs from prior Skill() calls in the reloaded history so
	// revealed tools stay callable across the fresh session.
	seedUnlockFromHistory(s.Messages(), def.UnlockSkill)
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}
