package agent

import (
	"context"
	"os"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
)

// TaskChatSpec describes one task-bound conversation turn（S2 下放自内部版
// chat_task.go，按公开版能力裁剪）。公开版当前只用于「规划纠偏」（PlanReview）：
// 会话是普通对话线程（activities + transcript），但 agent 拿到任务图谱与一组
// 只读+控制面工具；永远拿不到执行类工具、WebFetch 或 SDK 默认工具集。
type TaskChatSpec struct {
	TaskID int64
	Goal   string
	Store  *db.ExplorationStore
	// WorkDir 是本会话的工作目录（<data>/sessions/conv-<id>）；与会话页上传目录一致，
	// follow-up 消息里的附件路径才能解析。
	WorkDir   string
	SessionID string // transcript session id ("exp<expID>-planreview-<convID>")

	// PlanReview=true 时使用「规划纠偏」只读+控制工具集。回调由 server 注入，
	// 让 pause/steer/kill 真正送达引擎，hint/提案走任务自身的 planner 唤醒通道。
	KillWork   func(intentID int64) error
	SteerWork  func(intentID int64, msg string) error
	Notify     func()
	NotifyHint func([]string)
}

// ChatInTask runs ONE task-bound conversation turn. It is ChatAgent.Chat plus the
// task tool set and task prompt framing — the same execution core, without the
// coordinator tools or any target-facing tool.（公开版仅实现 PlanReview 通道；
// 专家执行面（ExpertTools）依赖内部版专家包，不在本次下放范围。）
func (c *ChatAgent) ChatInTask(ctx context.Context, agentKey string, spec TaskChatSpec,
	message string, maxTurns int, maxDuration time.Duration, webSearch bool,
	emit func(db.Activity)) (string, error) {
	if !specPlanReviewOnly(agentKey, &spec) {
		return "", errChatInTaskUnsupported
	}
	ws := c.webSearch
	if !webSearch {
		ws.Enabled = false
	}
	// 规划纠偏永远是只读+控制面。
	if spec.WorkDir == "" {
		spec.WorkDir = c.workDir
	}
	_ = os.MkdirAll(spec.WorkDir, 0o755)
	ctx = intercept.WithReviewWorkingDirectory(ctx, spec.WorkDir)

	tsx := NewToolSet(spec.Store, "human")
	tsx.SetVision(c.vision())
	if spec.KillWork != nil {
		tsx.killWork = spec.KillWork
	}
	if spec.SteerWork != nil {
		tsx.steerWork = spec.SteerWork
	}
	if spec.Notify != nil {
		tsx.SetNotify(spec.Notify)
	}
	if spec.NotifyHint != nil {
		tsx.SetNotifyHint(spec.NotifyHint)
	}
	tsx.SetTaskID(spec.TaskID)
	tsx.SetEgressProxy(c.proxyAddr, c.proxyCACert)
	tsx.SetRunDir(spec.WorkDir)
	// RunInfo must exist before tool metering/日志 so this expert run attributes
	// to the task.
	ctx = WithRunInfo(ctx, RunInfo{TaskID: spec.TaskID, ExplorationID: explorationID(spec.Store), SessionID: spec.SessionID, Kind: KindChat})

	// 策展工具集直接用，不走 AugmentTools/ToolResolve：规划纠偏是只读+控制面，
	// 不加载 skill/MCP，也不受 tools 表绑定过滤（agent key 是内置 planreview，
	// 绑定表里没有它的行，按绑定过滤会把整套工具全过滤掉）。
	base := tsx.PlanReviewTools()

	sysPrompt := planReviewSystem(agentKey, spec.Goal, c.workDir, spec.WorkDir)
	system, boundary := deferredSystem(sysPrompt, DeferredInfo{})
	opts := agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           base,
		PermissionMode:  permission.ModeBypass,
		// 只读+控制面：WebFetch/联网搜索一律关闭（能读任意目标 URL 并落盘的工具
		// 等价于执行面）。
		EnableWebFetch:  false,
		EnableWebSearch: false,
		BashEnv:         bashChildEnv(c.proxyAddr, c.proxyCACert),
		WorkingDir:      spec.WorkDir,
		MaxTurns:        maxTurns,
		MaxDuration:     maxDuration,
		Compaction:      compactionConfig(c.window),
		Todos:           actool.NewTodoStore(),
		ToolOutputDir:   cmdOutDir(spec.WorkDir),
		Settlement:      wrapupSettlement(agentKey, nil),
		NonStreaming:    c.nonStreaming(),
		MaxTokens:       c.maxTokens(),
	}
	if c.guard != nil {
		opts.Hooks = wrapToolLog(c.guard.Hooks(), KindChat, "")
	} else {
		opts.Hooks = toolLogSink(KindChat)
	}
	if c.tx != nil && spec.SessionID != "" {
		opts.Transcript = c.tx
		opts.SessionID = spec.SessionID
	}
	enableNoa(&opts, c.noaEnabledFn, c.workDir, spec.SessionID, noaWarn(spec.SessionID))
	ctx = attachSideCapture(ctx, &opts)
	s := agentcore.NewSession(opts)
	defer s.Close()
	if c.tx != nil && spec.SessionID != "" {
		_ = s.Resume(spec.SessionID)
	}
	text, _, err := captureRunSession(ctx, s, message, func(r db.Activity) {
		if emit != nil {
			r.Worker = agentKey
			emit(r)
		}
	})
	return text, err
}

// specPlanReviewOnly keeps ChatInTask honest: the public build only mounts the
// plan-review control-plane conversation. Future task experts must opt in
// explicitly instead of silently inheriting the expert toolset.
func specPlanReviewOnly(agentKey string, spec *TaskChatSpec) bool {
	return agentKey == "planreview" && spec != nil && spec.Store != nil
}

// errChatInTaskUnsupported marks a task-chat request the public build cannot
// mount (no expert toolset without the internal expert-pack infra).
var errChatInTaskUnsupported = errChatUnsupported{}

type errChatUnsupported struct{}

func (errChatUnsupported) Error() string {
	return "작업에 바인딩된 세션은 현재 계획 교정(planreview)만 지원합니다"
}
