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

// TaskChatSpec는 하나의 작업에 바인딩된 대화 턴을 설명합니다(S2 내부 버전에서 하향 배포
// chat_task.go, 공개판 기능에 맞춰 축소). 공개판은 현재 '계획 교정'(PlanReview)에만 사용됩니다:
// 세션은 일반 대화 스레드(activities + transcript)이지만, agent는 태스크 그래프와 한 세트를 받습니다
// 읽기 전용 + 제어면 도구; 실행형 도구, WebFetch, SDK 기본 도구 세트는 절대 사용할 수 없습니다.
type TaskChatSpec struct {
	TaskID int64
	Goal   string
	Store  *db.ExplorationStore
	// WorkDir 는 이 세션의 작업 디렉터리(<data>/sessions/conv-<id>)입니다; 세션 페이지 업로드 디렉터리와 일치하며,
	// follow-up 메시지 안의 첨부 파일 경로만 파싱할 수 있습니다.
	WorkDir   string
	SessionID string // transcript session id ("exp<expID>-planreview-<convID>")

	// PlanReview=true일 때 '계획 교정' 읽기 전용+제어 도구 세트를 사용합니다. 콜백은 server가 주입하며,
	// pause/steer/kill이 실제로 엔진에 전달되도록 하고, hint/제안은 작업 자체의 planner 웨이크업 채널로 보냅니다.
	KillWork   func(intentID int64) error
	SteerWork  func(intentID int64, msg string) error
	Notify     func()
	NotifyHint func([]string)
}

// ChatInTask runs ONE task-bound conversation turn. It is ChatAgent.Chat plus the
// task tool set and task prompt framing — the same execution core, without the
// coordinator tools or any target-facing tool.(공개 버전은 PlanReview 채널만 구현하며;
// 전문가 실행면(ExpertTools)은 내부 버전 전문가 패키지에 의존하므로 이번 배포 범위가 아닙니다.)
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
	// 계획 교정은 항상 읽기 전용 + 제어 평면이다.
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
	// RunInfo must exist before tool metering/로그 so this expert run attributes
	// to the task.
	ctx = WithRunInfo(ctx, RunInfo{TaskID: spec.TaskID, ExplorationID: explorationID(spec.Store), SessionID: spec.SessionID, Kind: KindChat})

	// 큐레이션 도구 세트를 직접 사용하며 AugmentTools/ToolResolve를 거치지 않습니다: 계획 보정은 읽기 전용+제어 평면이고,
	// skill/MCP를 로드하지 않고, tools 테이블 바인딩 필터도 받지 않습니다(agent key는 내장 planreview,
	// 바인딩 테이블에 해당 항목의 행이 없으면, 바인딩 기준 필터링으로 전체 도구 세트가 모두 제외됩니다).
	base := tsx.PlanReviewTools()

	sysPrompt := planReviewSystem(agentKey, spec.Goal, c.workDir, spec.WorkDir)
	system, boundary := deferredSystem(sysPrompt, DeferredInfo{})
	opts := agentcore.Options{
		Provider:        c.prov,
		SystemPrompt:    system,
		DynamicBoundary: boundary,
		Tools:           base,
		PermissionMode:  permission.ModeBypass,
		// 읽기 전용+제어 평면: WebFetch/웹 검색은 모두 비활성화(임의 대상 URL을 읽고 디스크에 저장할 수 있는 도구
		// 실행 영역과 동등함).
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
