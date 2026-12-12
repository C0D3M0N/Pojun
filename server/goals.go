package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

type goalSpec struct {
	Text      string
	VulnClass string
}

// launchTask runs the shared post-creation sequence for a task created via ANY
// path (HTTP createTask 또는 orchestration spawn_task), 두 곳에서 복사-붙여넣기하지 않도록:
//  1. seed 루트 자산을 이벤트 기반 loop에 공급합니다;
//  2. 선택적 시드 의도가 있으면 worker는 첫 라운드 planner를 기다리지 않고 바로 실행할 수 있습니다;
//  3. 백그라운드에서 비동기로 목표 분해 수행(「제0라운드 목표 분해」 round 전송 + LLM 분해 단계 + 개별 goal, 페이지에서 볼 수 있음),
//     분해 완료 후 engine.Run —— 엔진은 goal 노드가 준비된 뒤에 시작하여 planner가 goal보다 먼저 실행되는 경쟁 조건을 방지합니다.
//
// 비동기(goroutine)이므로 호출자는 즉시 반환하며, 두 경로의 동작은 동일하다: 작업은 즉시 생성하고 대상은 백그라운드에서 분해한다.
func (s *Server) launchTask(t *Task, seedText string, seedFirstIntent bool) {
	if !s.engine.beginTaskOperation(t.ID) {
		return
	}
	s.seed(t, seedText)
	if seedFirstIntent {
		s.seedFirstIntent(t)
	}
	s.engine.decInflight(t.ID)
	if _, err := s.admitTask(t, "bootstrap"); err != nil {
		log.Printf("[concurrency] task %s 시작 실패: %v", t.ID, err)
	}
}

// goalsDecomposeTimeout은 0라운드 목표 분해(단일 LLM 호출)의 벽시계 상한입니다.
// 실측 정상 분해 30초~2분(사고형 모델은 느린 편), 5분은 충분한 여유를 둔다; 업스트림이 멈출 때
// 최대 5분만 잃고 폴백 경로로 넘어가므로, 작업이 created에 영구히 멈출 가능성은 없습니다.
const goalsDecomposeTimeout = 5 * time.Minute

func (s *Server) startTaskEngine(t *Task) {
	ctx := s.engine.execContextFor(s.ctx, t.ID)
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
		Summary: "0라운드 목표 분해"})
	// 분해는 단일 LLM 호출 한 번이므로 반드시 자체 wall clock을 포함해야 합니다: 작업에 timeout_seconds가 구성되지 않은 경우
	// execContextFor에 deadline이 없으면 업스트림 연결이 멈출 때(연결되지만 절대 반환하지 않음) 분해가
	// 영원히 반환하지 않는다——작업은 영구적으로 created에 멈추고, 어떤 로그도 없다(2026-10-30 실측:
	// llmpool 장애 전환 후 대형 모델 연결이 멈춰 15분 이상 재시도도 오류도 없이 걸려 있는 경우).
	// plannerRoundTimeout과 같은 접근: 타임아웃 시 이번 라운드를 포기하고 「분해 무산출 → 원본」 경로로 간다
	// 대상을 단일 대상으로」 두는 기존 폴백 경로이며, 작업은 평소대로 시작됩니다.
	decomposeCtx, cancel := context.WithTimeout(ctx, goalsDecomposeTimeout)
	defer cancel()
	goals := s.createGoals(decomposeCtx, t, func(r db.Activity) {
		s.engine.emitActivity(t, r)
	})
	if errors.Is(decomposeCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
		log.Printf("[goals] task %s 목표 분해 시간 초과(%s), 원래 목표로 폴백", t.ID, goalsDecomposeTimeout)
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	for _, g := range goals {
		summary := g.Text
		if g.VulnClass != "" {
			summary = fmt.Sprintf("[%s] %s", g.VulnClass, g.Text)
		}
		s.engine.emitActivity(t, db.Activity{Worker: "planner", Kind: "text", Summary: summary})
	}
	if ctx.Err() != nil || s.engine.IsDeleting(t.ID) {
		return
	}
	s.engine.Run(s.ctx, t)
}

func (s *Server) occupiesConcurrencySlot(t *Task) bool {
	if t == nil {
		return false
	}
	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Queued || lifecycle.Paused || isTerminalStatus(lifecycle.Status) {
		return false
	}
	// Deletion temporarily pauses the Engine but has not committed yet. Preserve
	// the task's slot until PostgreSQL deletion succeeds; otherwise FIFO promotion
	// during the drain window could over-admit if deletion later aborts and the
	// persisted running task is restored.
	if s.engine.IsDeleting(t.ID) {
		return true
	}
	return !s.engine.IsPaused(t.ID) && (s.engine.ReadyFor(t) || s.engine.ActiveLLMCalls(t.ID) > 0)
}

func (s *Server) runningTaskCount(excludeID string) int {
	count := 0
	for _, task := range s.m.List() {
		if task.ID != excludeID && s.occupiesConcurrencySlot(task) {
			count++
		}
	}
	return count
}

// admitTask is the single admission path for new, resumed, rerun and follow-up
// work. It atomically either starts the task or appends it to the persistent FIFO
// queue. mode is bootstrap for a freshly-created task and resume otherwise.
func (s *Server) admitTask(t *Task, mode string) (queued bool, err error) {
	return s.admitTaskWhen(t, mode, false)
}

// admitPausedTask is the task-control resume path. The paused precondition is
// checked under the same scheduler lock as admission so a concurrent pause,
// dequeue or FIFO promotion cannot leave database and Engine state divergent.
func (s *Server) admitPausedTask(t *Task) (queued bool, err error) {
	return s.admitTaskWhen(t, "resume", true)
}

func (s *Server) admitTaskWhen(t *Task, mode string, requirePaused bool) (queued bool, err error) {
	if t == nil {
		return false, fmt.Errorf("task not found")
	}
	if mode != "bootstrap" {
		mode = "resume"
	}
	s.concMu.Lock()
	defer s.concMu.Unlock()
	// Delete installs its barrier under concMu as well. Re-resolve after acquiring
	// the lock so a request that captured a task pointer before successful deletion
	// cannot revive that stale handle after StopTask clears its Engine maps.
	current, exists := s.m.Task(t.ID)
	if !exists || current != t || s.engine.IsDeleting(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	if !s.engine.beginTaskOperation(t.ID) {
		return false, fmt.Errorf("task is being deleted")
	}
	defer s.engine.decInflight(t.ID)
	lifecycle := t.lifecycleSnapshot()
	if requirePaused {
		if isTerminalStatus(lifecycle.Status) {
			return false, fmt.Errorf("종료 상태 작업은 계속 실행할 수 없습니다")
		}
		if !lifecycle.Paused {
			return false, fmt.Errorf("일시 중지된 작업만 계속할 수 있습니다")
		}
		mode = s.resumeAdmissionMode(t)
	}
	wasTerminal := isTerminalStatus(lifecycle.Status)
	wasPaused := lifecycle.Paused || s.engine.IsPaused(t.ID)
	wasQueued := lifecycle.Queued
	engineWasPaused := s.engine.IsPaused(t.ID)
	enabled, limit := s.m.ConcurrencyLimit()
	ready := s.engine.ReadyFor(t)

	// Work added to a task that is already admitted only needs a wake-up. This
	// matters when the configured limit was lowered below the current running
	// count: an existing task must not suddenly mark itself queued while its
	// planner/workers are still live. Still compare-and-commit the persisted
	// status: a concurrent terminal transition must win instead of being silently
	// reported as a successful follow-up admission.
	if !wasTerminal && !wasPaused && !wasQueued && s.engine.Started(t.ID) && (!enabled || ready) {
		if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, lifecycle.Status, false, "resume", false); err != nil {
			return false, err
		}
		s.startAdmittedTask(t, "resume")
		return false, nil
	}

	// Preserve the original first-run mode across repeated admissions. Legacy
	// queued rows have an empty queue_mode, so infer bootstrap from their graph.
	if wasQueued {
		switch lifecycle.QueueMode {
		case "bootstrap":
			mode = "bootstrap"
		case "":
			mode = s.resumeAdmissionMode(t)
		}
	}

	readyBacklog := enabled && s.hasReadyQueuedTask(t.ID)
	atCapacity := enabled && s.runningTaskCount(t.ID) >= limit
	shouldQueue := enabled && (!ready || readyBacklog || atCapacity)

	// Install the execution barrier before reviving a terminal/paused task. Without
	// this ordering, its already-running worker loops can claim the newly-opened
	// intent in the gap between status=running and queued=true.
	if shouldQueue || wasTerminal || wasPaused || wasQueued {
		s.engine.Pause(t.ID, agent.Causef("queued_for_admission", "작업 실행 승인 대기 중",
			"작업이 동시성 큐 또는 승인 상태 제출을 기다리고 있어 이번 실행이 중지되었습니다. 실행 슬롯을 획득한 후에만 의도를 다시 가져옵니다"))
	}

	status := lifecycle.Status
	// 최초 승인(bootstrap) 전까지 tasks.status는 계속 created에 머물고, 작업은 실제로 이미 수 시간째 실행 중입니다
	// UI에는 여전히 created로 표시됩니다. 실제 실행 시작 시(큐에 넣지 않음) running으로 전환됩니다.
	if !shouldQueue && status == "created" {
		status = "running"
	}
	if wasTerminal {
		status = "running"
		// 종료 상태 부활은 새로운 탐색입니다: 이전 마무리 카운트를 지워 첫 라운드에서 idle 판정으로 끝나지 않게 합니다.
		if err := s.m.pg.ResetTaskProgress(t.ID); err != nil {
			log.Printf("[auto-finish] task %s 부활 시 진행률 재설정 실패: %v", t.ID, err)
		}
	}
	if err := s.m.ApplyTaskAdmission(t.ID, lifecycle.Status, status, shouldQueue, mode, wasQueued); err != nil {
		if !engineWasPaused && !wasPaused && !wasQueued {
			s.engine.Resume(t)
		}
		return false, err
	}
	if wasTerminal && status == "running" {
		// 종료 상태 부활(timeout/done/failed)은 Engine 측의 per-run 게이트를 일괄 해제한다:
		// ApplyTaskAdmission은 이미 first_run_at/deadline_at을 0으로 지웠다(이전 라운드 예산이 이미 소진되어,
		// 재개된 후속 작업이 완전히 새 예산을 받음), 여기서 settling/deadline/stamped/coordStarted를 동기적으로 지웁니다.
		// 지우지 않으면: timeout이 되살아날 때 잔여 settling이 모든 worker를 막고; done이 되살아나면
		// 새로 기동된 deadline 코디네이터가 만료된 deadline을 그 자리에서 한 번 더 마무리하고, 수동 후속 조치 의도를 남깁니다
		// (예: 「취약점 심층 분석」)이 조용히 삼켜진다(작업 13, 2026-11-05 실증).
		s.engine.resetTerminalRevival(t.ID)
		// 이전 수명 주기에서 남은 대기 중인 마무리 요청도 마찬가지로 무효화됩니다——그렇지 않으면 되살아난 첫 번째 계획 라운드가
		// 그것을 먼저 소비해 방금 되살아난 작업을 다시 거둬들인다.
		t.clearSettle()
		// 자가 치유: '서비스 중지가 취소됨'(배포 재시작의 잔여물) 때문에 멈춘 blocked 의도
		// 다시 열기——계속 = 끝나지 않은 것을 끝까지 실행. 사용자가 수동으로 block한 것은 영향을 받지 않습니다.
		if t.Store != nil {
			if n, err := t.Store.ReopenCanceledIntents(); err != nil {
				log.Printf("[admission] task %s canceled 의도 재개 실패: %v", t.ID, err)
			} else if n > 0 {
				log.Printf("[admission] task %s 부활 시 canceled blocked 의도 %d개를 다시 엽니다", t.ID, n)
				s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
					Summary: fmt.Sprintf("부활 시 서비스 중지로 중단된 인텐트 %d개를 자동으로 다시 엽니다", n)})
			}
		}
		log.Printf("[admission] task %s이(가) 종료 상태 %q에서 부활했고, 타임아웃 예산이 재설정되었습니다", t.ID, lifecycle.Status)
	}
	if shouldQueue {
		if !wasQueued {
			summary := fmt.Sprintf("대기열에 추가됨: 동시성 한도 %d에 도달하여 빈 자리가 나면 자동으로 시작됩니다", limit)
			switch {
			case !ready:
				summary = "대기열에 추가됨: 현재 실행 가능한 LLM 구성이 없으며, 구성이 복구되면 자동으로 시작됩니다"
			case readyBacklog:
				summary = "대기열에 추가됨: 더 이른 작업이 실행을 기다리고 있으며 FIFO 순서에 따라 자동으로 시작됩니다"
			}
			s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text", Summary: summary})
		}
		return true, nil
	}
	s.startAdmittedTask(t, mode)
	return false, nil
}

func (s *Server) hasReadyQueuedTask(excludeID string) bool {
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if task.ID != excludeID && lifecycle.Queued && !lifecycle.Paused && !isTerminalStatus(lifecycle.Status) && s.engine.ReadyFor(task) {
			return true
		}
	}
	return false
}

func (s *Server) startAdmittedTask(t *Task, mode string) {
	if mode == "bootstrap" {
		if !s.engine.beginTaskOperation(t.ID) {
			return
		}
		// A first-run task may have kept the Engine pause barrier while waiting
		// in the concurrency queue. Clear it only after operation admission, or
		// startTaskEngine's first execContextFor call would return a cancelled
		// context and silently strand the dequeued task.
		if s.engine.IsPaused(t.ID) {
			s.engine.Resume(t)
		}
		go func() {
			defer s.engine.decInflight(t.ID)
			s.startTaskEngine(t)
		}()
		return
	}
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	// Run returns early for an already-started task. Explicitly ensure a timeout
	// coordinator exists after resume; resetTerminalRevival cleared the completed
	// coordinator's marker and the next real call will stamp a fresh deadline.
	s.engine.startDeadlineCoordinator(s.ctx, t)
}

func (s *Server) reconcileConcurrency() {
	s.concMu.Lock()
	defer s.concMu.Unlock()
	enabled, limit := s.m.ConcurrencyLimit()

	// A task whose provider chain becomes unavailable cannot do useful work and
	// must not reserve a limited running slot forever. Park it persistently so a
	// later profile edit/recovery can re-enter through the same FIFO path.
	if enabled {
		for _, task := range s.m.List() {
			lifecycle := task.lifecycleSnapshot()
			if lifecycle.Queued || lifecycle.Paused || s.engine.IsPaused(task.ID) || s.engine.IsDeleting(task.ID) ||
				isTerminalStatus(lifecycle.Status) || s.engine.ReadyFor(task) || s.engine.ActiveLLMCalls(task.ID) > 0 {
				continue
			}
			mode := s.resumeAdmissionMode(task)
			s.engine.Pause(task.ID, agent.Causef("llm_unavailable_queued", "LLM을 사용할 수 없어 작업이 대기열에 들어갑니다.",
				"작업이 현재 실행 가능한 Planner/Worker LLM을 확인할 수 없어 동시성 슬롯을 해제했습니다. 구성이 복구되면 대기열 순서대로 계속합니다"))
			if err := s.m.EnqueueTask(task.ID, mode); err != nil {
				s.engine.Resume(task)
				log.Printf("[concurrency] task %s LLM 사용 불가로 큐잉 실패: %v", task.ID, err)
				continue
			}
			s.engine.emitActivity(task, db.Activity{Worker: "system", Kind: "text",
				Summary: "대기열에 추가됨: 현재 실행 가능한 LLM 구성이 없으며, 구성이 복구되면 자동으로 시작됩니다"})
		}
	}

	type queuedTask struct {
		task      *Task
		lifecycle taskLifecycleState
	}
	queued := []queuedTask{}
	for _, task := range s.m.List() {
		lifecycle := task.lifecycleSnapshot()
		if lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			queued = append(queued, queuedTask{task: task, lifecycle: lifecycle})
		}
	}
	sort.SliceStable(queued, func(i, j int) bool {
		left, right := queued[i].lifecycle.QueuedAt, queued[j].lifecycle.QueuedAt
		if left == 0 {
			left = queued[i].task.CreatedAt * int64(1e9)
		}
		if right == 0 {
			right = queued[j].task.CreatedAt * int64(1e9)
		}
		if left != right {
			return left < right
		}
		// Old rows may not have queued_at and task creation timestamps are only
		// kept to second precision in memory. Task ids are monotonic, providing a
		// deterministic oldest-first fallback for those ties.
		leftID, leftErr := strconv.ParseInt(queued[i].task.ID, 10, 64)
		rightID, rightErr := strconv.ParseInt(queued[j].task.ID, 10, 64)
		if leftErr == nil && rightErr == nil {
			return leftID < rightID
		}
		return queued[i].task.ID < queued[j].task.ID
	})
	slots := len(queued)
	if enabled {
		slots = limit - s.runningTaskCount("")
	}
	for _, entry := range queued {
		if slots <= 0 {
			break
		}
		task := entry.task
		lifecycle := task.lifecycleSnapshot()
		// Keep FIFO order, but do not consume a concurrency slot for a task
		// whose explicit chain/global provider is unavailable. It will be retried
		// after the user configures or resets its LLM chain.
		if lifecycle.Paused || (enabled && !s.engine.ReadyFor(task)) {
			continue
		}
		mode := lifecycle.QueueMode
		if mode != "bootstrap" && mode != "resume" {
			mode = s.resumeAdmissionMode(task)
		}
		if mode != "bootstrap" {
			mode = "resume"
		}
		if !s.engine.beginTaskOperation(task.ID) {
			continue
		}
		if err := s.m.ApplyTaskAdmission(task.ID, lifecycle.Status, lifecycle.Status, false, mode, false); err != nil {
			s.engine.decInflight(task.ID)
			continue
		}
		s.startAdmittedTask(task, mode)
		s.engine.decInflight(task.ID)
		slots--
	}
}

// reviveTask는 멈춘 작업을 다시 실행되게 합니다: 종료 상태(done/failed/timeout)를 running으로 되돌리고,
// 일시정지 해제, 엔진 루프 (재)시작 + 깨우기. 이미 running이며 일시정지되지 않은 작업: Run 안의 한 번만 남음
// Notify, 거의 부작용 없음. 「주 agent set_goals 새 목표 추가」와 「blocked 의도 재실행」 두 곳에 사용.
//
// 왜 반드시 명시적으로 되살려야 하나: planner/worker 루프의 종료 상태 게이트(engine.go)가 일반 notify를 삼킴——단순히 변경만으로는
// 그래프 + Notify로는 이미 완료 판정된 작업을 깨울 수 없다; 재시작 후 종료 상태 작업의 goroutine도 이미 없을 수 있으므로 Run도 필요하다.
func (s *Server) reviveTask(t *Task) {
	if t == nil {
		return
	}
	if _, err := s.admitTask(t, "resume"); err != nil {
		log.Printf("[revive] task %s 복구 실패: %v", t.ID, err)
	}
}

// createGoals materializes the goal node(s) under the task root (rel objective).
// Decomposition is done ENTIRELY by the LLM (the project requires an LLM). There is
// no rule-based fallback splitter — it only ever produced garbage (shredded URLs,
// meaningless 2-way splits). If the LLM yields nothing (an error), the raw task goal
// is used verbatim as a single goal so the task still has something to judge against.
// Returns the seeded specs so callers can emit activity records for them.
// emit, when non-nil, is forwarded to DecomposeGoals so LLM steps are visible in the UI.
func (s *Server) createGoals(ctx context.Context, t *Task, emit func(db.Activity)) []goalSpec {
	if t == nil {
		return nil
	}
	// Use the SAME LLM the task runs on (its pinned profile, else the active profile),
	// NOT agent.FromEnv() — the LLM is configured via the UI (DB profile), not env vars,
	// so FromEnv returned empty and every task silently fell back to the crude rule
	// splitter (which shredded URLs / made meaningless 2-way splits).
	var specs []goalSpec
	var as *db.AssetStore
	if s.m != nil {
		as = s.m.Assets()
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	s.engine.BeginLLMCall(t.ID)
	goalRuntime := s.agentsForTask(t).runtime
	ctx = agent.WithProfilePrompt(ctx, s.profilePromptForTaskRole(t, "goals"))
	decomposed := agent.DecomposeGoalsWithProvider(ctx, goalRuntime, s.m.dir, t.Goal, t.Description, as, t.Store, taskID, goalRuntime.nonStreaming(), goalRuntime.maxTokens(), emit)
	s.engine.EndLLMCall(t.ID)
	for _, g := range decomposed {
		if strings.TrimSpace(g.Text) != "" {
			specs = append(specs, goalSpec{Text: g.Text, VulnClass: g.VulnClass})
		}
	}
	if len(specs) == 0 {
		// No decomposed goals (LLM error / no provider): use the raw task goal verbatim
		// as a single goal so the task still has something to judge against. This is the
		// only path that writes here — decomposed goals are already persisted by the tool.
		if g := strings.TrimSpace(t.Goal); g != "" {
			log.Printf("[goals] task %s: LLM 목표 분해 산출물 없음, 「원래 목표를 단일 목표로」로 폴백", t.ID)
			origin, _ := t.Store.OriginFactID()
			id, _ := t.Store.AddNode(db.KindGoal, map[string]any{"text": g}, 0, "open", "system", nil)
			if origin > 0 && id > 0 {
				_ = t.Store.Link(origin, db.RelSpawns, id) // goal descends from the task root (origin fact)
			}
			specs = []goalSpec{{Text: g}}
		}
	}
	return specs
}
