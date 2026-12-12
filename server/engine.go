package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/intercept"
	"github.com/jackc/pgx/v5/pgconn"
)

// isFKViolation reports whether err is a Postgres foreign-key violation (SQLSTATE
// 23503) — e.g. an activity insert whose exploration_id has no parent row.
func isFKViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23503"
}

// dropReason classifies why an activity write was dropped, so the log can be
// grouped/analysed by cause rather than by raw error text.
func dropReason(err error) string {
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case "23503":
			return "fk_violation(23503, 부모 exploration이 존재하지 않음)"
		case "23505":
			return "unique_violation(23505)"
		default:
			return "pg_error(" + pgErr.Code + ")"
		}
	}
	return "write_error"
}

// bumpDrop increments and returns the running count of dropped (unpersistable)
// activity records for a task. Concurrent planner + worker emits race here, so the
// counter is an atomic behind sync.Map. The count in the log shows loss scale at a
// glance instead of forcing a grep-and-count.
func (e *Engine) bumpDrop(taskID string) int64 {
	v, _ := e.dropCnt.LoadOrStore(taskID, new(int64))
	return atomic.AddInt64(v.(*int64), 1)
}

// preview collapses newlines and trims s to a short rune-safe snippet for one-line
// log output (avoids dumping a multi-KB summary/detail into the log).
func preview(s string, n int) string {
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return string(r)
}

// model_error(provider/API 장애: LLM 계층의 순간 재시도 소진, 또는 스트림이 시작된 후 중간에 끊김)
// 종료된 work는 '시도했지만 끝내지 못함'도 실제 실패도 아닌 외부 변동입니다. 기본적으로 영구로 간주합니다.
// blocked는 의도 하나를 그냥 잃어버리므로, 여기서 해당 최종 상태를 몇 번 추가 재실행하며, 매번 사이에 백오프를 두어,
// provider 복구 시간; 재시도 중 일시중지/종료/취소되면 즉시 해당 분기 처리로 양보.
const (
	modelErrorRetries      = 2               // model_error 종료 후 추가 재시도 횟수
	modelErrorRetryBackoff = 3 * time.Second // 각 재시도 전 백오프
	workControlWaitTimeout = 30 * time.Second
)

var errWorkControlConflict = errors.New("work control conflict")

// retryableWorkerModelError excludes errors already handled by the task router.
// In particular, a quota error after partial streaming advances the task cursor
// for the next LLM call but must not replay this whole intent on the backup.
func retryableWorkerModelError(reason harness.TerminalReason, err error) bool {
	return reason == harness.ReasonModelError && !isTaskLLMRuntimeError(err)
}

// isTransientContextCanceled: worker run이 err에 context canceled를 담아 종료되지만 작업 수준
// ctx가 여전히 살아 있음 — 취소는 run 내부(provider 스트림/내부 서브 ctx)에서 발생했으며, 사용자 일시정지도 아니고
// planner kill. 작업 5에서 6개 의도가 blocked(error: context canceled)로 헛되이 끝난 것은 모두
// 이런 경우입니다. model_error와 동일하게 취급합니다: runIntent의 재시도 루프에서 백오프 후 다시 실행하고, 재시도가 모두 소진된 뒤에야 기록합니다.
// blocked, 하나의 내부 취소가 더 이상 전체 의도를 헛되이 버리지 않습니다.
func isTransientContextCanceled(err error) bool {
	if err == nil {
		return false
	}
	return errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "context canceled")
}

// Engine drives the event-driven exploration loop with real LLM agents
// (docs §4.3/§4.4): on asset/exploration-graph change (debounced) it wakes the
// planner, which reads the route, queries assets, judges goals and emits intents;
// N concurrent work agents claim intents and execute them. There is no
// simulation mode — an LLM provider is required. The planner/worker can be
// (re)installed at runtime (LLM configured from the UI); the loops always run
// but idle until an LLM is set.
type Engine struct {
	m        *Manager
	debounce time.Duration

	bc *Broadcaster // live activity pub/sub (SSE)

	started  sync.Map // taskID -> bool, so Run is idempotent per task
	lastAct  sync.Map // taskID -> int64 unix, last planner/worker activity (heartbeat)
	llmCalls sync.Map // taskID -> *int64, actual planner/worker/main-agent LLM calls
	paused   sync.Map // taskID -> bool, user-paused (planner + workers idle but loops alive)
	deleting sync.Map // taskID -> bool, delete barrier (no new task-owned writes)
	dropCnt  sync.Map // taskID -> *int64, running count of dropped (unpersistable) activity records
	// autoTrack: taskID -> *autopilotTrack, 자율 진행 워치독의 메모리 상태.
	autoTrack sync.Map

	// deleteMu makes installing the delete barrier atomic with registering a new
	// task operation. Once BeginDelete returns, every admitted writer is reflected
	// in inflight and every later writer is rejected.
	deleteMu sync.RWMutex

	// Every long-lived task goroutine (planner, workers and deadline coordinator)
	// runs under one task-scoped context. Successful deletion cancels that context,
	// waits for all goroutines, then releases every task-level Engine reference.
	runtimeMu sync.Mutex
	runtimes  map[string]*taskRuntime

	// stopped rejects new task loops once StopAll begins; StopAll then cancels and
	// joins every runtime so no engine goroutine survives a Server.Shutdown call.
	stopped atomic.Bool
	// bg tracks engine-owned goroutines that are not task-scoped (the autopilot
	// watchdog); StopAll waits for them after the caller cancels the engine ctx.
	bg sync.WaitGroup

	// per-task execution context: each planner.Plan / worker.Execute runs under it,
	// so pausing can CANCEL an in-flight run (not just skip the next one). Recreated
	// on resume since cancelling is one-shot. Every cancellation carries a named
	// cause so the activity trace can identify the initiating control path.
	execMu     sync.Mutex
	execCancel map[string]context.CancelCauseFunc
	execCtx    map[string]context.Context

	// Per-work control lets the planner kill a worker and lets the UI pause/cancel
	// one intent without pausing the whole task. The done channel closes only after
	// runWorkerStep has stopped writing and committed its final state.
	workMu sync.Mutex
	work   map[int64]*workExecution

	// steerBox queues planner course-corrections for a running work (keyed by intent
	// id). The worker's PreToolUse hook drains it before its next tool call and hands
	// the message to the model (blocking that call) so it re-plans — no kill needed.
	steerMu  sync.Mutex
	steerBox map[int64][]string

	plannerRound sync.Map // taskID -> int, planner round counter (for UI round separators)

	// 작업 수준 타임아웃(docs/작업 수준 타임아웃 및 마무리 설계.md 참조):
	settling     sync.Map // taskID -> bool, 작업이 마무리 단계에 들어갔음(새 의도 배정/수령 중지)
	deadline     sync.Map // taskID -> int64 unix, 절대 마감 시각(최초 실행 시 각인; 0/기본값=무제한)
	stamped      sync.Map // taskID -> bool, first_run_at이 이미 스탬프되었는지 여부(이 프로세스 내에서 한 번만 스탬프)
	inflight     sync.Map // taskID -> *int64, 실행 중인 planner.Plan + worker.Execute 카운트(drain용)
	coordStarted sync.Map // taskID -> bool, deadline 조정기가 시작되었는지 여부(Run/reload 중복 제거)

	// resolve returns a task's dedicated planner/worker (wired by the server as the
	// authoritative task-router). nil,nil means this task is deliberately unavailable
	// (for example an exhausted failover chain) — there is no global-pair fallback.
	resolve              func(t *Task) (*agent.Planner, *agent.Worker)
	resolveAuthoritative bool
	// readiness reports whether a global LLM provider is configured — the signal behind
	// Ready()/the llm_configured indicator. Wired once at startup; nil → not ready.
	readiness func() bool
}

type taskRuntime struct {
	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
}

type workExecution struct {
	cancel context.CancelCauseFunc
	done   chan error
	action string // user action: pause | cancel
}

// EngineTaskSnapshot은 진단 패키지용 엔진 실행 상태 스냅샷(읽기 전용, DB를 읽지 않고 요청을 보내지 않음).
type EngineTaskSnapshot struct {
	TaskID         string  `json:"task_id"`
	WorkersTarget  int64   `json:"workers_target"`
	Inflight       int64   `json:"inflight"`
	PlannerRound   int     `json:"planner_round"`
	RunningIntents []int64 `json:"running_intents"`
	Settling       bool    `json:"settling"`
	Paused         bool    `json:"paused"`
	Deleting       bool    `json:"deleting"`
	DeadlineUnix   int64   `json:"deadline_unix"`
}

// Snapshot은 시작된 모든 작업의 엔진 메모리 상태를 반환합니다. 잠금 순서: 먼저 runtimeMu로 작업 집합을 가져오고,
// 이어서 sync.Map을 하나씩 읽어 kill/steer와 장시간 상호 배제되는 것을 피함.
func (e *Engine) Snapshot() []EngineTaskSnapshot {
	if e == nil {
		return nil
	}
	ids := make([]string, 0, 16)
	e.runtimeMu.Lock()
	for id := range e.runtimes {
		ids = append(ids, id)
	}
	e.runtimeMu.Unlock()
	sort.Strings(ids)
	out := make([]EngineTaskSnapshot, 0, len(ids))
	for _, id := range ids {
		s := EngineTaskSnapshot{TaskID: id}
		if v, ok := e.inflight.Load(id); ok {
			s.Inflight = atomic.LoadInt64(v.(*int64))
		}
		if v, ok := e.plannerRound.Load(id); ok {
			s.PlannerRound, _ = v.(int)
		}
		if v, ok := e.settling.Load(id); ok {
			s.Settling, _ = v.(bool)
		}
		if v, ok := e.paused.Load(id); ok {
			s.Paused, _ = v.(bool)
		}
		if v, ok := e.deleting.Load(id); ok {
			s.Deleting, _ = v.(bool)
		}
		if v, ok := e.deadline.Load(id); ok {
			s.DeadlineUnix, _ = v.(int64)
		}
		out = append(out, s)
	}
	return out
}

// nextPlannerRound returns the next planner round number for a task (1-based).
func (e *Engine) nextPlannerRound(taskID string) int {
	v, _ := e.plannerRound.LoadOrStore(taskID, 0)
	n := v.(int) + 1
	e.plannerRound.Store(taskID, n)
	return n
}

// Pause stops a task: marks it paused AND cancels any in-flight planner/worker run
// for it (a long worker.Execute would otherwise keep going until it finishes).
func (e *Engine) Pause(taskID string, cause error) {
	e.paused.Store(taskID, true)
	e.cancelExec(taskID, cause)
}

// BeginDelete installs an execution barrier before task data/files are removed.
// The temporary pause is not a user pause. The server serializes this transition
// with lifecycle admission and tells AbortDelete whether the persisted task is
// paused/queued if cleanup fails.
func (e *Engine) BeginDelete(taskID string) bool {
	e.deleteMu.Lock()
	if _, loaded := e.deleting.LoadOrStore(taskID, true); loaded {
		e.deleteMu.Unlock()
		return false
	}
	e.paused.Store(taskID, true)
	e.deleteMu.Unlock()
	e.cancelExec(taskID, agent.AbortTaskDeleted)
	return true
}

func (e *Engine) AbortDelete(taskID string, keepPaused bool) {
	e.deleteMu.Lock()
	if !e.IsDeleting(taskID) {
		e.deleteMu.Unlock()
		return
	}
	e.deleting.Delete(taskID)
	if !keepPaused {
		e.paused.Delete(taskID)
	}
	e.deleteMu.Unlock()
	if !keepPaused && e.m != nil {
		if t, ok := e.m.Task(taskID); ok {
			t.Notify()
		}
	}
}

func (e *Engine) IsDeleting(taskID string) bool {
	_, ok := e.deleting.Load(taskID)
	return ok
}

// registerTaskRoutines reserves count goroutines in the task runtime. Callers
// hold deleteMu for reading so StopTask cannot race WaitGroup.Add with Wait.
// It returns nil after StopAll: the caller must then abandon the start.
func (e *Engine) registerTaskRoutines(parent context.Context, taskID string, count int) *taskRuntime {
	e.runtimeMu.Lock()
	defer e.runtimeMu.Unlock()
	if e.stopped.Load() {
		return nil
	}
	rt := e.runtimes[taskID]
	if rt == nil {
		ctx, cancel := context.WithCancel(parent)
		rt = &taskRuntime{ctx: ctx, cancel: cancel}
		e.runtimes[taskID] = rt
	}
	rt.wg.Add(count)
	return rt
}

func runTaskRoutine(rt *taskRuntime, fn func(context.Context)) {
	go func() {
		defer rt.wg.Done()
		fn(rt.ctx)
	}()
}

// StopTask permanently stops every long-lived goroutine and removes all Engine
// state for a successfully deleted task. The delete barrier remains installed
// until cleanup finishes, so no new task operation can race the teardown.
func (e *Engine) StopTask(taskID string) {
	// 삭제/중지 후 작업은 계속 대상에 요청을 보내면 안 됩니다(작업 프로세스는 run을 넘어 생존하므로 명시적으로 정리해야 합니다).
	if e.m != nil {
		if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", taskID)); n > 0 {
			log.Printf("[engine] task %s 중지 시 백그라운드 작업 %d개 정리", taskID, n)
		}
	}
	e.deleteMu.Lock()
	e.deleting.Store(taskID, true)
	e.deleteMu.Unlock()

	e.cancelExec(taskID, agent.AbortTaskDeleted)
	e.runtimeMu.Lock()
	rt := e.runtimes[taskID]
	if rt != nil {
		rt.cancel()
	}
	e.runtimeMu.Unlock()
	if rt != nil {
		rt.wg.Wait()
	}

	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(agent.AbortTaskDeleted)
	}
	delete(e.execCancel, taskID)
	delete(e.execCtx, taskID)
	e.execMu.Unlock()

	e.runtimeMu.Lock()
	if e.runtimes[taskID] == rt {
		delete(e.runtimes, taskID)
	}
	e.runtimeMu.Unlock()

	e.started.Delete(taskID)
	e.lastAct.Delete(taskID)
	e.llmCalls.Delete(taskID)
	e.paused.Delete(taskID)
	e.dropCnt.Delete(taskID)
	e.plannerRound.Delete(taskID)
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.inflight.Delete(taskID)
	e.coordStarted.Delete(taskID)
	e.deleteMu.Lock()
	e.deleting.Delete(taskID)
	e.deleteMu.Unlock()
}

// cancelExec cancels a task's current per-task exec context (any in-flight
// planner.Plan / worker.Execute), if present. Shared by Pause and the settle
// sequence's hard-drain backstop.
func (e *Engine) cancelExec(taskID string, cause error) {
	e.execMu.Lock()
	if cancel := e.execCancel[taskID]; cancel != nil {
		cancel(cause)
	}
	e.execMu.Unlock()
}

// Resume un-pauses a task and nudges a fresh planning round. The next exec under
// it gets a fresh (uncancelled) context.
func (e *Engine) Resume(t *Task) {
	// BeginDelete owns the pause barrier once deletion starts. A concurrent
	// resume must never clear it and let a planner/worker re-enter while cleanup
	// is waiting for task operations to drain.
	if t == nil {
		return
	}
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(t.ID) {
		return
	}
	e.paused.Delete(t.ID)
	// 일시정지 동안 워치독은 lastProgressAt을 갱신하지 않음; 재개 시 이전 값을 유지하면 다음 tick이
	// 일시정지 시간이 「진행 없음」으로 계산되어 stall_nudge를 즉시 잘못 트리거하고 deadline 연장 카운트를 진행함.
	// 재개되면 타이머가 다시 시작됩니다.
	e.autoTrack.Delete(t.ID)
	t.Notify()
}

// execContextFor returns a live per-task context derived from parent, recreating
// it if a prior pause cancelled it.
func (e *Engine) execContextFor(parent context.Context, taskID string) context.Context {
	e.execMu.Lock()
	defer e.execMu.Unlock()
	if e.IsPaused(taskID) {
		// never hand out a live context while paused (guards the claim→Execute race)
		c, cancel := context.WithCancelCause(parent)
		cancel(agent.AbortPausedRaceGuard)
		return c
	}
	if c := e.execCtx[taskID]; c != nil && c.Err() == nil {
		return c
	}
	c, cancel := context.WithCancelCause(parent)
	e.execCtx[taskID] = c
	e.execCancel[taskID] = cancel
	return c
}

// IsPaused reports whether a task is user-paused.
func (e *Engine) IsPaused(taskID string) bool {
	v, ok := e.paused.Load(taskID)
	return ok && v.(bool)
}

// Started reports whether the engine loops are running for a task.
func (e *Engine) Started(taskID string) bool {
	_, ok := e.started.Load(taskID)
	return ok
}

// LastActivity returns the unix time of the last planner/worker activity for a
// task (0 if none yet).
func (e *Engine) LastActivity(taskID string) int64 {
	if v, ok := e.lastAct.Load(taskID); ok {
		return v.(int64)
	}
	return 0
}

// BeginLLMCall/EndLLMCall track actual provider calls separately from the
// scheduler's task-operation counter. A task can have live loops while all of
// them are waiting for a trigger; that state must remain idle in the UI.
func (e *Engine) BeginLLMCall(taskID string) {
	v, _ := e.llmCalls.LoadOrStore(taskID, new(int64))
	atomic.AddInt64(v.(*int64), 1)
}

func (e *Engine) EndLLMCall(taskID string) {
	if v, ok := e.llmCalls.Load(taskID); ok {
		p := v.(*int64)
		if atomic.AddInt64(p, -1) <= 0 {
			atomic.StoreInt64(p, 0)
		}
	}
}

func (e *Engine) ActiveLLMCalls(taskID string) int64 {
	if v, ok := e.llmCalls.Load(taskID); ok {
		return atomic.LoadInt64(v.(*int64))
	}
	return 0
}

func (e *Engine) touch(taskID string) { e.lastAct.Store(taskID, time.Now().Unix()) }

// autoAttributeCompany 작업이 최초 실행 시 자동으로 회사에 귀속됩니다(v0.4.40).
// 데이터 배경: companies와 assets.company_id에는 모두 귀속이 있지만, 작업의 company scope는 전부 비어 있습니다.
// —— 작업은 회사 차원에서 '무주' 상태라 회사별 그룹화/보고가 불가능합니다.
// 규칙(보수적): 범위 내 자산이 100% 같은 회사에 속하고, 해당 회사 자산 총량 ≤ 3×범위 자산+20
// (회사≈해당 고객임을 나타내는 경우)에만 company scope를 자동 기록하고 자산을 스냅샷하며, 그렇지 않으면 제안만 활동 스트림에 기록합니다.
func (e *Engine) autoAttributeCompany(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	has, err := e.m.pg.HasCompanyScope(tid)
	if err != nil || has {
		return
	}
	dist, total, err := e.m.pg.ScopeCompanyDistribution(tid)
	if err != nil || total == 0 {
		return
	}
	var cid int64
	others := 0
	for id, n := range dist {
		if id <= 0 || n == 0 {
			continue
		}
		if cid == 0 {
			cid = id
		} else if id != cid {
			others++
		}
	}
	if cid == 0 {
		return
	}
	if others == 0 {
		compTotal, err := e.m.pg.CompanyScopeAssetCount(cid)
		if err != nil {
			return
		}
		if compTotal <= 3*total+20 {
			reason := fmt.Sprintf("자동 귀속: 작업 범위 내 %d개 자산이 모두 해당 회사에 속합니다(회사 기존 자산 %d, 스냅샷으로 범위에 포함됨; 작업 범위 설정에서 철회 가능)", total, compTotal)
			if err := e.m.pg.AddCompanyScopeAuto(tid, cid, reason); err == nil {
				log.Printf("[task %s] 회사 #%d에 자동 귀속(scope 자산 %d, 회사 자산 %d)", t.ID, cid, total, compTotal)
				e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
					Summary: fmt.Sprintf("작업이 자동으로 회사 #%d에 귀속되었습니다: 범위 내 %d개 자산이 모두 해당 회사 소유이며, 기존 %d개 자산도 테스트 범위에 함께 포함되었습니다. 조정하려면 작업 범위 설정에서 취소할 수 있습니다.", cid, total, compTotal)})
				return
			}
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("소속 제안: 범위 내 %d개 자산이 모두 회사 #%d에 속하지만, 해당 회사에는 총 %d개 자산이 있음(이 작업 범위를 크게 초과) — 함께 테스트하려면 작업 범위 설정에서 해당 회사를 수동으로 연결하세요.", total, cid, compTotal)})
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("소속 안내: 작업 범위 내 자산이 여러 회사에 속합니다(주요 회사 #%d). 회사별로 작업을 구성하려면 작업 범위 설정에서 해당 기업을 연결하세요.", cid)})
}

func NewEngine(m *Manager) *Engine {
	return &Engine{m: m, debounce: 800 * time.Millisecond, bc: NewBroadcaster(),
		execCancel: map[string]context.CancelCauseFunc{}, execCtx: map[string]context.Context{},
		work: map[int64]*workExecution{}, steerBox: map[int64][]string{},
		runtimes: map[string]*taskRuntime{}}
}

// registerWork records the cancel for the work currently running intentID.
func (e *Engine) registerWork(intentID int64, cancel context.CancelCauseFunc) {
	e.workMu.Lock()
	e.work[intentID] = &workExecution{cancel: cancel, done: make(chan error, 1)}
	e.workMu.Unlock()
}

// detachWork removes the live control handle once Execute has returned. complete
// must be called after the final intent state write so a waiting cancel handler can
// safely delete the worker's blackboard output without racing a late write.
func (e *Engine) detachWork(intentID int64) (action string, complete func(error)) {
	e.workMu.Lock()
	run := e.work[intentID]
	if run != nil {
		delete(e.work, intentID)
		action = run.action
		run.cancel(agent.AbortWorkFinished) // release resources (no-op if already cancelled)
	}
	e.workMu.Unlock()
	e.steerMu.Lock()
	delete(e.steerBox, intentID) // drop any undelivered steering for a finished work
	e.steerMu.Unlock()
	if run == nil {
		return action, func(error) {}
	}
	return action, func(err error) { run.done <- err }
}

// ControlWork requests a user-visible pause or cancellation and waits until the
// worker has fully stopped writing. Cancellation cleanup is performed by the API
// handler after this returns; pause state is committed by runWorkerStep itself.
func (e *Engine) ControlWork(ctx context.Context, intentID int64, action string) error {
	if action != "pause" && action != "cancel" {
		return fmt.Errorf("unsupported work action %q", action)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	e.workMu.Lock()
	run := e.work[intentID]
	if run == nil {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 의도 %d에 현재 실행 중인 work가 없습니다(이미 종료되었거나 아직 수령되지 않았을 수 있음)", errWorkControlConflict, intentID)
	}
	if run.action != "" {
		e.workMu.Unlock()
		return fmt.Errorf("%w: 의도 %d이(가) %s 작업 실행 중", errWorkControlConflict, intentID, run.action)
	}
	run.action = action
	done := run.done
	cause := error(agent.AbortWorkPausedByUser)
	if action == "cancel" {
		cause = agent.AbortWorkCancelledByUser
	}
	run.cancel(cause)
	e.workMu.Unlock()

	timer := time.NewTimer(workControlWaitTimeout)
	defer timer.Stop()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("의도 %d %s 마무리 대기: %w", intentID, action, ctx.Err())
	case <-timer.C:
		e.releaseWorkControl(intentID, run, action)
		return fmt.Errorf("의도 %d %s 마무리 대기: %w", intentID, action, context.DeadlineExceeded)
	}
}

// releaseWorkControl drops only this caller's reservation after its wait is
// cancelled. The work context stays cancelled; runWorkerStep recognizes the
// named cancellation cause and settles the intent into the recoverable paused
// state even if the HTTP caller has gone away.
func (e *Engine) releaseWorkControl(intentID int64, run *workExecution, action string) {
	e.workMu.Lock()
	if current := e.work[intentID]; current == run && current.action == action {
		current.action = ""
	}
	e.workMu.Unlock()
}

// truncateStopReason keeps the stored reason short and single-line so the UI can
// show it in a tooltip without a wall of text.
func truncateStopReason(s string) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	const max = 300
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}

// transitionIntentState atomically moves an intent from expected to state.
// 일시적 PG 오류 한 번으로 최종 상태 저장이 고아가 되면 안 됩니다: running 행이 영원히 작업 마무리를 막습니다.
// (HasActiveIntent는 항상 true이고, UI 일시 중지/삭제는 409이며, planner도 retire할 수 없습니다). 3회 재시도,
// failover/연결 재설정/직렬화 충돌 같은 단기 장애를 커버; 실제 상태 충돌은 재시도하지 않음.
func transitionIntentState(store *db.ExplorationStore, intentID int64, expected, state string) error {
	var lastErr error
	for attempt := 0; attempt < 3; attempt++ {
		changed, err := store.CompareAndSetIntentState(intentID, expected, state)
		if err == nil {
			if changed {
				return nil
			}
			return fmt.Errorf("%w: 의도 %d은(는) 더 이상 %s 상태가 아닙니다", db.ErrIntentStateConflict, intentID, expected)
		}
		lastErr = err
		time.Sleep(time.Duration(attempt+1) * 100 * time.Millisecond)
	}
	return lastErr
}

// retryIntentTerminalAsync는 최종 상태 저장 실패를 위한 폴백입니다: DB 일시 장애가 복구되면 자동으로 다시 기록합니다,
// 의도가 영구적으로 running에 머무는 것을 방지합니다(HasActiveIntent 항상 참, 작업 마무리 불가, UI도 409).
// onDone은 보충 쓰기가 성공한 뒤 호출됩니다(nil 가능). 마무리 판단 기준의 소비 지점은 이를 통해 다시 깨어납니다.
func (e *Engine) retryIntentTerminalAsync(store *db.ExplorationStore, intentID int64, state, stopReason string, onDone func()) {
	go func() {
		for attempt := 0; attempt < 12; attempt++ {
			time.Sleep(5 * time.Second)
			err := transitionIntentState(store, intentID, "running", state)
			if err == nil {
				if stopReason != "" {
					_ = store.SetIntentStopReason(intentID, stopReason)
				}
				log.Printf("[worker] 의도 #%d 최종 상태 %s 백그라운드 추가 쓰기 성공", intentID, state)
				if onDone != nil {
					onDone()
				}
				return
			}
			if errors.Is(err, db.ErrIntentStateConflict) {
				return // 다른 경로에서 이미 상태가 변경되어 더 이상 덮어쓰지 않습니다.
			}
		}
		log.Printf("[worker] 인텐트 #%d 최종 상태 %s 백그라운드 추가 기록 실패(12회 재시도함)", intentID, state)
	}()
}

// canceledByGoalMet은 한 번의 취소가 planner의 goal_met 마무리에서 비롯되었는지 판단합니다.
func canceledByGoalMet(ctx context.Context) bool {
	if ctx == nil || ctx.Err() == nil {
		return false
	}
	var abort *agent.AbortCause
	return errors.As(context.Cause(ctx), &abort) && abort.Code == "goal_met"
}

func addWriteCounts(dst, src agent.WriteCounts) agent.WriteCounts {
	dst.Facts += src.Facts
	dst.Assets += src.Assets
	dst.Findings += src.Findings
	return dst
}

// SteerWork queues a mid-run course-correction for the work running intentID (the
// planner's steer_work tool). The worker delivers it before its next tool call and
// re-plans — no kill. Errors if no work is currently running that intent.
func (e *Engine) SteerWork(intentID int64, msg string) error {
	if strings.TrimSpace(msg) == "" {
		return fmt.Errorf("교정 메시지는 비어 있을 수 없습니다")
	}
	e.workMu.Lock()
	running := e.work[intentID] != nil
	e.workMu.Unlock()
	if !running {
		return fmt.Errorf("의도 %d에 현재 실행 중인 work가 없습니다(이미 종료되었거나 수령되지 않았을 수 있음)", intentID)
	}
	e.steerMu.Lock()
	e.steerBox[intentID] = append(e.steerBox[intentID], msg)
	e.steerMu.Unlock()
	return nil
}

// drainSteer pops the oldest queued steering message for intentID (FIFO), if any.
func (e *Engine) drainSteer(intentID int64) (string, bool) {
	e.steerMu.Lock()
	defer e.steerMu.Unlock()
	q := e.steerBox[intentID]
	if len(q) == 0 {
		return "", false
	}
	msg := q[0]
	if len(q) == 1 {
		delete(e.steerBox, intentID)
	} else {
		e.steerBox[intentID] = q[1:]
	}
	return msg, true
}

// steerHooks wraps the guard's hook runner so the planner can steer a running work:
// before each tool call it drains a queued course-correction (if any) and blocks the
// call, handing the message back to the model — which re-plans its next step instead
// of running the tool. No queued message → the guard behaves exactly as before.
// 또한 '공회전 라운드'의 재개(Stop)와 '중복 호출' 차단(PreToolUse, v0.4.28)을 함께 담당합니다.
type steerHooks struct {
	inner harness.HookRunner
	drain func() (string, bool)
	// nudges는 이 의도에 이미 주입된 공회전 재실행 횟수이며, 상한은 limit입니다. 포인터: harness가 보유한 것은
	// steerHooks의 값 복사본이므로, 카운트는 반드시 같은 복사본을 공유해야 한다.
	nudges *atomic.Int64
	// limit는 빈 턴으로 이어서 실행하는 횟수 상한이며, Engine.emptyTurnNudgeLimit()가 「빈 응답 재시도
	// 횟수」에서 파싱된 값입니다. <=0 = 개입하지 않음(사용자가 이 계층을 명시적으로 껐습니다).
	limit int
	// label 형식은 "worker-1 · #42"이며 로그에만 사용됩니다.
	label string
	// repeats는 중복 호출 탐지기입니다(v0.4.28, PentAGI 메커니즘 자체 개발): 같은 이름의 도구+완전히 같은 입력 인자
	// 연속 ≥3회면 즉시 차단하고 교정 프롬프트를 다시 제공합니다. 동일 문자열은 최대 2회 차단 후 통과 폴백합니다. nil = 개입하지 않음.
	repeats *repeatTracker
	// budgetHard는 의도 예산 hard 모드(v0.4.92)의 세트 플래그입니다: 예산 초과 후 비마무리 도구에 대해
	// 일괄 차단하고 wrapup/쓰기 반환 계열 동작만 남깁니다. nil = soft 모드 또는 예산 꺼짐.
	budgetHard    *atomic.Bool
	budgetLimit   int64
	budgetMinutes int
}

// 공회전 턴(사고만 있고 본문도 도구 호출도 없음) 재실행 횟수 기본값, SDK 빈 응답 재시도의
// 내장 기본값(norma/llm/openai.go의 emptyResponseRetries)과 일치시키세요—두 계층이 동일한 값을 공유합니다
// 노브, 미설정 시 동작도 일치해야 함. 파싱은 Engine.emptyTurnNudgeLimit 참조.
//
// 이 수는 「하나의 의도의 총량」이며 「연속 몇 회」가 아님에 주의: harness 자체의 stopHookActive
// 연속 공회전은 한 번만 진행하도록 이미 제한했다 — 그 라운드를 진행한 뒤에도 공회전이면 Stop 훅은 다시 호출되지 않고 run은 바로
// 마무리; 실제로 도구 라운드가 한 번 발생해야만 쿼터가 갱신됩니다(norma/harness/query.go:534). 그래서 이
// 게이트가 막는 것은 '도구 → 공회전 → 푸시 → 도구 → 공회전' 같은 병적 순환으로, 의도 예산을 소진하게 두면 안 됩니다.
const defaultEmptyTurnNudges = 2

// emptyTurnNudge는 공회전 턴에 주입되는 계속 실행 지시입니다.
//
// 이런 턴은 harness 입장에서 자연 종료(stop_reason=end_turn이고 tool_use 없음)이며, 다섯 계층
// LLM 재시도 계층은 하나도 적용되지 않음——그것은 오류가 아니라 모델이 「생각은 끝냈지만 실행하지 않은」 것임. SDK의 빈 응답 재시도도
// 닿지 못합니다: 그것은 「yield한 이벤트가 있는지」로 비어 있는지 판단하는데, 사고 증분 자체가 이벤트입니다(norma/llm/openai.go
// 의 SEThinkingDelta), 따라서 thinking-only는 빈 것으로 간주되지 않습니다. 게다가 그 계층은 전체 prompt를 그대로 다시 보냅니다,
// 이런 컨텍스트 형태로 결정되는 공회전에는 재전송이 모델을 한 번 더 생각하게 할 뿐입니다. 여기서는 지시를 하나 추가하는 방식으로 바꿔, 모델이
// 이미 나온 사고를 유지한 채 계속 진행하고, 입력이 바뀌어야만 다른 동작을 할 근거가 생긴다.
const emptyTurnNudge = "[공회전 알림] 지난 라운드에서는 사고 과정만 출력했고 본문 답변이나 도구 호출은 없었습니다," +
	"이번 턴은 결과가 없는 것과 같습니다. 방금 생각한 다음 단계를 바로 실행하세요: 도구를 호출하거나 결론 텍스트를 제시하세요. 반복해서 생각하지 마세요."

// isThinkingOnlyTurn reports whether the latest assistant turn produced neither
// text nor a tool call — i.e. the model spent the whole round thinking.
func isThinkingOnlyTurn(messages []llm.Message) bool {
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		return strings.TrimSpace(m.Text()) == "" && len(m.ToolUses()) == 0
	}
	return false
}

func (h steerHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// 중복 호출 감지(v0.4.28): 차단 우선순위는 steer 교정보다 낮음——먼저 대기 중인 사람/플래너를
	// 지시가 말하게 한 뒤 중복을 확인한다.
	// budget hard 모드(v0.4.92): 설정되면 모든 마무리 외 도구를 가로막아 모델이 즉시 마무리를 작성하도록 강제합니다.
	if h.budgetHard != nil && h.budgetHard.Load() && !agent.IsSettlementAllowedTool(name) {
		log.Printf("[work %s] 예산 hard 차단: %s(마무리 도구 아님)", h.label, name)
		return true, budgetHardBlockText(h.budgetLimit, h.budgetMinutes), nil
	}
	if h.repeats != nil {
		if streak, block := h.repeats.observe(name, input); block {
			log.Printf("[work %s] 중복 호출 차단: %s 연속 %d번째 완전히 동일한 인수", h.label, name, streak)
			return true, repeatBlockText(streak), nil
		}
	}
	if msg, ok := h.drain(); ok {
		return true, "【기획자 실시간 교정】" + msg +
			"\n(이것은 기획자가 본 의도에 대한 즉시 지시입니다; 이번 도구 호출은 실행되지 않았으니, 이에 따라 다음 단계를 조정하십시오. 현재 계획과 충돌할 경우, 이를 기준으로 하십시오.)", nil
	}
	if h.inner != nil {
		return h.inner.PreToolUse(ctx, name, input)
	}
	return false, "", nil
}

func (h steerHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop은 guard의 기존 의미 위에 '공회전 턴' 재개를 추가합니다: 모델이 생각만 출력하고 본문은 내지 않았습니다
// 도구도 호출하지 않으면 harness가 이를 자연 종료로 간주하고 빈 summary로 마무리(query.go의
// ReasonCompleted + asst.Text()), 원래 아직 끝나지 않은 의도가 이렇게 중간에 끊김. 이때 주입
// 이어서 실행하라는 지시 하나로 모델이 기존 사고를 가진 채 계속 진행하게 한다.
func (h steerHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	var (
		prevent  bool
		blocking []string
		msg      string
	)
	if h.inner != nil {
		prevent, blocking, msg = h.inner.Stop(ctx, messages)
	}
	// inner가 이미 하드 스톱을 결정했거나 자체 재개 메시지를 주입하려 한다면 → 이를 존중하고 더 겹치지 않습니다.
	// limit<=0 = 사용자가 「빈 응답 재시도 횟수」를 -1로 설정해 이 계층을 명시적으로 끈 것.
	if prevent || len(blocking) > 0 || h.nudges == nil || h.limit <= 0 || !isThinkingOnlyTurn(messages) {
		return prevent, blocking, msg
	}
	n := h.nudges.Add(1)
	if n > int64(h.limit) {
		log.Printf("[work %s] 공회전 턴(생각만 하고 본문·도구 없음)이 계속 실행 한도 %d에 도달해 종료를 허용합니다", h.label, h.limit)
		return prevent, blocking, msg
	}
	log.Printf("[work %s] 공회전 턴(생각만 하고 본문/도구 없음), 계속 실행 지시 주입 (%d/%d)", h.label, n, h.limit)
	return false, []string{emptyTurnNudge}, ""
}

// KillWork cancels the in-flight work running intentID (planner's kill_work tool).
// The work's agent-core session honors ctx cancellation and aborts promptly.
func (e *Engine) KillWork(intentID int64) error {
	e.workMu.Lock()
	run := e.work[intentID]
	e.workMu.Unlock()
	if run == nil {
		return fmt.Errorf("의도 %d에 현재 실행 중인 work가 없습니다(이미 종료되었거나 수령되지 않았을 수 있음)", intentID)
	}
	run.cancel(agent.AbortKilledByPlanner)
	return nil
}

// Broadcaster exposes the engine's live activity pub/sub (used by the SSE handler).
func (e *Engine) Broadcaster() *Broadcaster { return e.bc }

// emitActivity persists one captured step AND fans it out to live subscribers,
// from a single point so storage and the SSE stream never diverge.
func (e *Engine) emitActivity(t *Task, r db.Activity) db.Activity {
	id, err := e.appendActivity(t, r)
	if err != nil {
		// NO LONGER SILENT: dropping a record breaks command↔result pairing in the
		// trace — a tool_use whose tool_result was lost shows as "실행 중" forever, and
		// 'result'/'round' 레코드가 유실되면 세션에 요약이 남지 않습니다('요약 없음').
		// 근본 원인 분석에 필요한 모든 것은 ONE error-level line에 담는다: reason class,
		// summary preview, running drop count for this task, and — on the FK case — a
		// live probe of WHY the parent exploration is unreachable.
		n := e.bumpDrop(t.ID)
		diag := ""
		// On the FK-parent failure (23503) probe the live DB so the log records WHY the
		// exploration is unreachable (row gone / wrong expID) instead of just that it is.
		if isFKViolation(err) {
			storeID := t.Store.ID()
			if exists, refs, maxID, dErr := e.m.pg.ExplorationDiag(storeID); dErr != nil {
				diag = fmt.Sprintf(" | FK 진단 쿼리 실패(store.expID=%d task.ExpID=%d): %v", storeID, t.ExpID, dErr)
			} else {
				diag = fmt.Sprintf(" | FK 진단: store.expID=%d task.ExpID=%d exploration 존재=%v 이를 참조하는 task 수=%d MAX(exploration.id)=%d",
					storeID, t.ExpID, exists, refs, maxID)
			}
		}
		log.Printf("[activity] task %s 활동 기록 폐기(해당 작업 누적 %d번째) worker=%s kind=%s tool=%s tuid=%s reason=%s summary=%q: %v%s",
			t.ID, n, r.Worker, r.Kind, r.Tool, r.ToolUseID, dropReason(err), preview(r.Summary, 80), err, diag)
		e.touch(t.ID)
		return r
	}
	r.ID = id
	if r.CreatedAt.IsZero() {
		r.CreatedAt = time.Now()
	}
	e.bc.Publish(t.ID, r)
	e.touch(t.ID)
	return r
}

// appendActivity persists one activity row, retrying briefly on write failure.
// Concurrent planner + worker inserts into the same exploration's activity log
// occasionally fail; a couple of quick retries recover most. Crucially, every
// failure is now LOGGED (it used to be swallowed by an `if err == nil`), so the
// underlying DB error is finally visible for diagnosis.
func (e *Engine) appendActivity(t *Task, r db.Activity) (int64, error) {
	var id int64
	var err error
	for attempt := 1; attempt <= 3; attempt++ {
		if id, err = t.Store.AppendActivity(r); err == nil {
			if attempt > 1 {
				log.Printf("[activity] task %s 쓰기 %d번째 재시도 성공 (worker=%s kind=%s tool=%s)",
					t.ID, attempt, r.Worker, r.Kind, r.Tool)
			}
			return id, nil
		}
		log.Printf("[activity] task %s 쓰기 실패(%d/3번째, worker=%s kind=%s tool=%s expID=%d): %v",
			t.ID, attempt, r.Worker, r.Kind, r.Tool, t.Store.ID(), err)
		time.Sleep(time.Duration(attempt) * 25 * time.Millisecond)
	}
	return 0, err
}

// SetReadiness wires the global "an LLM provider is configured" predicate (read by
// Ready() / the llm_configured indicator). Called once at startup.
func (e *Engine) SetReadiness(fn func() bool) { e.readiness = fn }

// SetAgentResolver installs a per-task planner/worker resolver (wired by the server).
// Called once at startup before any task loop runs, so no lock is needed on reads.
func (e *Engine) SetAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = false
}

// SetAuthoritativeAgentResolver installs a resolver whose nil result must not
// fall through to the global provider. Task-level failover chains use this so a
// fully exhausted chain cannot silently bypass its configured boundary.
func (e *Engine) SetAuthoritativeAgentResolver(fn func(t *Task) (*agent.Planner, *agent.Worker)) {
	e.resolve = fn
	e.resolveAuthoritative = true
}

// snapshotFor returns the planner/worker a task should run on, from the task-router
// resolver. nil,nil means the task is deliberately unavailable (e.g. an exhausted
// failover chain); there is no global-pair fallback.
func (e *Engine) snapshotFor(t *Task) (*agent.Planner, *agent.Worker) {
	if e.resolve != nil {
		p, w := e.resolve(t)
		if (p != nil && w != nil) || e.resolveAuthoritative {
			return p, w
		}
	}
	return nil, nil
}

// Ready reports whether a global LLM provider is configured (via the readiness
// predicate wired at startup).
func (e *Engine) Ready() bool {
	return e.readiness != nil && e.readiness()
}

// ReadyFor reports whether a specific task can resolve a planner/worker pair.
// An explicit task profile chain can be runnable even when no global default
// provider is configured, so task status must not rely on Ready alone.
func (e *Engine) ReadyFor(t *Task) bool {
	p, w := e.snapshotFor(t)
	return p != nil && w != nil
}

// Run starts the planner loop + N worker loops for a task. The loops always run
// but no-op until an LLM is configured (so a task created while idle picks up
// automatically once LLM is set from the UI).
func (e *Engine) Run(ctx context.Context, t *Task) {
	if e.stopped.Load() {
		return
	}
	workers := e.m.Workers()
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.started.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		t.Notify() // already running — just nudge a planning round
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1+workers)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.started.Delete(t.ID)
		return
	}
	// created→running: 작업이 실제로 시작된 뒤 상태 컬럼은 사실과 일치해야 한다(이전 bootstrap 승인에서는 쓰지 않음
	// running, 온라인 작업이 몇 시간 실행돼도 DB에는 여전히 created). created일 때만 기록해 덮어쓰기를 방지
	// paused/done 등의 상태.
	if t.Status == "created" {
		if err := e.m.SetTaskStatus(t.ID, "running"); err == nil {
			t.Status = "running"
		}
		// 작업 귀속 회사(v0.4.40): 범위 내 자산이 100% 동일 회사에 속하고 회사 자산 규모가 동일
		// 규모일 때 company scope를 자동으로 기록하고 자산을 스냅샷하며; 그렇지 않으면 활동 피드에 제안만 제공합니다.
		e.autoAttributeCompany(t)
		// 초기 협소 범위 알림(v0.4.57 회고): 범위 내 자산이 <10일 때 운영자에게 예상을 알린다.
		e.warnNarrowScope(t)
	}
	// 자율 진행 와치독: 전체 프로세스에 하나, 엔진 ctx를 따라 종료(60초마다 한 번 스캔).
	startAutopilotLoopOnce.Do(func() {
		e.bg.Add(1)
		go func() {
			defer e.bg.Done()
			e.startAutopilotLoop(ctx)
		}()
	})
	e.touch(t.ID)
	runTaskRoutine(rt, func(loopCtx context.Context) { e.plannerLoop(loopCtx, t) })
	for i := 0; i < workers; i++ {
		name := fmt.Sprintf("work#%d", i+1)
		runTaskRoutine(rt, func(loopCtx context.Context) { e.workerLoop(loopCtx, t, name) })
	}
	e.startDeadlineCoordinator(ctx, t) // 작업 수준 타임아웃 타이머(timeout>0인 경우만; 중복 제거)
	// 「활동 의도(open+running)가 전혀 없을 때」에만 첫 라운드 계획을 kick한다. 시드 의도가 있는 작업: 시드가 이미
	// open이거나, 위에서 방금 시작된 worker가 먼저 claim하여 running이 된 경우——둘 다 「할 일이 있음」으로 간주하고 일괄 건너뜁니다.
	// 첫 라운드에서는 planner와 worker가 시드 의도를 직접 받아 바로 시작하며, 완료되면 NotifyDone/하트비트가 planner를 깨운다.
	// ⚠️ Frontier(open만 셈)를 쓸 수 없습니다: worker 인수(open→running)와 이 검사가 경쟁 상태라 잘못 kick합니다.
	// 재시작 자동 복구 시에도 running 의도만 남을 수 있으므로 마찬가지로 건너뛰어야 합니다.
	if has, _ := t.Store.HasActiveIntent(); !has {
		t.Notify() // kick the first planning round (acted on once LLM is ready)
	}
}

// startAutopilotLoopOnce는 전체 프로세스에 watchdog 코루틴이 하나만 있도록 보장합니다(첫 작업 Run 시 시작).
var startAutopilotLoopOnce sync.Once

// StopAll stops every task-scoped loop and waits for it to return, and rejects
// any later Run. The parent context handed to Run must be canceled first —
// Server.Shutdown does — because the autopilot watchdog selects on it.
//
// Callers use this before removing the data directory: planner/worker loops
// write activity and evidence under it, so joining them is what makes shutdown
// race-free.
func (e *Engine) StopAll() {
	if e == nil {
		return
	}
	e.stopped.Store(true)
	e.runtimeMu.Lock()
	rts := make([]*taskRuntime, 0, len(e.runtimes))
	for _, rt := range e.runtimes {
		rt.cancel()
		rts = append(rts, rt)
	}
	e.runtimeMu.Unlock()
	for _, rt := range rts {
		rt.wg.Wait()
	}
	e.bg.Wait()
}

// plannerRoundTimeout은 **한 라운드 계획** 자체의 wall-clock 상한입니다(작업 deadline과 무관).
//
// 반드시 있어야 하는 이유(실측 사고 2026-10-20 온라인):
//
//	planner의 MaxDuration = clampMaxDuration(deadline, 0), 작업에 deadline이 없을 때
//	즉 0 = 시간 제한 없음; SDK의 MaxDuration은 라운드 경계에서만 확인되고 **도구 실행**만 제한합니다
//	(LLM 호출은 deadline이 없는 l.ctx를 사용합니다). 그래서 업스트림 반개방 연결 한 번(연결은 되었지만
//	절대 반환하지 않음) 이면 Plan()도 절대 반환하지 않게 합니다.
//
//	runRound는 **직렬**이다: 반환하지 않으면 이후 모든 웨이크업(엣지 + 10분 하트비트)이
//	전부 안에 막혀 나오지 못함 → planner 영구 정지.
//
//	실측 증상: 14:30 시작 후 planner가 14:42(작업3)/15:45(작업4)까지 돌다가 더 이상 나오지 않음
//	계획 라운드; worker가 남은 의도를 스스로 끝냅니다(마지막 exhausted는 16:53); 이후 6
//	시간당 계획 라운드 0회, 새 의도 0개——「실행 중 Worker」는 항상 0이고 작업 상태는 여전히 running
//	하지만 아무것도 하지 않습니다. 서비스를 재시작하면 즉시 복구됩니다.
//
//	15분의 유래: 실측 기준 한 라운드 계획(1M 컨텍스트 + 수십 회 도구 호출)이 3–5분, 15분
//	3배 중복성을 제공하고, 동시에 '업스트림 정지'가 최대 15분만 낭비한 뒤 자가 복구되도록 보장하여 무기한 무응답 상태가 되지 않게 합니다.
const plannerRoundTimeout = 15 * time.Minute

// plannerRoundTimeoutOverride는 테스트가 초 단위 상한으로 「계획 라운드가 막혀도 끌려 죽지 않음
// planner 루프」. 프로덕션 경로에서는 설정하지 않습니다(plannerRoundTimeout 유지).
var plannerRoundTimeoutOverride time.Duration

// plannerRoundLimit은 이번 계획에 적용되는 실제 시간 상한을 반환합니다.
func plannerRoundLimit() time.Duration {
	if plannerRoundTimeoutOverride > 0 {
		return plannerRoundTimeoutOverride
	}
	return plannerRoundTimeout
}

// plannerRoundOutcome은 한 라운드 계획의 결과입니다.
type plannerRoundOutcome struct {
	met    bool
	reason string
	err    error
}

// runPlannerRound는 독립 goroutine에서 한 라운드 계획을 실행하고, ctx가 끝나면 **이번 라운드를 포기한다**
// 그것을 기다리는 대신.
//
// 왜 Plan을 직접 호출할 수 없나: Plan은 ctx에 응답하지 않는 **어디서든** 멈출 수 있습니다——가장 숨은 곳은
// 데드락(데드락된 goroutine은 절대 반환하지 않고, ctx 취소가 통하지 않는다). 반면 planner의
// runRound는 직렬입니다: 반환하지 않으므로 이후 모든 웨이크업(에지 + 하트비트)이 내부에서 막힙니다,
// planner가 영구적으로 침묵합니다. 서비스는 살아 있고 작업 상태는 여전히 running이며 로그는 아무것도 없습니다.
//
// 실측(2026-10-21): planner가 1시간 5분 동안 작동하지 않았고, goroutine dump는 그것이 멈춰 있음을 보여줬다.
// agent/compaction.go의 자체 교착 상태에. 당시 계획 라운드에 추가한 15분 월클록 상한은 그것에 **완전히
// 무효** (ctx 취소로는 교착 상태를 제어할 수 없음).
//
// 한 라운드를 포기하는 대가는 그 goroutine 누수입니다(Go는 goroutine을 죽일 수 없음). ‘planner와 비교하면
// 영구적 침묵', goroutine 하나를 누출하는 것은 훨씬 적은 비용이다.
func runPlannerRound(ctx context.Context, plan func(context.Context) (bool, string, error)) plannerRoundOutcome {
	type result struct {
		met    bool
		reason string
		err    error
	}
	done := make(chan result, 1)
	go func() {
		met, reason, err := plan(ctx)
		done <- result{met: met, reason: reason, err: err}
	}()
	select {
	case r := <-done:
		return plannerRoundOutcome{met: r.met, reason: r.reason, err: r.err}
	case <-ctx.Done():
		return plannerRoundOutcome{err: ctx.Err()}
	}
}

// plannerHeartbeatInterval은 작업의 planner 하트비트 간격을 파싱합니다. db.CreateTask는 이미 정규화되었습니다.
// (600 미만은 일괄 600으로 올림); 여기서 한 번 더 보정하여 메모리 상태의 이상값을 방지합니다.
func plannerHeartbeatInterval(t *Task) time.Duration {
	sec := t.PlanHeartbeatSeconds
	if sec < db.MinPlanHeartbeatSeconds { // 하한=기본값=600(10min)
		sec = db.MinPlanHeartbeatSeconds
	}
	return time.Duration(sec) * time.Second
}

// resetPlannerTimer는 이미 트리거되었을 수 있는 Timer를 안전하게 재무장합니다(표준 Stop→drain→Reset 패턴).
func resetPlannerTimer(timer *time.Timer, d time.Duration) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
	timer.Reset(d)
}

// warnNarrowScope는 작업 시작 시 자산 면의 넓고 좁음을 알림(v0.4.57 회고: 작업 16/17류 얇은 표면 사이트
// 전체 흐름을 완전히 실행하지만 산출물은 제한적입니다——운영자가 기대치를 미리 알게 해 목표/예산/타임아웃을 조정할 수 있게 합니다).
// created→running의 최초 시작 시에만 autoAttributeCompany와 함께 한 번 전송됩니다.
func (e *Engine) warnNarrowScope(t *Task) {
	if e.m == nil || e.m.pg == nil || e.m.assets == nil {
		return
	}
	tid, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil || tid <= 0 {
		return
	}
	cov, err := e.m.assets.TaskCoverageWithSources(tid)
	if err != nil || cov == nil || !cov.Enabled {
		return
	}
	if cov.Denominator == 0 || cov.Denominator >= 10 {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("시작 안내: 현재 범위 내 자산이 %d개뿐입니다——자산 범위가 좁아 예상 산출이 제한적입니다. 범위를 넓히거나 해당 작업의 예산/타임아웃을 낮추는 것을 고려하세요", cov.Denominator)})
}

// warnFindingsWithoutReport는 작업이 최종 상태가 되기 전에 「보고됨에도 상세 보고서가 빈」 취약점을 검사함.
// 마무리 단계 이후에는 worker를 더 배정하지 않으므로, 이러한 공백은 사람이 취약점 페이지에서 채우도록 안내할 수밖에 없다——보고서를 내보낼 때 한 항목
// 빈 보고 취약점은 납품 품질을 직접 떨어뜨린다(v0.4.56 회고: 작업 12건에 보고 없는 취약점 7건 누적).
func (e *Engine) warnFindingsWithoutReport(t *Task) {
	if e.m == nil || e.m.pg == nil {
		return
	}
	// 주의: 목록 조회(findingSelectCols)는 성능을 위해 SELECT report를 하지 않는다,
	// 따라서 목록 결과의 f.Report는 항상 ""입니다. 여기서 계속 ListFindingsPage로 빈 값을 판단하면,
	// 보고서가 작성된 취약점도 누락으로 판정됨 → 작업 마무리마다 '상세 보고서 누락'이 한 번씩 오탐됨
	//(실측 v0.4.123: 취약점 보고서 8건이 모두 있어도 5건 누락으로 보고됨). 전용 쿼리로 판정하도록 변경.
	missing, err := e.m.pg.FindingsMissingReport(t.ID, 5)
	if err != nil {
		return
	}
	if len(missing) == 0 {
		return
	}
	e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("마무리 점검: %d개의 취약점에 상세 보고서가 없습니다(%s…). 취약점 페이지에서 보완한 후 내보낼 수 있습니다", len(missing), strings.Join(missing, "、"))})
}

func (e *Engine) plannerLoop(ctx context.Context, t *Task) {
	interval := plannerHeartbeatInterval(t)
	// 하트비트 타이머는 loop 진입 분기에서 = 작업 start부터 시간을 잰다: 첫 라운드 planner를 건너뛰는 seed 작업이라도
	// (Run에서 frontier가 비어 있지 않으면 첫 라운드를 kick하지 않음), 여기서 계속 블로킹되고 하트비트도 「작업 start + interval」에
	// 첫 라운드 계획을 트리거한다. 이후 모든 깨우기(엣지/하트비트)는 재무장 = 마지막 임의 계획 트리거로부터의 경과 시간이다.
	heartbeat := time.NewTimer(interval)
	defer heartbeat.Stop()

	// runRound는 한 라운드 계획을 실행합니다(debounce 병합 + 각 guard 포함). src는 로그에서 트리거 출처를 구분하는 데만 사용됩니다.
	runRound := func(src string) {
		// 보류된 마무리 있음: 먼저 마무리 시도; 충족되지 않으면(goal_met가 아직 의도 실행 중) 다음 웨이크업 대기,
		// 더 이상 계획을 실행하지 않음——그렇지 않으면 goal_met 이후 다시 새 의도를 배정해 작업이 영원히 멈추지 않습니다.
		// 예외: 사용자가 방금 목표/프롬프트를 추가 → 비하드 상한의 마무리를 취소하고 계획을 계속한다(max_rounds는 하드 상한).
		if reason, _ := t.peekSettle(); reason != "" {
			if suppressAutopilotSettle(t, reason) {
				// 자율 진행: 보류 원인을 제거한 후 **이번 라운드 계획을 계속**한다. 여기서 절대 return해서는 안 된다—
				// 그렇지 않으면 원인이 계속 남아 매번 깨어날 때 이 분기를 거치며 planner가 영구적으로 막힙니다.
				t.clearSettle()
				log.Printf("[autopilot] task %s 종료 판단 기준 %s 무시하고 계획 계속", t.ID, reason)
				_ = e.m.pg.InsertAutopilotEvent(t.ID, "settle_suppressed", "자율 진행: 무시"+reason+" 마무리 판단 기준")
			} else if reason != "auto_rounds" && t.hasPendingFreshDirection() {
				t.clearSettle()
				if err := e.m.pg.ResetTaskProgress(t.ID); err != nil {
					log.Printf("[auto-finish] task %s 새 목표 진행률 재설정 실패: %v", t.ID, err)
				}
			} else {
				e.maybePendingSettle(ctx, t)
				return
			}
		}
		// debounce: coalesce a burst of changes into one planning round
		timer := time.NewTimer(e.debounce)
	drain:
		for {
			select {
			case <-t.notify:
			case <-timer.C:
				break drain
			}
		}
		planner, _ := e.snapshotFor(t)
		if planner == nil {
			return // idle until LLM configured
		}
		if e.IsPaused(t.ID) {
			return // user-paused: don't plan
		}
		if e.IsDeleting(t.ID) {
			return
		}
		// terminal task (goals all met → done, or failed): the run is over. A
		// resume/nudge — e.g. auto-resume of the active task on restart — must NOT
		// re-plan (it would burn an LLM round and re-confirm a settled result).
		if isTerminalStatus(t.lifecycleSnapshot().Status) {
			return
		}
		// 작업 수준 타임아웃 마무리 중: 일반 깨우기를 버림 — worker 마무리 쓰기와 Resume의 Notify는 더 이상
		// 일반 계획 라운드를 트리거합니다; 최종 라운드는 조정자(settleTask)가 직접 구동하며 여기를 거치지 않습니다.
		if e.isSettling(t.ID) {
			return
		}
		// 작업 수준 예산(v0.4.101): 80%에서 수렴 알림을 주입하고, 100%에서는 바로 마무리합니다(더 이상 최종 planner를 실행하지 않음).
		if e.enforceTaskBudget(t) {
			return
		}
		// goalless(수동 직접 투입) 분기: 작업에 더 이상 open 목표가 없으면 planner는 실행되지 않는다——실행되면 다시 판정한다
		// met→cancelExec는 사용자가 메인 agent를 통해 직접 제출한 의도를 종료합니다. 종료 여부는 이제 frontier가 결정합니다:
		// 또한 open/running 의도 → running 유지, 조용히 대기; 의도가 모두 소진됨 → done 처리.
		// 전체가 순수 Go이며 LLM 호출을 전혀 트리거하지 않고 계획 라운드 marker도 남기지 않습니다.
		if open, err := t.Store.HasOpenGoal(); err == nil && !open {
			// 자율 추진: 목표는 모두 달성했지만, 아직 할 일이 있으면(미테스트 자산/고위험 미해결/이전 라운드에
			// 새 사실), 먼저 다음 계층 목표를 보충해 추가하고 planner로 돌아갑니다——그렇지 않으면 goalless 분기로 가서 바로
			// done으로 기록.
			if t.AutopilotEnabled() && e.maybeExtendAutopilot(t) {
				log.Printf("[autopilot] task %s 목표는 모두 달성했지만 할 일이 남아 있어 자동으로 이어서 수행하고 종료하지 않음", t.ID)
				return
			}
			t.drainTriggers() // 누적된 done/finding 트리거를 버려 goalless 장기 세션에서 무한히 증가하는 것을 방지합니다
			if active, err := t.Store.HasActiveIntent(); err == nil && !active {
				// done으로 넘기기 전에 보고서가 빠진 취약점을 지목(warnFindingsWithoutReport 참고).
				e.warnFindingsWithoutReport(t)
				// 이 경로는 settleTaskWithReason을 거치지 않으며, 이전에는 activity만 있고 프로세스 로그는 없습니다:
				// 사후에는 '작업이 왜 종료됐는지' 구분할 수 없습니다. 한 항목을 추가해 [settle] 로그와 정렬합니다.
				log.Printf("[goalless] task %s 목표가 모두 달성되었고 frontier가 모두 소진되어 마무리 후 done으로 기록", t.ID)
				// frontier가 고갈되고 실행 중인 의도가 없으면 → 마무리합니다. Guarded 버전으로 CAS를 수행해 동시성 충돌을 피합니다.
				// pause/delete/타임아웃 마무리 상태 전환.
				if won, err := e.m.SetTaskStatusGuarded(t.ID, "done"); err != nil {
					log.Printf("[goalless] task %s를 done으로 마무리하지 못했습니다: %v", t.ID, err)
				} else if won {
					// done으로 끝나는 것도 종료 상태다: 백그라운드 작업(job_start로 시작한 장시간 스캔)은 권한 부여 창에서
					// 외부에서 계속 목표를 공격합니다. goalless 분기는 settleTaskWithReason을 거치지 않으므로 반드시 따로 정리해야 합니다.
					if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", t.ID)); n > 0 {
						log.Printf("[goalless] task %s done 처리 시 백그라운드 작업 %d개 정리", t.ID, n)
					}
					e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
						Summary: "모든 목표가 달성되어 직접 투입 의도가 실행 완료되었고, 작업이 종료되었습니다"})
				}
			}
			return // goalless 분기는 절대 planner.Plan에 진입하지 않는다
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		defer e.decInflight(t.ID)
		e.stampFirstRun(t) // 최초 실제 계획 → first_run_at 스탬프 + deadline 계산(timeout이 있는 작업만)
		e.touch(t.ID)
		emit := func(r db.Activity) { e.emitActivity(t, r) }
		ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false, "") // Pause로 취소 가능; 작업 deadline 있음
		if ectx.Err() != nil || e.IsDeleting(t.ID) {
			return
		}
		// 계획 라운드 자체의 실제 시간 상한(태스크 deadline과 무관).
		//
		// 왜 반드시 있어야 하는가: planner의 MaxDuration은 clampMaxDuration(deadline, 0)에서 오며,
		// 작업에 deadline이 없으면 이것은 0 = **시간 제한 없음**입니다. 반면 SDK의 MaxDuration은 오직
		// **라운드 경계** 검사이며, **도구 실행**만 제약합니다——LLM 호출은 deadline 없는
		// l.ctx. 업스트림 반개방 연결(연결은 수립되지만 영원히 응답하지 않음)이 한 번만 생겨도 Plan()이 영원히 반환되지 않습니다,
		// runRound는 절대 끝나지 않으며, runRound는 **직렬**입니다: 이후 모든 깨우기(에지 + 하트비트)
		// 모두 같은 runRound 안에 막혀 나오지 못합니다.
		//
		// 실측 결과(운영 2026-10-20): 14:30 시작 후 planner가 14:42/15:45까지 실행되면
		// 더 이상 계획 라운드를 내지 않고, worker가 남은 인텐트를 스스로 다 돌린다(마지막 exhausted는 16:53),
		// 이후 6시간 동안 계획 라운드 0회, 새 의도 0개 — 「실행 중 Worker」는 계속 0이고, 작업은 여전히 있는 것처럼 보입니다
		// running인데 아무것도 하지 않는다. 서비스를 재시작하면 복구된다.
		//
		// 15분의 유래: 실측 기준 한 차례 계획(1M 컨텍스트 + 수십 회 도구 호출)에 3–5분;
		// 15분을 세 배의 중복성으로 주며, 동시에 '업스트림 교착'이 최대 15분만 낭비한 뒤 자가 복구되도록 보장합니다,
		// 이전처럼 무기한 먹통이 되지는 않는다.
		roundCtx, roundCancel := context.WithTimeout(ectx, plannerRoundLimit())
		defer roundCancel()
		log.Printf("[planner] task %s 계획 중…(%s 트리거)", t.ID, src)
		// round marker: each Plan() is one planner round; emit a boundary so the
		// UI can separate rounds in the transcript (kind='round').
		round := e.nextPlannerRound(t.ID)
		e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round",
			Summary: fmt.Sprintf("%d번째 라운드 계획", round)})
		// what fired this round (worker done / finding; may be several — debounce
		// coalesces a burst; empty for time/heartbeat wakes).
		triggers := t.drainTriggers()
		taskIDInt, _ := strconv.ParseInt(t.ID, 10, 64)
		e.BeginLLMCall(t.ID)
		// Plan runs on its own goroutine so that NOTHING it can get stuck on can
		// stop the planner loop.
		//
		// Why this matters (2026-10-21 real incident): the planner went silent
		// for over an hour while the service kept running. The goroutine dump
		// showed it blocked on a self-deadlock inside the compactor
		// (agent/compaction.go: tryStart held c.mu and called a lock-taking
		// cooldownFor). A deadlocked goroutine never returns, so **ctx
		// cancellation cannot break it** — the wall-clock deadline below was
		// powerless against it, and the planner's serial runRound kept every
		// later wake-up (edge + heartbeat) stuck behind it.
		//
		// Selecting on the result channel means the loop gives up on a stuck
		// round after plannerRoundTimeout and keeps serving wake-ups. The stuck
		// goroutine leaks (Go cannot kill one), which is the lesser evil: one
		// leaked goroutine per stuck round versus a permanently mute planner.
		res := runPlannerRound(roundCtx, func(ctx context.Context) (bool, string, error) {
			return planner.Plan(ctx, taskIDInt, e.m.assets, t.Store, t.Goal, triggers, emit)
		})
		e.EndLLMCall(t.ID)
		e.handlePlannerRoundOutcome(t, int64(round), triggers, res, roundCtx, ectx)
		// 커버리지 매트릭스 / 심층 격차 알림(v0.4.63): 프롬프트로 약한 모델을 제어할 수 없을 때,
		// 엔진 측에서 결정적으로 한 겹 보강합니다. 이번 라운드에 res.err==nil을 요구하지 않음——타임아웃/모델 장애 시에도 마찬가지로 알려야 합니다.
		if ectx.Err() == nil && !e.isSettling(t.ID) {
			e.nudgeCoverageGaps(t)
			e.nudgeDepthGaps(t)
		}
		e.touch(t.ID)
	}

	for {
		select {
		case <-ctx.Done():
			return
		case <-t.notify:
			runRound("edge") // worker 종료 / finding / kill / resume / seed 첫 라운드
			e.maybePendingSettle(ctx, t)
		case <-heartbeat.C:
			// 주기적 폴백: 교착 상태 폴백 + 비행 중인 worker를 깨워 감독(steer/kill) + 주기적 재검사.
			// 백로그가 가득 차면 순수 하트비트 계획 라운드를 건너뜁니다: 다시 계획해도 add_intent에서 거부될 뿐이고 token만 낭비됩니다.
			// 엣지 트리거(worker 종료/finding)는 영향을 받지 않습니다.
			if !e.intentBacklogFull(t) {
				runRound("heartbeat")
			}
			e.maybePendingSettle(ctx, t)
		}
		// 매번 깨어날 때(에지 또는 하트비트) 후 하트비트 재무장: 모든 계획 트리거가 이 정지 타이머를 재계산한다.
		resetPlannerTimer(heartbeat, interval)
	}
}

// handlePlannerRoundOutcome는 한 라운드 계획의 결과를 처리한다: 판정 기록 → 종료 기준 등록 →
// 실행 중인 worker를 취소한다.
//
// 여기서 **순서**는 동작의 일부입니다: cancelExec가 취소하는 것은 바로 이번 라운드의 ectx입니다(execContextFor
// 캐시된 per-task ctx), 먼저 취소한 뒤 ectx.Err()를 검사하면 goal_met 분기의 마무리 판단 기준에 부합합니다
// 이번 라운드는 항상 도달 불가—등록이 영원히 성립하지 않아 작업은 하트비트/타임아웃을 기다려야만 끝납니다. 메서드로 추출한 이유는
// 이 순서를 단위 테스트로 고정할 수 있게 합니다(engine_settle_test.go).
func (e *Engine) handlePlannerRoundOutcome(t *Task, round int64, triggers []agent.TriggerEvent, res plannerRoundOutcome, roundCtx, ectx context.Context) {
	switch {
	case res.err != nil && roundCtx.Err() != nil && ectx.Err() == nil:
		// 계획 라운드 시간 초과(이번 라운드 자체의 벽시계 상한 도달, 작업 deadline 아님).
		//
		// 이 분기는 반드시 도달해야 합니다: 타임아웃 시 이번 라운드는 무효화되고, runRound는 정상 종료됩니다,
		// planner가 응답을 복구합니다 — 다음 웨이크업에서 한 라운드 더 계획합니다. 아래로 들어가게 **해서는 안 됩니다**
		// '계획 오류' 분기 후 조용히 삼켜지며, 그렇지 않으면 '영구 불발'의 예전 증상으로 돌아갑니다.
		log.Printf("[planner] task %s 계획 라운드 시간 초과(%s), 이번 라운드 무효, 다음 웨이크업 시 재시도 대기", t.ID, plannerRoundLimit())
	case res.err != nil && ectx.Err() == nil:
		log.Printf("[planner] task %s 계획 오류: %v", t.ID, res.err)
	case res.met:
		// 자율 진행 리필: 목표가 모두 달성되면 먼저 「할 일이 더 있는지」 물어본다. 테스트되지 않은 자산이 있거나/
		// 고위험 취약점이고 웨이브가 아직 남아 있음 → 다음 계층 대상 자동 추가, 이번 라운드에서는 worker를 취소하지 않고,
		// settle, '미완료'로 간주하고 계획을 계속합니다.
		if e.maybeExtendAutopilot(t) {
			res.met = false
			break
		}
		log.Printf("[planner] task %s 목표 달성 판정: %s", t.ID, res.reason)
	default:
		log.Printf("[planner] task %s 계획 완료", t.ID)
	}
	// 자동 마무리 판정(v0.5.0): 이유만 기록하고, 실제 settle은 plannerLoop가 이번 라운드에서
	// inflight 해제 후 실행합니다(drain이 자신을 기다리는 것을 방지).
	if res.err == nil && ectx.Err() == nil && !e.isSettling(t.ID) {
		if res.met {
			t.requestSettle("goal_met", "planner가 목표 달성을 판정함")
		} else {
			e.recordAndEvaluateAutoFinish(t, round, triggers)
		}
	}
	// 작업이 완료로 판정됨 → 실행 중인 worker를 즉시 취소: 이들이 보유한 의도를 실행해도 의미가 없음.
	// 다음 라운드 worker 루프가 종료 상태 게이트에 걸리면 더 이상 새 의도를 받지 않습니다; 취소된 이 배치는 아래 "작업 완료" 분기로 갑니다
	// stopped로 분류됨(blocked가 아님).
	//
	// 반드시 requestSettle 뒤에 와야 합니다(함수 주석 참고). res.err==nil이면 원래 switch의
	// 도달성 조건: 절반 성공한 라운드(prove_goal이 GoalMet를 설정한 후 LLM/전송 오류 발생)
	// worker를 죽이는 데 쓸 수 없다.
	if res.met && res.err == nil {
		e.cancelExec(t.ID, agent.AbortGoalMet)
	}
}

func (e *Engine) workerLoop(ctx context.Context, t *Task, name string) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		_, worker := e.snapshotFor(t)
		if worker == nil {
			if sleepCtx(ctx, 1500*time.Millisecond) {
				return
			}
			continue
		}
		if e.IsPaused(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // user-paused: don't claim/execute intents
		}
		if e.IsDeleting(t.ID) {
			return
		}
		if e.isSettling(t.ID) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 작업 시간 초과 마무리 중: 더 이상 새 의도를 받지 않음(실행 중인 것은 스스로 마무리하고, 코디네이터는 drain을 기다림)
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			if sleepCtx(ctx, 1000*time.Millisecond) {
				return
			}
			continue // 작업이 이미 종료 상태(done/failed/timeout)입니다: 남은 의도 수령을 중지하고, 완료 후 frontier를 헛돌리지 마세요
		}
		if !e.beginTaskOperation(t.ID) {
			return
		}
		claimed := e.runWorkerStep(ctx, t, name, worker)
		e.decInflight(t.ID)
		if !claimed && sleepCtx(ctx, 800*time.Millisecond) {
			return
		}
	}
}

// runWorkerStep claims one intent from the frontier and fully settles it via
// runIntent. Returns false when nothing was claimable. The pool worker loop is its
// only caller.
func (e *Engine) runWorkerStep(ctx context.Context, t *Task, name string, worker *agent.Worker) bool {
	intent := e.claimNext(t, name)
	if intent == nil {
		return false
	}
	log.Printf("[worker %s] task %s 의도 #%d 수령", name, t.ID, intent.ID)
	return e.runIntent(ctx, t, name, worker, intent, "", "")
}

// runIntent executes and fully settles one already-claimed (state=running) intent.
// Both the pool worker loop (via runWorkerStep) and the human-message handler (via
// runDetachedIntent, a dedicated goroutine outside the worker pool) call it, so the
// execute/retry/state-write logic lives in exactly one place. A non-empty message
// is injected as this turn's input through ExecuteWithMessage; requestID keys the
// transcript marker that dedups re-injection across model_error retries. The caller
// must already hold one task-operation admission for the whole sequence so a delete
// cannot observe quiescence between the LLM return and the final DB writes.
func (e *Engine) runIntent(ctx context.Context, t *Task, name string, worker *agent.Worker, intent *db.Node, requestID, message string) bool {
	hasChatMessage := message != ""
	e.stampFirstRun(t) // 최초 실제 실행 → first_run_at 기록 + deadline 계산(timeout이 있는 작업만)
	e.touch(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	ectx := e.clockCtx(e.execContextFor(ctx, t.ID), t, false, "") // Pause로 취소 가능; 작업 deadline 있음
	if ectx.Err() != nil || e.IsDeleting(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d를 클레임한 뒤 롤백 실패: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// per-work child context so the planner's kill_work can stop just this work.
	workCtx, workCancel := context.WithCancelCause(ectx)
	e.registerWork(intent.ID, workCancel)
	// wrap the guard hooks so steer_work can inject a mid-run course-correction
	// for THIS intent (drained before the worker's next tool call).
	iid := intent.ID
	taskEmit := func(a db.Activity) {
		nid := iid
		a.NodeID, a.Worker = &nid, name
		emit(a)
	}
	label := fmt.Sprintf("%s · #%d", name, iid)
	workCtx = intercept.WithTaskContext(workCtx, t.ID, label, taskEmit)
	workCtx = intercept.WithAutopilot(workCtx, t.AutopilotEnabled) // 자율 추진 프롬프트 끝부분(worker)
	// 의도 수준 소프트 예산(v0.4.28): usage 활동의 누적 token이 상한에 도달하면 → steer로 마무리 알림을 주입합니다(소프트 방식,
	// 프로세스를 종료하지 않고 1회를 기준으로 함); 반복 호출 감지기는 steerHooks에 연결됩니다. 둘 다 settings를 통해 끄거나 조정할 수 있습니다.
	runStart := time.Now()                  // 의도 월클록 시작점(model_error 재시도 누적, 정산 시 payload에 기록)
	budgetCfg := intentBudgetFromPG(e.m.pg) // 의도마다 한 번 읽음(v0.4.28 기준, settings 즉시 적용)
	budgetHard := &atomic.Bool{}            // hard 모드 설정됨(v0.4.92): watcher와 steerHooks가 공유
	if bw := intentBudgetWatcher(budgetCfg, func(msg string) error {
		return e.SteerWork(iid, msg)
	}, label, runStart, func() { budgetHard.Store(true) }); bw != nil {
		inner := emit
		emit = func(a db.Activity) {
			bw(a)
			inner(a)
		}
	}
	// 증거 재검증 원장 + 주입 경고(v0.4.29, P0b #2/#4): tool_result의 Detail이 바로 모델
	// 실제로 보이는 에코 텍스트(SDK가 디스크에 기록하며 잘림 적용)——원장이 이를 수집해 report_finding에서 글자 단위로 대조합니다;
	// 고정밀 주입 특징에 걸리면 steer 채널을 통해 다음 도구 호출 전에 「데이터를 명령으로 취급하지 말 것」을 알립니다.
	ledger := agent.NewToolOutputLedger()
	workCtx = agent.WithToolOutputs(workCtx, ledger, evidenceVerifyModeFromPG(e.m.pg))
	if injectionGuardFromPG(e.m.pg) {
		var injAlerts atomic.Int64
		inner := emit
		emit = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
				if pat := scanInjection(a.Detail); pat != "" && injAlerts.Add(1) <= 3 {
					if err := e.SteerWork(iid, injectionAlertText(pat)); err != nil {
						log.Printf("[injection %s] 경고 대기열 등록 실패: %v", label, err)
					} else {
						log.Printf("[injection %s] 도구 출력이 주입 특징 %q와 일치하여 모델에 데이터로 처리하도록 알림", label, pat)
					}
				}
			}
			inner(a)
		}
	} else {
		inner := emit
		emit = func(a db.Activity) {
			if a.Kind == "tool_result" && a.Detail != "" {
				ledger.Add(a.Detail)
			}
			inner(a)
		}
	}
	// nudges는 의도적으로 model_error 재실행 루프 밖에 둡니다: 공회전 연속 실행의 상한은 '이 의도'의 총량입니다,
	// 한 라운드를 다시 실행할 때 할당량을 0으로 초기화하고 처음부터 다시 하면 안 됩니다.
	hooks := steerHooks{
		inner:   t.Guard.Hooks(),
		drain:   func() (string, bool) { return e.drainSteer(iid) },
		nudges:  &atomic.Int64{},
		limit:   e.emptyTurnNudgeLimit(),
		label:   label,
		repeats: newRepeatTracker(),
	}
	if budgetCfg.HardMode {
		hooks.budgetHard, hooks.budgetLimit, hooks.budgetMinutes = budgetHard, budgetCfg.Tokens, budgetCfg.Minutes
	}
	wTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	var reason harness.TerminalReason
	var wrote agent.WriteCounts
	var err error
	// 매 Execute는 새로운 ToolSet이고, 반환값은 해당 실행만 반영합니다; 재시도를 가로질러 누적해야 합니다,
	// 그렇지 않으면 첫 회차에 fact 4개를 쓰고 재시도 회차에 0개일 때 최종적으로 '제로 쓰기'로 기록되어 로그/회고가 모두 틀어집니다.
	accWrote := func(w agent.WriteCounts) { wrote = addWriteCounts(wrote, w) }
	var w agent.WriteCounts
	if hasChatMessage {
		reason, w, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message, workCancel)
	} else {
		reason, w, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, workCancel)
	}
	accWrote(w)
	e.EndLLMCall(t.ID)
	// model_error로 종료 → 추가로 몇 번 재실행(백오프 후 재시도). 오직 의도가 여전히 이 work에 속하고, 작업이
	// 일시정지/종료/취소되지 않았고【마무리 단계에 들어가지 않았을】 때 재시도합니다; 그렇지 않으면 해당 분기 처리에 맡깁니다(마무리 기간에는
	// 다시 재시도하여 백오프가 다른 worker의 정상 종료 창을 잠식하지 않도록 한다).
	maxRetries, retryBackoff := e.modelErrorRetryPolicy()
	for attempt := 1; attempt <= maxRetries &&
		(retryableWorkerModelError(reason, err) || isTransientContextCanceled(err)) &&
		workCtx.Err() == nil && ectx.Err() == nil && !e.IsPaused(t.ID) && !e.isSettling(t.ID); attempt++ {
		log.Printf("[worker %s] task %s 인텐트 #%d 일시적 장애로 종료(%v), %v 후 재시도 (%d/%d)",
			name, t.ID, intent.ID, preview(fmt.Sprint(err), 80), retryBackoff, attempt, maxRetries)
		if sleepCtx(workCtx, retryBackoff) {
			break // 백오프 중 취소됨(종료/일시정지) → 아래 분기에서 처리
		}
		e.BeginLLMCall(t.ID)
		var rw agent.WriteCounts
		if hasChatMessage {
			reason, rw, err = worker.ExecuteWithMessage(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, requestID, message, workCancel)
		} else {
			reason, rw, err = worker.Execute(workCtx, name, wTaskID, e.m.assets, t.Store, intent, hooks, emit, e.m.enrich, t.NotifyFinding, workCancel)
		}
		accWrote(rw)
		e.EndLLMCall(t.ID)
	}
	// Capture kill state before detachWork cancels workCtx. kill = this work's
	// ctx was cancelled (planner kill_work) while the TASK ctx kept running; a
	// pause cancels the task ctx (ectx) instead. Checking workCtx.Err() AFTER
	// unregister would always be true (unregister cancels it) → every completed
	// work would be wrongly marked stopped.
	workCause := context.Cause(workCtx)
	// idle-stop은 자체 종료이며 planner 종료가 아님—제외 후 아래 exhausted 분기로 이동.
	killed := workCtx.Err() != nil && ectx.Err() == nil && !errors.Is(workCause, agent.AbortIdleStop)
	action, completeWork := e.detachWork(intent.ID)
	// A caller may stop waiting and release its in-memory reservation before the
	// agent honors cancellation. The named context cause remains authoritative and
	// still settles the stopped run into a recoverable state.
	if action == "" {
		switch {
		case errors.Is(workCause, agent.AbortWorkPausedByUser):
			action = "pause"
		case errors.Is(workCause, agent.AbortWorkCancelledByUser):
			action = "cancel"
		}
	}
	var controlErr error
	defer func() { completeWork(controlErr) }()
	if action == "pause" {
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 의도 #%d 일시정지 상태 저장 실패: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 의도 #%d 일시 중지됨", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	if action == "cancel" {
		// Park the stopped run in paused before handing cleanup to the API. If the
		// request disconnects after cancellation, the intent remains recoverable and
		// a later cancel can finish cleanup instead of leaving a phantom running row.
		controlErr = transitionIntentState(t.Store, intent.ID, "running", "paused")
		if controlErr != nil {
			log.Printf("[worker %s] task %s 의도 #%d 취소 펜스 DB 저장 실패: %v", name, t.ID, intent.ID, controlErr)
			return true
		}
		log.Printf("[worker %s] task %s 의도 #%d 중지됨, 취소 정리 대기 중", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// if a pause cancelled this run mid-flight, return the intent to the frontier
	// so it is re-claimed on resume — the worker will resume the prior LLM
	// conversation from its transcript instead of restarting from scratch.
	if ectx.Err() != nil && taskExecutionPaused(context.Cause(ectx)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d 작업 일시중지 롤백 실패: %v", name, t.ID, intent.ID, err)
		}
		return true
	}
	// 작업 타임아웃 마무리의 하드 폴백 cancel(pause 아님, kill 아님)이 이번 run을 취소 → exhausted(마무리됨)로 분류,
	// blocked로 잘못 표시하지 마세요. 이때 worker는 보통 settlement 단계에서 이미 결과를 기록했습니다.
	if ectx.Err() != nil && e.isSettling(t.ID) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "exhausted"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d 타임아웃 종료 상태 DB 저장 실패: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskTimeout)
		}
		log.Printf("[worker %s] task %s 의도 #%d가 작업 시간 초과로 종료(exhausted)되어 %s에 기록됩니다", name, t.ID, intent.ID, wrote)
		e.touch(t.ID)
		return true
	}
	// goal_met: planner가 목표 달성으로 판정한 후 실행 중인 worker를 취소합니다. 작업 status는 아직 최종 상태로 전환되지 않았을 수 있습니다
	// (settling도 설정되지 않음), 별도로 식별하지 않으면 아래의 '서비스 중지' 분기로 빠져 open으로 되돌려집니다,
	// worker가 즉시 다시 가져가 전체 구간을 다시 실행하지만, 대기 중인 goal_met 마무리는 HasActiveIntent=false를 영원히 기다린다.
	if canceledByGoalMet(ectx) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d goal_met 중지 저장 실패(백그라운드 재시도 예약): %v", name, t.ID, intent.ID, err)
			// 쓰기 반영 실패한 의도는 계속 running에 머물러 → HasActiveIntent가 항상 참 → 대기 중인
			// goal_met 마무리는 'frontier 고갈'을 영원히 기다릴 수 없습니다. 종료 상태를 재사용해 보충 기록하고, 보충 기록에서
			// 성공 후 planner를 깨운다(마무리 판단 기준의 소비 지점).
			e.retryIntentTerminalAsync(t.Store, intent.ID, "stopped", db.IntentStopTaskDone, t.Notify)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskDone)
		}
		log.Printf("[worker %s] task %s 의도 #%d: 목표 달성으로 취소됨(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		// 엣지 웨이크업: planner가 goal_met을 판정할 때 아직 worker가 실행 중이면, 보류된 마무리 작업은
		// HasActiveIntent가 막습니다; 마지막 worker가 기록을 반환한 후 누군가 planner를 깨워 소비하게 해야 합니다
		// 그 판단 기준이 있어야 하며, 그렇지 않으면 하트비트 주기(기본 600s)를 기다려야 합니다.
		t.Notify()
		return true
	}
	// 작업이 완료됨으로 판정됨(done via 일반 경로) → 위의 cancelExec가 이번 run을 취소했습니다. 의도 결과는 이제 의미 없음,
	// stopped로 표시하세요(blocked가 아님), 완료된 작업의 의도 상태를 오염시키지 마세요.
	if ectx.Err() != nil && isTerminalStatus(e.m.TaskStatus(t.ID)) {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d 최종 상태 저장 실패: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopTaskDone)
		}
		log.Printf("[worker %s] task %s 의도 #%d 이(가) 작업 완료로 인해 취소됨(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// 서비스 중지 / 작업 범위 취소(pause 아님, 마무리 아님, 최종 상태 아님, kill 아님): 이 run은 ...됨
	// 프로세스 수준 ctx 취소이며, worker의 잘못이 아닙니다. 의도를 open에 다시 넣고, 서비스가 복구되면 다시 가져오세요—
	// 그러지 않으면 배포 재시작 때마다 인텐트 몇 개가 소모된다(실측 5개 작업에서 blocked=context canceled 누적 29건).
	if ectx.Err() != nil && !e.isSettling(t.ID) && !isTerminalStatus(e.m.TaskStatus(t.ID)) && !killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "open"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d 서비스 중지 롤백 실패: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopShutdown)
		}
		log.Printf("[worker %s] task %s 의도 #%d이(가) 서비스 중지로 open으로 돌아갔습니다(복구 후 다시 가져옵니다)", name, t.ID, intent.ID)
		e.touch(t.ID)
		return true
	}
	// killed by the planner: mark stopped (don't write back results, don't auto-reclaim).
	if killed {
		if err := transitionIntentState(t.Store, intent.ID, "running", "stopped"); err != nil {
			log.Printf("[worker %s] task %s 의도 #%d planner 중지 저장 실패: %v", name, t.ID, intent.ID, err)
		} else {
			_ = t.Store.SetIntentStopReason(intent.ID, db.IntentStopKilled)
		}
		log.Printf("[worker %s] task %s 의도 #%d가 중단되었습니다(stopped)", name, t.ID, intent.ID)
		e.touch(t.ID)
		t.Notify()
		return true
	}
	if err != nil {
		log.Printf("[worker %s] intent %d: %v", name, intent.ID, err)
	}
	// terminal 분기: 단계 수 상한 도달 ≠ 완료. max_turns→exhausted(플래너는 이로써 이 방향이
	// 시도했지만 실제로 끝내지 못해 관점을 바꿔야 하며, 이미 커버됨으로 영구 건너뛰지 않음); 오류→blocked; 정상→done.
	//
	// 각 경로는 blocked_reason에 사유 코드를 남깁니다: 이전 exhausted/blocked/stopped 상태의
	// 원인**이 전혀 DB에 저장되지 않았고**, UI에서는 빈 상태만 보입니다——사용자는 「다수 하위 작업이 비정상 중단됨」을 봅니다
	// 왜 중단되었는지는 모릅니다. 기획자도 이를 근거로 재시도 여부를 판단할 수 있습니다.
	state := "done"
	stopReason := ""
	switch {
	case errors.Is(workCause, agent.AbortIdleStop) || errors.Is(err, agent.AbortIdleStop):
		// 증분 없음 자동 마무리(issue #2): 방향이 경계까지 탐색된 상태로, 실패도 완료도 아닙니다.
		state = "exhausted"
		stopReason = db.IntentStopIdleStop
		log.Printf("[worker %s] intent %d 증분 없이 자동 종료(exhausted/idle_stop), 이번에 %s에 기록", name, intent.ID, wrote)
	case reason == harness.ReasonStopHookPrevented:
		// Stop hook 경로의 마무리(모델이 더 이상 도구를 호출하지 않은 후 트리거됨)——마찬가지로 idle_stop 기록.
		state = "exhausted"
		stopReason = db.IntentStopIdleStop
		log.Printf("[worker %s] intent %d 증분 없이 자동 종료(exhausted/idle_stop, Stop hook), 이번에 %s 기록", name, intent.ID, wrote)
	case err != nil:
		state = "blocked"
		stopReason = db.IntentStopError
		if isTaskLLMChainExhausted(err) {
			stopReason = db.IntentBlockedLLMQuota
		}
		stopReason = stopReason + ": " + truncateStopReason(err.Error())
	case reason == harness.ReasonMaxTurns:
		state = "exhausted"
		stopReason = db.IntentStopMaxTurns
		log.Printf("[worker %s] intent %d가 단계 수 상한에 도달(exhausted), 이번에 %s에 기록", name, intent.ID, wrote)
	case reason == harness.ReasonTimeout:
		state = "exhausted"
		stopReason = db.IntentStopTimeout
		log.Printf("[worker %s] intent %d 실행 시간 초과(exhausted), 마무리 후 %s에 기록", name, intent.ID, wrote)
	}
	if state == "blocked" && isTaskLLMChainExhausted(err) {
		_ = t.Store.SetIntentBlockedReason(intent.ID, db.IntentBlockedLLMQuota)
	} else {
		if stateErr := transitionIntentState(t.Store, intent.ID, "running", state); stateErr != nil {
			log.Printf("[worker %s] task %s 의도 #%d 최종 상태 %s DB 저장 실패(백그라운드 재시도 예약): %v", name, t.ID, intent.ID, state, stateErr)
			e.retryIntentTerminalAsync(t.Store, intent.ID, state, stopReason, t.Notify)
		} else if stopReason != "" {
			if err := t.Store.SetIntentStopReason(intent.ID, stopReason); err != nil {
				log.Printf("[worker %s] task %s 의도 #%d 최종 상태 사유 저장 실패: %v", name, t.ID, intent.ID, err)
			}
		}
	}
	log.Printf("[worker %s] task %s 의도 #%d 종료: %s (%s에 기록)", name, t.ID, intent.ID, state, wrote)
	// v0.4.100: 최종 상태 경험을 결정적으로 DB에 저장(LLM 호출 없음). planner/worker는 다음 라운드에서 바로 볼 수 있습니다,
	// 동일한 실패 방식의 반복을 피하고, 쓰기 실패는 로그만 기록하며 최종 상태에는 영향을 주지 않는다.
	e.recordIntentReflection(t, intent, state, stopReason, wrote)
	// 의도 월클록 텔레메트리(v0.4.27): wall_ms가 intent payload에 기록되고, planner의 compactIntents
	// 그것을 함께 가져갑니다 — '이 방향을 얼마나 오래 태웠는지'를 그래프에서 감사할 수 있어, 더 이상 activity에만 머물지 않습니다.
	if err := t.Store.MergeIntentPayload(intent.ID, map[string]any{
		"wall_ms":  time.Since(runStart).Milliseconds(),
		"terminal": state,
	}); err != nil {
		log.Printf("[worker %s] task %s 의도 #%d 월클록 텔레메트리 DB 저장 실패: %v", name, t.ID, intent.ID, err)
	}
	// B2:exhausted이며 쓰기백 0회 = 「한 라운드를 전부 태우고 어떤 사실/자산/누락 보고도 남기지 않음」. 이것은 보통의 경우가 아닙니다
	// 마무리——해당 방향의 최근 몇 단계 요약을 review 트리거와 함께 planner에게 보내, 복기하여 fact로 남기게 합니다.
	// (계보 derived_from이 해당 의도를 가리킴), 이 시도를 그대로 사라지게 하지 않기 위함. 최종 상태를 저장한 뒤:
	// ActivityTraceTailTerminalIntent는 종료 상태 의도에만 보입니다.
	if state == "exhausted" && wrote.Total() == 0 {
		var tail string
		if acts, aErr := t.Store.ActivityTraceTailTerminalIntent(intent.ID, 3); aErr == nil && len(acts) > 0 {
			parts := make([]string, 0, len(acts))
			for _, a := range acts {
				s := strings.TrimSpace(a.Summary)
				if s == "" {
					s = strings.TrimSpace(a.Tool)
				}
				if s == "" {
					s = strings.TrimSpace(a.Kind)
				}
				// 단일 단계 요약을 ~200바이트로 자르면 3단계라도 트리거 블록을 터뜨리지 않음.
				if len(s) > 200 {
					s = s[:200]
				}
				parts = append(parts, s)
			}
			tail = strings.Join(parts, "；")
		}
		t.NotifyReview(intent.ID, tail)
		log.Printf("[worker %s] task %s 의도 #%d exhausted 쓰기 반영 없음, 회고 review 요청됨", name, t.ID, intent.ID)
	}
	e.touch(t.ID)
	t.NotifyDone(intent.ID) // results changed the graph -> wake the planner (with the just-finished intent id)
	return true
}

// runDetachedIntent runs one paused intent OUTSIDE the worker pool in its own
// goroutine — the human-message path. It transitions the intent paused->running
// itself (never through 'open'), so the pool, which only claims 'open', can never
// race it; the "at most one run per intent" invariant still holds because winning
// the CAS is the sole entry and work[intentID] was cleared when the pause settled.
// Because it does not compete for a frontier slot, a user message continues the
// worker immediately even when all pool slots are busy (mirroring how the
// main-agent chat handler starts its run directly). The spawned goroutine owns one
// task-operation admission for the whole run and roots its context at ctx (pass the
// server root, never the HTTP request, so a disconnect cannot strand the run while
// task pause/delete/shutdown still stops it). Returns an error if the run could not
// be started; the intent is left untouched in that case.
func (e *Engine) runDetachedIntent(ctx context.Context, t *Task, intentID int64, requestID, message, agentMessage string) error {
	if !e.beginTaskOperation(t.ID) {
		return fmt.Errorf("task is being deleted")
	}
	release := true
	defer func() {
		if release {
			e.decInflight(t.ID)
		}
	}()
	_, worker := e.snapshotFor(t)
	if worker == nil {
		return fmt.Errorf("worker가 아직 준비되지 않았습니다")
	}
	node, err := t.Store.GetNode(intentID)
	if err != nil {
		return err
	}
	if node == nil || node.Kind != db.KindIntent {
		return fmt.Errorf("intent not found")
	}
	changed, err := t.Store.CompareAndSetIntentState(intentID, "paused", "running")
	if err != nil {
		return err
	}
	if !changed {
		return fmt.Errorf("%w: 의도가 더 이상 paused 상태가 아닙니다", db.ErrIntentStateConflict)
	}
	node.State, node.Owner = "running", "chat"
	// Record the human turn as a visible activity BEFORE the run starts, so it is
	// ordered ahead of any worker step and never appears without the run happening.
	// Keep the UI copy concise; ExecuteWithMessage writes the server-resolved
	// reference snapshot into the intent transcript as the LLM input.
	uid := intentID
	e.emitActivity(t, db.Activity{NodeID: &uid, Worker: "user", Kind: "user", Summary: message, Detail: message})
	release = false // ownership of the admission passes to the goroutine
	go func() {
		defer e.decInflight(t.ID)
		e.runIntent(ctx, t, "chat", worker, node, requestID, agentMessage)
	}()
	return nil
}

func taskExecutionPaused(cause error) bool {
	var abort *agent.AbortCause
	if !errors.As(cause, &abort) {
		return false
	}
	switch abort.Code {
	case "paused_by_user", "paused_by_orchestrator", "paused_on_reload", "paused_race_guard",
		"queued_for_admission", "llm_unavailable_queued", "task_deleted":
		return true
	default:
		return false
	}
}

func sleepCtx(ctx context.Context, d time.Duration) (done bool) {
	select {
	case <-ctx.Done():
		return true
	case <-time.After(d):
		return false
	}
}

func (e *Engine) claimNext(t *Task, name string) *db.Node {
	fr, _ := t.Store.Frontier(20)
	// 직렬 사전 게이트(기본 꺼짐): requires_intents가 있는 의도는 모든 사전 의도가 최종 상태에 들어갈 때까지 기다려야 함.
	gate := intentRequiresGateFromPG(e.m.pg)
	for _, in := range fr {
		if gate && e.intentRequiresPending(t, in) {
			continue
		}
		if ok, _ := t.Store.ClaimIntent(in.ID, name); ok {
			return in
		}
	}
	return nil
}

// intentRequiresPending은 의도의 requires_intents에 아직 종료 상태에 이르지 않은 선행 항목이 있는지 판단한다.
func (e *Engine) intentRequiresPending(t *Task, in *db.Node) bool {
	var p struct {
		Requires []int64 `json:"requires_intents"`
	}
	if len(in.Payload) == 0 {
		return false
	}
	if err := json.Unmarshal(in.Payload, &p); err != nil || len(p.Requires) == 0 {
		return false
	}
	states, err := t.Store.NodeStates(p.Requires)
	if err != nil {
		return false // 조회 실패가 수령을 막지 않음(게이트는 선택적 최적화)
	}
	for _, id := range p.Requires {
		st, ok := states[id]
		if !ok {
			return true // 선행 항목이 존재하지 않음(삭제됨) → 미종료로 간주해 끊어진 체인에서 실행하지 않도록 한다.
		}
		if st != "done" && st != "failed" && st != "deleted" && st != "met" {
			return true
		}
	}
	return false
}
