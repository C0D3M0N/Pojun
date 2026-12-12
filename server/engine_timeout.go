package server

import (
	"context"
	"path/filepath"

	"fmt"
	"github.com/chu0119/pojun/intercept"
	"log"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 작업 수준 타임아웃 조정기(docs/작업 수준 타임아웃 및 마무리 설계.md §4/§8.5)。
// 절대 벽시계: timeout이 있는 각 작업마다 타이머 goroutine 하나, 시점이 되면 순서대로 마무리하는 타이밍을 구동:
//   ① settling → ② worker가 새 의도 수령 중지 / ③ planner가 일반 notify 폐기
//   ④ 실행 중인 worker drain 대기(grace 적용) → ⑤ 마지막 한 라운드 planner 판정 → ⑥ 최종 상태 확정(가드 포함)

const (
	// settleDrainGrace는 실행 중인 worker가 우아하게 마무리되길 기다리는 상한; 초과하면 강제 cancel.
	//
	// 왜 90s에서 300s로 올렸나(2026-10-21 실측 수정): 작업이 마감 시점에 도달하면 동시에 있을 수 있는
	// **12개의 worker**가 실행 중(worker 수가 곧 동시성 상한)이며, 각각 SDK의
	// settlement(마무리 문구 주입 + Bash 금지 + 결과 기록 + 마무리 요약)——적어도 그것은
	// LLM 호출 1회인 반면, 사고형 모델(minimax-m3.1)은 한 번에 30~60초가 걸립니다.
	//
	// 실측 온라인 작업 3: 13:42:23 정각, 13:43:53에 drain 타임아웃으로 강제 종료—90초 만에
	// 12개의 worker는 각각 1~3개의 사실만 기록할 시간이 있었고, 작성 중이던 성과는 그대로 유실되었습니다.
	// 마무리 윈도는 '동시 worker 수 × 1회 LLM 소요 시간'으로 산정해야 하며, worker 1개 기준으로 산정하면 안 됩니다.
	settleDrainGrace     = 300 * time.Second // 실행 중인 worker가 우아하게 종료되기를 기다리는 상한; 초과 시 강제 cancel
	deadlinePollInterval = 2 * time.Second   // deadline이 아직 스탬프되지 않았거나/LLM이 준비되지 않았을 때의 폴링 간격
	deadlineMaxSleep     = 30 * time.Second  // 1회 최장 수면(주기적 재검사로 종료 상태 확인 용이)
)

// ---------- settling 상태 ----------

func (e *Engine) isSettling(taskID string) bool {
	_, ok := e.settling.Load(taskID)
	return ok
}

// markSettling records the settle reason; returns true only for the first caller.
func (e *Engine) markSettling(taskID, reason string) bool {
	if reason == "" {
		reason = "timeout"
	}
	_, loaded := e.settling.LoadOrStore(taskID, reason)
	return !loaded
}

func (e *Engine) settleReason(taskID string) string {
	v, _ := e.settling.Load(taskID)
	s, _ := v.(string)
	return s
}

// ---------- 실행 중 카운트(worker.Execute + planner.Plan), drain에 사용 ----------

func (e *Engine) inflightCounter(taskID string) *int64 {
	v, _ := e.inflight.LoadOrStore(taskID, new(int64))
	return v.(*int64)
}

// beginTaskOperation atomically registers a task-owned operation unless deletion
// has already installed its barrier. The delete handler can therefore wait for
// inflight==0 without a check-then-start race recreating files after cleanup.
func (e *Engine) beginTaskOperation(taskID string) bool {
	e.deleteMu.RLock()
	defer e.deleteMu.RUnlock()
	if e.IsDeleting(taskID) {
		return false
	}
	atomic.AddInt64(e.inflightCounter(taskID), 1)
	return true
}

func (e *Engine) decInflight(taskID string) { atomic.AddInt64(e.inflightCounter(taskID), -1) }
func (e *Engine) inflightCount(taskID string) int64 {
	return atomic.LoadInt64(e.inflightCounter(taskID))
}

// ---------- deadline ----------

// taskDeadline returns the task's absolute deadline (unix). Prefers the in-process
// map (stamped this session); falls back to the DB-loaded value (restart), seeding
// the map. 0 = no timeout / not yet stamped.
func (e *Engine) taskDeadline(t *Task) int64 {
	if v, ok := e.deadline.Load(t.ID); ok {
		return v.(int64)
	}
	deadlineAt := t.lifecycleSnapshot().DeadlineAt
	if deadlineAt > 0 {
		e.deadline.Store(t.ID, deadlineAt)
		return deadlineAt
	}
	return 0
}

// resetTerminalRevival clears per-run state after PostgreSQL has atomically
// committed <terminal status> -> running and reset first_run_at/deadline_at.
// The configured TimeoutSeconds remains on Task, so the next real Planner/Worker
// run stamps a fresh full budget. coordStarted is reset because the coordinator
// that settled the previous run has already completed (or is in its final return
// path) — a revived task must get a live coordinator again, otherwise its new
// deadline would never be enforced.
//
// Covers every terminal status (timeout / done / failed), not just timeout:
// reviving a "done" task hours after its original deadline used to leave an
// expired deadline_at behind, and the restarted coordinator settled the revived
// task within seconds — silently swallowing the human follow-up intent (task 13,
// 2026-11-05: follow-up #7470 created 16:36:16, final wrap-up round 16:36:17).
func (e *Engine) resetTerminalRevival(taskID string) {
	e.settling.Delete(taskID)
	e.deadline.Delete(taskID)
	e.stamped.Delete(taskID)
	e.coordStarted.Delete(taskID)
	// plannerRound는 프로세스 내 누적 카운터이며, 부활한 작업이 0으로 리셋되지 않으면 auto_finish_max_rounds
	// 부활 첫 라운드에서 즉시 다시 트리거되어 수동 후속 조치를 순식간에 정리합니다.
	e.plannerRound.Delete(taskID)
	// task_progress.round_no는 이전 생의 계획 라운드 번호입니다: 부활 후 인메모리 카운터는 1부터 다시 시작합니다,
	// 함께 0으로 초기화하지 않으면 RecordTaskProgress의 round_no<=이전 값 가드가 idle_rounds를
	// 계속 0에 머물러 auto_idle/auto_coverage가 부활 작업에 대해 이전 예산 주기 하나 전체 동안 조용히 효력을 잃습니다.
	if err := e.m.pg.ResetPlannerRoundForRevival(taskID); err != nil {
		log.Printf("[revival] task %s의 planner round 재설정 실패: %v", taskID, err)
	}
}

// stampFirstRun records first_run_at + deadline_at on the FIRST real run (LLM ready)
// of a timeout task, once per process. No-op when the task has no timeout.
func (e *Engine) stampFirstRun(t *Task) {
	if t.TimeoutSeconds <= 0 {
		return
	}
	if _, loaded := e.stamped.LoadOrStore(t.ID, true); loaded {
		return
	}
	dl, err := e.m.StampTaskFirstRun(t.ID)
	if err != nil {
		log.Printf("[deadline] task %s 날인 first_run 실패: %v", t.ID, err)
		e.stamped.Delete(t.ID) // 다음 재시도 허용
		return
	}
	if dl > 0 {
		e.deadline.Store(t.ID, dl)
		log.Printf("[deadline] task %s 첫 실행, 마감 %s", t.ID, time.Unix(dl, 0).Format("2006-01-02 15:04:05"))
	}
}

// clockCtx layers the task's TaskClock (absolute deadline) onto a run's context so
// worker/planner can clamp their wall-clock budget and pick per-run vs task-timeout
// wrap-up words. final marks the coordinator-driven terminal planner round.
func (e *Engine) clockCtx(base context.Context, t *Task, final bool, reason string) context.Context {
	dl := e.taskDeadline(t)
	if dl <= 0 && !final {
		return base // no timeout → unchanged behavior
	}
	return agent.WithTaskClock(base, agent.TaskClock{DeadlineUnix: dl, Final: final, FinalReason: reason})
}

// ---------- 코디네이터 ----------

// startDeadlineCoordinator launches the per-task deadline timer once (idempotent).
// Called from Run() and from the restart reload path, so non-active timeout tasks
// still get settled after their deadline even without live planner/worker loops.
func (e *Engine) startDeadlineCoordinator(ctx context.Context, t *Task) {
	if t == nil || t.TimeoutSeconds <= 0 {
		return
	}
	e.deleteMu.RLock()
	if e.IsDeleting(t.ID) {
		e.deleteMu.RUnlock()
		return
	}
	if _, loaded := e.coordStarted.LoadOrStore(t.ID, true); loaded {
		e.deleteMu.RUnlock()
		return
	}
	rt := e.registerTaskRoutines(ctx, t.ID, 1)
	e.deleteMu.RUnlock()
	if rt == nil {
		e.coordStarted.Delete(t.ID)
		return
	}
	runTaskRoutine(rt, func(loopCtx context.Context) { e.deadlineCoordinator(loopCtx, t) })
}

// deadlineCoordinator waits until the task's absolute deadline, then runs the settle
// sequence. Absolute wall-clock: it keeps counting through pauses.
func (e *Engine) deadlineCoordinator(ctx context.Context, t *Task) {
	for {
		select {
		case <-ctx.Done():
			return
		default:
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return // already finished (goals met / failed) — nothing to time out
		}
		dl := e.taskDeadline(t)
		if dl <= 0 {
			if sleepCtx(ctx, deadlinePollInterval) { // not yet stamped (task hasn't really run)
				return
			}
			continue
		}
		if remaining := time.Until(time.Unix(dl, 0)); remaining > 0 {
			nap := remaining
			if nap > deadlineMaxSleep {
				nap = deadlineMaxSleep
			}
			if sleepCtx(ctx, nap) {
				return
			}
			continue
		}
		e.settleTask(ctx, t)
		return
	}
}

// taskGoalProgress는 이 작업 목표의 달성 수와 전체 수를 반환합니다(목표가 없으면 0/0, 증명 불필요로 간주).
func taskGoalProgress(t *Task) (met, total int) {
	if t == nil || t.Store == nil {
		return 0, 0
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1000)
	if err != nil {
		return 0, 0
	}
	for _, g := range goals {
		total++
		if g.State == "met" {
			met++
		}
	}
	return met, total
}

// settleTerminalStatus는 마무리 최종 상태를 계산합니다.
//
// 의미: 태스크에 목표가 있으면 **데이터베이스의 달성 상황**이 기준입니다 — 목표가 모두 met여야 done입니다;
// met되지 않은 목표가 존재할 때(state=abandoned는 미달성으로 간주), 마무리 원인이 무엇이든
// (시간 초과 / 자동 공회전 / 커버리지 / 라운드 수 상한), 종료 상태는 모두 timeout——UI는 이를 기준으로 표시
// 「미완료」로 두고, 반쯤 진행된 작업을 완료로 표시하지 않습니다. 목표가 없는(totalGoals==0) 작업은
// 기존 의미를 유지: 최종 planner 라운드에서 판정.
//
// finalRoundMet(최종 라운드 planner의 반환값)을 신뢰하지 않는 이유: goal의 met은 오직
// prove_goal 쓰기는 증거 하나하나가 남긴 기정사실이며, 어떤 도구도 이를 되돌릴 수 없습니다; 그리고
// finalRoundMet은 「최종 라운드에서 증명 도구를 한 번 더 호출했다」는 것만 나타냅니다. 목표가 모두 met일 때
// 최종 라운드에는 증명할 대상이 없어 planner가 보통 '더 증명할 필요 없음'이라고 바로 응답합니다. 이때
// finalRoundMet=false는 어떤 반대 증거도 제공하지 않으므로, 이를 근거로 이미 성립한 달성을 부정할 수 없다.
func settleTerminalStatus(metGoals, totalGoals int, reason string, finalRoundMet bool) string {
	if totalGoals > 0 {
		if metGoals >= totalGoals {
			return "done"
		}
		return "timeout"
	}
	if reason == "timeout" && !finalRoundMet {
		return "timeout"
	}
	// 예산 소진 시 목표가 없어도 「미완료」 timeout으로 기록 — 예산 중단이 done으로 보이지 않도록.
	if reason == "budget" && !finalRoundMet {
		return "timeout"
	}
	return "done"
}

// settleTask runs the ordered settle sequence once (§4 steps ①–⑥).
func (e *Engine) settleTask(ctx context.Context, t *Task) {
	e.settleTaskWithReason(ctx, t, "timeout", "작업 시간 초과 상한에 도달")
}

// settleTaskWithReason은 통합 마무리 진입점입니다. reason:
//   - timeout      작업 절대 deadline(종료 상태는 목표 달성 상황에 따라: 모두 met→done, 아니면 timeout;
//     목표 없는 작업은 최종 라운드에서 판정)
//   - goal_met     planner가 목표 달성을 명확히 판정했고 실행 중인 의도가 없음(더 이상 최종 라운드를 돌리지 않고 바로 done)
//   - auto_idle / auto_coverage / auto_rounds 프로그램 방식 자동 마무리(최종 상태도 목표 달성 여부에 따라 판정)
func (e *Engine) settleTaskWithReason(ctx context.Context, t *Task, reason, detail string) {
	if !e.markSettling(t.ID, reason) {
		return
	}
	t.clearSettle()
	label := reason
	switch reason {
	case "timeout":
		label = "타임아웃 한도에 도달했습니다"
	case "goal_met":
		label = "planner가 목표 달성으로 판단했으며 실행 중인 의도가 없음"
	case "auto_idle", "auto_coverage", "auto_rounds":
		label = "자동 마무리:" + detail
	case "budget":
		label = "태스크 예산 소진:" + detail
	}
	log.Printf("[settle] task %s 마무리 단계 진입(%s)", t.ID, label)
	if reason != "timeout" {
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("자동 마무리: %s", detail)})
	}
	// ④ 실행 중인 worker/planner의 drain 대기(실행 중인 run은 제한된 MaxDuration으로 스스로 마무리 단계에 들어감);
	// grace를 넘겨도 여전히 비워지지 않으면 → 해당 작업 exec ctx를 강제 cancel합니다(settling-aware 분기가 올바르게 분류).
	hardStop := time.Now().Add(settleDrainGrace)
	for e.inflightCount(t.ID) > 0 {
		if time.Now().After(hardStop) {
			log.Printf("[settle] task %s drain 타임아웃(%s), 실행 중인 run 강제 취소", t.ID, settleDrainGrace)
			e.cancelExec(t.ID, agent.AbortSettleDrainTimeout)
			_ = sleepCtx(ctx, 3*time.Second) // worker 분기가 DB에 저장/분류할 시간을 조금 줍니다
			break
		}
		if sleepCtx(ctx, 500*time.Millisecond) {
			return // 엔진 전체 종료
		}
	}

	// ⑤ 최종 한 라운드 planner. goal_met은 이미 planner의 최종 판정이므로 한 라운드 더 실행하지 않습니다;
	// timeout에는 시간 초과 마감 문구를, 자동 마감에는 '정책에 따른 마감' 문구를 사용합니다.
	met := reason == "goal_met"
	// 예산 마무리 단계에서는 더 이상 최종 planner를 실행하지 않습니다: 한 라운드 더 돌리면 예산만 계속 소모되고 목표 판정은 이미 의미가 없습니다.
	if reason != "goal_met" && reason != "budget" {
		met = e.runFinalPlannerRound(ctx, t, reason)
	}
	if !e.beginTaskOperation(t.ID) {
		// 삭제 배리어/동시 작업이 최종 상태 저장을 막았습니다. settling이 이미 설정되었습니다(planner/worker 모두 중지됨),
		// 지우지 않으면 abort 롤백을 삭제한 후 작업이 settling에 영구적으로 고착됨: planner는 매 라운드 즉시 return,
		// worker가 헛돌고 deadline 조정자가 종료되어 프로세스만 재시작할 수 있다. 정리한 뒤 다음 라운드에서 다시 마무리할 수 있다.
		e.settling.Delete(t.ID)
		t.requestSettle(reason, detail) // 삭제 롤백 후 다음 라운드에서도 마무리를 계속해야 하며, 트리거를 잃으면 안 됩니다
		log.Printf("[settle] task %s가 최종 상태에 도달할 때 삭제 배리어에 막혀 settling을 해제하고 재시도 대기 중", t.ID)
		return
	}
	defer e.decInflight(t.ID)

	// ⑤′ 종료 상태로 가기 전에 보고서가 빠진 취약점을 지목한다(종료 후에는 worker를 더 배정하지 않고, 사람이 보완하도록 안내만 한다).
	e.warnFindingsWithoutReport(t)

	// ⑥ 종료 상태 확정(가드 포함): 목표가 있으면 데이터베이스의 달성 여부를 기준으로 한다(settleTerminalStatus 참조).
	// 레드팀 버전 v0.6.31 배포: 자동 마무리(idle/coverage/라운드 수)와 goal_met은 목표 미달성 시
	// 일괄 timeout으로 처리하고, UI에는 '미완료·중지됨'을 표시합니다 — 기존의 '자동 마무리 일괄 done'이 바로
	// "일부만 수행했는데 완료로 표시되는" 원인.
	metGoals, totalGoals := taskGoalProgress(t)
	status := settleTerminalStatus(metGoals, totalGoals, reason, met)
	if status == "timeout" && metGoals < totalGoals {
		log.Printf("[settle] task %s 목표가 모두 달성되지 않았습니다(%d/%d). 최종 상태는 done이 아니라 timeout(미완료)으로 기록합니다", t.ID, metGoals, totalGoals)
	}
	won, err := e.m.SetTaskStatusGuarded(t.ID, status)
	switch {
	case err != nil:
		// 최종 상태 DB 기록 실패: settling을 지우고 다시 등록하여 작업이 영구적으로 마무리 중에 멈추지 않도록 합니다.
		e.settling.Delete(t.ID)
		t.requestSettle(reason, detail)
		log.Printf("[settle] task %s 종료 상태 전환 실패(재시도 예약됨): %v", t.ID, err)
	case won:
		log.Printf("[settle] task %s 마무리 완료, 최종 상태=%s(%s)", t.ID, status, label)
		// 작업이 종료 상태에 도달한 후 백그라운드 작업은 계속 대상에 요청을 보내지 않아야 합니다(권한 부여 창 종료).
		if n := agent.KillJobsForTaskDir(filepath.Join(e.m.dir, "tasks", t.ID)); n > 0 {
			log.Printf("[settle] task %s 마무리 시 백그라운드 작업 %d개를 정리했습니다", t.ID, n)
		}
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("작업 마무리 완료: %s; 최종 상태 %s", label, status)})
	default:
		log.Printf("[settle] task %s 마무리 시 이미 종료 상태이므로 원래 상태 유지", t.ID)
	}
}

// runFinalPlannerRound drives exactly ONE terminal planner round with the
// task-timeout planner words (final goal judgment; no new intents). Waits for the
// LLM to be ready (bounded by ctx) so a completable task isn't mis-judged timeout.
func (e *Engine) runFinalPlannerRound(ctx context.Context, t *Task, reason string) (met bool) {
	if e.IsDeleting(t.ID) {
		return false
	}
	planner, _ := e.snapshotFor(t)
	waitDeadline := time.Now().Add(90 * time.Second)
	for planner == nil {
		if time.Now().After(waitDeadline) {
			// LLM 체인을 사용할 수 없을 때(provider 비활성화/할당량 소진) 무한히 기다릴 수 없다: 작업은 영원히 멈춰 있게 된다
			// settling(worker는 더 이상 의도를 받지 않고, planner는 웨이크업을 버리며, 종료 상태는 영원히 기록하지 않음). '종국' 기준
			// 판정 불가」로 처리하며, 호출자가 goal의 실제 달성 상황에 따라 timeout/done으로 남깁니다.
			log.Printf("[settle] task %s 최종 planner 대기 90s 초과(LLM 사용 불가?), 최종 판정 건너뜀", t.ID)
			return false
		}
		if sleepCtx(ctx, deadlinePollInterval) {
			return false
		}
		if isTerminalStatus(e.m.TaskStatus(t.ID)) {
			return false
		}
		if e.IsDeleting(t.ID) {
			return false
		}
		planner, _ = e.snapshotFor(t)
	}
	// 독립 ctx(execCancel에 연결하지 않아 pause/하드 cancel이 이 마지막 라운드를 방해하지 않도록), Final 주입 포함
	// 마무리 문구: timeout에는 작업 시간 초과 문구를, 자동 마무리에는 '정책에 따라 종료' 문구를 사용합니다.
	fctx := e.clockCtx(ctx, t, true, reason)
	fctx = intercept.WithAutopilot(fctx, t.AutopilotEnabled) // 자율 진행 프롬프트 꼬리(settle 라운드)
	if !e.beginTaskOperation(t.ID) {
		return false
	}
	defer e.decInflight(t.ID)
	emit := func(r db.Activity) { e.emitActivity(t, r) }
	summary := fmt.Sprintf("작업 시간 초과 마무리·최종 판정(%d번째 라운드)", e.nextPlannerRound(t.ID))
	if reason != "timeout" {
		summary = fmt.Sprintf("자동 마무리·최종 판정(제 %d 라운드, 원인 %s)", e.nextPlannerRound(t.ID), reason)
	}
	e.emitActivity(t, db.Activity{Worker: "planner", Kind: "round", Summary: summary})
	tTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
	e.BeginLLMCall(t.ID)
	// 최종 라운드와 일반 계획 라운드는 동일한 월클록 가드레일을 사용합니다: fctx는 deadline이 없는 server 루트 ctx이고,
	// settleTask는 이 단계가 최종 상태에 도달하기를 기다립니다—Plan이 멈추면(업스트림 반개방 연결/compactor 자기 교착,
	// 두 가지 모두 실제 운영에서 발생한 사고) 작업은 영원히 settling에 머뭅니다. 타임아웃=「미달성」으로
	// 반환하고 정상 타임아웃 마무리 절차를 따른다; 멈춘 goroutine 누수는 두 해 중 덜 나쁜 쪽이다.
	roundCtx, roundCancel := context.WithTimeout(fctx, plannerRoundLimit())
	defer roundCancel()
	res := runPlannerRound(roundCtx, func(pctx context.Context) (bool, string, error) {
		return planner.Plan(pctx, tTaskID, e.m.assets, t.Store, t.Goal, t.drainTriggers(), emit)
	})
	e.EndLLMCall(t.ID)
	if res.err != nil && roundCtx.Err() != nil {
		log.Printf("[deadline] task %s 최종 계획 시간 초과(%s), 미달성으로 마무리 계속", t.ID, plannerRoundLimit())
		return false
	}
	if res.err != nil {
		log.Printf("[deadline] task %s 최종 계획 오류: %v", t.ID, res.err)
	} else if res.met {
		log.Printf("[deadline] task %s 최종 판정 목표 달성: %s", t.ID, res.reason)
	}
	return res.met
}
