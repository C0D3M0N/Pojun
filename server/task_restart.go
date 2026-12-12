package server

// 超时任务重启（issue #110：超时任务无法重新开始，只能新开任务关联旧任务）。
//
// POST /api/tasks/{id}/restart 把 status=timeout 的任务复位为可运行状态并重新
// 启动引擎循环。与「新增目标/重跑意图顺带复活」(goals.go admitTask 终态分支)
// 的差异：重启是显式的一等操作，要求
//   - 只允许 timeout 状态（done/failed 不走这里，它们有各自的语义）；
//   - 复位 queued/peak_hold 等全部挂起标记（对齐设计字段清单）；
//   - 重启前把旧 timeout_seconds + 已完成轮次写入任务描述与探索图 fact，
//     让 planner 知道这是同一任务的延续而不是新任务；
//   - 残留 running 意图复位为 open（复用 Store.ResetRunningIntents）；
//   - 写审计事件（activity），幂等（DB 原子守卫，重复点击无副作用）。
//
// 鉴权：与其它 /api 路由一致，整条 mux 在 s.requireAuth 之后挂载，无需单独包装。

import (
	"fmt"
	"log"
	"net/http"
	"time"

	"github.com/chu0119/pojun/db"
)

// timeoutBudgetLabel renders the task's wall-clock budget for humans.
func timeoutBudgetLabel(seconds int) string {
	if seconds > 0 {
		return fmt.Sprintf("%d초", seconds)
	}
	return "시간 제한 없음"
}

// buildRestartNote 生成写入任务描述与探索图 fact 的重启说明。包含旧预算、
// 结束时刻、已完成规划轮数与图谱产出规模，planner 据此判断「延续而非新任务」。
func buildRestartNote(t *Task, completedUnix int64, rounds int64, facts, findings int64) string {
	finishedAt := "알 수 없는 시각"
	if completedUnix > 0 {
		finishedAt = time.Unix(completedUnix, 0).Format("2006-01-02 15:04:05")
	}
	return fmt.Sprintf(
		"\n【시간 초과 재시작】이 작업은 %s에 시간 초과 상한에 도달하여 종료되었습니다(기존 예산 timeout_seconds=%s, 종료 전까지 %d회 계획 완료, 그래프에 fact %d개, finding %d개 존재). 사용자가 탐색을 계속하기 위해 작업을 수동으로 재시작했습니다: 이는 동일 작업의 연속이며 새 작업이 아니므로 기존 그래프와 발견을 재사용하고 이미 완료된 작업을 반복하지 마십시오.",
		finishedAt, timeoutBudgetLabel(t.TimeoutSeconds), rounds, facts, findings)
}

// restartTask 实现 POST /api/tasks/{id}/restart。
//
// 幂等契约：db.RestartTimeoutTask 的 UPDATE 带 status='timeout' 守卫，并发重复
// 点击只有一个赢家；输家拿到 409，不再产生描述追加/fact/activity 等副作用。
func (s *Server) restartTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이어서 다시 시작할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)

	lifecycle := t.lifecycleSnapshot()
	if lifecycle.Status != "timeout" {
		writeErr(w, 409, fmt.Sprintf("timeout 상태인 작업만 다시 시작할 수 있으며, 현재 상태는 %s입니다", lifecycle.Status))
		return
	}

	// 重启历史（写入描述/fact 的素材）要在复位前采集：ResetTaskProgress 会把
	// 规划轮号归零，重启后就再也读不到旧值了。
	rounds := int64(0)
	if p, err := s.m.pg.GetTaskProgress(t.ID); err == nil && p != nil {
		rounds = p.RoundNo
	}
	facts, findings, err := s.m.pg.CountExplorationProgress(t.ExpID)
	if err != nil {
		facts, findings = 0, 0 // 统计失败不阻塞重启，历史记录降级为空
	}
	note := buildRestartNote(t, lifecycle.CompletedAt, rounds, facts, findings)

	won, err := s.m.RestartTimeoutTask(t.ID, note)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		// 并发重复点击（或状态已被其它路径改变）：任务已不是 timeout。
		writeErr(w, 409, "작업이 시간 초과 상태가 아니므로 다시 재시작할 필요가 없습니다")
		return
	}

	// 图谱侧：留一条 fact 让 planner 在上下文里看到重启背景（复用任务根 spawns 链）。
	factID, factErr := t.Store.AddNode(db.KindFact, map[string]any{
		"summary": note, "event": "task_restart",
	}, 0, "confirmed", "system", nil)
	if factErr != nil {
		log.Printf("[restart] task %s 재시작 fact 쓰기 실패(설명은 기록됨, 재시작 계속): %v", t.ID, factErr)
	} else if of, _ := t.Store.OriginFactID(); of > 0 && factID > 0 {
		_ = t.Store.Link(of, db.RelSpawns, factID)
	}

	// 残留 running 意图复位为 open（服务重启/收尾中断的遗留物），worker 重新认领。
	resetIntents, err := t.Store.ResetRunningIntents()
	if err != nil {
		log.Printf("[restart] task %s의 잔여 running 의도 초기화 실패: %v", t.ID, err)
	}
	// 终态复活的配套复位：清 Engine per-run 闸门（settling/deadline/stamped/
	// coordStarted/plannerRound）、上一轮挂起的收尾请求与 idle 计数。
	s.engine.resetTerminalRevival(t.ID)
	t.clearSettle()
	if err := s.m.pg.ResetTaskProgress(t.ID); err != nil {
		log.Printf("[restart] task %s 진행도 재설정 실패: %v", t.ID, err)
	}

	// 审计事件（activity）：重启动作 + 幂等重置的意图数留痕。
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("작업이 시간 초과 상태에서 다시 시작되었습니다: 이전 예산 %s, 이전에 완료된 계획 %d회; 잔여 running 의도 %d개를 미할당으로 재설정했으며, 탐색 그래프와 발견 사항은 모두 유지됩니다",
			timeoutBudgetLabel(t.TimeoutSeconds), rounds, resetIntents)})
	log.Printf("[restart] task %s timeout에서 재시작(이전 예산 %ds, %d회 완료, 잔여 의도 %d개 초기화)",
		t.ID, t.TimeoutSeconds, rounds, resetIntents)

	// 引擎启动：与 startAdmittedTask 的 resume 分支同款 —— Run（已启动则只唤醒）、
	// Resume（清残留暂停屏障 + Notify）、重启 deadline 协调器（resetTerminalRevival
	// 已清掉旧标记，必须重新登记，否则新预算不会被强制执行）。
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	s.engine.startDeadlineCoordinator(s.ctx, t)
	// 复用既有并发治理流程：LLM 不可用时把重启任务按队列语义停靠（reconcileConcurrency）。
	go s.reconcileConcurrency()

	writeJSON(w, 200, map[string]any{
		"id":              t.ID,
		"status":          "running",
		"queued":          false,
		"reset_intents":   resetIntents,
		"timeout_seconds": t.TimeoutSeconds,
	})
}
