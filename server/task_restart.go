package server

// 시간 초과 작업 재시작(issue #110: 시간 초과 작업은 다시 시작할 수 없고, 새 작업을 열어 이전 작업과 연결하는 방법뿐입니다).
//
// POST /api/tasks/{id}/restart는 status=timeout인 작업을 실행 가능한 상태로 재설정하고 다시
// 엔진 루프 시작. '새 목표 추가/의도 재실행에 따라 함께 부활'(goals.go admitTask 종료 상태 분기)과 함께.
// 차이점: 재시작은 명시적 일급 작업이며, 다음을 요구합니다
//   - timeout 상태만 허용합니다(done/failed는 여기를 거치지 않으며 각자의 의미가 있습니다);
//   - queued/peak_hold 등 모든 대기 표시를 리셋(설계 필드 목록과 정렬);
//   - 재시작 전에 기존 timeout_seconds + 완료된 라운드를 작업 설명과 탐색 그래프 fact에 기록합니다,
//     planner가 이것이 같은 작업의 연속이며 새 작업이 아님을 알게 함;
//   - 남아 있는 running 의도를 open으로 재설정합니다(Store.ResetRunningIntents 재사용);
//   - 감사 이벤트(activity) 기록, 멱등(DB 원자 가드, 중복 클릭에 부작용 없음).
//
// 인증: 다른 /api 라우트와 마찬가지로 전체 mux가 s.requireAuth 뒤에 마운트되므로 별도 래핑이 필요 없습니다.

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

// buildRestartNote는 작업 설명과 탐색 그래프 fact에 기록할 재시작 설명을 생성합니다. 이전 예산을 포함하며,
// 종료 시각, 완료된 계획 라운드 수, 그래프 산출 규모를 통해 planner는 "새 작업이 아닌 연속"이라고 판단합니다.
func buildRestartNote(t *Task, completedUnix int64, rounds int64, facts, findings int64) string {
	finishedAt := "알 수 없는 시각"
	if completedUnix > 0 {
		finishedAt = time.Unix(completedUnix, 0).Format("2006-01-02 15:04:05")
	}
	return fmt.Sprintf(
		"\n【시간 초과 재시작】이 작업은 %s에 시간 초과 상한에 도달하여 종료되었습니다(기존 예산 timeout_seconds=%s, 종료 전까지 %d회 계획 완료, 그래프에 fact %d개, finding %d개 존재). 사용자가 탐색을 계속하기 위해 작업을 수동으로 재시작했습니다: 이는 동일 작업의 연속이며 새 작업이 아니므로 기존 그래프와 발견을 재사용하고 이미 완료된 작업을 반복하지 마십시오.",
		finishedAt, timeoutBudgetLabel(t.TimeoutSeconds), rounds, facts, findings)
}

// restartTask는 POST /api/tasks/{id}/restart를 구현합니다.
//
// 멱등 계약: db.RestartTimeoutTask의 UPDATE에는 status='timeout' 가드가 있어 동시 중복
// 클릭은 승자가 하나뿐이며, 패자는 409를 받고 설명 추가/fact/activity 등의 부수 효과를 더 이상 생성하지 않습니다.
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

	// 재시작 이력(설명/fact 작성 소재)은 리셋 전에 수집해야 함: ResetTaskProgress는
	// 계획 라운드 번호가 0으로 초기화되면 재시작 후에는 이전 값을 다시 읽을 수 없습니다.
	rounds := int64(0)
	if p, err := s.m.pg.GetTaskProgress(t.ID); err == nil && p != nil {
		rounds = p.RoundNo
	}
	facts, findings, err := s.m.pg.CountExplorationProgress(t.ExpID)
	if err != nil {
		facts, findings = 0, 0 // 통계 실패는 재시작을 막지 않으며, 이력은 빈 값으로 저하됩니다
	}
	note := buildRestartNote(t, lifecycle.CompletedAt, rounds, facts, findings)

	won, err := s.m.RestartTimeoutTask(t.ID, note)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !won {
		// 동시 중복 클릭(또는 상태가 다른 경로에 의해 이미 변경됨): 작업이 더 이상 timeout이 아닙니다.
		writeErr(w, 409, "작업이 시간 초과 상태가 아니므로 다시 재시작할 필요가 없습니다")
		return
	}

	// 그래프 측: fact 하나를 남겨 planner가 컨텍스트에서 재시작 배경을 볼 수 있게 함(작업 루트 spawns 체인 재사용).
	factID, factErr := t.Store.AddNode(db.KindFact, map[string]any{
		"summary": note, "event": "task_restart",
	}, 0, "confirmed", "system", nil)
	if factErr != nil {
		log.Printf("[restart] task %s 재시작 fact 쓰기 실패(설명은 기록됨, 재시작 계속): %v", t.ID, factErr)
	} else if of, _ := t.Store.OriginFactID(); of > 0 && factID > 0 {
		_ = t.Store.Link(of, db.RelSpawns, factID)
	}

	// 남아 있는 running 의도를 open으로 재설정(서비스 재시작/마무리 중단의 잔여물), worker가 다시 클레임합니다.
	resetIntents, err := t.Store.ResetRunningIntents()
	if err != nil {
		log.Printf("[restart] task %s의 잔여 running 의도 초기화 실패: %v", t.ID, err)
	}
	// 최종 상태 부활에 대응하는 리셋: Engine per-run 게이트 해제(settling/deadline/stamped/
	// coordStarted/plannerRound), 이전 라운드에서 보류된 마무리 요청 및 idle 카운트.
	s.engine.resetTerminalRevival(t.ID)
	t.clearSettle()
	if err := s.m.pg.ResetTaskProgress(t.ID); err != nil {
		log.Printf("[restart] task %s 진행도 재설정 실패: %v", t.ID, err)
	}

	// 감사 이벤트(activity): 재시작 동작 + 멱등 재설정 의도 수 기록.
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
		Summary: fmt.Sprintf("작업이 시간 초과 상태에서 다시 시작되었습니다: 이전 예산 %s, 이전에 완료된 계획 %d회; 잔여 running 의도 %d개를 미할당으로 재설정했으며, 탐색 그래프와 발견 사항은 모두 유지됩니다",
			timeoutBudgetLabel(t.TimeoutSeconds), rounds, resetIntents)})
	log.Printf("[restart] task %s timeout에서 재시작(이전 예산 %ds, %d회 완료, 잔여 의도 %d개 초기화)",
		t.ID, t.TimeoutSeconds, rounds, resetIntents)

	// 엔진 시작: startAdmittedTask의 resume 분기와 동일 — Run(이미 시작됐으면 깨우기만 함),
	// Resume(잔여 일시정지 장벽 정리 + Notify), deadline 코디네이터 재시작(resetTerminalRevival
	// 이전 마커를 지웠으므로 반드시 다시 등록해야 한다. 그렇지 않으면 새 예산이 강제 실행되지 않는다).
	s.engine.Run(s.ctx, t)
	s.engine.Resume(t)
	s.engine.startDeadlineCoordinator(s.ctx, t)
	// 기존 동시성 거버넌스 흐름을 재사용합니다: LLM을 사용할 수 없을 때 재시작 작업을 큐 의미론으로 대기시킵니다(reconcileConcurrency).
	go s.reconcileConcurrency()

	writeJSON(w, 200, map[string]any{
		"id":              t.ID,
		"status":          "running",
		"queued":          false,
		"reset_intents":   resetIntents,
		"timeout_seconds": t.TimeoutSeconds,
	})
}
