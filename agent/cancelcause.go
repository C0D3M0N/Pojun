package agent

import (
	"context"
	"errors"
	"fmt"
)

// AbortCause names why an agent run's context was cancelled. Every cancellation
// site should attach one so the activity trace can report the real initiator.
type AbortCause struct {
	Code  string
	Short string
	Text  string
}

func (c *AbortCause) Error() string { return c.Text }

func cause(code, short, text string) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: text}
}

// Causef builds a cause that includes runtime-specific detail.
func Causef(code, short, format string, args ...any) *AbortCause {
	return &AbortCause{Code: code, Short: short, Text: fmt.Sprintf(format, args...)}
}

var (
	// Task-level execution context.
	AbortPausedByUser = cause("paused_by_user", "사용자가 작업을 일시정지함",
		"사용자가 작업 제어 API(POST /api/tasks/{id}/control, action=pause)로 작업을 일시정지했습니다. 이번 Planner/Worker 실행이 취소되었고, 실행 중이던 인텐트는 frontier(open)로 돌아가 작업 재개 후 다시 수령되어 처음부터 실행됩니다")
	AbortPausedByOrchestrator = cause("paused_by_orchestrator", "오케스트레이터 Agent가 작업을 일시정지함",
		"오케스트레이터 Agent가 pause_task 도구로 이 작업을 일시정지했습니다. 이번 Planner/Worker 실행이 취소되었고, 실행 중이던 인텐트는 frontier(open)로 돌아가 재개 후 다시 실행됩니다")
	AbortTaskDeleted = cause("task_deleted", "작업이 삭제됨",
		"작업 삭제(DELETE /api/tasks/{id}) 중 삭제 배리어가 실행 중인 Planner, Worker, 메인 Agent를 취소했습니다. 이번 실행 결과는 더 이상 사용되지 않습니다")
	AbortPausedOnReload = cause("paused_on_reload", "백엔드가 작업 일시정지 상태를 복원함",
		"백엔드 시작 시 DB에 저장된 상태에 따라 작업 일시정지가 복원되었습니다. 이번 실행은 취소되었으며, 정상적인 복원 단계에는 실행 중인 Agent가 없습니다")
	AbortGoalMet = cause("goal_met", "플래너가 목표 달성을 판정함",
		"플래너가 작업 목표 달성을 판정하고 작업을 done으로 변경한 뒤 실행 중인 Worker를 취소했습니다. 해당 인텐트는 실패가 아니라 stopped로 표시됩니다")
	AbortSettleDrainTimeout = cause("settle_drain_timeout", "작업 타임아웃 마무리 대기 시간이 소진됨",
		"작업이 timeout에 도달한 뒤 실행 중인 Worker의 정상 마무리를 기다렸지만 90초 drain 유예로도 부족해 강제 취소했습니다. 인텐트는 exhausted로 표시되며, 마무리 단계에서 기록된 사실과 자산은 유지됩니다")

	// Per-work context.
	AbortIdleStop = cause("idle_stop", "증분 없는 자동 종료",
		"이 인텐트가 여러 라운드 연속 아무 기록(사실/자산/취약점/증거)도 남기지 않아 생산율이 0이 되었습니다. 시스템이 먼저 기록을 남기라고 알린 뒤에도 기록이 없어 이번 라운드를 종료했습니다. 기록된 내용은 모두 유지되며 인텐트는 exhausted(idle_stop)로 표시되어 플래너가 방향 전환 여부를 판단합니다")
	AbortKilledByPlanner = cause("killed_by_planner", "플래너가 인텐트를 종료함",
		"플래너가 kill_work로 이 인텐트를 종료했습니다. 보통 방향이 벗어났거나 계속할 가치가 없다고 판단한 경우이며, 인텐트는 stopped로 표시되고 자동 재수령되지 않습니다")
	AbortWorkPausedByUser = cause("work_paused_by_user", "사용자가 Worker 인텐트를 일시정지함",
		"사용자가 실행 중인 Worker를 일시정지했습니다. 이번 호출은 취소되고 인텐트는 paused로 전환됩니다. 등록된 인텐트/사실/취약점/활동 기록은 모두 유지되며 재개 후 처음부터 다시 실행됩니다")
	AbortWorkCancelledByUser = cause("work_cancelled_by_user", "사용자가 Worker 인텐트를 삭제함",
		"사용자가 실행 중인 Worker를 삭제했습니다. 이번 호출은 취소되고, Worker가 쓰기 구역을 벗어난 뒤 서버가 선택한 삭제 모드에 따라 처리합니다. 소프트 삭제는 삭제 표시만 하고 산출물을 유지하며, 하드 삭제는 해당 인텐트와 그것만으로 지지되는 하위 노드를 함께 제거합니다")
	AbortWorkFinished = cause("work_finished", "Worker가 정상 종료되어 context를 해제함",
		"Worker가 정상 종료되어 엔진이 detachWork에서 context 리소스를 해제했습니다. 실행 중단이 아니며, 중단 메시지에 나타나면 취소와 마무리 이벤트가 경합한 것입니다")
	AbortPausedRaceGuard = cause("paused_race_guard", "작업 일시정지 중 새 실행 시작 거부",
		"작업이 일시정지 상태일 때 엔진이 새 실행 context를 만들지 않아 claim과 일시정지 사이의 경합으로 Worker가 계속 시작되는 것을 막습니다. 수령된 인텐트는 frontier로 돌아갑니다")

	// Main Agent and standalone conversation contexts.
	AbortChatStoppedByUser = cause("chat_stopped_by_user", "사용자가 이번 대화를 중지함",
		"사용자가 중지를 눌러 이번 메인 Agent 또는 대화 Agent 실행을 중단했습니다. 생성된 활동 기록은 유지되며 다음 메시지를 계속 보낼 수 있습니다")
	AbortChatPausedWithTask = cause("chat_paused_with_task", "작업 일시정지로 메인 Agent 대화가 중단됨",
		"사용자가 작업을 일시정지할 때 실행 중인 메인 Agent 대화도 함께 취소되었습니다. 생성된 활동 기록은 유지되며, 작업 재개 후 이번 메시지가 자동 재생되지는 않습니다")
	AbortChatTurnFinished = cause("chat_turn_finished", "이번 대화 턴이 정상 종료되어 context를 해제함",
		"이번 대화 턴이 정상 종료되어 서버가 해당 턴의 context 리소스를 해제하고 있습니다. 실행 중단이 아니며, 중단 메시지에 나타나면 취소와 마무리 이벤트가 경합한 것입니다")

	// Process-level and per-run hard backstop.
	AbortShutdown = cause("shutdown", "백엔드 프로세스가 종료 중",
		"백엔드가 SIGINT/SIGTERM을 받아 재시작/업데이트/종료 중입니다. 실행 중인 모든 Agent가 취소되며, 재시작 후 남은 running 인텐트는 open으로 재설정되어 다시 실행됩니다")
	AbortRunHardTimeout = cause("run_hard_timeout", "단일 실행 하드 타임아웃 발생",
		"단일 실행이 소프트 wall-clock 예산과 추가 유예를 초과했습니다. 모델 요청이나 도구가 오랫동안 반환되지 않아 정상적인 턴 경계 마무리가 불가능했습니다. 중단 전 마지막으로 반환되지 않은 도구 호출을 확인하세요")
)

// AbortReason resolves the named cause attached to a cancelled run context.
func AbortReason(ctx context.Context) (code, short, text string, ok bool) {
	c := context.Cause(ctx)
	if c == nil {
		return "", "", "", false
	}
	var ac *AbortCause
	if errors.As(c, &ac) {
		return ac.Code, ac.Short, ac.Text, true
	}
	switch {
	case errors.Is(c, context.DeadlineExceeded):
		return "deadline_exceeded", "상위 context가 deadline에 도달함",
			"상위 context가 deadline에 도달했지만 설정자가 WithTimeoutCause로 명명된 사유를 첨부하지 않았습니다: " + c.Error(), true
	case errors.Is(c, context.Canceled):
		return "canceled_no_cause", "취소 측이 명명된 사유를 첨부하지 않음",
			"상위 context가 취소되었지만 취소 측이 context.WithCancelCause로 명명된 사유를 첨부하지 않았습니다. agent/cancelcause.go에 사유를 등록하고 해당 취소 지점에 연결하세요", true
	default:
		return "other", firstLine(c.Error(), 80), c.Error(), true
	}
}
