package server

import "testing"

// TestSettleTerminalStatus는 마무리 종료 상태의 진리표를 커버한다.
//
// 핵심 케이스는 '목표 있음, 전부 met, reason=timeout, 최종 라운드에서 재증명되지 않음'—기존 구현은 이를
// timeout으로 판정하고(목표는 모두 달성했지만 미완료로 기록), 새 구현은 데이터베이스를 기준으로 done을 판정합니다. 나머지는
// 조합의 출력은 이전 구현과 셀 단위로 일치합니다.
func TestSettleTerminalStatus(t *testing.T) {
	cases := []struct {
		name          string
		metGoals      int
		totalGoals    int
		reason        string
		finalRoundMet bool
		want          string
	}{
		// 목표 없음: 기존 의미를 유지하며 최종 라운드에서 판정합니다.
		{"goalless-timeout-not-proven", 0, 0, "timeout", false, "timeout"},
		{"goalless-timeout-proven", 0, 0, "timeout", true, "done"},
		{"goalless-goal-met", 0, 0, "goal_met", true, "done"},
		{"goalless-auto-idle", 0, 0, "auto_idle", false, "done"},

		// 목표가 있고 모두 met이면: DB가 곧 사실이며, 최종 라운드에는 더 이상 거부권이 없습니다.
		{"all-met-timeout-not-proven", 5, 5, "timeout", false, "done"},
		{"all-met-timeout-proven", 5, 5, "timeout", true, "done"},
		{"all-met-auto-idle", 5, 5, "auto_idle", false, "done"},
		{"all-met-auto-rounds", 5, 5, "auto_rounds", false, "done"},
		{"all-met-goal-met", 5, 5, "goal_met", true, "done"},

		// 미달성 목표가 있으면 무조건 timeout이고, 최종 라운드의 met은 뒤집을 수 없다.
		{"partial-timeout-not-proven", 2, 5, "timeout", false, "timeout"},
		{"partial-timeout-proven", 2, 5, "timeout", true, "timeout"},
		{"partial-auto-rounds", 4, 5, "auto_rounds", false, "timeout"},
		{"partial-goal-met-should-not-happen", 1, 3, "goal_met", true, "timeout"},

		// 목표는 존재하지만 하나도 달성하지 못함(abandoned 기준 포함: met가 아니면 모두 미달성으로 계산).
		{"none-met-timeout-proven", 0, 3, "timeout", true, "timeout"},
		{"none-met-auto-coverage", 0, 3, "auto_coverage", false, "timeout"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := settleTerminalStatus(tc.metGoals, tc.totalGoals, tc.reason, tc.finalRoundMet); got != tc.want {
				t.Fatalf("settleTerminalStatus(%d, %d, %q, %v) = %q, want %q",
					tc.metGoals, tc.totalGoals, tc.reason, tc.finalRoundMet, got, tc.want)
			}
		})
	}
}
