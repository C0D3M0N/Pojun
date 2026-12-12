package server

import (
	"testing"
)

// agentRunSeconds는 DB를 읽을 수 없거나 행을 읽을 수 없을 때의 폴백 값이 반드시 1200(= 시드 기본값)이어야 하며,
// 3600이면 안 됩니다.
//
// 회귀 배경(2026-10-21): 폴백 값은 한때 3600이었습니다. DB 읽기 실패 시 모든 agent의 단일
// run 예산도 함께 1시간으로 증가—그런데 3600s 실측에서 나온 것은 바로 「4개 인텐트가 한 시간을 가득 채우고,
// 4.1시간의 머신 타임, 팩트 산출 제로』. 폴백 값의 역할은 바로 『DB에 문제가 생겼을 때 일이
// 더 나빠짐"이므로 시드 기본값을 따라야 하며 "과거에 누군가 수정한 값"을 따라가면 안 됩니다.
func TestAgentRunSecondsFallbackMatchesSeedDefault(t *testing.T) {
	// DB가 없는 Server: 설정을 전혀 읽을 수 없음 → 폴백으로 전환.
	s := &Server{}
	got := s.agentRunSeconds("worker")
	if got != 1200 {
		t.Errorf("agentRunSeconds 兜底 = %d, want 1200（必须与种子默认一致）", got)
	}
	// 폴백 값도 '시간 무제한'이어서는 안 됩니다—그건 예산 전체를 끄는 것과 같습니다.
	if got == 0 {
		t.Error("兜底值不能是 0（不限时）")
	}
}
