package server

import (
	"testing"
	"time"
)

// 작업 수준 타임아웃의 마무리 윈도우는 **각** worker가 settlement를 끝낼 수 있을 만큼 충분해야 합니다.
//
// 회귀 배경(2026-10-21 실서비스 실측): 작업 3의 12개 worker가 13:42:23에 작업
// 타임아웃 시점에 동시에 실행 중이었고, 13:43:53(90초 후)에 drain 타임아웃으로 강제 cancel됨——각 worker
// 1~3개의 사실만 다시 쓸 수 있었고, 작성 중이던 결과는 그대로 유실되었습니다.
//
// worker는 **병렬**로 마무리되므로 윈도우에 worker 수를 곱할 필요는 없습니다; 그러나 각 worker의
// settlement은 최소 1회 LLM 라운드(결과 쓰기 + 마무리 요약)가 필요하며, 사고형 모델은
// (minimax-m3.1) 한 라운드에 30~60초가 걸립니다—90초는 「LLM 1라운드 + 약간의 여유」에만 충분합니다,
// 조금만 느려도 잘려 나간다.
//
// 300초는 「LLM 2회(쓰기 반영 + 요약) + 여유분」으로 산정하며, 12개 worker가 병렬로 쓰기 반영하기에 충분하다.
func TestSettleDrainGraceCoversOneSettlementRound(t *testing.T) {
	// settlement 한 라운드의 최악 소요 시간: 결과 기록 1라운드 + 마무리 요약 1라운드, 라운드당 60초.
	const perSettlement = 120 * time.Second
	if settleDrainGrace < perSettlement {
		t.Errorf("settleDrainGrace = %v，至少要能跑完一轮完整 settlement（%v）",
			settleDrainGrace, perSettlement)
	}
	// 반대로 너무 길어서도 안 됩니다: drain 창은 작업 마무리의 총 시간 상한이므로, 너무 길면 사용자가
	// 빈 대기(작업 시한은 도달했는데 상태가 좀처럼 변하지 않음). 10분이 상한입니다.
	const maxGrace = 10 * time.Minute
	if settleDrainGrace > maxGrace {
		t.Errorf("settleDrainGrace = %v 过长，任务收尾不该等这么久（上限 %v）",
			settleDrainGrace, maxGrace)
	}
}
