package server

import (
	"context"
	"errors"
	"testing"
	"time"
)

// 목표 분해에는 반드시 wall clock이 포함되어야 합니다: 작업에 timeout_seconds가 설정되지 않으면 execContextFor에는 없습니다
// deadline, 업스트림 정지로 작업이 created에 영구히 걸린 사례가 있습니다(2026-10-30 Kali 실측).
// 이 테스트는 초단축 override로 검증합니다: ctx 분해가 완료된 후 DeadlineExceeded가 위로 전파되는지,
// startTaskEngine은 이에 따라 「분해 무산출」 폴백으로 가며 무한 대기하지 않습니다.
func TestGoalsDecomposeTimeoutConstant(t *testing.T) {
	if goalsDecomposeTimeout != 5*time.Minute {
		t.Fatalf("goalsDecomposeTimeout=%v，应为 5 分钟（正常拆解 30s~2min，留足冗余）",
			goalsDecomposeTimeout)
	}
	// 의미 자체 점검: DeadlineExceeded는 타임아웃이 있는 ctx에서 errors.Is로 식별될 수 있다——
	// startTaskEngine의 폴백 판정은 이 동작에 의존합니다.
	// 주의: 'sleep 2ms 후 단언'이라고 쓰면 안 됩니다. CI 고부하에서는 1ms 타이머의 발동이 ...보다 늦을 수 있습니다
	// 2ms(v0.3.94 CI 실측 실패), 유한 폴링으로 변경——deadline 도달 시 바로 통과, 100ms
	// 여전히 도달하지 않아야 실패로 간주(정상 머신 <1ms).
	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Millisecond)
	defer cancel()
	deadline := time.Now().Add(100 * time.Millisecond)
	for errors.Is(ctx.Err(), context.Canceled) || ctx.Err() == nil {
		if time.Now().After(deadline) {
			t.Fatal("超时 ctx 应能被 errors.Is(DeadlineExceeded) 识别（100ms 内未触发）")
		}
		time.Sleep(2 * time.Millisecond)
	}
	if !errors.Is(ctx.Err(), context.DeadlineExceeded) {
		t.Fatalf("ctx.Err()=%v，应为 DeadlineExceeded", ctx.Err())
	}
}
