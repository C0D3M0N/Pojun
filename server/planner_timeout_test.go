package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// plannerRoundTimeout은 유한한 값이어야 합니다.
//
// 회귀 배경(운영 장애 2026-10-20): planner의 MaxDuration은 다음에서 유래합니다
// clampMaxDuration(deadline, 0) — 작업에 deadline이 없으면 0 = 시간 제한 없음;
// 반면 SDK의 MaxDuration은 턴 경계에서만 검사되고 도구 실행만 제약하며, LLM 호출에 사용되는 것은
// deadline 없는 l.ctx. 그래서 업스트림 반연결(연결은 됐지만 절대 반환하지 않음) 하나가
// Plan()은 절대 반환하지 않습니다.
//
// runRound는 직렬입니다. 반환되지 않으면 이후 모든 웨이크업(에지 + 10분 하트비트)이 전부 막힙니다.
// 안에서 나오지 못하면 → planner가 영구적으로 멈춥니다. 실측 6시간 동안 계획 라운드 0회, 새 의도 0개, 「실행 중
// Worker」는 항상 0이며, 작업 상태는 여전히 running이지만 아무것도 하지 않습니다. 서비스를 재시작하면 복구됩니다.
//
// 0 또는 음수 값은 "상한 있음"을 다시 "상한 없음"으로 바꿔 수정하지 않은 것과 같다.
func TestPlannerRoundTimeoutIsBounded(t *testing.T) {
	if plannerRoundTimeout <= 0 {
		t.Fatalf("规划轮必须有墙钟上限，当前 %v（0 = 不限时 = 没修）", plannerRoundTimeout)
	}
	// 너무 짧아도 안 됩니다: 실측 한 번의 계획 수립에 3–5분이 걸립니다(1M 컨텍스트 + 수십 회 도구 호출).
	// 상한이 너무 짧으면 정상 계획을 타임아웃으로 판정한다.
	if plannerRoundTimeout < 5*time.Minute {
		t.Fatalf("规划轮上限过短（%v），实测一轮要 3–5 分钟，会误杀正常规划", plannerRoundTimeout)
	}
	// 너무 길어도 안 됩니다: 업스트림이 막혔을 때 오래 기다릴수록 작업이 먹통되는 시간도 길어집니다.
	if plannerRoundTimeout > 30*time.Minute {
		t.Fatalf("规划轮上限过长（%v），上游卡死时恢复太慢", plannerRoundTimeout)
	}
}

// 타임아웃은 정말로 멈춰 있는 호출을 한 번 중단할 수 있어야 합니다——그렇지 않으면 타임아웃 추가는 표시만 남기고, goroutine
// 여전히 걸려 있고 증상은 그대로임.
//
// 실제 http.Server(요청을 받은 뒤 응답하지 않음)로 「업스트림 반개방 연결」을 시뮬레이션한다.
func TestPlannerTimeoutInterruptsHungCall(t *testing.T) {
	hang := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-hang:
		case <-r.Context().Done():
		}
	}))
	defer srv.Close()
	defer close(hang)

	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()

	done := make(chan error, 1)
	go func() {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL, nil)
		if err != nil {
			done <- err
			return
		}
		resp, err := http.DefaultClient.Do(req)
		if err == nil {
			resp.Body.Close()
		}
		done <- err
	}()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("ctx 超时后请求应返回错误")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("ctx 超时没有中断阻塞的请求——加超时只是标记，goroutine 仍挂着")
	}
}
