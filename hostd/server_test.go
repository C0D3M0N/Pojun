package hostd

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// 회귀: 작업의 부모 ctx는 반드시 프로세스 수명 주기에서 와야 하며, **절대** HTTP 요청의 ctx여서는 안 된다.
// 예전에 r.Context()를 Start에 전달했는데, handler가 반환되면 바로 ctx가 취소되어 대기 중인 작업이
// 즉시 cancelled로 바뀝니다(실제 기기에서 hashcat 설치 시 겪은 문제).
func TestJobNotCancelledByRequestContext(t *testing.T) {
	// PATH 비우기: 모든 도구가 '누락'으로 탐지되고, 실제 실행 시에도 실행 파일을 해석하지 못하며,
	// 따라서 작업은 빠르게 failed로 실패합니다 — 호스트에 무엇이 설치되어 있든 무관하며 어떤 부작용도 발생하지 않습니다.
	t.Setenv("PATH", "")

	srv := NewServer(context.Background(), log.New(io.Discard, "", 0))
	mux := srv.Handler()

	// 「시작하자마자 끝난」 요청 ctx로, handler 반환 후 상태를 모사합니다.
	reqCtx, cancelReq := context.WithCancel(context.Background())
	body, _ := json.Marshal(map[string]string{"tool_id": "masscan"})
	req := httptest.NewRequest(http.MethodPost, "/jobs", bytes.NewReader(body)).WithContext(reqCtx)
	req.Header.Set("Content-Type", "application/json")

	w := httptest.NewRecorder()
	// 먼저 요청 ctx를 취소한 뒤 호출합니다: 구현에서 요청 ctx를 잘못 사용하면 작업은 반드시 즉시 취소됩니다
	cancelReq()
	mux.ServeHTTP(w, req)

	if len(srv.jobs) == 0 {
		t.Fatalf("应当受理任务，却没有任何任务；响应=%s", w.Body.String())
	}

	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		for _, j := range srv.List() {
			j.mu.Lock()
			st := j.State
			j.mu.Unlock()
			if st == StateCancelled {
				t.Fatalf("任务被请求 ctx 取消（回归）：state=%s log=%q", st, j.Log)
			}
			if st == StateDone || st == StateFailed {
				return // 종료 상태이고 cancelled가 아니어서 예상대로입니다.
			}
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("任务在 10s 内未达终态")
}

// healthz는 생존 확인 계약이며, 프런트엔드는 이를 근거로 「설치」 버튼 표시 여부를 결정합니다.
func TestHealthz(t *testing.T) {
	srv := NewServer(context.Background(), log.New(io.Discard, "", 0))
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/healthz", nil))
	if w.Code != http.StatusOK {
		t.Fatalf("healthz 应 200，得到 %d", w.Code)
	}
	if !strings.Contains(w.Body.String(), "pojun-hostd") {
		t.Errorf("healthz 响应异常: %s", w.Body.String())
	}
}

// 감사 B9: 자체 교체는 다운그레이드 대상을 거부합니다—어시스턴트 버전이 대상 tag보다 높으면 400, 메인 프로그램의
// 버전 정렬 루프(수동 롤백된 메인 프로그램에서 실행될 수 있음)가 구버전으로 끌어당깁니다.
func TestSelfUpgradeRejectsDowngrade(t *testing.T) {
	srv := NewServer(context.Background(), log.New(io.Discard, "", 0))
	srv.Version = "v0.4.89"
	post := func(tag string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"tag": tag})
		w := httptest.NewRecorder()
		srv.Handler().ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/self-upgrade", bytes.NewReader(body)))
		return w
	}
	if w := post("v0.4.88"); w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), "拒绝降级") {
		t.Fatalf("降级请求应 400：code=%d body=%s", w.Code, w.Body.String())
	}
	// 업그레이드와 동일 버전은 여전히 허용된다(다운로드 전 마지막 관문—여기서 CAS 교체로 잠금을 선점하면 202가 곧바로 반환된다).
	if w := post("v0.4.90"); w.Code != http.StatusAccepted {
		t.Fatalf("升级请求应放行 202：code=%d body=%s", w.Code, w.Body.String())
	}
	// 위의 202가 이미 upgrading 잠금을 점유했으므로 정리: CAS 복구를 직접 기다립니다(goroutine은 다운로드에 실패합니다).
	for i := 0; i < 100 && !srv.upgrading.CompareAndSwap(true, false); i++ {
		time.Sleep(10 * time.Millisecond)
	}
}
