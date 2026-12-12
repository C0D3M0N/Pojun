package vulnintel

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// 프록시 전송 계층 실패 시 반드시 직접 연결로 폴백해야 합니다.
//
// 회귀 배경(2026-10-21 실측): 외부망 프록시 10.10.70.14:7897에 대해
// api.github.com은 정상(200)이지만 www.cisa.gov / services.nvd.nist.gov에 대해서는
// 「CONNECT가 200을 반환한 뒤 TLS 핸드셰이크 unexpected eof」 상황이 발생——터널은 열리지만
// 전달 데이터. 동일한 동기화 라운드에서 GitHub 소스는 성공했고 NVD/KEV 소스는 전부 실패했지만, 이 두 소스에 직접 연결하는 경우
// 원래는 통했습니다. 프록시는 여기서 쓸모없을 뿐 아니라 통하던 길까지 막아버렸습니다.
func TestFallbackTransportFallsBackToDirect(t *testing.T) {
	// 직접 연결 대상: 정상적으로 200을 반환하는 httptest 서비스.
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		w.Write([]byte("direct-ok"))
	}))
	defer direct.Close()

	// 프록시: CONNECT는 성공하지만 곧바로 끊김 — 실제 장애 형태를 재현합니다.
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodConnect {
			w.WriteHeader(http.StatusOK)
			return
		}
		// 일반 프록시 요청: 이 역시 끊습니다.
		if hj, ok := w.(http.Hijacker); ok {
			conn, _, err := hj.Hijack()
			if err == nil {
				conn.Close()
				return
			}
		}
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()

	tr, err := newFallbackTransport(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 10 * time.Second, Transport: tr}

	resp, err := client.Get(direct.URL)
	if err != nil {
		t.Fatalf("fallback did not reach the direct server: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", resp.StatusCode)
	}
}

// HTTP 계층 오류는 **폴백할 수 없습니다**: 404/403/429는 소스 자체의 문제라 다른 경로로 가도 마찬가지입니다.
// 같은 답이라면 폴백은 요청을 한 번에서 두 번으로 만들 뿐이라 쿼터만 낭비한다(NVD 익명은 단지
// 5회/30초).
func TestFallbackTransportDoesNotRetryHTTPErrors(t *testing.T) {
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer proxy.Close()

	tr, err := newFallbackTransport(proxy.URL)
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second, Transport: tr}

	resp, err := client.Get("http://example.invalid/x")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("status = %d, want 404 (proxy answer must pass through)", resp.StatusCode)
	}
}

// 전송 계층 오류 분류는 정확해야 합니다: '다른 경로면 나아질 수 있는' 경우에만 폴백합니다.
func TestIsTransportFailure(t *testing.T) {
	fatal := []string{
		`Get "https://x": EOF`,
		`Get "https://x": unexpected EOF`,
		`dial tcp 1.2.3.4:443: connect: connection refused`,
		`read tcp: connection reset by peer`,
		`net/http: TLS handshake timeout`,
		`Get "https://x": i/o timeout`,
	}
	for _, msg := range fatal {
		if !isTransportFailure(errString(msg)) {
			t.Errorf("should be a transport failure: %s", msg)
		}
	}
	benign := []string{
		`Get "https://x": 404 Not Found`,
		`unexpected status 403`,
		`Get "https://x": 429 Too Many Requests`,
		`invalid character 'x'`,
	}
	for _, msg := range benign {
		if isTransportFailure(errString(msg)) {
			t.Errorf("should NOT be a transport failure: %s", msg)
		}
	}
	if isTransportFailure(nil) {
		t.Error("nil must not be a transport failure")
	}
}

type errString string

func (e errString) Error() string { return string(e) }

// 빈 프록시 = 직접 연결, 어떤 추가 계층도 도입해서는 안 됩니다.
func TestFallbackTransportWithoutProxyIsDirect(t *testing.T) {
	tr, err := newFallbackTransport("")
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := tr.(*fallbackTransport); ok {
		t.Error("empty proxy should not build a fallback transport")
	}
	// 오류를 내거나 nil을 반환해서도 안 됩니다
	if tr == nil {
		t.Fatal("nil transport")
	}
}

// 「폴백 직접 연결」은 반드시 진짜 직접 연결이어야 합니다.
//
// http.DefaultTransport는 환경 변수 HTTP_PROXY / HTTPS_PROXY를 읽으며, 서비스 프로세스
// 이 변수들을 가지고 시작하면(systemd Environment=), 클론된 transport도 여전히 이를 갖습니다
// 프록시——그래서 「직접 연결로 폴백」이 다시 같은 불량 프록시로 돌아가 폴백이 없는 것과 같다. 실측으로 겪은 사례:
// 단위 테스트는 모두 통과했지만(테스트 프로세스에는 이 환경 변수들이 없음), 운영 환경에서는 여전히 EOF입니다.
func TestFallbackDirectIgnoresEnvProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://10.255.255.1:1")
	t.Setenv("HTTPS_PROXY", "http://10.255.255.1:1")
	t.Setenv("http_proxy", "http://10.255.255.1:1")
	t.Setenv("https_proxy", "http://10.255.255.1:1")

	tr, err := newFallbackTransport("http://10.10.70.14:7897")
	if err != nil {
		t.Fatal(err)
	}
	fb, ok := tr.(*fallbackTransport)
	if !ok {
		t.Fatalf("expected *fallbackTransport, got %T", tr)
	}
	direct, ok := fb.direct.(*http.Transport)
	if !ok {
		t.Fatalf("direct transport should be *http.Transport, got %T", fb.direct)
	}
	if direct.Proxy != nil {
		t.Error("direct transport must not carry the environment proxy")
	}
	// 프록시 경로는 반드시 프록시를 포함해야 합니다
	proxied, ok := fb.proxy.(*http.Transport)
	if !ok {
		t.Fatalf("proxy transport should be *http.Transport, got %T", fb.proxy)
	}
	if proxied.Proxy == nil {
		t.Error("proxy transport must carry the configured proxy")
	}
}
