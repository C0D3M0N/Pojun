package vulnintel

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
)

// fallbackTransport는 프록시 전송이 실패하면 직접 연결로 폴백합니다.
//
// 필요한 이유: 외부망 프록시가 만능은 아닙니다. 실측(2026-10-21) 프록시 10.10.70.14:7897
// api.github.com에는 정상(200)이지만, www.cisa.gov / services.nvd.nist.gov에는
// 「CONNECT 성공 후 TLS 핸드셰이크 중 unexpected eof」가 발생합니다——터널은 생성되지만 데이터를 전달하지 않습니다.
// 그래서 같은 동기화 라운드에서 GitHub 소스는 성공하고 NVD/KEV 소스는 모두 실패해 EOF로 나타납니다.
//
// 그런데 이 두 소스로의 직접 연결은 정상이다(NVD 200/0.9s, CISA 200/2.2s). 즉 프록시가 여기서
// 쓸모없을 뿐 아니라, 원래 통하던 직접 연결 경로까지 막아 버렸다.
//
// **전송 계층 실패** 시에만 폴백합니다(연결 거부/재설정/EOF/시간 초과). HTTP 계층의 오류
// (404/403/429)는 폴백하지 않음——그것은 소스 자체의 문제이므로 다른 경로로 가도 같은 답이며, 폴백은 오히려
// 요청 하나를 두 번으로 바꿔 쿼터 소모와 레이트 리밋 위험만 늘립니다.
type fallbackTransport struct {
	proxy   http.RoundTripper
	direct  http.RoundTripper
	enabled bool
}

// parseProxyURL은 프록시 주소를 파싱하고 검증합니다. 세 client(NVD/KEV, GitHub, PoC)가 공유합니다.
func parseProxyURL(raw string) (*url.URL, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil, fmt.Errorf("vulnintel: bad proxy url: %w", err)
	}
	return u, nil
}

func newFallbackTransport(proxyURL string) (http.RoundTripper, error) {
	direct := http.DefaultTransport.(*http.Transport).Clone()
	// 직접 연결은 반드시 실제 직접 연결이어야 합니다. http.DefaultTransport는 환경 변수를 읽습니다
	// HTTP_PROXY / HTTPS_PROXY —— 서비스 프로세스가 이 변수들을 가지고 시작(systemd의
	// Environment=), 복제된 transport가 여전히 프록시를 가지고 있어 '직접 연결로 폴백'
	// 또 같은 불량 프록시로 돌아가면 되돌린 것이 아님. Proxy를 명시적으로 지워야 진짜 직접 연결.
	direct.Proxy = nil
	t := strings.TrimSpace(proxyURL)
	if t == "" {
		return direct, nil
	}
	u, err := parseProxyURL(t)
	if err != nil {
		return nil, err
	}
	proxied := http.DefaultTransport.(*http.Transport).Clone()
	proxied.Proxy = http.ProxyURL(u)
	return &fallbackTransport{proxy: proxied, direct: direct, enabled: true}, nil
}

func (t *fallbackTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	resp, err := t.proxy.RoundTrip(req)
	if err == nil {
		return resp, nil
	}
	if !t.enabled || !isTransportFailure(err) {
		return resp, err
	}
	// 프록시 실패 → 직접 연결로 한 번 재시도. 요청 본문은 이미 프록시에서 소비되었으므로(스트리밍인 경우), 재전송
	// 불완전할 수 있음; 하지만 정보 소스는 전부 GET이고 요청 본문이 없어 안전합니다.
	if req.Body != nil && req.GetBody == nil {
		return resp, err
	}
	if req.GetBody != nil {
		body, gerr := req.GetBody()
		if gerr != nil {
			return resp, err
		}
		req.Body = body
	}
	return t.direct.RoundTrip(req)
}

// isTransportFailure는 오류가 '다른 길로 가면 해결될 수 있는' 부류인지 판단합니다.
// HTTP 상태 코드 오류는 여기에 포함되지 않습니다(그것은 소스의 문제이지 경로의 문제가 아닙니다).
func isTransportFailure(err error) bool {
	if err == nil {
		return false
	}
	// 프록시가 반환한 502(Bad Gateway)도 경로 문제입니다: 프록시가 업스트림 응답을 받지 못한 것입니다.
	var proxyErr interface{ StatusCode() int }
	if errors.As(err, &proxyErr) && proxyErr.StatusCode() == http.StatusBadGateway {
		return true
	}
	msg := strings.ToLower(err.Error())
	for _, m := range []string{
		"eof",                // TLS 핸드셰이크/읽기 중 피어 연결 끊김(프록시 터널이 전달하지 않는 전형적 증상)
		"connection reset",   // 대상 또는 중간 장치 리셋
		"connection refused", // 포트에 리스너가 없음
		"broken pipe",
		"no route to host",
		"network is unreachable",
		"i/o timeout",
		"tls handshake timeout",
		"unexpected eof",
		"proxyconnect",
		"transport connection broken",
	} {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}
