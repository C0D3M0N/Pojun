// Package proxyprobe: 외부 프록시 연결성 자체 점검.
//
// 왜 별도 패키지가 필요한가: 프록시에는 두 곳의 사용자가 있음——install.sh 설치 단계(curl 경유)와
// 런타임(Go의 http.Client 사용). 양쪽의 '통과 판정'이 일치해야 하며, 그렇지 않으면
// 「설치는 됐다는데 실행 시 연결되지 않는」 괴리. 판정 기준을 여기에 통일해 둔다.
//
// 판정 기준은 GitHub API를 쓴다: 설치 과정에서 어차피 접근해야 하므로 자체 테스트와 실제 용도가 같은 근원이다.
// HTTP 200/301/302는 모두 통과(403은 GitHub 속도 제한이며 링크 자체는 통과).
package proxyprobe

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// Result는 한 번의 에이전트 자체 테스트 결과입니다.
type Result struct {
	OK        bool   `json:"ok"`
	Proxy     string `json:"proxy"`
	Scheme    string `json:"scheme"`
	LatencyMS int64  `json:"latency_ms"`
	Status    int    `json:"status"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
}

// DefaultProbeURL 기본 탐지 대상: GitHub의 release API (설치 과정에서 원래 접근하는 대상).
const DefaultProbeURL = "https://api.github.com/repos/projectdiscovery/nuclei/releases/latest"

// Validate는 프록시 주소 형식을 검증합니다. 빈 문자열 = 직접 연결, nil 반환.
//
// http/https/socks5/socks5h만 허용합니다: 이 세 프로토콜은 hostd의 다운로더,
// apt의 Acquire 프록시와 curl의 -x가 모두 이해하는 교집합입니다. 다른 형식으로 쓰면(예:
// ss:// 또는 vless://)는 어떤 컴포넌트도 사용할 수 없으며, 조용한 실패가 오류보다 더 나쁩니다.
func Validate(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\n\r\t ") {
		return "", fmt.Errorf("프록시 주소에 잘못된 공백 문자가 포함되어 있습니다")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("프록시 주소를 해석할 수 없습니다: %v", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", fmt.Errorf("프록시 프로토콜 미지원: %q (지원: http/https/socks5/socks5h)", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("프록시 주소에 host:port가 누락되었습니다")
	}
	host, port, err := net.SplitHostPort(u.Host)
	if err != nil {
		return "", fmt.Errorf("프록시 주소에 host:port가 누락되었습니다")
	}
	if host == "" || port == "" {
		return "", fmt.Errorf("프록시 주소에 host:port가 누락되었습니다")
	}
	return u.String(), nil
}

// Normalize는 사용자가 대충 적은 형식을 표준 URL로 보완한다:
//
//	"10.0.0.14:7897"        → http://10.0.0.14:7897(로컬 프록시는 대부분 http 혼합 포트)
//	"10.0.0.14:7897/"       → 위와 같음
//	"socks5://h:1080"       → 원본 그대로
//
// 빈 문자열은 그대로 반환됩니다(=직접 연결).
func Normalize(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	s = strings.Trim(s, "\"'")
	s = strings.TrimRight(s, "/")
	if !strings.Contains(s, "://") {
		s = "http://" + s
	}
	return s
}

// ClientFor는 프로토콜에 따라 프록시가 있는 HTTP 클라이언트를 구성합니다. hostd의 다운로더가 재사용하도록 내보냅니다,
// 「설치 시 다운로드」와 「실행 시 자체 테스트」가 같은 프록시 의미 체계를 쓰도록 보장.
//
// socks5는 반드시 x/net/proxy의 SOCKS5 dialer를 거쳐야 합니다: net/http의 ProxyURL은 ...만 이해합니다
// HTTP CONNECT 프록시에 socks5://를 주면 "unsupported protocol scheme"이 나옵니다—
// 증상은 「socks 프록시를 설정했는데도 다운로드는 그대로 실패」이며, 사용자는 프로토콜 불일치인지 전혀 알 수 없다.
func ClientFor(proxyURL string, timeout time.Duration) (*http.Client, error) {
	tr := &http.Transport{Proxy: http.ProxyFromEnvironment}
	if proxyURL != "" {
		u, err := url.Parse(proxyURL)
		if err != nil {
			return nil, err
		}
		switch u.Scheme {
		case "socks5", "socks5h":
			d, err := newSocksDialer(u)
			if err != nil {
				return nil, err
			}
			tr.Proxy = nil // SOCKS는 이미 dial 계층에서 적용됩니다
			tr.DialContext = d.DialContext
		default:
			tr.Proxy = http.ProxyURL(u)
		}
	}
	return &http.Client{Timeout: timeout, Transport: tr}, nil
}

// clientFor는 ClientFor의 패키지 내 별칭입니다.
func clientFor(proxyURL string, timeout time.Duration) (*http.Client, error) {
	return ClientFor(proxyURL, timeout)
}

type socksDialer struct{ d proxy.Dialer }

func (s *socksDialer) DialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	return s.d.Dial(network, addr)
}

// newSocksDialer는 socks5 URL을 dialer로 변환합니다(인증 포함).
// socks5h와 socks5는 여기서 동일합니다: DNS 해석은 프록시 측에 맡깁니다(h = hostname을 프록시가 해석).
func newSocksDialer(u *url.URL) (*socksDialer, error) {
	var auth *proxy.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		auth = &proxy.Auth{User: u.User.Username(), Password: pw}
	}
	d, err := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
	if err != nil {
		return nil, err
	}
	return &socksDialer{d: d}, nil
}

// Probe는 프록시에 실제 요청을 한 번 보내 가용성과 진단 정보를 제공합니다.
//
// probeURL이 비어 있으면 DefaultProbeURL을 사용합니다. exitIPURL이 비어 있지 않으면 한 번 더 요청합니다
// 출구 IP 가져오기(SOCKS5에서는 사용자가 '과연 프록시를 거쳤는지'를 가장 궁금해함).
func Probe(ctx context.Context, proxyURL, probeURL, exitIPURL string) Result {
	res := Result{Proxy: proxyURL}
	if proxyURL == "" {
		res.OK = true
		res.Hint = "프록시 미설정, 직접 연결"
		return res
	}
	if u, err := url.Parse(proxyURL); err == nil {
		res.Scheme = u.Scheme
	}
	if probeURL == "" {
		probeURL = DefaultProbeURL
	}

	c, err := clientFor(proxyURL, 20*time.Second)
	if err != nil {
		res.Error = err.Error()
		res.Hint = hintFor(res.Scheme, res.Error)
		return res
	}

	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	resp, err := c.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.Hint = hintFor(res.Scheme, res.Error)
		return res
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	res.Status = resp.StatusCode

	switch {
	case resp.StatusCode == 200 || resp.StatusCode == 301 || resp.StatusCode == 302:
		res.OK = true
	case resp.StatusCode == 403:
		// GitHub 속도 제한: 연결은 정상이고 단지 속도 제한을 받은 것입니다. 실패는 아니지만 설명해야 합니다.
		res.OK = true
		res.Hint = "GitHub 403 반환(속도 제한), 연결은 정상이나 현재 속도 제한 중"
	default:
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		res.Hint = "프록시 연결은 되지만 대상이 비정상 상태 코드를 반환합니다. 프록시가 응답을 재작성했거나 차단했을 수 있습니다."
	}

	if res.OK && exitIPURL != "" {
		if ip, err := fetchExitIP(ctx, c, exitIPURL); err == nil {
			res.ExitIP = ip
		}
	}
	return res
}

// fetchExitIP는 아웃바운드 IP를 한 번 읽습니다. 실패해도 전체 판정에는 영향을 주지 않습니다(많은 아웃바운드가 이 서비스를 제공하지 않음).
func fetchExitIP(ctx context.Context, c *http.Client, u string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return "", err
	}
	ip := strings.TrimSpace(string(b))
	// 일부 서비스는 {"ip":"1.2.3.4"} 같은 JSON을 반환한다
	if i := strings.Index(ip, `"ip"`); i >= 0 {
		rest := ip[i+4:]
		if j := strings.Index(rest, `"`); j >= 0 {
			ip = rest[:j]
		}
	}
	if len(ip) > 64 {
		ip = ip[:64]
	}
	return strings.Trim(ip, `"`), nil
}

// hintFor는 오류 텍스트에 따라 실행 가능한 수정 제안을 제공합니다.
func hintFor(scheme, errMsg string) string {
	low := strings.ToLower(errMsg)
	switch {
	case strings.Contains(low, "unsupported protocol scheme"):
		return "프록시 프로토콜과 구성 요소가 불일치: apt는 http 프록시만 인식하므로 socks5는 따로 설정하세요"
	case strings.Contains(low, "no such host"), strings.Contains(low, "dns"):
		return "프록시 호스트 이름 확인에 실패했습니다. 주소가 올바르게 작성되었는지 확인하세요"
	case strings.Contains(low, "connection refused"):
		return "프록시 포트를 수신 대기하는 곳이 없습니다. 포트 번호를 확인하세요"
	case strings.Contains(low, "timeout"), strings.Contains(low, "deadline exceeded"):
		return "프록시 연결 시간 초과: 차단되었거나 포트를 변경해야 할 수 있습니다"
	case strings.Contains(low, "certificate"), strings.Contains(low, "tls"):
		return "TLS 핸드셰이크 실패: https 프록시에 인증서가 필요하거나 http://로 전환"
	case strings.Contains(low, "407"):
		return "프록시가 인증을 요구합니다: http://user:pass@host:port 형식으로 작성하세요"
	case strings.Contains(low, "permission denied"):
		return "해당 에이전트를 사용할 권한이 없습니다. 인증 정보가 필요할 수 있습니다."
	}
	if scheme == "socks5" || scheme == "socks5h" {
		return "SOCKS5 프록시 사용 불가: 포트와 인증 필요 여부를 확인하세요"
	}
	return "프록시를 사용할 수 없습니다. 주소, 포트 및 인증 정보를 확인하세요"
}
