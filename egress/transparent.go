package egress

// 투명 프록시 전달(아웃바운드 신원 숨김 핵심): ARTEX-CC 의 traffic/socks5.go 와
// traffic/transparent.go 설계(원 저장소 코드는 완전하지만 호출자가 없음), Pojun egress에서
// 체인 상에서 다시 구현하고 배선한다.
//
// 구성(Transparent.Open이 순차적으로 기동):
//  1. 로컬 SOCKS5 서버(socks5.go) — 도구 프록시 트래픽(curl/sqlmap/ALL_PROXY
//     등), CONNECT 대상 도메인은 로컬에서 해석하지 않고 원형 그대로 업스트림 체인에 전달(socks5h 의미);
//  2. 투명 TCP REDIRECT 수신(tproxy_*.go, Linux 전용) — iptables가 로컬 아웃바운드를
//     TCP SYN이 강제로 들어오면 SO_ORIGINAL_DST로 원래 목적지를 복원한 뒤 체인을 통해 다이얼아웃; nmap 반연결
//     이런 원시 socket은 프록시 환경 변수를 인식하지 않으므로 이 계층만이 가로챌 수 있습니다;
//  3. DNS 포워더(dnsproxy.go) — 53/udp가 REDIRECT되어 들어오면 쿼리는 체인을 통해 TCP를 사용
//     DNS를 원격 리졸버로 전달, 로컬 리졸버 누출 면은 0이 됨;
//  4. 업스트림 체인(chain.go)—위 세 가지의 유일한 아웃바운드 채널로, 사용자 에이전트 풀 진입점을 가리킵니다
//     (mihomo 로컬 mixed-port 또는 외부 SOCKS5).
//
// 플랫폼 호환성: 투명 TCP 및 iptables는 Linux 전용(tproxySupported); Windows/macOS
// 자동으로 「SOCKS5 + DNS 포워딩」 모드로 퇴화합니다—HTTP 계열과 SOCKS5 지원 도구는 여전히 체인을 타고,
// 하지만 원시 socket은 강제로 가로챌 수 없음(문서에 설명됨). 활성화 실패 시 fail-closed: 호출자
// (server.Manager.ProxyAddr)는 Running()=false일 때 센티널 프록시를 주입해 요청을 실패시킵니다,
// 절대 직접 연결로 폴백하지 않습니다.

import (
	"errors"
	"log"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TransparentConfig는 투명 프록시 포워딩의 전체 설정입니다(config.json의
// egress.transparent 섹션; 필드 의미는 config.example.json 내 주석 참조).
type TransparentConfig struct {
	// Enabled는 server 측에서 config.json을 읽을 때 사용되며; egress 패키지 내 Open이면 활성화됩니다.
	Enabled bool
	// ListenSocks5 로컬 SOCKS5 수신(기본 127.0.0.1:1080).
	ListenSocks5 string
	// ListenTCP 투명 TCP REDIRECT 리스닝(기본 127.0.0.1:1081, Linux 전용).
	ListenTCP string
	// ListenDNS DNS 포워딩 UDP 리스너(기본 127.0.0.1:1053).
	ListenDNS string
	// Upstream 업스트림 프록시 체인 진입점: socks5://[user:pass@]host:port (mihomo
	// mixed-port 또는 외부 socks5). 빈 값 → Open 실패(fail-closed).
	Upstream string
	// RemoteDNS 원격 DNS 서버 host:port(기본값 1.1.1.1:53, 도메인 입력 가능).
	RemoteDNS string
	// NetNS 선택 사항: iptables 규칙이 적용될 네트워크 네임스페이스(Linux, 비어 있음=로컬).
	NetNS string
	// ApplyIPTables가 플랫폼에서 REDIRECT 규칙을 자동으로 마운트/정리하는지 여부(기본값 꺼짐; 꺼져 있을 때
	// 시작 로그가 수동 실행용 등가 규칙을 출력한다). Linux에서만 적용된다.
	ApplyIPTables bool
	// ExcludeCIDRs REDIRECT 예외 대역(기본값에 루프백 및 RFC1918 사설망 포함, withDefaults 참조).
	ExcludeCIDRs []string
	// MaxConcurrent 각 리스너의 동시성 상한(기본값 64).
	MaxConcurrent int
	// HandshakeTimeout / DialTimeout / IdleTimeout / DNSTimeout(기본값 10s/30s/2m/10s).
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	IdleTimeout      time.Duration
	DNSTimeout       time.Duration
}

func (c TransparentConfig) withDefaults() TransparentConfig {
	if strings.TrimSpace(c.ListenSocks5) == "" {
		c.ListenSocks5 = defaultSocks5Addr
	}
	if strings.TrimSpace(c.ListenTCP) == "" {
		c.ListenTCP = defaultTransparentTCPAddr
	}
	if strings.TrimSpace(c.ListenDNS) == "" {
		c.ListenDNS = defaultDNSForwardAddr
	}
	if strings.TrimSpace(c.RemoteDNS) == "" {
		c.RemoteDNS = defaultDNSRemoteServer
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = defaultSocks5MaxConcurrent
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = defaultSocks5HandshakeTimeout
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = defaultSocks5DialTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultSocks5IdleTimeout
	}
	if c.DNSTimeout <= 0 {
		c.DNSTimeout = defaultDNSTimeout
	}
	if c.ExcludeCIDRs == nil {
		// 기본적으로 루프백과 RFC1918 사설망은 면제: 내부망 대상(대표적인 승인 테스트 대상)은 강제로 가로채지 않으며,
		// 공인망 대상은 전부 체인 경유. 전체 강제 차단이 필요하면 exclude_cidrs: []를 명시 설정.
		c.ExcludeCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	return c
}

// Transparent는 투명 프록시 전달의 런타임 핸들입니다. Open 이후 각 리스너는 병렬로 서비스하며,
// Close 역순 회수(iptables 규칙 정리 포함, best-effort).
type Transparent struct {
	cfg   TransparentConfig
	chain *upstreamChain
	socks *socks5Server
	tcp   *tcpRedirectServer
	dns   *dnsForwarder

	mu      sync.Mutex
	lastErr error // Open 실패 원인(fail-closed 상태 표시용)
}

// NewTransparent는 핸들을 생성합니다(어떤 포트도 리슨하지 않으며, Open에서만 유효합니다).
func NewTransparent(cfg TransparentConfig) *Transparent {
	return &Transparent{cfg: cfg.withDefaults()}
}

// Open은 업스트림을 파싱하고 SOCKS5, 투명 TCP(Linux), DNS 포워더를 순서대로 기동합니다;
// ApplyIPTables 시(Linux만) REDIRECT 규칙을 마운트합니다. 어느 단계든 실패하면 이미 시작된 것을 롤백합니다
// 리스너 및 오류 기록—호출자는 fail-closed여야 한다.
func (t *Transparent) Open() error {
	if t == nil {
		return errors.New("투명 프록시 핸들이 비어 있습니다")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.socks != nil {
		return errors.New("투명 프록시가 시작되었습니다")
	}

	chain, err := newUpstreamChain(t.cfg.Upstream, t.cfg.DialTimeout)
	if err != nil {
		t.lastErr = err
		return err
	}
	t.chain = chain

	rollback := func(err error) error {
		t.lastErr = err
		t.closeLocked()
		return err
	}

	socks, err := startSOCKS5(SOCKS5Config{
		Addr:             t.cfg.ListenSocks5,
		MaxConcurrent:    t.cfg.MaxConcurrent,
		HandshakeTimeout: t.cfg.HandshakeTimeout,
		DialTimeout:      t.cfg.DialTimeout,
		IdleTimeout:      t.cfg.IdleTimeout,
		Dial:             chain.dial,
	})
	if err != nil {
		return rollback(err)
	}
	t.socks = socks

	if tproxySupported {
		tcp, err := startTCPRedirect(TCPRedirectConfig{
			Addr:             t.cfg.ListenTCP,
			MaxConcurrent:    t.cfg.MaxConcurrent,
			HandshakeTimeout: t.cfg.HandshakeTimeout,
			DialTimeout:      t.cfg.DialTimeout,
			IdleTimeout:      t.cfg.IdleTimeout,
			Dial:             chain.dial,
			Drop:             t.loopGuard(),
		})
		if err != nil {
			return rollback(err)
		}
		t.tcp = tcp
	} else {
		log.Printf("[egress] 투명 TCP REDIRECT는 Linux에서만 지원됩니다(현재 %s/%s): 원시 소켓은 강제로 가로챌 수 없어 SOCKS5+DNS 모드로 저하됩니다", runtime.GOOS, runtime.GOARCH)
	}

	dns, err := startDNSForwarder(dnsForwardConfig{
		Addr:          t.cfg.ListenDNS,
		Remote:        t.cfg.RemoteDNS,
		Dial:          chain.dial,
		Timeout:       t.cfg.DNSTimeout,
		MaxConcurrent: t.cfg.MaxConcurrent,
	})
	if err != nil {
		return rollback(err)
	}
	t.dns = dns

	if t.cfg.ApplyIPTables {
		if !tproxySupported {
			log.Printf("[egress] apply_iptables는 Linux에서만 적용되며 현재 플랫폼에서는 무시됩니다 (REDIRECT 강제 차단 없음)")
		} else if err := applyRedirectRules(buildRedirectRules(t.cfg), t.cfg.NetNS); err != nil {
			return rollback(err)
		}
	}

	t.lastErr = nil
	log.Printf("[egress] 투명 프록시 포워딩이 활성화되었습니다: socks5=%s tcp=%s dns=%s upstream=%s remote_dns=%s netns=%q apply_iptables=%v",
		t.socks.addr(), tcpAddr(t.tcp), t.dns.addr(), chain.upstreamHostPort(), t.cfg.RemoteDNS, t.cfg.NetNS, t.cfg.ApplyIPTables)
	if tproxySupported && !t.cfg.ApplyIPTables {
		log.Printf("[egress] 提醒: apply_iptables 未开启，裸 socket 不会被强制拦截；等效规则可用 applyRedirectRules/buildRedirectRules 生成（见 docs/透明代理转发.md）")
	}
	return nil
}

// Close는 모든 리스너를 중지하고 iptables 규칙을 정리합니다(best-effort, 반복 호출 가능).
func (t *Transparent) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeLocked()
}

func (t *Transparent) closeLocked() error {
	var firstErr error
	if t.cfg.ApplyIPTables && tproxySupported {
		removeRedirectRules(buildRedirectRules(t.cfg), t.cfg.NetNS)
	}
	if t.dns != nil {
		if err := t.dns.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.dns = nil
	}
	if t.tcp != nil {
		if err := t.tcp.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.tcp = nil
	}
	if t.socks != nil {
		if err := t.socks.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.socks = nil
	}
	t.chain = nil
	return firstErr
}

// Running은 시작에 성공해 서비스 중인지 보고합니다(false이면 호출자는 반드시 fail-closed해야 합니다).
func (t *Transparent) Running() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.socks != nil && t.lastErr == nil
}

// LastError는 Open 실패 원인을 반환합니다(nil = 정상).
func (t *Transparent) LastError() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastErr
}

// Socks5Addr는 로컬 SOCKS5 수신 주소를 반환합니다(예: 127.0.0.1:1080; 시작되지 않으면 빈 값 반환).
func (t *Transparent) Socks5Addr() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.socks == nil {
		return ""
	}
	return t.socks.addr()
}

// Socks5URL은 ALL_PROXY / EGRESS_PROXY에 바로 주입할 수 있는 로컬 SOCKS5 주소를 반환합니다.
// 로컬 SOCKS5 서버 자체가 socks5h 의미(도메인 원격 해석), scheme은 socks5 사용
// Go http.Transport 등 socks5만 인식하는 소비자와 호환되도록 합니다.
func (t *Transparent) Socks5URL() string {
	if a := t.Socks5Addr(); a != "" {
		return "socks5://" + a
	}
	return ""
}

// loopGuard는 투명 TCP의 자체 루프 방지 판정을 생성합니다: 복원된 원래 대상이 세 개의 리스닝 포트를 가리키면
// 또는 업스트림 자체(iptables 예외 설정 누락 시)인 경우 모두 폐기합니다. 그렇지 않으면 다이얼이 다시 REDIRECT로 들어갑니다
// 순환을 형성한다. 업스트림이 도메인일 때 빌드 시 한 번 해석한다(메타데이터 용도로만 사용하며 대상 트래픽에는 관여하지 않음).
func (t *Transparent) loopGuard() func(ip net.IP, port int) bool {
	drop := map[string]bool{}
	add := func(addr string) {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil {
			return
		}
		ips := []net.IP{net.ParseIP(strings.Trim(host, "[]"))}
		if ips[0] == nil {
			if resolved, err := net.LookupIP(host); err == nil {
				ips = resolved
			}
		}
		for _, ip := range ips {
			if ip != nil {
				drop[net.JoinHostPort(ip.String(), portStr)] = true
			}
		}
	}
	for _, a := range []string{t.cfg.ListenSocks5, t.cfg.ListenTCP, t.cfg.ListenDNS} {
		add(a)
	}
	if hostPort := upstreamHostPort(t.cfg.Upstream); hostPort != "" {
		add(hostPort)
	}
	return func(ip net.IP, port int) bool {
		if ip == nil {
			return false
		}
		return drop[net.JoinHostPort(ip.String(), strconv.Itoa(port))]
	}
}

func tcpAddr(s *tcpRedirectServer) string {
	if s == nil {
		return "n/a(Linux가 아니면 활성화되지 않음)"
	}
	return s.addr()
}

// upstreamHostPort는 업스트림 구성에서 host:port를 추출합니다(socks5://user:pass@host:port →
// host:port; "mihomo" 같은 키워드는 그대로 반환되며, 호출자가 해석 가능 여부를 결정합니다).
func upstreamHostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}
