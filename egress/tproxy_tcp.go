package egress

// 투명 TCP 포워딩(iptables REDIRECT의 수신 측).
//
// 클라이언트는 전혀 느끼지 못한다: Linux에서 iptables -t nat OUTPUT 체인이 로컬 발신 TCP SYN을 변경
// 대상 포트 뒤에 이 리스너를 강제로 끼워 넣지만, 연결 자체는 여전히 원시 TCP입니다(nmap 반개방 SYN처럼 프록시를 인식하지 않는
// 환경 변수의 베어 소켓도 피할 수 없습니다). 서버는 SO_ORIGINAL_DST로 REDIRECT된 대상을 복원합니다.
// 변경 전 원래 대상 IP:PORT이며, 이후 업스트림 프록시 체인을 통해 연결하고 양방향 전달합니다.
//
// 플랫폼 호환: 원래 대상 복원(SO_ORIGINAL_DST)은 Linux 전용 시스템 콜이며, 정의 위치는
// tproxy_linux.go; 다른 플랫폼 tproxy_other.go는 스텁 구현을 제공하며, 투명 TCP 수신 대기는 시작되지 않습니다,
// 전체적으로 '로컬 SOCKS5 + DNS 전달' 모드로 퇴화합니다(transparent.go의 Open 참조).

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ErrTransparentTCPNotLinux: 비 Linux 플랫폼에서 투명 TCP 포워딩을 명시적으로 활성화할 때 반환됩니다.
var ErrTransparentTCPNotLinux = errors.New("투명 TCP 포워딩(SO_ORIGINAL_DST)은 Linux에서만 지원됩니다. 이 플랫폼에서는 SOCKS5 모드로 대체됩니다")

// ErrTransparentTCPIPv6Unsupported: 투명 포워딩은 현재 IPv4만 지원합니다.
var ErrTransparentTCPIPv6Unsupported = errors.New("투명 TCP 전달은 현재 IPv4만 지원")

// 투명 TCP 기본 파라미터(로컬 SOCKS5와 동일).
const (
	defaultTransparentTCPAddr = "127.0.0.1:1081"

	// afInet은 Linux struct sockaddr_in.sin_family의 AF_INET에 해당합니다.
	afInet = 2
	// sockaddrInSize는 Linux에서 sizeof(struct sockaddr_in)입니다.
	sockaddrInSize = 16
)

// TCPRedirectConfig는 투명 TCP 리스너를 구성합니다.
type TCPRedirectConfig struct {
	// Addr는 IPv4 리스닝 주소(기본값 127.0.0.1:1081)이며, iptables REDIRECT가 이를 가리킴.
	Addr string
	// MaxConcurrent는 동시에 활성인 포워딩 스트림을 제한(기본 64).
	MaxConcurrent int
	// HandshakeTimeout은 원래 대상 복원 단계를 제한합니다(기본 10s).
	HandshakeTimeout time.Duration
	// DialTimeout은 프록시 체인을 통한 아웃바운드 다이얼을 제한합니다(기본 30s).
	DialTimeout time.Duration
	// IdleTimeout은 포워딩 단계의 양방향 유휴 타임아웃(기본 2m).
	IdleTimeout time.Duration
	// Dial은 업스트림 프록시 체인을 통해 원래 대상으로의 연결을 엽니다.
	Dial func(ctx context.Context, target string) (net.Conn, error)
	// Drop이 true를 반환하면 연결을 바로 버립니다. 프로덕션 환경에서 자체 루프 방지용: 복원된 원본 대상이
	// 업스트림/리스너 자신을 가리키는 경우(iptables 규칙 누락 시), 계속 포워딩하면 다이얼 루프가 생깁니다.
	Drop func(ip net.IP, port int) bool
	// origDst는 원본 대상을 복원합니다. 프로덕션 환경은 SO_ORIGINAL_DST(tproxy_linux.go)이며,
	// 테스트용 가짜 구현 주입(따라서 이 파일은 크로스 플랫폼으로 컴파일 및 테스트 가능).
	origDst func(conn net.Conn) (net.IP, int, error)
}

func (c TCPRedirectConfig) withDefaults() TCPRedirectConfig {
	if strings.TrimSpace(c.Addr) == "" {
		c.Addr = defaultTransparentTCPAddr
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
	if c.Dial == nil {
		var d net.Dialer
		c.Dial = func(ctx context.Context, target string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", target)
		}
	}
	if c.origDst == nil {
		c.origDst = originalDstIPv4
	}
	return c
}

type tcpRedirectServer struct {
	cfg  TCPRedirectConfig
	ln   net.Listener
	sem  chan struct{}
	stop chan struct{}
	once sync.Once
	wg   sync.WaitGroup

	mu     sync.Mutex
	active map[net.Conn]struct{}
}

// startTCPRedirect는 투명 TCP 리스너를 바인딩하고 시작합니다.
func startTCPRedirect(cfg TCPRedirectConfig) (*tcpRedirectServer, error) {
	cfg = cfg.withDefaults()
	ln, err := net.Listen("tcp4", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("투명 TCP 리스닝 %s 실패: %w", cfg.Addr, err)
	}
	s := &tcpRedirectServer{
		cfg:    cfg,
		ln:     ln,
		sem:    make(chan struct{}, cfg.MaxConcurrent),
		stop:   make(chan struct{}),
		active: map[net.Conn]struct{}{},
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

func (s *tcpRedirectServer) addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *tcpRedirectServer) Close() error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.once.Do(func() {
		close(s.stop)
		closeErr = s.ln.Close()
		s.mu.Lock()
		for c := range s.active {
			_ = c.Close()
		}
		s.mu.Unlock()
	})
	s.wg.Wait()
	return closeErr
}

func (s *tcpRedirectServer) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *tcpRedirectServer) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping() {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *tcpRedirectServer) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *tcpRedirectServer) serve() {
	defer s.wg.Done()
	for {
		conn, err := s.ln.Accept()
		if err != nil {
			if s.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("[egress] 투명 TCP accept 실패: %v", err)
			return
		}
		if !s.track(conn) {
			_ = conn.Close()
			return
		}
		s.wg.Add(1)
		go func(c net.Conn) {
			defer s.wg.Done()
			defer s.untrack(c)
			defer c.Close()
			s.handleConn(c)
		}(conn)
	}
}

func (s *tcpRedirectServer) handleConn(client net.Conn) {
	// 1. 원래 대상(SO_ORIGINAL_DST)을 복원하며, 핸드셰이크 타임아웃의 제약을 받습니다.
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	origIP, origPort, err := s.recoverOriginalDst(client)
	if err != nil {
		return
	}
	// 클라이언트가 리스닝 포트에 직접 연결(REDIRECT 없음)하면 origDst가 자신을 가리킴: 폐기하여 루프 방지.
	if isSelfRedirect(origIP, origPort, s.ln.Addr()) {
		return
	}
	// 복원된 대상이 업스트림/리스너 자신을 가리킬 때(iptables 예외 누락 시): 폐기, 다이얼 루프 방지.
	if s.cfg.Drop != nil && s.cfg.Drop(origIP, origPort) {
		return
	}

	// 2. 동시성 상한.
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return
	}

	// 3. 프록시 체인을 경유해 발신.
	target := net.JoinHostPort(origIP.String(), strconv.Itoa(origPort))
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout)
	defer cancel()
	upstream, err := s.cfg.Dial(ctx, target)
	if err != nil {
		log.Printf("[egress] 투명 TCP 다이얼 %s 실패: %v", target, err)
		return
	}
	if !s.track(upstream) {
		_ = upstream.Close()
		return
	}
	defer s.untrack(upstream)
	defer upstream.Close()

	// 4. 양방향 포워딩(클라이언트와 프로토콜 협상 없이 바로 바이트 이동 시작).
	_ = client.SetDeadline(time.Time{})
	relayBidirectional(client, upstream, s.cfg.IdleTimeout)
}

// recoverOriginalDst는 원래 대상으로 복원하며, 타임아웃과 중지 감지를 지원합니다(getsockopt가 블록 중일 때도 종료 가능).
func (s *tcpRedirectServer) recoverOriginalDst(client net.Conn) (net.IP, int, error) {
	type res struct {
		ip   net.IP
		port int
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		ip, port, err := s.cfg.origDst(client)
		ch <- res{ip: ip, port: port, err: err}
	}()
	timer := time.NewTimer(s.cfg.HandshakeTimeout)
	defer timer.Stop()
	select {
	case r := <-ch:
		if r.err != nil {
			return nil, 0, r.err
		}
		if r.ip == nil || r.ip.To4() == nil {
			return nil, 0, ErrTransparentTCPIPv6Unsupported
		}
		if r.port <= 0 || r.port > 65535 {
			return nil, 0, fmt.Errorf("원본 대상 포트가 잘못되었습니다: %d", r.port)
		}
		if r.ip.To4().IsUnspecified() {
			return nil, 0, fmt.Errorf("원본 대상 IP 미지정")
		}
		return r.ip.To4(), r.port, nil
	case <-timer.C:
		return nil, 0, context.DeadlineExceeded
	case <-s.stop:
		return nil, 0, net.ErrClosed
	}
}

// parseOriginalDstIPv4는 getsockopt(SOL_IP, SO_ORIGINAL_DST)가 반환한
// Linux struct sockaddr_in：
//
//	bytes 0..1: sin_family(호스트 바이트 순서 uint16, AF_INET=2여야 함)
//	bytes 2..3:  sin_port(네트워크 바이트 순서 uint16, 1..65535)
//	bytes 4..7: sin_addr(4바이트 IPv4, 0.0.0.0이 아니어야 함)
//	bytes 8..15: sin_zero
func parseOriginalDstIPv4(raw []byte) (net.IP, int, error) {
	if len(raw) < sockaddrInSize {
		return nil, 0, fmt.Errorf("SO_ORIGINAL_DST 버퍼가 너무 짧습니다: %d바이트, %d바이트 필요", len(raw), sockaddrInSize)
	}
	family := binary.NativeEndian.Uint16(raw[0:2])
	if family != afInet {
		if family == 10 { // Linux AF_INET6
			return nil, 0, ErrTransparentTCPIPv6Unsupported
		}
		return nil, 0, fmt.Errorf("SO_ORIGINAL_DST 주소 패밀리는 지원되지 않음: %d (AF_INET=%d 필요)", family, afInet)
	}
	port := int(binary.BigEndian.Uint16(raw[2:4]))
	if port <= 0 || port > 65535 {
		return nil, 0, fmt.Errorf("SO_ORIGINAL_DST 포트가 잘못됨: %d", port)
	}
	ip := net.IPv4(raw[4], raw[5], raw[6], raw[7]).To4()
	if ip == nil || ip.IsUnspecified() {
		return nil, 0, fmt.Errorf("SO_ORIGINAL_DST IP가 유효하지 않음: %v", ip)
	}
	return ip, port, nil
}

// isSelfRedirect는 복원된 원본 대상이 투명 리스너 자신인지 판정합니다(클라이언트가 리스너에 직접 연결
// 포트, REDIRECT를 거치지 않았을 때의 전형적 형태), 적중하면 즉시 버려 루프를 방지합니다.
func isSelfRedirect(origIP net.IP, origPort int, localAddr net.Addr) bool {
	if origIP == nil || origPort <= 0 || localAddr == nil {
		return false
	}
	localTCP, ok := localAddr.(*net.TCPAddr)
	if !ok || localTCP == nil || localTCP.Port != origPort {
		return false
	}
	if localTCP.IP == nil || localTCP.IP.IsUnspecified() {
		return true
	}
	return origIP.Equal(localTCP.IP)
}
