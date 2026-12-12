package egress

// 로컬 SOCKS5 서버: 도구 프록시 트래픽을 처리합니다(curl -x socks5h://…, sqlmap
// --proxy=socks5://…, ALL_PROXY 환경 변수 등), 각 CONNECT를 업스트림 프록시 체인을 통해 연결한다.
//
// 핵심 의미:
//   - socks5h: CONNECT의 도메인을 로컬에서 해석하지 않고 업스트림 체인에 직접 넘깁니다(chain.go 참조),
//     DNS 유출 표면을 0으로;
//   - CONNECT만 인정: BIND와 UDP ASSOCIATE는 일괄 0x07(명령 미지원)로, 범위를 최소로 보장한다;
//   - 기본적으로 루프백에서만 접근 가능: 비루프백 클라이언트는 인증 단계에서 바로 0xFF로 거부하여 오픈 프록시가 되지 않도록 합니다;
//     명시적으로 비루프백 주소(netns veth 시나리오)에 바인딩할 때는 허용하지만, 시작 로그에 경고를 출력한다.
//   - 인증 완화: 루프백 클라이언트는 no-auth 또는 user/pass 모두 가능(임의 자격 증명 통과). 신뢰
//     경계는 루프백이지 자격 증명이 아닙니다. 자격 증명은 userinfo가 포함된 클라이언트 URL이 연결되게 할 뿐입니다.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RFC 1928 / RFC 1929 프로토콜 상수.
const (
	socks5Version      = 0x05
	socks5AuthNone     = 0x00
	socks5AuthUserPass = 0x02
	socks5AuthNoAccept = 0xFF
	socks5UserPassVer  = 0x01

	socks5CmdConnect      = 0x01
	socks5CmdBind         = 0x02
	socks5CmdUDPAssociate = 0x03

	socks5AtypIPv4   = 0x01
	socks5AtypDomain = 0x03
	socks5AtypIPv6   = 0x04

	socks5RepSuccess            = 0x00
	socks5RepGeneralFailure     = 0x01
	socks5RepNotAllowed         = 0x02
	socks5RepNetworkUnreachable = 0x03
	socks5RepHostUnreachable    = 0x04
	socks5RepConnectionRefused  = 0x05
	socks5RepTTLExpired         = 0x06
	socks5RepCmdNotSupported    = 0x07
	socks5RepAtypNotSupported   = 0x08
)

// 로컬 SOCKS5 기본 매개변수.
const (
	defaultSocks5Addr             = "127.0.0.1:1080"
	defaultSocks5MaxConcurrent    = 64
	defaultSocks5HandshakeTimeout = 10 * time.Second
	defaultSocks5DialTimeout      = 30 * time.Second
	defaultSocks5IdleTimeout      = 2 * time.Minute
)

// SOCKS5Config는 로컬 SOCKS5 리스너를 구성합니다.
type SOCKS5Config struct {
	// Addr은 TCP 수신 대기 주소(기본 127.0.0.1:1080).
	Addr string
	// MaxConcurrent는 동시에 활성화되는 CONNECT 스트림을 제한합니다(기본값 64).
	MaxConcurrent int
	// HandshakeTimeout은 greeting/auth/CONNECT 단계를 제한합니다(기본값 10s).
	HandshakeTimeout time.Duration
	// DialTimeout은 아웃바운드 다이얼을 제한합니다(기본 30s).
	DialTimeout time.Duration
	// IdleTimeout은 포워딩 단계의 양방향 유휴 타임아웃(기본 2m).
	IdleTimeout time.Duration
	// Dial은 아웃바운드 연결을 엽니다: 로컬에서 도메인을 해석하지 않습니다(socks5h 의미). 프로덕션 환경에서는 업스트림 체인을 가리킵니다.
	Dial func(ctx context.Context, target string) (net.Conn, error)
}

func (c SOCKS5Config) withDefaults() SOCKS5Config {
	if strings.TrimSpace(c.Addr) == "" {
		c.Addr = defaultSocks5Addr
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
	return c
}

type socks5Server struct {
	cfg         SOCKS5Config
	ln          net.Listener
	allowRemote bool // 비루프백 주소를 수신 대기할 때 임의 출처를 허용합니다(netns veth 시나리오; 개방형 프록시 위험 있음).
	sem         chan struct{}
	stop        chan struct{}
	once        sync.Once
	wg          sync.WaitGroup

	mu     sync.Mutex
	active map[net.Conn]struct{}
}

// startSOCKS5는 로컬 SOCKS5 리스너를 바인딩하고 시작하며 실제 리스닝 주소를 반환합니다.
func startSOCKS5(cfg SOCKS5Config) (*socks5Server, error) {
	cfg = cfg.withDefaults()
	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("SOCKS5 %s 수신 대기 실패: %w", cfg.Addr, err)
	}
	s := &socks5Server{
		cfg:    cfg,
		ln:     ln,
		sem:    make(chan struct{}, cfg.MaxConcurrent),
		stop:   make(chan struct{}),
		active: map[net.Conn]struct{}{},
	}
	host, _, err := net.SplitHostPort(cfg.Addr)
	if err == nil {
		ip := net.ParseIP(strings.Trim(host, "[]"))
		if ip == nil || !ip.IsLoopback() {
			s.allowRemote = true
			log.Printf("[egress] SOCKS5가 비루프백 주소 %s에서 수신 대기: 모든 출처 연결 허용(오픈 프록시 위험, netns/veth 시나리오에서만 사용)", cfg.Addr)
		}
	}
	s.wg.Add(1)
	go s.serve()
	return s, nil
}

// addr은 실제 수신 대기 주소를 반환합니다.
func (s *socks5Server) addr() string {
	if s == nil || s.ln == nil {
		return ""
	}
	return s.ln.Addr().String()
}

func (s *socks5Server) Close() error {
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

func (s *socks5Server) stopping() bool {
	select {
	case <-s.stop:
		return true
	default:
		return false
	}
}

func (s *socks5Server) track(c net.Conn) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopping() {
		return false
	}
	s.active[c] = struct{}{}
	return true
}

func (s *socks5Server) untrack(c net.Conn) {
	s.mu.Lock()
	delete(s.active, c)
	s.mu.Unlock()
}

func (s *socks5Server) serve() {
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
			log.Printf("[egress] SOCKS5 accept 실패: %v", err)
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

func (s *socks5Server) handleConn(client net.Conn) {
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))

	if !s.negotiateAuth(client) {
		return
	}

	_, host, port, rep := readSOCKS5Request(client)
	if rep != socks5RepSuccess {
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	// readSOCKS5Request는 CONNECT에 대해서만 성공을 반환합니다(BIND/UDP ASSOCIATE는 이미 0x07 반환),
	// 여기서 cmd는 반드시 socks5CmdConnect여야 합니다.

	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}

	target := net.JoinHostPort(host, strconv.Itoa(port))
	upstream, rep := s.dialTarget(target)
	if rep != socks5RepSuccess {
		_ = writeSOCKS5Reply(client, rep, nil)
		return
	}
	if !s.track(upstream) {
		_ = upstream.Close()
		_ = writeSOCKS5Reply(client, socks5RepGeneralFailure, nil)
		return
	}
	defer s.untrack(upstream)
	defer upstream.Close()

	// 핸드셰이크 완료, 포워딩 단계 진입: deadline을 지우고 성공 응답을 반환(BND.ADDR = 업스트림 로컬 주소).
	_ = client.SetDeadline(time.Time{})
	if err := writeSOCKS5Reply(client, socks5RepSuccess, upstream.LocalAddr()); err != nil {
		return
	}
	relayBidirectional(client, upstream, s.cfg.IdleTimeout)
}

func (s *socks5Server) dialTarget(target string) (net.Conn, byte) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.DialTimeout)
	defer cancel()
	conn, err := s.cfg.Dial(ctx, target)
	if err != nil {
		return nil, mapDialErrorToSOCKS5Reply(err)
	}
	return conn, socks5RepSuccess
}

// negotiateAuth는 RFC 1928 greeting과 선택적 RFC 1929 인증을 수행. 비루프백 클라이언트
// (명시적으로 허용하지 않으면) 일괄 0xFF로 거부한다.
func (s *socks5Server) negotiateAuth(conn net.Conn) bool {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return false
	}
	if hdr[0] != socks5Version || hdr[1] == 0 {
		return false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(conn, methods); err != nil {
		return false
	}
	if !s.allowRemote && !isLoopbackRemote(conn.RemoteAddr()) {
		_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
		return false
	}
	var hasNone, hasUserPass bool
	for _, m := range methods {
		switch m {
		case socks5AuthNone:
			hasNone = true
		case socks5AuthUserPass:
			hasUserPass = true
		}
	}
	// 루프백 신뢰 경계 내에서는 자격 증명을 관대하게 처리한다: 클라이언트 URL에 userinfo가 있으면 user/pass를 우선하고, 임의 값도 통과시킨다.
	if hasUserPass {
		if _, err := conn.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
			return false
		}
		return readSOCKS5UserPass(conn)
	}
	if hasNone {
		if _, err := conn.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
			return false
		}
		return true
	}
	_, _ = conn.Write([]byte{socks5Version, socks5AuthNoAccept})
	return false
}

// readSOCKS5UserPass는 RFC 1929 하위 협상을 파싱합니다(임의 자격 증명 통과).
func readSOCKS5UserPass(conn net.Conn) bool {
	var head [2]byte
	if _, err := io.ReadFull(conn, head[:]); err != nil {
		return false
	}
	if head[0] != socks5UserPassVer {
		_, _ = conn.Write([]byte{socks5UserPassVer, 0x01})
		return false
	}
	uname := make([]byte, int(head[1]))
	if _, err := io.ReadFull(conn, uname); err != nil {
		return false
	}
	var plen [1]byte
	if _, err := io.ReadFull(conn, plen[:]); err != nil {
		return false
	}
	if plen[0] > 0 {
		if _, err := io.ReadFull(conn, make([]byte, int(plen[0]))); err != nil {
			return false
		}
	}
	if _, err := conn.Write([]byte{socks5UserPassVer, 0x00}); err != nil {
		return false
	}
	return true
}

// readSOCKS5Request는 CONNECT 요청을 파싱합니다(VER CMD RSV ATYP DST.ADDR DST.PORT).
// CONNECT만 허용: BIND와 UDP ASSOCIATE는 0x07을 반환합니다.
func readSOCKS5Request(conn net.Conn) (cmd byte, host string, port int, rep byte) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, "", 0, socks5RepGeneralFailure
	}
	if hdr[0] != socks5Version || hdr[2] != 0x00 {
		return 0, "", 0, socks5RepGeneralFailure
	}
	cmd = hdr[1]
	atyp := hdr[3]

	// 먼저 프레임 단위로 전체 주소와 포트를 읽은 뒤 명령 지원 여부를 판정합니다—스트림 경계를 깨끗하게 유지합니다.
	switch atyp {
	case socks5AtypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return cmd, "", 0, socks5RepGeneralFailure
		}
		host = net.IP(ip[:]).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return cmd, "", 0, socks5RepGeneralFailure
		}
		if l[0] == 0 {
			return cmd, "", 0, socks5RepGeneralFailure
		}
		dom := make([]byte, int(l[0]))
		if _, err := io.ReadFull(conn, dom); err != nil {
			return cmd, "", 0, socks5RepGeneralFailure
		}
		host = strings.TrimSpace(string(dom))
		if host == "" {
			return cmd, "", 0, socks5RepGeneralFailure
		}
	case socks5AtypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(conn, ip[:]); err != nil {
			return cmd, "", 0, socks5RepGeneralFailure
		}
		host = net.IP(ip[:]).String()
	default:
		return cmd, "", 0, socks5RepAtypNotSupported
	}

	var pbuf [2]byte
	if _, err := io.ReadFull(conn, pbuf[:]); err != nil {
		return cmd, "", 0, socks5RepGeneralFailure
	}
	port = int(binary.BigEndian.Uint16(pbuf[:]))

	if cmd != socks5CmdConnect {
		// 범위 최소: BIND(0x02)와 UDP ASSOCIATE(0x03)는 모두 지원하지 않습니다.
		return cmd, "", 0, socks5RepCmdNotSupported
	}
	if port <= 0 || port > 65535 {
		return cmd, "", 0, socks5RepGeneralFailure
	}
	return cmd, host, port, socks5RepSuccess
}

// writeSOCKS5Reply는 RFC 1928 응답(VER REP RSV ATYP BND.ADDR BND.PORT)을 인코딩해 기록합니다.
func writeSOCKS5Reply(conn net.Conn, rep byte, bindAddr net.Addr) error {
	var bndIP net.IP
	var bndPort int
	switch a := bindAddr.(type) {
	case *net.TCPAddr:
		if a != nil {
			bndIP = a.IP
			bndPort = a.Port
		}
	case *net.UDPAddr:
		if a != nil {
			bndIP = a.IP
			bndPort = a.Port
		}
	}
	var out []byte
	if ip4 := bndIP.To4(); ip4 != nil {
		out = append([]byte{socks5Version, rep, 0x00, socks5AtypIPv4}, ip4...)
	} else if ip16 := bndIP.To16(); ip16 != nil {
		out = append([]byte{socks5Version, rep, 0x00, socks5AtypIPv6}, ip16...)
	} else {
		out = []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0}
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(bndPort))
	out = append(out, p[:]...)
	_, err := conn.Write(out)
	return err
}

func mapDialErrorToSOCKS5Reply(err error) byte {
	var dnsErr *net.DNSError
	switch {
	case errors.As(err, &dnsErr):
		return socks5RepHostUnreachable
	case errors.Is(err, context.DeadlineExceeded):
		return socks5RepTTLExpired
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "connection refused"):
		return socks5RepConnectionRefused
	case strings.Contains(low, "network is unreachable"):
		return socks5RepNetworkUnreachable
	case strings.Contains(low, "no route to host"), strings.Contains(low, "no such host"),
		strings.Contains(low, "host is unreachable"), strings.Contains(low, "connect: connection"):
		return socks5RepHostUnreachable
	}
	return socks5RepGeneralFailure
}

// isLoopbackRemote는 클라이언트 출처가 루프백인지 판정합니다.
func isLoopbackRemote(addr net.Addr) bool {
	if addr == nil {
		return false
	}
	switch a := addr.(type) {
	case *net.TCPAddr:
		return a.IP != nil && a.IP.IsLoopback()
	default:
		h, _, err := net.SplitHostPort(addr.String())
		if err != nil {
			h = addr.String()
		}
		ip := net.ParseIP(strings.Trim(h, "[]"))
		return ip != nil && ip.IsLoopback()
	}
}

// relayBidirectional은 양방향 전달을 수행하고 half-close를 지원합니다. idle>0이면 어느 방향이든 유휴 타임아웃 시 연결을 끊습니다.
func relayBidirectional(a, b net.Conn, idle time.Duration) {
	var wg sync.WaitGroup
	wg.Add(2)
	copyHalf := func(dst, src net.Conn) {
		defer wg.Done()
		buf := make([]byte, 32*1024)
		for {
			if idle > 0 {
				_ = src.SetReadDeadline(time.Now().Add(idle))
			}
			n, rerr := src.Read(buf)
			if n > 0 {
				if idle > 0 {
					_ = dst.SetWriteDeadline(time.Now().Add(idle))
				}
				if _, werr := dst.Write(buf[:n]); werr != nil {
					return
				}
			}
			if rerr != nil {
				return
			}
		}
	}
	go func() { copyHalf(b, a); closeWrite(b) }()
	go func() { copyHalf(a, b); closeWrite(a) }()
	wg.Wait()
}

// closeWrite는 쓰기 쪽을 반만 닫고(TCP에서는 CloseWrite), 지원되지 않으면 무시합니다.
func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}
