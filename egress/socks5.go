package egress

// 本地 SOCKS5 服务器：承接工具代理流量（curl -x socks5h://…、sqlmap
// --proxy=socks5://…、ALL_PROXY 环境变量等），把每个 CONNECT 经上游代理链拨出。
//
// 关键语义：
//   - socks5h：CONNECT 里的域名不在本地解析，直接交给上游链（见 chain.go），
//     DNS 泄漏面归零；
//   - 只认 CONNECT：BIND 与 UDP ASSOCIATE 一律 0x07（命令不支持），保证范围最小；
//   - 默认仅回环可达：非回环客户端在认证阶段直接 0xFF 拒绝，避免变成开放代理；
//     显式绑定非回环地址（netns veth 场景）时放行，但启动日志会打警告。
//   - 认证从宽：回环客户端提供 no-auth 或 user/pass 皆可（任意凭据通过）。信任
//     边界是回环而非凭据，凭据只是让带 userinfo 的客户端 URL 能连上。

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

// RFC 1928 / RFC 1929 协议常量。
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

// 本地 SOCKS5 默认参数。
const (
	defaultSocks5Addr             = "127.0.0.1:1080"
	defaultSocks5MaxConcurrent    = 64
	defaultSocks5HandshakeTimeout = 10 * time.Second
	defaultSocks5DialTimeout      = 30 * time.Second
	defaultSocks5IdleTimeout      = 2 * time.Minute
)

// SOCKS5Config 配置本地 SOCKS5 监听器。
type SOCKS5Config struct {
	// Addr 是 TCP 监听地址（默认 127.0.0.1:1080）。
	Addr string
	// MaxConcurrent 限制同时活跃的 CONNECT 流（默认 64）。
	MaxConcurrent int
	// HandshakeTimeout 约束 greeting/auth/CONNECT 阶段（默认 10s）。
	HandshakeTimeout time.Duration
	// DialTimeout 约束出站拨号（默认 30s）。
	DialTimeout time.Duration
	// IdleTimeout 是转发阶段的双向空闲超时（默认 2m）。
	IdleTimeout time.Duration
	// Dial 打开出站连接：本地不解析域名（socks5h 语义）。生产环境指向上游链。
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
	allowRemote bool // 监听非回环地址时放行任意来源（netns veth 场景；有开放代理风险）
	sem         chan struct{}
	stop        chan struct{}
	once        sync.Once
	wg          sync.WaitGroup

	mu     sync.Mutex
	active map[net.Conn]struct{}
}

// startSOCKS5 绑定并启动本地 SOCKS5 监听器，返回实际监听地址。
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

// addr 返回实际监听地址。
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
	// readSOCKS5Request 只对 CONNECT 返回成功（BIND/UDP ASSOCIATE 已回 0x07），
	// 此处 cmd 必为 socks5CmdConnect。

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

	// 握手完成，进入转发阶段：清除 deadline，回成功应答（BND.ADDR = 上游本地地址）。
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

// negotiateAuth 执行 RFC 1928 greeting 与可选的 RFC 1929 认证。非回环客户端
// （未显式放行时）一律 0xFF 拒绝。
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
	// 回环信任边界内凭据从宽：客户端 URL 带 userinfo 时优先 user/pass，任意值通过。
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

// readSOCKS5UserPass 解析 RFC 1929 子协商（任意凭据通过）。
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

// readSOCKS5Request 解析 CONNECT 请求（VER CMD RSV ATYP DST.ADDR DST.PORT）。
// 只接受 CONNECT：BIND 与 UDP ASSOCIATE 返回 0x07。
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

	// 先按帧读完整地址与端口，再判定命令是否支持——保证流边界干净。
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
		// 范围最小：BIND（0x02）与 UDP ASSOCIATE（0x03）都不支持。
		return cmd, "", 0, socks5RepCmdNotSupported
	}
	if port <= 0 || port > 65535 {
		return cmd, "", 0, socks5RepGeneralFailure
	}
	return cmd, host, port, socks5RepSuccess
}

// writeSOCKS5Reply 编码并写出 RFC 1928 应答（VER REP RSV ATYP BND.ADDR BND.PORT）。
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

// isLoopbackRemote 判定客户端来源是否回环。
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

// relayBidirectional 双向转发，支持半关闭；idle>0 时任一方向空闲超时即断开。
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

// closeWrite 半关闭写端（TCP 下 CloseWrite），不支持则忽略。
func closeWrite(c net.Conn) {
	type halfCloser interface {
		CloseWrite() error
	}
	if hc, ok := c.(halfCloser); ok {
		_ = hc.CloseWrite()
	}
}
