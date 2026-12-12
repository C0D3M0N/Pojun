package egress

// 透明 TCP 转发（iptables REDIRECT 的落地端）。
//
// 客户端完全无感：Linux 下 iptables -t nat OUTPUT 链把本机出站 TCP SYN 改写
// 目标端口后强塞进本监听器，连接本身仍是裸 TCP（nmap 半连接 SYN 这类不认代理
// 环境变量的裸 socket 也逃不掉）。服务端用 SO_ORIGINAL_DST 还原被 REDIRECT
// 改写前的原始目标 IP:PORT，再经上游代理链拨出并双向转发。
//
// 平台兼容：原始目标还原（SO_ORIGINAL_DST）是 Linux 专属系统调用，定义在
// tproxy_linux.go；其他平台 tproxy_other.go 给出桩实现，透明 TCP 监听不启动，
// 整体退化为「本地 SOCKS5 + DNS 转发」模式（见 transparent.go 的 Open）。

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

// ErrTransparentTCPNotLinux：在非 Linux 平台显式启用透明 TCP 转发时返回。
var ErrTransparentTCPNotLinux = errors.New("투명 TCP 포워딩(SO_ORIGINAL_DST)은 Linux에서만 지원됩니다. 이 플랫폼에서는 SOCKS5 모드로 대체됩니다")

// ErrTransparentTCPIPv6Unsupported：透明转发当前只覆盖 IPv4。
var ErrTransparentTCPIPv6Unsupported = errors.New("투명 TCP 전달은 현재 IPv4만 지원")

// 透明 TCP 默认参数（与本地 SOCKS5 一致）。
const (
	defaultTransparentTCPAddr = "127.0.0.1:1081"

	// afInet 对应 Linux struct sockaddr_in.sin_family 的 AF_INET。
	afInet = 2
	// sockaddrInSize 是 Linux 上 sizeof(struct sockaddr_in)。
	sockaddrInSize = 16
)

// TCPRedirectConfig 配置透明 TCP 监听器。
type TCPRedirectConfig struct {
	// Addr 是 IPv4 监听地址（默认 127.0.0.1:1081），iptables REDIRECT 指向它。
	Addr string
	// MaxConcurrent 限制同时活跃的转发流（默认 64）。
	MaxConcurrent int
	// HandshakeTimeout 约束原始目标还原阶段（默认 10s）。
	HandshakeTimeout time.Duration
	// DialTimeout 约束经代理链的出站拨号（默认 30s）。
	DialTimeout time.Duration
	// IdleTimeout 是转发阶段的双向空闲超时（默认 2m）。
	IdleTimeout time.Duration
	// Dial 经上游代理链打开到原始目标的连接。
	Dial func(ctx context.Context, target string) (net.Conn, error)
	// Drop 返回 true 时直接丢弃连接。生产环境用于防自环：还原出的原始目标若
	// 指向上游/监听器自身（iptables 规则漏配时），继续转发会造成拨号环。
	Drop func(ip net.IP, port int) bool
	// origDst 还原原始目标；生产环境是 SO_ORIGINAL_DST（tproxy_linux.go），
	// 测试注入假实现（因此本文件可跨平台编译与测试）。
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

// startTCPRedirect 绑定并启动透明 TCP 监听器。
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
	// 1. 还原原始目标（SO_ORIGINAL_DST），受握手超时约束。
	_ = client.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
	origIP, origPort, err := s.recoverOriginalDst(client)
	if err != nil {
		return
	}
	// 客户端直连监听端口（没有 REDIRECT）时 origDst 指向自己：丢弃，防环。
	if isSelfRedirect(origIP, origPort, s.ln.Addr()) {
		return
	}
	// 还原出的目标指向上游/监听器自身（iptables 漏配豁免时）：丢弃，防拨号环。
	if s.cfg.Drop != nil && s.cfg.Drop(origIP, origPort) {
		return
	}

	// 2. 并发上限。
	select {
	case s.sem <- struct{}{}:
		defer func() { <-s.sem }()
	default:
		return
	}

	// 3. 经代理链拨出。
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

	// 4. 双向转发（客户端无协议可谈，直接开始搬字节）。
	_ = client.SetDeadline(time.Time{})
	relayBidirectional(client, upstream, s.cfg.IdleTimeout)
}

// recoverOriginalDst 还原原始目标，带超时与停止感知（getsockopt 阻塞时也能退出）。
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

// parseOriginalDstIPv4 解析 getsockopt(SOL_IP, SO_ORIGINAL_DST) 返回的
// Linux struct sockaddr_in：
//
//	bytes 0..1:  sin_family（本机字节序 uint16，须为 AF_INET=2）
//	bytes 2..3:  sin_port（网络字节序 uint16，1..65535）
//	bytes 4..7:  sin_addr（4 字节 IPv4，不得为 0.0.0.0）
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

// isSelfRedirect 判定还原出的原始目标是否就是透明监听器自身（客户端直连监听
// 端口、未经 REDIRECT 时的典型形态），命中即丢弃防环。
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
