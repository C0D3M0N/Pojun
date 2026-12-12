package egress

// DNS 强制远端解析转发器：本地 UDP DNS 监听（iptables 把 53/udp REDIRECT 进来，
// 或手工把系统解析器指过来），把收到的 DNS 查询经上游代理链用 TCP DNS
// （RFC 1035 §4.2.2：两字节长度前缀 + 报文）转发到远端解析服务器，响应原样
// 送回。
//
// 为什么走 TCP：SOCKS5 链是面向流的，DNS 默认的 UDP 查询无法直接经它转发；
// TCP DNS 是标准协议（所有权威/递归解析器都支持），报文语义与 UDP 完全一致，
// 因此转发器不解析 DNS 内容、只做 UDP↔TCP 的搬运。查询的解析发生在远端——
// 本地系统解析器泄漏面归零（配合 53/udp REDIRECT 与 socks5h 链）。

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"strings"
	"sync"
	"time"
)

// DNS 转发默认参数。
const (
	defaultDNSForwardAddr   = "127.0.0.1:1053"
	defaultDNSRemoteServer  = "1.1.1.1:53"
	defaultDNSTimeout       = 10 * time.Second
	defaultDNSMaxConcurrent = 64
	// maxUDPDNSResponse 是 UDP 应答的封装上限（EDNS 常规 1232）；超过则置 TC 位
	// 截断，客户端按协议回退 TCP 重查（仍然走链）。
	maxUDPDNSResponse = 1232
)

// dnsForwardConfig 配置 DNS 转发器。
type dnsForwardConfig struct {
	// Addr 是 UDP 监听地址（默认 127.0.0.1:1053）。
	Addr string
	// Remote 是远端 DNS 服务器 host:port（默认 1.1.1.1:53；也支持域名，
	// 经链拨号时以 ATYP=0x03 交给上游解析）。
	Remote string
	// Dial 经上游代理链打开 TCP 连接（与 SOCKS5/透明 TCP 共用同一条链）。
	Dial func(ctx context.Context, target string) (net.Conn, error)
	// Timeout 是单查询预算（默认 10s）。
	Timeout time.Duration
	// MaxConcurrent 限制同时进行的远端查询（默认 64）。
	MaxConcurrent int
}

func (c dnsForwardConfig) withDefaults() dnsForwardConfig {
	if strings.TrimSpace(c.Addr) == "" {
		c.Addr = defaultDNSForwardAddr
	}
	if strings.TrimSpace(c.Remote) == "" {
		c.Remote = defaultDNSRemoteServer
	}
	if c.Timeout <= 0 {
		c.Timeout = defaultDNSTimeout
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = defaultDNSMaxConcurrent
	}
	return c
}

type dnsForwarder struct {
	cfg  dnsForwardConfig
	conn *net.UDPConn
	sem  chan struct{}
	stop chan struct{}
	once sync.Once
	wg   sync.WaitGroup
}

// startDNSForwarder 绑定并启动 UDP DNS 转发器。
func startDNSForwarder(cfg dnsForwardConfig) (*dnsForwarder, error) {
	cfg = cfg.withDefaults()
	if cfg.Dial == nil {
		return nil, errors.New("DNS 포워더에 프록시 체인 다이얼러가 없습니다")
	}
	addr, err := net.ResolveUDPAddr("udp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("DNS 포워딩 수신 주소가 잘못됨: %w", err)
	}
	conn, err := net.ListenUDP("udp", addr)
	if err != nil {
		return nil, fmt.Errorf("DNS 포워딩 리스닝 %s 실패: %w", cfg.Addr, err)
	}
	f := &dnsForwarder{
		cfg:  cfg,
		conn: conn,
		sem:  make(chan struct{}, cfg.MaxConcurrent),
		stop: make(chan struct{}),
	}
	f.wg.Add(1)
	go f.serve()
	return f, nil
}

func (f *dnsForwarder) addr() string {
	if f == nil || f.conn == nil {
		return ""
	}
	return f.conn.LocalAddr().String()
}

func (f *dnsForwarder) Close() error {
	if f == nil {
		return nil
	}
	var closeErr error
	f.once.Do(func() {
		close(f.stop)
		closeErr = f.conn.Close()
	})
	f.wg.Wait()
	return closeErr
}

func (f *dnsForwarder) stopping() bool {
	select {
	case <-f.stop:
		return true
	default:
		return false
	}
}

func (f *dnsForwarder) serve() {
	defer f.wg.Done()
	buf := make([]byte, 4096)
	for {
		n, client, err := f.conn.ReadFromUDP(buf)
		if err != nil {
			if f.stopping() || errors.Is(err, net.ErrClosed) {
				return
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				continue
			}
			log.Printf("[egress] DNS 전달 읽기 실패: %v", err)
			return
		}
		msg := make([]byte, n)
		copy(msg, buf[:n])
		f.wg.Add(1)
		go func(query []byte, from *net.UDPAddr) {
			defer f.wg.Done()
			f.handleQuery(query, from)
		}(msg, client)
	}
}

// handleQuery 只应答标准查询（QR=0）；应答报文直接丢弃（不做转发反射面）。
func (f *dnsForwarder) handleQuery(query []byte, from *net.UDPAddr) {
	if len(query) < 12 {
		return // 报文过短，不是合法 DNS 头
	}
	if query[2]&0x80 != 0 {
		return // QR=1：这是应答，不是查询
	}
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-f.stop:
		return
	default:
		return // 并发打满：丢查询，客户端按超时重试
	}

	ctx, cancel := context.WithTimeout(context.Background(), f.cfg.Timeout)
	defer cancel()
	conn, err := f.cfg.Dial(ctx, f.cfg.Remote)
	if err != nil {
		log.Printf("[egress] DNS 원격 쿼리 연결 실패: %v", err)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(f.cfg.Timeout))

	// TCP DNS 帧：2 字节长度前缀 + 报文。
	frame := make([]byte, 2+len(query))
	frame[0] = byte(len(query) >> 8)
	frame[1] = byte(len(query))
	copy(frame[2:], query)
	if _, err := conn.Write(frame); err != nil {
		return
	}
	var lenBuf [2]byte
	if _, err := readFull(conn, lenBuf[:]); err != nil {
		return
	}
	respLen := int(lenBuf[0])<<8 | int(lenBuf[1])
	if respLen <= 0 || respLen > 65535 {
		return
	}
	resp := make([]byte, respLen)
	if _, err := readFull(conn, resp); err != nil {
		return
	}

	// UDP 封装上限：超出则按协议置 TC 位截断，客户端回退 TCP 重查（仍走链）。
	if len(resp) > maxUDPDNSResponse {
		resp = resp[:maxUDPDNSResponse]
		resp[2] |= 0x02 // TC bit
	}
	_, _ = f.conn.WriteToUDP(resp, from)
}

// readFull 是 io.ReadFull 的极简内联（避免引入 io 只为两处读取）。
func readFull(conn net.Conn, buf []byte) (int, error) {
	total := 0
	for total < len(buf) {
		n, err := conn.Read(buf[total:])
		total += n
		if err != nil {
			return total, err
		}
	}
	return total, nil
}
