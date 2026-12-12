package egress

// DNS 강제 원격 리졸브 포워더: 로컬 UDP DNS 리슨(iptables가 53/udp를 REDIRECT로 넘김,
// 또는 수동으로 시스템 리졸버를 이쪽으로 지정), 수신한 DNS 쿼리를 업스트림 프록시 체인을 통해 TCP DNS로
// (RFC 1035 §4.2.2: 2바이트 길이 프리픽스 + 메시지)를 원격 해석 서버로 전달하고, 응답은 그대로
// 반송합니다.
//
// 왜 TCP를 사용하는가: SOCKS5 체인은 스트림 지향이므로 DNS 기본 UDP 쿼리는 이를 통해 직접 전달할 수 없습니다;
// TCP DNS는 표준 프로토콜(모든 권한/재귀 리졸버가 지원)이며, 메시지 의미는 UDP와 완전히 동일하고,
// 따라서 포워더는 DNS 내용을 해석하지 않고 UDP↔TCP 전송만 수행합니다. 쿼리 해석은 원격에서 발생합니다——
// 로컬 시스템 리졸버의 누출 면을 0으로 만듭니다(53/udp REDIRECT 및 socks5h 체인 연동).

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

// DNS 전달 기본 매개변수.
const (
	defaultDNSForwardAddr   = "127.0.0.1:1053"
	defaultDNSRemoteServer  = "1.1.1.1:53"
	defaultDNSTimeout       = 10 * time.Second
	defaultDNSMaxConcurrent = 64
	// maxUDPDNSResponse는 UDP 응답의 캡슐화 상한(EDNS 일반 1232)입니다. 초과하면 TC 비트를 설정합니다
	// 잘리면 클라이언트는 프로토콜에 따라 TCP로 폴백하여 다시 조회합니다(여전히 체인을 경유).
	maxUDPDNSResponse = 1232
)

// dnsForwardConfig는 DNS 포워더를 구성합니다.
type dnsForwardConfig struct {
	// Addr은 UDP 수신 대기 주소입니다(기본값 127.0.0.1:1053).
	Addr string
	// Remote는 원격 DNS 서버 host:port입니다(기본값 1.1.1.1:53; 도메인도 지원합니다,
	// 체인 다이얼 시 ATYP=0x03으로 업스트림에 넘겨 해석).
	Remote string
	// Dial은 업스트림 프록시 체인을 통해 TCP 연결을 연다(SOCKS5/투명 TCP와 같은 체인 공유).
	Dial func(ctx context.Context, target string) (net.Conn, error)
	// Timeout은 단일 쿼리 예산(기본 10s)입니다.
	Timeout time.Duration
	// MaxConcurrent는 동시 원격 쿼리 수를 제한합니다(기본값 64).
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

// startDNSForwarder는 UDP DNS 포워더를 바인딩하고 시작한다.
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

// handleQuery는 표준 쿼리(QR=0)에만 응답합니다; 응답 패킷은 바로 버립니다(포워딩 반사면 없음).
func (f *dnsForwarder) handleQuery(query []byte, from *net.UDPAddr) {
	if len(query) < 12 {
		return // 패킷이 너무 짧아 유효한 DNS 헤더가 아닙니다.
	}
	if query[2]&0x80 != 0 {
		return // QR=1: 이것은 응답이며 조회가 아닙니다
	}
	select {
	case f.sem <- struct{}{}:
		defer func() { <-f.sem }()
	case <-f.stop:
		return
	default:
		return // 동시성 한계 도달: 쿼리 유실, 클라이언트는 타임아웃에 따라 재시도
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

	// TCP DNS 프레임: 2바이트 길이 접두사 + 메시지.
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

	// UDP 캡슐화 상한: 초과하면 프로토콜에 따라 TC 비트를 설정해 잘라내고, 클라이언트는 TCP로 폴백해 다시 조회합니다(여전히 체인을 경유).
	if len(resp) > maxUDPDNSResponse {
		resp = resp[:maxUDPDNSResponse]
		resp[2] |= 0x02 // TC bit
	}
	_, _ = f.conn.WriteToUDP(resp, from)
}

// readFull은 io.ReadFull의 아주 간단한 인라인 구현(두 군데 읽기만 위해 io를 가져오지 않도록).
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
