package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"
)

// fakeSocks5Upstream는 오케스트레이션 가능한 가짜 업스트림 SOCKS5 서버입니다: greeting에 기록
// 클라이언트가 제공한 메서드, CONNECT 대상(ATYP/host/port), 그다음 설정에 따라 응답합니다.
type fakeSocks5Upstream struct {
	ln           net.Listener
	mu           sync.Mutex
	methods      []byte
	atyp         byte
	host         string
	port         int
	user         string
	pass         string
	selectNoAuth bool // 핸드셰이크 시 no-auth 선택(클라이언트가 user/pass를 제공하더라도)
	rep          byte // CONNECT 응답(기본값 0x00)
	tunneled     [][]byte
}

func newFakeSocks5Upstream(t *testing.T) *fakeSocks5Upstream {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSocks5Upstream{ln: ln, rep: socks5RepSuccess}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeSocks5Upstream) addr() string { return f.ln.Addr().String() }

func (f *fakeSocks5Upstream) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go f.handle(c)
	}
}

func (f *fakeSocks5Upstream) handle(c net.Conn) {
	defer c.Close()
	buf := make([]byte, 1024)
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	if buf[0] != socks5Version {
		return
	}
	methods := make([]byte, int(buf[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	f.mu.Lock()
	f.methods = append([]byte(nil), methods...)
	selNone := f.selectNoAuth
	f.mu.Unlock()

	hasUserPass := false
	for _, m := range methods {
		if m == socks5AuthUserPass {
			hasUserPass = true
		}
	}
	if selNone || !hasUserPass {
		if _, err := c.Write([]byte{socks5Version, socks5AuthNone}); err != nil {
			return
		}
	} else {
		if _, err := c.Write([]byte{socks5Version, socks5AuthUserPass}); err != nil {
			return
		}
		var head [2]byte
		if _, err := io.ReadFull(c, head[:]); err != nil {
			return
		}
		user := make([]byte, int(head[1]))
		if _, err := io.ReadFull(c, user); err != nil {
			return
		}
		var plen [1]byte
		if _, err := io.ReadFull(c, plen[:]); err != nil {
			return
		}
		pass := make([]byte, int(plen[0]))
		if _, err := io.ReadFull(c, pass); err != nil {
			return
		}
		f.mu.Lock()
		f.user, f.pass = string(user), string(pass)
		f.mu.Unlock()
		if _, err := c.Write([]byte{socks5UserPassVer, 0x00}); err != nil {
			return
		}
	}

	if _, err := io.ReadFull(c, buf[:4]); err != nil {
		return
	}
	atyp := buf[3]
	var host string
	switch atyp {
	case socks5AtypIPv4:
		if _, err := io.ReadFull(c, buf[:4]); err != nil {
			return
		}
		host = net.IP(buf[:4]).String()
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(c, l[:]); err != nil {
			return
		}
		n := int(l[0])
		dom := make([]byte, n)
		if _, err := io.ReadFull(c, dom); err != nil {
			return
		}
		host = string(dom)
	case socks5AtypIPv6:
		if _, err := io.ReadFull(c, buf[:16]); err != nil {
			return
		}
		host = net.IP(buf[:16]).String()
	default:
		return
	}
	if _, err := io.ReadFull(c, buf[:2]); err != nil {
		return
	}
	port := int(binary.BigEndian.Uint16(buf[:2]))
	f.mu.Lock()
	f.atyp, f.host, f.port = atyp, host, port
	rep := f.rep
	f.mu.Unlock()

	reply := []byte{socks5Version, rep, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0, 0}
	if _, err := c.Write(reply); err != nil {
		return
	}
	if rep != socks5RepSuccess {
		return
	}
	// 터널: 수신한 바이트를 에코합니다.
	for {
		n, err := c.Read(buf)
		if n > 0 {
			f.mu.Lock()
			f.tunneled = append(f.tunneled, append([]byte(nil), buf[:n]...))
			f.mu.Unlock()
			if _, werr := c.Write(buf[:n]); werr != nil {
				return
			}
		}
		if err != nil {
			return
		}
	}
}

func (f *fakeSocks5Upstream) snapshot() (methods []byte, atyp byte, host string, port int, user, pass string, tunneled [][]byte) {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.methods...), f.atyp, f.host, f.port, f.user, f.pass, f.tunneled
}

func TestNewUpstreamChainParse(t *testing.T) {
	t.Parallel()
	t.Run("empty", func(t *testing.T) {
		if _, err := newUpstreamChain("", time.Second); err == nil {
			t.Fatal("空上游应报错（fail-closed）")
		}
	})
	t.Run("http_scheme_rejected", func(t *testing.T) {
		if _, err := newUpstreamChain("http://127.0.0.1:3128", time.Second); err == nil {
			t.Fatal("http 上游应报错（只支持 socks5）")
		}
	})
	t.Run("missing_port", func(t *testing.T) {
		if _, err := newUpstreamChain("socks5://127.0.0.1", time.Second); err == nil {
			t.Fatal("缺端口应报错")
		}
	})
	t.Run("userpass", func(t *testing.T) {
		c, err := newUpstreamChain("socks5://alice:s3cret@10.0.0.1:1080", time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if c.user != "alice" || c.pass != "s3cret" {
			t.Fatalf("凭据解析错误: user=%q pass=%q", c.user, c.pass)
		}
		if c.addr != "10.0.0.1:1080" {
			t.Fatalf("addr = %q", c.addr)
		}
	})
	t.Run("socks5h_scheme_ok", func(t *testing.T) {
		if _, err := newUpstreamChain("socks5h://10.0.0.1:1080", time.Second); err != nil {
			t.Fatalf("socks5h 应被接受: %v", err)
		}
	})
}

// TestChainDialSendsDomainATYP는 socks5h 의미론의 핵심을 검증합니다: 도메인 대상은 ATYP=0x03을 사용합니다.
// 그대로 업스트림에 전달하며 로컬에서는 파싱하지 않습니다.
func TestChainDialSendsDomainATYP(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	chain, err := newUpstreamChain("socks5://"+up.addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := chain.dial(ctx, "example.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// 터널 에코 검증.
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	buf := make([]byte, 4)
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatal(err)
	}
	if string(buf) != "ping" {
		t.Fatalf("隧道回显 = %q", buf)
	}
	_, atyp, host, port, _, _, _ := up.snapshot()
	if atyp != socks5AtypDomain || host != "example.com" || port != 443 {
		t.Fatalf("上游收到 atyp=%d host=%q port=%d，应为域名直传（socks5h）", atyp, host, port)
	}
}

func TestChainDialSendsIPATYP(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	chain, err := newUpstreamChain("socks5://"+up.addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := chain.dial(ctx, "1.2.3.4:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_, atyp, host, port, _, _, _ := up.snapshot()
	if atyp != socks5AtypIPv4 || host != "1.2.3.4" || port != 80 {
		t.Fatalf("上游收到 atyp=%d host=%q port=%d，应为 IPv4 字面量", atyp, host, port)
	}
}

func TestChainDialUserPassAuth(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	chain, err := newUpstreamChain("socks5://bob:hunter2@"+up.addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := chain.dial(ctx, "example.com:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	_, _, _, _, user, pass, _ := up.snapshot()
	if user != "bob" || pass != "hunter2" {
		t.Fatalf("上游收到凭据 user=%q pass=%q", user, pass)
	}
}

func TestChainDialUpstreamRefused(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	up.mu.Lock()
	up.rep = socks5RepConnectionRefused
	up.mu.Unlock()
	chain, err := newUpstreamChain("socks5://"+up.addr(), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = chain.dial(ctx, "example.com:80")
	if err == nil || !strings.Contains(err.Error(), "拒绝") {
		t.Fatalf("上游拒绝应报错: %v", err)
	}
}

func TestChainDialUpstreamUnreachable(t *testing.T) {
	t.Parallel()
	chain, err := newUpstreamChain("socks5://127.0.0.1:1", 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := chain.dial(ctx, "example.com:80"); err == nil {
		t.Fatal("上游不可达应报错")
	}
}
