package egress

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"testing"
	"time"
)

// remoteAddrConn은 net.Conn을 감싸 negotiateAuth가 클라이언트가 지정된 주소에서 온 것으로 믿게 한다.
type remoteAddrConn struct {
	net.Conn
	remote net.Addr
}

func (c remoteAddrConn) RemoteAddr() net.Addr { return c.remote }

func writeAndReadRequest(t *testing.T, data []byte) (cmd byte, host string, port int, rep byte) {
	t.Helper()
	c, s := net.Pipe()
	go func() {
		_, _ = c.Write(data)
		_ = c.Close()
	}()
	cmd, host, port, rep = readSOCKS5Request(s)
	_ = s.Close()
	return
}

func TestReadSOCKS5Request(t *testing.T) {
	t.Parallel()

	t.Run("ipv4_connect", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4, 10, 0, 0, 1, 0x00, 0x50}
		cmd, host, port, rep := writeAndReadRequest(t, pkt)
		if cmd != socks5CmdConnect || host != "10.0.0.1" || port != 80 || rep != socks5RepSuccess {
			t.Fatalf("cmd=%d host=%q port=%d rep=%d", cmd, host, port, rep)
		}
	})

	t.Run("domain_connect", func(t *testing.T) {
		domain := []byte("example.com")
		pkt := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(domain))}
		pkt = append(pkt, domain...)
		pkt = append(pkt, 0x01, 0xBB) // 443
		_, host, port, rep := writeAndReadRequest(t, pkt)
		if host != "example.com" || port != 443 || rep != socks5RepSuccess {
			t.Fatalf("host=%q port=%d rep=%d", host, port, rep)
		}
	})

	t.Run("ipv6_connect", func(t *testing.T) {
		pkt := make([]byte, 4+16+2)
		pkt[0] = socks5Version
		pkt[1] = socks5CmdConnect
		pkt[3] = socks5AtypIPv6
		copy(pkt[4:20], net.IPv6loopback)
		binary.BigEndian.PutUint16(pkt[20:22], 8080)
		_, host, port, rep := writeAndReadRequest(t, pkt)
		if host != "::1" || port != 8080 || rep != socks5RepSuccess {
			t.Fatalf("host=%q port=%d rep=%d", host, port, rep)
		}
	})

	t.Run("bad_version", func(t *testing.T) {
		pkt := []byte{0x04, socks5CmdConnect, 0x00, socks5AtypIPv4, 10, 0, 0, 1, 0x00, 0x50}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep == socks5RepSuccess {
			t.Fatal("坏版本应失败")
		}
	})

	t.Run("unsupported_atyp", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdConnect, 0x00, 0x09, 0, 0, 0, 1, 0x00, 0x50}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep != socks5RepAtypNotSupported {
			t.Fatalf("rep = 0x%02x", rep)
		}
	})

	t.Run("empty_domain", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, 0}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep == socks5RepSuccess {
			t.Fatal("空域名应失败")
		}
	})

	t.Run("bind_unsupported", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdBind, 0x00, socks5AtypIPv4, 10, 0, 0, 1, 0x00, 0x50}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep != socks5RepCmdNotSupported {
			t.Fatalf("rep = 0x%02x，BIND 应 0x07", rep)
		}
	})

	t.Run("udp_associate_unsupported", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0x00, 0x00}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep != socks5RepCmdNotSupported {
			t.Fatalf("rep = 0x%02x，UDP ASSOCIATE 应 0x07（范围最小）", rep)
		}
	})

	t.Run("port_zero", func(t *testing.T) {
		pkt := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4, 10, 0, 0, 1, 0x00, 0x00}
		if _, _, _, rep := writeAndReadRequest(t, pkt); rep == socks5RepSuccess {
			t.Fatal("端口 0 应失败")
		}
	})

	t.Run("short_read", func(t *testing.T) {
		if _, _, _, rep := writeAndReadRequest(t, []byte{socks5Version, socks5CmdConnect}); rep == socks5RepSuccess {
			t.Fatal("短读应失败")
		}
	})
}

func TestWriteSOCKS5Reply(t *testing.T) {
	t.Parallel()

	readReply := func(t *testing.T, rep byte, bindAddr net.Addr) []byte {
		t.Helper()
		c, s := net.Pipe()
		done := make(chan []byte, 1)
		go func() {
			data, _ := io.ReadAll(c)
			done <- data
		}()
		_ = writeSOCKS5Reply(s, rep, bindAddr)
		_ = s.Close()
		return <-done
	}

	t.Run("tcp_addr_ipv4", func(t *testing.T) {
		data := readReply(t, socks5RepSuccess, &net.TCPAddr{IP: net.IPv4(10, 0, 0, 1), Port: 8080})
		if len(data) != 10 {
			t.Fatalf("len = %d", len(data))
		}
		if data[0] != socks5Version || data[1] != socks5RepSuccess || data[3] != socks5AtypIPv4 {
			t.Fatalf("header: %v", data[:4])
		}
		if port := binary.BigEndian.Uint16(data[8:10]); port != 8080 {
			t.Fatalf("port = %d", port)
		}
	})

	t.Run("nil_addr", func(t *testing.T) {
		data := readReply(t, socks5RepGeneralFailure, nil)
		if len(data) != 10 || data[1] != socks5RepGeneralFailure {
			t.Fatalf("len=%d rep=0x%02x", len(data), data[1])
		}
	})
}

func TestNegotiateAuth(t *testing.T) {
	t.Parallel()

	negotiate := func(t *testing.T, s *socks5Server, remote net.Addr, methods []byte, user, pass string) (selected byte, ok bool) {
		t.Helper()
		server, client := net.Pipe()
		defer server.Close()
		defer client.Close()
		_ = client.SetDeadline(time.Now().Add(5 * time.Second))
		done := make(chan bool, 1)
		go func() {
			done <- s.negotiateAuth(remoteAddrConn{Conn: server, remote: remote})
		}()
		if _, err := client.Write(append([]byte{socks5Version, byte(len(methods))}, methods...)); err != nil {
			t.Fatalf("写 greeting: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(client, sel[:]); err != nil {
			t.Fatalf("读方法选择: %v", err)
		}
		if sel[1] == socks5AuthUserPass {
			msg := []byte{socks5UserPassVer, byte(len(user))}
			msg = append(msg, user...)
			msg = append(msg, byte(len(pass)))
			msg = append(msg, pass...)
			if _, err := client.Write(msg); err != nil {
				t.Fatalf("写凭据: %v", err)
			}
			var resp [2]byte
			if _, err := io.ReadFull(client, resp[:]); err != nil {
				t.Fatalf("读认证应答: %v", err)
			}
		}
		return sel[1], <-done
	}

	t.Run("non_loopback_refused", func(t *testing.T) {
		s := &socks5Server{}
		remote := &net.TCPAddr{IP: net.ParseIP("203.0.113.7"), Port: 40000}
		sel, ok := negotiate(t, s, remote, []byte{socks5AuthNone, socks5AuthUserPass}, "a", "b")
		if ok || sel != socks5AuthNoAccept {
			t.Fatalf("非回环客户端 selected=%#x ok=%v，应 0xFF 拒绝", sel, ok)
		}
	})

	t.Run("loopback_userpass_any", func(t *testing.T) {
		s := &socks5Server{}
		remote := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 40000}
		sel, ok := negotiate(t, s, remote, []byte{socks5AuthNone, socks5AuthUserPass}, "anyone", "anything")
		if !ok || sel != socks5AuthUserPass {
			t.Fatalf("回环 userpass selected=%#x ok=%v", sel, ok)
		}
	})

	t.Run("loopback_noauth", func(t *testing.T) {
		s := &socks5Server{}
		remote := &net.TCPAddr{IP: net.ParseIP("::1"), Port: 40000}
		sel, ok := negotiate(t, s, remote, []byte{socks5AuthNone}, "", "")
		if !ok || sel != socks5AuthNone {
			t.Fatalf("回环 noauth selected=%#x ok=%v", sel, ok)
		}
	})
}

// TestSOCKS5ConnectRelay 엔드투엔드: 실제 수신 대기 → 클라이언트 핸드셰이크+CONNECT(도메인) →
// Dial은 원본 도메인을 수신(socks5h: 로컬에서 해석하지 않음) → 양방향 데이터 에코.
func TestSOCKS5ConnectRelay(t *testing.T) {
	t.Parallel()

	// 가짜 업스트림 측: net.Pipe 반대편에서 에코 처리.
	var gotTarget string
	echoReady := make(chan struct{})
	dial := func(_ context.Context, target string) (net.Conn, error) {
		gotTarget = target
		upstream, echo := net.Pipe()
		go func() {
			close(echoReady)
			buf := make([]byte, 1024)
			for {
				n, err := echo.Read(buf)
				if n > 0 {
					_, _ = echo.Write(buf[:n])
				}
				if err != nil {
					return
				}
			}
		}()
		return upstream, nil
	}

	srv, err := startSOCKS5(SOCKS5Config{
		Addr:             "127.0.0.1:0",
		HandshakeTimeout: 5 * time.Second,
		DialTimeout:      5 * time.Second,
		IdleTimeout:      10 * time.Second,
		Dial:             dial,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()

	client, err := net.Dial("tcp", srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	// greeting: no-auth
	if _, err := client.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
		t.Fatal(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(client, sel[:]); err != nil {
		t.Fatal(err)
	}
	if sel[1] != socks5AuthNone {
		t.Fatalf("方法选择 = 0x%02x", sel[1])
	}
	// CONNECT example.com:80(도메인——서버는 로컬에서 해석하면 안 됨)
	domain := "example.com"
	req := []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(domain))}
	req = append(req, domain...)
	req = append(req, 0x00, 0x50)
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(client, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != socks5RepSuccess {
		t.Fatalf("CONNECT 应答 = 0x%02x", rep[1])
	}
	<-echoReady
	if gotTarget != "example.com:80" {
		t.Fatalf("Dial 收到 %q，应为原始域名（socks5h 语义）", gotTarget)
	}
	if _, err := client.Write([]byte("hello-via-socks5")); err != nil {
		t.Fatal(err)
	}
	echo := make([]byte, 16)
	if _, err := io.ReadFull(client, echo); err != nil {
		t.Fatal(err)
	}
	if string(echo) != "hello-via-socks5" {
		t.Fatalf("回显 = %q", echo)
	}
}

// TestSOCKS5UDPAssociateRejected 엔드투엔드 확인: UDP ASSOCIATE가 0x07 반환.
func TestSOCKS5UDPAssociateRejected(t *testing.T) {
	t.Parallel()
	srv, err := startSOCKS5(SOCKS5Config{Addr: "127.0.0.1:0", HandshakeTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	defer srv.Close()
	client, err := net.Dial("tcp", srv.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := client.Write([]byte{socks5Version, 1, socks5AuthNone}); err != nil {
		t.Fatal(err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(client, sel[:]); err != nil {
		t.Fatal(err)
	}
	req := []byte{socks5Version, socks5CmdUDPAssociate, 0x00, socks5AtypIPv4, 0, 0, 0, 0, 0x00, 0x00}
	if _, err := client.Write(req); err != nil {
		t.Fatal(err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(client, rep[:]); err != nil {
		t.Fatal(err)
	}
	if rep[1] != socks5RepCmdNotSupported {
		t.Fatalf("UDP ASSOCIATE 应答 = 0x%02x，应 0x07", rep[1])
	}
}
