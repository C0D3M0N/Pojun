package egress

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"
)

// fakeTCPDNS는 가짜 원격 DNS 서버입니다: TCP DNS 프레임(2바이트 길이 접두사 + 패킷)을 수신하고,
// 쿼리를 기록하고 구성에 따라 응답합니다(기본적으로 쿼리를 에코하고 QR 비트를 설정).
type fakeTCPDNS struct {
	ln        net.Listener
	queries   chan []byte
	responder func(query []byte) []byte
}

func newFakeTCPDNS(t *testing.T, responder func(query []byte) []byte) *fakeTCPDNS {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeTCPDNS{
		ln:        ln,
		queries:   make(chan []byte, 8),
		responder: responder,
	}
	go f.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeTCPDNS) addr() string { return f.ln.Addr().String() }

func (f *fakeTCPDNS) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		go func(conn net.Conn) {
			defer conn.Close()
			var lenBuf [2]byte
			if _, err := readFull(conn, lenBuf[:]); err != nil {
				return
			}
			n := int(lenBuf[0])<<8 | int(lenBuf[1])
			query := make([]byte, n)
			if _, err := readFull(conn, query); err != nil {
				return
			}
			f.queries <- query
			resp := f.responder(query)
			frame := []byte{byte(len(resp) >> 8), byte(len(resp))}
			frame = append(frame, resp...)
			_, _ = conn.Write(frame)
		}(c)
	}
}

// buildDNSQuery는 최소 DNS 쿼리를 구성합니다(헤더 12바이트 + 질문 1개: example.com A).
func buildDNSQuery(id uint16) []byte {
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], id)
	binary.BigEndian.PutUint16(q[4:6], 1) // QDCOUNT=1
	// 문제: example.com A IN
	label := func(out []byte, s string) []byte {
		start := 0
		for i := 0; i < len(s); i++ {
			if s[i] == '.' {
				out = append(out, byte(i-start))
				out = append(out, s[start:i]...)
				start = i + 1
			}
		}
		out = append(out, byte(len(s)-start))
		out = append(out, s[start:]...)
		return append(out, 0)
	}
	q = label(q, "example.com")
	q = binary.BigEndian.AppendUint16(q, 1) // QTYPE A
	q = binary.BigEndian.AppendUint16(q, 1) // QCLASS IN
	return q
}

// echoResponder는 쿼리를 에코하고 QR 위치 1로 설정함(합법적인 최소 응답 형태, 테스트는 전달만 확인).
func echoResponder(query []byte) []byte {
	resp := append([]byte(nil), query...)
	resp[2] |= 0x80
	return resp
}

func startTestDNSForwarder(t *testing.T, remote string) *dnsForwarder {
	t.Helper()
	f, err := startDNSForwarder(dnsForwardConfig{
		Addr:   "127.0.0.1:0",
		Remote: remote,
		Dial: func(ctx context.Context, target string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, "tcp", target)
		},
		Timeout:       5 * time.Second,
		MaxConcurrent: 16,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = f.Close() })
	return f
}

// TestDNSForwardUDPToTCP 검증: UDP 쿼리가 TCP DNS 원격지로 완전히 전달되고, 응답이 에코됨
// 클라이언트까지 도달하며 ID가 일치합니다.
func TestDNSForwardUDPToTCP(t *testing.T) {
	t.Parallel()
	fake := newFakeTCPDNS(t, echoResponder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	query := buildDNSQuery(0xBEEF)
	if _, err := client.Write(query); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 4096)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	resp = resp[:n]
	if len(resp) < 12 {
		t.Fatalf("应答过短: %d 字节", len(resp))
	}
	if binary.BigEndian.Uint16(resp[0:2]) != 0xBEEF {
		t.Fatalf("应答 ID = 0x%04x，应回显查询 ID", binary.BigEndian.Uint16(resp[0:2]))
	}
	if resp[2]&0x80 == 0 {
		t.Fatal("应答未置 QR 位（搬运的是查询而非应答）")
	}
	select {
	case got := <-fake.queries:
		if string(got) != string(query) {
			t.Fatal("远端收到的查询与客户端发送的不一致")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("远端 DNS 未收到查询")
	}
}

// TestDNSForwardDropsResponses는 쿼리에만 응답하고(QR=0); QR=1인 패킷은 그대로 버립니다.
func TestDNSForwardDropsResponses(t *testing.T) {
	t.Parallel()
	fake := newFakeTCPDNS(t, echoResponder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	response := buildDNSQuery(0x1234)
	response[2] |= 0x80 // QR=1: 이것은 응답입니다
	if _, err := client.Write(response); err != nil {
		t.Fatal(err)
	}
	_ = client.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 1024)
	if _, err := client.Read(buf); err == nil {
		t.Fatal("QR=1 的报文不应被转发/应答")
	}
	select {
	case <-fake.queries:
		t.Fatal("远端不应收到 QR=1 的报文")
	default:
	}
}

// TestDNSForwardTruncatesOversizedResponse는 응답이 UDP 캡슐화 상한을 넘으면 잘라내고 설정합니다
// TC 비트(클라이언트는 프로토콜에 따라 TCP로 폴백해 재조회).
func TestDNSForwardTruncatesOversizedResponse(t *testing.T) {
	t.Parallel()
	responder := func(query []byte) []byte {
		resp := echoResponder(query)
		pad := make([]byte, maxUDPDNSResponse+512)
		return append(resp, pad...)
	}
	fake := newFakeTCPDNS(t, responder)
	fwd := startTestDNSForwarder(t, fake.addr())

	client, err := net.Dial("udp", fwd.addr())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	_ = client.SetDeadline(time.Now().Add(10 * time.Second))

	if _, err := client.Write(buildDNSQuery(0x0007)); err != nil {
		t.Fatal(err)
	}
	resp := make([]byte, 65535)
	n, err := client.Read(resp)
	if err != nil {
		t.Fatal(err)
	}
	resp = resp[:n]
	if len(resp) != maxUDPDNSResponse {
		t.Fatalf("截断长度 = %d，应等于上限 %d", len(resp), maxUDPDNSResponse)
	}
	if resp[2]&0x02 == 0 {
		t.Fatal("截断应答未置 TC 位")
	}
}
