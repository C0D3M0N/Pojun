package proxyprobe

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// socks5HandshakeServer는 최소 SOCKS5 서버를 띄운다: 핸드셰이크를 완료한 뒤 요청을 에코해
// 하나의 HTTP 응답. 클라이언트가 실제로 SOCKS 터널을 통과했고 조용히 직접 연결하지 않았는지 검증하는 데 사용.
func socks5HandshakeServer(t *testing.T, seen *string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				head := make([]byte, 2)
				if _, err := io.ReadFull(c, head); err != nil {
					return
				}
				methods := make([]byte, head[1])
				if _, err := io.ReadFull(c, methods); err != nil {
					return
				}
				c.Write([]byte{0x05, 0x00}) // 「인증 없음」 선택
				req := make([]byte, 4)
				if _, err := io.ReadFull(c, req); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					b := make([]byte, 4)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				case 0x03:
					l := make([]byte, 1)
					io.ReadFull(c, l)
					b := make([]byte, l[0])
					io.ReadFull(c, b)
					host = string(b)
				case 0x04:
					b := make([]byte, 16)
					io.ReadFull(c, b)
					host = net.IP(b).String()
				}
				portBuf := make([]byte, 2)
				io.ReadFull(c, portBuf)
				port := int(binary.BigEndian.Uint16(portBuf))
				if seen != nil {
					*seen = net.JoinHostPort(host, itoa(port))
				}
				c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
				buf := make([]byte, 1024)
				c.Read(buf)
				body := "SOCKS-OK"
				c.Write([]byte("HTTP/1.1 200 OK\r\nContent-Length: " + itoa(len(body)) +
					"\r\nConnection: close\r\n\r\n" + body))
			}(c)
		}
	}()
	return ln
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b []byte
	for n > 0 {
		b = append([]byte{byte('0' + n%10)}, b...)
		n /= 10
	}
	return string(b)
}

// socks5://는 SOCKS 터널을 반드시 설정해야 합니다.
// 회귀 배경: 원래 http.ProxyURL만 썼는데 socks5://를 넣으면
// "unsupported protocol scheme"——사용자가 socks 프록시를 입력했지만 다운로드는 여전히 실패.
func TestProbeSocks5UsesTunnel(t *testing.T) {
	var seen string
	ln := socks5HandshakeServer(t, &seen)
	res := Probe(context.Background(), "socks5://"+ln.Addr().String(),
		"http://example.test/whatever", "")
	if !res.OK {
		t.Fatalf("经 socks5 代理应判为可用: %s", res.Error)
	}
	if !strings.HasPrefix(seen, "example.test:") {
		t.Errorf("SOCKS 服务器应看到目标主机名 example.test,看到 %q", seen)
	}
	if res.Scheme != "socks5" {
		t.Errorf("scheme 应为 socks5,得到 %q", res.Scheme)
	}
}

// socks5h도 SOCKS를 거쳐야 합니다(h = DNS 해석도 프록시에 맡김).
func TestProbeSocks5hUsesTunnel(t *testing.T) {
	var seen string
	ln := socks5HandshakeServer(t, &seen)
	res := Probe(context.Background(), "socks5h://"+ln.Addr().String(), "http://example.test/x", "")
	if !res.OK {
		t.Fatalf("经 socks5h 代理应判为可用: %s", res.Error)
	}
	if !strings.HasPrefix(seen, "example.test:") {
		t.Errorf("socks5h 应把主机名原样交给代理,看到 %q", seen)
	}
}

// http 프록시는 여전히 CONNECT 사용, socks 분기 추가로 깨지면 안 됨.
func TestClientForHTTPProxySetsProxy(t *testing.T) {
	c, err := ClientFor("http://127.0.0.1:1/", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatal("transport 类型不对")
	}
	if tr.Proxy == nil {
		t.Error("http 代理应当设置 tr.Proxy")
	}
	u, err := tr.Proxy(&http.Request{URL: &url.URL{Scheme: "https", Host: "x.test"}})
	if err != nil {
		t.Fatal(err)
	}
	if u == nil || u.Host != "127.0.0.1:1" {
		t.Errorf("http 代理应生效,得到 %v", u)
	}
}

// Normalize는 사용자가 아무렇게나 적은 형식을 표준 URL로 보완합니다.
func TestNormalize(t *testing.T) {
	cases := map[string]string{
		"":                          "",
		"10.0.0.14:7897":            "http://10.0.0.14:7897",
		"10.0.0.14:7897/":           "http://10.0.0.14:7897",
		"http://10.0.0.14:7897":     "http://10.0.0.14:7897",
		"socks5://h:1080":           "socks5://h:1080",
		"socks5h://h:1080":          "socks5h://h:1080",
		"  http://u:p@h:1080  ":     "http://u:p@h:1080",
		"\"http://10.0.0.14:7897\"": "http://10.0.0.14:7897",
	}
	for in, want := range cases {
		if got := Normalize(in); got != want {
			t.Errorf("Normalize(%q) = %q,期望 %q", in, got, want)
		}
	}
}

// Validate는 알 수 없는 프로토콜과 포트가 빠진 주소를 거부합니다.
func TestValidate(t *testing.T) {
	if _, err := Validate(""); err != nil {
		t.Errorf("空串应通过(直连): %v", err)
	}
	for _, ok := range []string{
		"http://10.0.0.14:7897",
		"https://h:443",
		"socks5://h:1080",
		"socks5h://h:1080",
		"http://user:pass@10.0.0.14:7897",
	} {
		if _, err := Validate(ok); err != nil {
			t.Errorf("Validate(%q) 应通过: %v", ok, err)
		}
	}
	for _, bad := range []string{
		"ss://h:1080",      // 지원되지 않는 프로토콜
		"vless://h:1080",   // 지원되지 않는 프로토콜
		"http://h",         // 포트 누락
		"http://:7897",     // 호스트 누락
		"http://h:7897\nx", // 줄바꿈 포함(argv 주입 지점으로 처리됨)
	} {
		if _, err := Validate(bad); err == nil {
			t.Errorf("Validate(%q) 应报错", bad)
		}
	}
}

// 프록시에 도달할 수 없을 때 멈추면 안 됨: 빠르게 실패하고 실행 가능한 힌트를 줘야 함.
func TestProbeUnreachableProxyFailsFast(t *testing.T) {
	start := time.Now()
	res := Probe(context.Background(), "socks5://127.0.0.1:1", "http://x.test/", "")
	if res.OK {
		t.Error("不可达的代理应判为不可用")
	}
	if res.Error == "" {
		t.Error("应给出错误信息")
	}
	if res.Hint == "" {
		t.Error("应给出修复提示")
	}
	if time.Since(start) > 25*time.Second {
		t.Errorf("探测耗时过长: %v", time.Since(start))
	}
}

// 빈 프록시 = 직접 연결, 사용 가능으로 판정하고 설명합니다.
func TestProbeEmptyProxyIsDirect(t *testing.T) {
	res := Probe(context.Background(), "", "", "")
	if !res.OK {
		t.Error("空代理应判为可用(直连)")
	}
	if res.Hint == "" {
		t.Error("应说明这是直连")
	}
}
