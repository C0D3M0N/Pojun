package server

// 투명 프록시 전달의 ProxyAddr 배선 테스트: 활성화되고 준비되면 로컬 SOCKS5를 반환합니다;
// 활성화했지만 시작에 실패하면 fail-closed(센티널)로 처리하고, 절대 직접 연결로 폴백하지 않습니다.

import (
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/chu0119/pojun/egress"
)

// startFakeSocks5Upstream은 최소한의 가짜 업스트림을 시작합니다: greeting/no-auth + CONNECT 완료
// 핸드셰이크하고 연결 유지(대상은 검증하지 않고 Open 이후 체인이 사용 가능한지만 보장).
func startFakeSocks5Upstream(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				buf := make([]byte, 512)
				if _, err := io.ReadFull(conn, buf[:2]); err != nil || buf[0] != 0x05 {
					return
				}
				if _, err := io.ReadFull(conn, buf[:int(buf[1])]); err != nil {
					return
				}
				if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				if _, err := io.ReadFull(conn, buf[:4]); err != nil {
					return
				}
				switch buf[3] {
				case 0x01:
					if _, err := io.ReadFull(conn, buf[:4]); err != nil {
						return
					}
				case 0x03:
					if _, err := io.ReadFull(conn, buf[:1]); err != nil {
						return
					}
					if _, err := io.ReadFull(conn, buf[:int(buf[0])]); err != nil {
						return
					}
				case 0x04:
					if _, err := io.ReadFull(conn, buf[:16]); err != nil {
						return
					}
				}
				if _, err := io.ReadFull(conn, buf[:2]); err != nil {
					return
				}
				_ = binary.BigEndian.Uint16(buf[:2])
				if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()
	return ln.Addr().String()
}

// 투명 프록시 준비됨: ProxyAddr은 로컬 SOCKS5 주소를 반환합니다(socks5 scheme, 호환
// Go http.Transport 등 소비자).
func TestProxyAddrTransparentRunning(t *testing.T) {
	up := startFakeSocks5Upstream(t)
	tp := egress.NewTransparent(egress.TransparentConfig{
		Enabled:      true,
		ListenSocks5: "127.0.0.1:0",
		ListenTCP:    "127.0.0.1:0",
		ListenDNS:    "127.0.0.1:0",
		Upstream:     "socks5://" + up,
	})
	if err := tp.Open(); err != nil {
		t.Fatal(err)
	}
	defer tp.Close()
	m := &Manager{transparent: tp}
	if got := m.ProxyAddr(); got != tp.Socks5URL() {
		t.Fatalf("ProxyAddr = %q，应为本地 SOCKS5 %q", got, tp.Socks5URL())
	}
}

// 투명 프록시가 켜졌지만 시작 실패: fail-closed 센티널, 절대 직접 연결하지 않음(신원 숨김 우선).
func TestProxyAddrTransparentFailClosed(t *testing.T) {
	tp := egress.NewTransparent(egress.TransparentConfig{
		Enabled:      true,
		ListenSocks5: "127.0.0.1:0",
		Upstream:     "", // 업스트림 없음: Open은 반드시 실패
	})
	if err := tp.Open(); err == nil {
		t.Fatal("无上游应启动失败")
	}
	defer tp.Close()
	m := &Manager{transparent: tp}
	if got := m.ProxyAddr(); got != strictEgressBlockProxy {
		t.Fatalf("ProxyAddr = %q，应返回严格出口哨兵（fail-closed）", got)
	}
}

// 투명 프록시 미사용: 동작 불변(전역 프록시로 폴백하는 등 기존 분기).
func TestProxyAddrWithoutTransparentUnchanged(t *testing.T) {
	m := &Manager{globalProxy: "http://10.0.0.1:3128"}
	if got := m.ProxyAddr(); got != "http://10.0.0.1:3128" {
		t.Fatalf("ProxyAddr = %q", got)
	}
}
