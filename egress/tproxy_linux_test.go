//go:build linux

package egress

import (
	"net"
	"testing"
	"time"
)

// TestOriginalDstIPv4ClosedConnFails: 닫힌 연결에서 getsockopt는 반드시 실패합니다
// (EBADF), Linux 구현이 실제로 커널 경로를 타고 오류를 올바르게 반환하는지 검증합니다.
// 주의: 실제 REDIRECT 의미(커널이 conntrack을 재작성한 뒤 SO_ORIGINAL_DST가 원본을 반환)
// 대상) root + iptables가 필요하며 CI에서는 다루지 않습니다 — 정확성은 코드 리뷰와 실제 기기 자체 테스트를 기준으로 합니다
// （docs/투명 프록시 전달.md의 자체 테스트 장을 참고）。
func TestOriginalDstIPv4ClosedConnFails(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	done := make(chan net.Conn, 1)
	go func() {
		c, err := ln.Accept()
		if err == nil {
			done <- c
		} else {
			close(done)
		}
	}()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	_ = client.Close()
	var server net.Conn
	select {
	case server = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("accept 超时")
	}
	if server == nil {
		t.Fatal("accept 失败")
	}
	_ = server.Close()
	if _, _, err := originalDstIPv4(server); err == nil {
		t.Fatal("已关闭连接上 SO_ORIGINAL_DST 应报错")
	}
}
