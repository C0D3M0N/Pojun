package listener

import (
	"fmt"
	"net"
	"testing"
	"time"
)

// 세션 수가 상한에 도달하면 무한히 늘리지 말고 반드시 제거해야 하며, 닫힌 세션을 우선 제거합니다.
func TestAppendSessionCapsAndEvictsClosed(t *testing.T) {
	l := &Listener{}
	for i := 0; i < MaxSessionsPerListener; i++ {
		l.appendSession(&Session{ID: fmt.Sprintf("s%d", i), Open: false})
	}
	l.appendSession(&Session{ID: "newest", Open: true})
	snap := l.Snapshot()
	if len(snap) != MaxSessionsPerListener {
		t.Fatalf("sessions=%d，应恒为 %d", len(snap), MaxSessionsPerListener)
	}
	if snap[0].ID != "newest" {
		t.Fatalf("快照应按时间倒序，最新在前，实际首条 %q", snap[0].ID)
	}
	for _, s := range snap {
		if s.ID == "s0" {
			t.Fatal("最老的已关闭会话应先被淘汰")
		}
	}
}

// 모두 열려 있으면 가장 오래된 항목을 제거하고 연결을 끊어 세션과 goroutine의 이중 누수를 막는다.
func TestAppendSessionEvictsOpenAndClosesConn(t *testing.T) {
	l := &Listener{}
	peer, openConn := net.Pipe()
	defer peer.Close()
	victim := &Session{ID: "victim", Open: true, conn: openConn}
	l.appendSession(victim) // 가장 오래된 항목이며, 연결이 있습니다
	for i := 0; i < MaxSessionsPerListener-1; i++ {
		l.appendSession(&Session{ID: fmt.Sprintf("open%d", i), Open: true})
	}
	l.appendSession(&Session{ID: "newest", Open: true})

	// 제거된 세션의 연결은 반드시 이미 닫혀 있어야 합니다: 피어 읽기는 계속 차단되지 않고 즉시 실패합니다.
	_ = peer.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, err := peer.Read(buf); err == nil {
		t.Fatal("被淘汰会话的连接应已关闭")
	}
	snap := l.Snapshot()
	if len(snap) != MaxSessionsPerListener {
		t.Fatalf("sessions=%d，应恒为 %d", len(snap), MaxSessionsPerListener)
	}
	for _, s := range snap {
		if s.ID == "victim" {
			t.Fatal("最老的开着会话应被淘汰")
		}
	}
}
