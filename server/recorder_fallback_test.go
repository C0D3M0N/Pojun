package server

import (
	"fmt"
	"net"
	"strings"
	"testing"

	"github.com/chu0119/pojun/traffic"
)

// 녹화 포트가 사용 중이면 반드시 다른 포트로 바꿔야 한다: 기존 구현은 녹화 프록시가 바로 시작 실패하게 만들고 도구는 여전히 ...
// ProxyAddr을 가리키며, 모든 대상 요청이 connection refused이고 트래픽이 없습니다.
func TestChooseRecorderAddrSkipsBusyPort(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	busy := ln.Addr().(*net.TCPAddr).Port
	got := chooseRecorderAddr(fmt.Sprintf("127.0.0.1:%d", busy))
	if got == fmt.Sprintf("127.0.0.1:%d", busy) {
		t.Fatalf("chooseRecorderAddr kept the busy port %s", got)
	}
	host, _, err := net.SplitHostPort(got)
	if err != nil || host != "127.0.0.1" {
		t.Fatalf("unexpected addr %q (%v)", got, err)
	}
}

func TestSameProxyEndpoint(t *testing.T) {
	cases := []struct {
		a, b string
		want bool
	}{
		{"http://127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"http://localhost:8788", "http://127.0.0.1:8788", true},
		{"http://user:pass@127.0.0.1:8788", "http://127.0.0.1:8788", true},
		{"http://127.0.0.1:8789", "http://127.0.0.1:8788", false},
		{"http://10.0.0.1:8788", "http://127.0.0.1:8788", false},
		{"", "http://127.0.0.1:8788", false},
		{"http://[::1]:8788", "http://127.0.0.1:8788", true},
	}
	for _, c := range cases {
		if got := sameProxyEndpoint(c.a, c.b); got != c.want {
			t.Errorf("sameProxyEndpoint(%q,%q)=%v want %v", c.a, c.b, got, c.want)
		}
	}
}

// 녹화 프록시 시작에 실패하면 아웃바운드는 반드시 풀/전역으로 폴백해야 합니다(아무도 수신 대기하지 않는 ProxyAddr을 계속 가리키지 않도록).
func TestProxyAddrFallsBackWhenRecorderDown(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr, globalProxy: "127.0.0.1:7897"}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != "127.0.0.1:7897" {
		t.Fatalf("recorder down should fall back to global, got %q", got)
	}
	if m.RecorderReady() {
		t.Fatal("recorder should not be ready when marked down")
	}
}

// 녹화 불가, 풀/전역 출구 없음, 엄격 모드 켜짐: 반드시 fail-closed(센티널 주소)여야 하며 직접 연결하면 안 됨.
func TestProxyAddrRecorderDownStrictBlocksWithoutExit(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetStrictEgress(true)
	m := &Manager{trafficOn: true, traffic: tr}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != strictEgressBlockProxy {
		t.Fatalf("strict + recorder down + no exit should block, got %q", got)
	}
}

// 녹화를 사용할 수 없지만 전역 프록시가 설정된 경우, 엄격 모드는 전역 프록시 사용을 허용한다(실제 IP를 누출하지 않음).
func TestProxyAddrRecorderDownStrictUsesGlobal(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	tr.SetStrictEgress(true)
	m := &Manager{trafficOn: true, traffic: tr, globalProxy: "127.0.0.1:7897"}
	m.recorderDown.Store(true)
	if got := m.ProxyAddr(); got != "127.0.0.1:7897" {
		t.Fatalf("strict should use configured global proxy, got %q", got)
	}
}

// 녹화 프록시가 정상일 때 ProxyAddr 동작은 그대로입니다: 여전히 녹화 주소를 반환합니다(기본 동작 변화 없음).
func TestProxyAddrRecorderHealthyUnchanged(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr}
	if got := m.ProxyAddr(); got != tr.ProxyAddr() {
		t.Fatalf("healthy recorder should keep ProxyAddr, got %q want %q", got, tr.ProxyAddr())
	}
	if !m.RecorderReady() {
		t.Fatal("recorder should be ready by default")
	}
	if !strings.HasPrefix(m.RecorderAddr(), "http://127.0.0.1:") {
		t.Fatalf("RecorderAddr unexpected: %q", m.RecorderAddr())
	}
}

// 프록시 풀 항목/전역 프록시가 녹화 프록시 자신을 가리키면 반드시 루프백으로 판정되어야 함.
func TestProxyLoopsToRecorder(t *testing.T) {
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Skipf("traffic unavailable (%v)", err)
	}
	t.Cleanup(func() { tr.Close() })
	m := &Manager{trafficOn: true, traffic: tr}
	s := &Server{m: m}
	rec := m.RecorderAddr()
	hostPort := strings.TrimPrefix(rec, "http://")
	if !s.proxyLoopsToRecorder(rec) || !s.proxyLoopsToRecorder(hostPort) {
		t.Fatalf("recorder addr %q / %q should be detected as loop", rec, hostPort)
	}
	if s.proxyLoopsToRecorder("http://127.0.0.1:9") {
		t.Fatal("unrelated proxy must not be flagged as loop")
	}
}
