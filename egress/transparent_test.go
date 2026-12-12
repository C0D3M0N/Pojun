package egress

import (
	"net"
	"strings"
	"testing"
)

func TestTransparentConfigDefaults(t *testing.T) {
	t.Parallel()
	cfg := TransparentConfig{}.withDefaults()
	if cfg.ListenSocks5 != defaultSocks5Addr {
		t.Fatalf("listen_socks5 = %q", cfg.ListenSocks5)
	}
	if cfg.ListenTCP != defaultTransparentTCPAddr {
		t.Fatalf("listen_tcp = %q", cfg.ListenTCP)
	}
	if cfg.ListenDNS != defaultDNSForwardAddr {
		t.Fatalf("listen_dns = %q", cfg.ListenDNS)
	}
	if cfg.RemoteDNS != defaultDNSRemoteServer {
		t.Fatalf("remote_dns = %q", cfg.RemoteDNS)
	}
	if cfg.MaxConcurrent != defaultSocks5MaxConcurrent {
		t.Fatalf("max_concurrent = %d", cfg.MaxConcurrent)
	}
	if cfg.DNSTimeout != defaultDNSTimeout {
		t.Fatalf("dns_timeout = %v", cfg.DNSTimeout)
	}
	if len(cfg.ExcludeCIDRs) != 3 {
		t.Fatalf("默认豁免网段 = %v，应含 RFC1918 三段", cfg.ExcludeCIDRs)
	}
}

// TestTransparentOpenClose 전체 체인: 가짜 업스트림 socks5 → Open(이 플랫폼이 SOCKS5를 띄우고 +
// DNS 전달; Linux에서만 추가로 투명 TCP 시작) → Running/주소 읽기 가능 → Close 회수.
func TestTransparentOpenClose(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		Enabled:       true,
		ListenSocks5:  "127.0.0.1:0",
		ListenTCP:     "127.0.0.1:0",
		ListenDNS:     "127.0.0.1:0",
		Upstream:      "socks5://" + up.addr(),
		RemoteDNS:     "1.1.1.1:53",
		MaxConcurrent: 8,
	})
	if err := tp.Open(); err != nil {
		t.Fatal(err)
	}
	if !tp.Running() {
		t.Fatal("Open 成功后 Running 应为 true")
	}
	if tp.LastError() != nil {
		t.Fatalf("LastError = %v", tp.LastError())
	}
	if !strings.HasPrefix(tp.Socks5URL(), "socks5://") {
		t.Fatalf("Socks5URL = %q", tp.Socks5URL())
	}
	if tp.Socks5Addr() == "" {
		t.Fatal("Socks5Addr 为空")
	}
	if err := tp.Close(); err != nil {
		t.Fatal(err)
	}
	if tp.Running() {
		t.Fatal("Close 后 Running 应为 false")
	}
	// 핸들은 반복해서 Open할 수 있습니다(재시작 의미).
	if err := tp.Open(); err != nil {
		t.Fatalf("重新 Open 失败: %v", err)
	}
	_ = tp.Close()
}

// TestTransparentOpenFailClosed: 업스트림이 비었거나 파싱할 수 없을 때 Open 실패, Running=false
// ——호출자(ProxyAddr)는 이를 근거로 센티널 실패를 주입하며, 절대 직접 연결하지 않는다. 업스트림 도달 가능성은 시작 시점에
// 프로브(SOCKS5에는 헬스 체크 엔드포인트 없음): 업스트림 다운 시 각 CONNECT가 다이얼 단계에서 실패하며,
// 요청도 동일하게 실패합니다(누수 없음). 다만 직접 연결로 폴백하지 않을 뿐입니다.
func TestTransparentOpenFailClosed(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name     string
		upstream string
	}{
		{"empty", ""},
		{"http_scheme", "http://127.0.0.1:3128"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			tp := NewTransparent(TransparentConfig{
				Enabled:      true,
				ListenSocks5: "127.0.0.1:0",
				ListenTCP:    "127.0.0.1:0",
				ListenDNS:    "127.0.0.1:0",
				Upstream:     tc.upstream,
			})
			if err := tp.Open(); err == nil {
				t.Fatal("应失败（fail-closed）")
			}
			if tp.Running() {
				t.Fatal("失败后 Running 应为 false")
			}
			if tp.LastError() == nil {
				t.Fatal("失败原因应可读")
			}
			_ = tp.Close()
		})
	}
}

// TestTransparentLoopGuard 자체 루프 방지 판정: 업스트림 및 리스닝 주소가 적중하면 폐기합니다.
func TestTransparentLoopGuard(t *testing.T) {
	t.Parallel()
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		ListenSocks5: "127.0.0.1:1080",
		ListenTCP:    "127.0.0.1:1081",
		ListenDNS:    "127.0.0.1:1053",
		Upstream:     "socks5://" + up.addr(),
	})
	guard := tp.loopGuard()
	upHost, upPortStr, err := net.SplitHostPort(up.addr())
	if err != nil {
		t.Fatal(err)
	}
	upPort := atoi(t, upPortStr)
	if !guard(net.ParseIP(upHost), upPort) {
		t.Fatal("指向上游端口的连接应被丢弃（防拨号环）")
	}
	if !guard(net.IPv4(127, 0, 0, 1), 1080) {
		t.Fatal("指向 SOCKS5 监听端口的连接应被丢弃")
	}
	if !guard(net.IPv4(127, 0, 0, 1), 1081) {
		t.Fatal("指向透明 TCP 监听端口的连接应被丢弃")
	}
	if guard(net.IPv4(203, 0, 113, 9), 443) {
		t.Fatal("正常目标不应被丢弃")
	}
}

func atoi(t *testing.T, s string) int {
	t.Helper()
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			t.Fatalf("非数字端口: %q", s)
		}
		n = n*10 + int(c-'0')
	}
	return n
}

// TestTransparentOpenIgnoresApplyIPTablesOnNonLinux는 컴파일 시에만 경로 존재를 보장하며;
// 비 Linux에서 ApplyIPTables=true는 Open을 실패하게 해서는 안 됩니다(규칙은 Linux에서만 적용됨).
func TestTransparentOpenIgnoresApplyIPTablesOnNonLinux(t *testing.T) {
	t.Parallel()
	if tproxySupported {
		t.Skip("Linux 上 apply_iptables 走真实 iptables，需要 root，CI 不覆盖")
	}
	up := newFakeSocks5Upstream(t)
	tp := NewTransparent(TransparentConfig{
		Enabled:       true,
		ListenSocks5:  "127.0.0.1:0",
		ListenTCP:     "127.0.0.1:0",
		ListenDNS:     "127.0.0.1:0",
		Upstream:      "socks5://" + up.addr(),
		ApplyIPTables: true,
	})
	if err := tp.Open(); err != nil {
		t.Fatalf("非 Linux 平台 apply_iptables 应被忽略而不是失败: %v", err)
	}
	_ = tp.Close()
}
