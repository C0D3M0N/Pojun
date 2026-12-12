package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/traffic"
)

func fixedEgressInput() taskEgressInput {
	return taskEgressInput{
		CapturedAt:       time.Date(2026, 11, 23, 12, 34, 56, 0, time.UTC),
		BuildVersion:     "0.4.98",
		CaptureEnabled:   true,
		CaptureInjected:  true,
		CaptureEffective: true,
		CAPresent:        true,
		PoolConfigured:   true,
		PoolAvailable:    2,
		PoolStrategy:     "round_robin",
		Roles: map[string]string{
			"worker":    "http://127.0.0.1:8788",
			"planner":   "http://127.0.0.1:8788",
			"mainagent": "http://127.0.0.1:8788",
		},
	}
}

func TestBuildTaskEgressSnapshotCaptureOn(t *testing.T) {
	snap := buildTaskEgressSnapshot(fixedEgressInput())
	if snap.SchemaVersion != 1 || snap.Source != "task_agent_build" {
		t.Fatalf("schema/source = %d/%q", snap.SchemaVersion, snap.Source)
	}
	if !snap.Capture.Enabled || !snap.Capture.Effective || !snap.Capture.CAPresent {
		t.Fatalf("capture 状态错误: %+v", snap.Capture)
	}
	if snap.Egress.Kind != egressKindRecordingProxy {
		t.Fatalf("worker kind = %q, want recording_proxy", snap.Egress.Kind)
	}
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindProxyPool {
		t.Fatalf("upstream = %+v, want proxy_pool", snap.Upstream)
	}
	if !snap.RolesUniform {
		t.Fatal("捕获开启时三角色应一致")
	}
	if got := snap.CapturedAt; got != "2026-11-23T12:34:56Z" {
		t.Fatalf("captured_at = %q", got)
	}
	if snap.Observed.Known || snap.Observed.Reason != "not_observable_at_capture" {
		t.Fatalf("observed = %+v, want explicit unknown", snap.Observed)
	}
}

// 투명 프록시 포워딩 활성화(캡처 비활성) 시 ProxyAddr가 로컬 SOCKS5를 반환: 응답에는 반드시 표시해야 함
// transparent_proxy를 proxy_pool로 잘못 표시하면 안 됨(두 분기는 ProxyAddr 판정 트리에서 인접).
func TestClassifyEgressRouteTransparentProxy(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureEnabled = false
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.TransparentProxy = "socks5://127.0.0.1:1080"
	in.Roles = map[string]string{
		"worker":    "socks5://127.0.0.1:1080",
		"planner":   "socks5://127.0.0.1:1080",
		"mainagent": "socks5://127.0.0.1:1080",
	}
	snap := buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindTransparentProxy {
		t.Fatalf("kind = %q, want transparent_proxy", snap.Egress.Kind)
	}
	if snap.Egress.Address != "socks5://127.0.0.1:1080" {
		t.Fatalf("address = %q", snap.Egress.Address)
	}
	if !snap.RolesUniform {
		t.Fatal("三角色均注入同一本地 SOCKS5，应一致")
	}
}

// 캡처 스위치는 켜져 있지만 traffic 하위 시스템을 사용할 수 없음: '녹화됨'으로 가장할 수 없으며, 역할은 캡처가 꺼진 실제
// 주입 값 분류.
func TestBuildTaskEgressSnapshotCaptureDeclaredNotEffective(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureEnabled = true
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.PoolConfigured = false
	in.PoolAvailable = 0
	in.Roles = map[string]string{"worker": "", "planner": "", "mainagent": ""}
	snap := buildTaskEgressSnapshot(in)
	if !snap.Capture.Enabled || snap.Capture.Effective {
		t.Fatalf("capture = %+v, want enabled && !effective", snap.Capture)
	}
	if snap.Egress.Kind != egressKindDirect {
		t.Fatalf("kind = %q, want direct", snap.Egress.Kind)
	}
	if snap.Upstream != nil {
		t.Fatalf("未生效的记录代理不应有 upstream: %+v", snap.Upstream)
	}
}

// 프록시 주소는 주입되었으나 리스너가 준비되지 않음(포트 점유/시작 실패)을 기록: Agent가 가진 출구는 여전히
// 프록시 주소를 기록하며, 영수증에는 recording_proxy + effective=false를 사실대로 표시해야 하고, 표시해서는 안 된다
// 「녹화 중」. 이는 security 리뷰가 지적한 「traffic != nil이면 녹화가 적용된 것으로 간주」하는 공백입니다.
func TestBuildTaskEgressSnapshotInjectedNotListening(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureInjected = true
	in.CaptureEffective = false
	snap := buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindRecordingProxy {
		t.Fatalf("kind = %q, want recording_proxy（注入的是记录代理地址）", snap.Egress.Kind)
	}
	if !snap.Capture.Enabled || !snap.Capture.Injected || snap.Capture.Effective {
		t.Fatalf("capture = %+v, want enabled && injected && !effective", snap.Capture)
	}
	if !strings.Contains(snap.Capture.Note, "监听未就绪") {
		t.Fatalf("capture note 未说明监听未就绪: %q", snap.Capture.Note)
	}
	if snap.Upstream == nil {
		t.Fatal("已注入记录代理时仍应声明上游策略")
	}
}

// 캡처 켜짐 + 전역 프록시 자격 증명 포함: upstream은 구조적으로 마스킹되어야 하며, 직렬화 후 자격 증명이 없어야 함.
func TestBuildTaskEgressUpstreamRedactsGlobalCredentials(t *testing.T) {
	in := fixedEgressInput()
	in.PoolConfigured = false
	in.PoolAvailable = 0
	in.GlobalProxy = "http://up-user:up-pass@10.0.0.9:3128"
	in.MITMUpstream = "http://up-user:up-pass@10.0.0.9:3128"
	snap := buildTaskEgressSnapshot(in)
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindGlobalProxy {
		t.Fatalf("upstream = %+v, want global_proxy", snap.Upstream)
	}
	if snap.Upstream.Address != "http://10.0.0.9:3128" || !snap.Upstream.HasAuth {
		t.Fatalf("upstream 未脱敏: %+v", snap.Upstream)
	}
	blob, _ := json.Marshal(snap)
	for _, banned := range []string{"up-user", "up-pass", "up-user:up-pass"} {
		if strings.Contains(string(blob), banned) {
			t.Fatalf("快照序列化泄漏上游凭据 %q: %s", banned, blob)
		}
	}
}

// 영속화된 전역 프록시가 시작 시 검증에 실패(MITM 실제 직결): 영수증은 실제 업스트림 기준이어야
// direct로 보고, 한 번도 적용된 적 없는 구성을 '전역 출구 프록시'라고 해서는 안 된다.
func TestBuildTaskEgressUpstreamUsesMITMValueNotPersistedSetting(t *testing.T) {
	in := fixedEgressInput()
	in.PoolConfigured = false
	in.PoolAvailable = 0
	in.GlobalProxy = "http://bad proxy" // 설정에 남아 있는 잘못된 값
	in.MITMUpstream = ""                // traffic은 이를 로드한 적이 없습니다
	snap := buildTaskEgressSnapshot(in)
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindDirect {
		t.Fatalf("upstream = %+v, want direct（MITM 实际直连）", snap.Upstream)
	}
}

func TestBuildTaskEgressSnapshotPoolRolesDiverge(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureEnabled = false
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.Roles = map[string]string{
		"worker":    "http://alice:s3cr3t@10.0.0.5:8080",
		"planner":   "http://bob@10.0.0.6:8080",
		"mainagent": "socks5://10.0.0.7:1080",
	}
	snap := buildTaskEgressSnapshot(in)
	if snap.RolesUniform {
		t.Fatal("三个不同上游应标记 roles_uniform=false")
	}
	if snap.Egress.Kind != egressKindProxyPool || !snap.Egress.HasAuth {
		t.Fatalf("worker route = %+v", snap.Egress)
	}
	if snap.Egress.Address != "http://10.0.0.5:8080" {
		t.Fatalf("worker address 未脱敏: %q", snap.Egress.Address)
	}
	blob, _ := json.Marshal(snap)
	for _, banned := range []string{"alice", "bob", "s3cr3t"} {
		if strings.Contains(string(blob), banned) {
			t.Fatalf("快照泄漏凭据片段 %q: %s", banned, blob)
		}
	}
}

func TestBuildTaskEgressSnapshotStrictBlock(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureEnabled = false
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.PoolConfigured = true
	in.PoolAvailable = 0
	in.StrictEgress = true
	in.GlobalProxy = ""
	in.Roles = map[string]string{
		"worker": strictEgressBlockProxy, "planner": strictEgressBlockProxy, "mainagent": strictEgressBlockProxy,
	}
	snap := buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindStrictBlock {
		t.Fatalf("kind = %q, want strict_block", snap.Egress.Kind)
	}
	if snap.Egress.Address != "" {
		t.Fatalf("严格阻断不应展示哨兵地址: %q", snap.Egress.Address)
	}
}

func TestBuildTaskEgressSnapshotGlobalAndDirect(t *testing.T) {
	in := fixedEgressInput()
	in.CaptureEnabled = false
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.PoolConfigured = false
	in.PoolAvailable = 0
	in.GlobalProxy = "http://user:pw@10.0.0.9:3128"
	in.Roles = map[string]string{
		"worker": "http://user:pw@10.0.0.9:3128", "planner": "http://user:pw@10.0.0.9:3128", "mainagent": "http://user:pw@10.0.0.9:3128",
	}
	snap := buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindGlobalProxy || !snap.Egress.HasAuth || snap.Egress.Address != "http://10.0.0.9:3128" {
		t.Fatalf("global route = %+v", snap.Egress)
	}

	in.GlobalProxy = ""
	in.Roles = map[string]string{"worker": "", "planner": "", "mainagent": ""}
	snap = buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindDirect || snap.Egress.Address != "" {
		t.Fatalf("direct route = %+v", snap.Egress)
	}
}

// 캡처 ON + 풀 전체 서킷 브레이커 + 엄격한 이그레스 + 직접 연결 폴백: 업스트림은 직접 연결(계속 기록됨)이며 엄격 차단은 아닙니다.
func TestBuildTaskEgressUpstreamStrictFallback(t *testing.T) {
	in := fixedEgressInput()
	in.PoolAvailable = 0
	in.StrictEgress = true
	in.DirectRecordFallback = true
	snap := buildTaskEgressSnapshot(in)
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindDirect {
		t.Fatalf("upstream = %+v, want direct", snap.Upstream)
	}
	in.DirectRecordFallback = false
	snap = buildTaskEgressSnapshot(in)
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindStrictBlock {
		t.Fatalf("upstream = %+v, want strict_block", snap.Upstream)
	}
}

func TestBuildTaskEgressSnapshotGlobalWithExhaustedPoolStrict(t *testing.T) {
	// 캡처 꺼짐 + 엄격한 출구 + 풀 전체 서킷 브레이커 + 전역 프록시 존재: Agent 측은 여전히 전역 프록시를 경유
	// (ProxyAddr의 엄격 분기는 전역 프록시가 없을 때만 센티널을 반환한다).
	in := fixedEgressInput()
	in.CaptureEnabled = false
	in.CaptureInjected = false
	in.CaptureEffective = false
	in.CAPresent = false
	in.PoolConfigured = true
	in.PoolAvailable = 0
	in.StrictEgress = true
	in.GlobalProxy = "http://10.0.0.9:3128"
	in.Roles = map[string]string{
		"worker": "http://10.0.0.9:3128", "planner": "http://10.0.0.9:3128", "mainagent": "http://10.0.0.9:3128",
	}
	snap := buildTaskEgressSnapshot(in)
	if snap.Egress.Kind != egressKindGlobalProxy {
		t.Fatalf("kind = %q, want global_proxy", snap.Egress.Kind)
	}
	if snap.Upstream != nil {
		t.Fatalf("捕获关闭不应有 upstream: %+v", snap.Upstream)
	}

	// 캡처가 켜졌을 때와 같은 정책 조합: MITM 훅은 엄격 분기에서 센티널을 직접 반환하며,
	// 전역 프록시가 구성되어 있어도 여기로 폴백하지 않습니다.
	in.CaptureEffective = true
	in.CaptureInjected = true
	in.CAPresent = true
	in.Roles = map[string]string{
		"worker": "http://127.0.0.1:8788", "planner": "http://127.0.0.1:8788", "mainagent": "http://127.0.0.1:8788",
	}
	snap = buildTaskEgressSnapshot(in)
	if snap.Upstream == nil || snap.Upstream.Kind != egressKindStrictBlock {
		t.Fatalf("upstream = %+v, want strict_block", snap.Upstream)
	}
}

func TestRedactEgressProxy(t *testing.T) {
	cases := []struct {
		raw      string
		wantAddr string
		wantHost string
		wantPort string
		wantAuth bool
		wantOK   bool
	}{
		{"http://alice:s3cr3t@10.0.0.1:8080", "http://10.0.0.1:8080", "10.0.0.1", "8080", true, true},
		{"socks5h://bob@[::1]:1080", "socks5h://[::1]:1080", "::1", "1080", true, true},
		{"http://user:pass@host:1/path?token=abc#frag", "http://host:1", "host", "1", true, true},
		{"http://10.0.0.1:8080", "http://10.0.0.1:8080", "10.0.0.1", "8080", false, true},
		{"http://proxy.example", "http://proxy.example", "proxy.example", "", false, true},
		{"", "", "", "", false, true},
		{"://bad", "", "", "", false, false},
		{"not a url", "", "", "", false, false},
	}
	for _, c := range cases {
		ep := redactEgressProxy(c.raw)
		if ep.Address != c.wantAddr || ep.Host != c.wantHost || ep.Port != c.wantPort ||
			ep.HasAuth != c.wantAuth || ep.ParseOK != c.wantOK {
			t.Fatalf("redactEgressProxy(%q) = %+v, want addr=%q host=%q port=%q auth=%v ok=%v",
				c.raw, ep, c.wantAddr, c.wantHost, c.wantPort, c.wantAuth, c.wantOK)
		}
		for _, banned := range []string{"alice", "bob", "s3cr3t", "pass", "token=abc", "not a url", "/path"} {
			if strings.Contains(ep.Address, banned) {
				t.Fatalf("输出泄漏 %q: %q", banned, ep.Address)
			}
		}
		// 전체 구조를 직렬화한 뒤에도 자격 증명 조각이 나타나서는 안 됩니다(새 필드가 원문을 끌고 나오는 것 방지).
		blob, _ := json.Marshal(ep)
		for _, banned := range []string{"alice", "bob", "s3cr3t", "token=abc", "not a url", "/path"} {
			if strings.Contains(string(blob), banned) {
				t.Fatalf("结构序列化泄漏 %q: %s", banned, blob)
			}
		}
	}
}

// 회귀 가드: agentsForTask는 세 번의 ProxyAddr()/ProxyCACert() 호출을 유지해야 합니다
// (worker/planner/mainagent 각 1회). 네 번째가 추가되면 round_robin/random으로 진행됩니다
// 의 풀 커서는 세 역할이 실제로 받는 출구 할당을 바꾸므로 동작 회귀에 해당합니다.
func TestAgentsForTaskCallsProxyAddrExactlyThreeTimes(t *testing.T) {
	src, err := os.ReadFile("task_llm.go")
	if err != nil {
		t.Fatalf("读 task_llm.go: %v", err)
	}
	body := string(src)
	start := strings.Index(body, "func (s *Server) agentsForTask(")
	if start < 0 {
		t.Fatal("找不到 agentsForTask")
	}
	body = body[start:]
	if end := strings.Index(body, "\n}\n"); end > 0 {
		body = body[:end+2] // 함수 본문 종료(최상위 }는 맨 앞 정렬)
	}
	if got := strings.Count(body, "s.m.ProxyAddr()"); got != 3 {
		t.Fatalf("agentsForTask 内 ProxyAddr() 调用 %d 次，必须恰好 3 次", got)
	}
	if got := strings.Count(body, "s.m.ProxyCACert()"); got != 3 {
		t.Fatalf("agentsForTask 内 ProxyCACert() 调用 %d 次，必须恰好 3 次", got)
	}
}

// newEgressTestTraffic는 실제 traffic 인스턴스를 열고(리스닝은 시작하지 않음), 다음와 함께 사용하기 위한
// Manager.ProxyAddr 대조 및 Running() 의미 검증.
func newEgressTestTraffic(t *testing.T) *traffic.Traffic {
	t.Helper()
	tr, err := traffic.Open(t.TempDir(), "127.0.0.1:0")
	if err != nil {
		t.Fatalf("open traffic: %v", err)
	}
	t.Cleanup(func() { _ = tr.Close() })
	return tr
}

// 실제 Manager.ProxyAddr()와 대조: 분류는 실제 주입 값과 일치해야 하며, 단지
// "호출 횟수=3". 판정 트리를 수동으로 복제하는 위험은 업스트림이 분기 순서를 바꾼 뒤 응답이 조용히 거짓을 말하게 된다는 것입니다,
// 이 테스트는 실제 풀/서킷 브레이커/전역 프록시 상태로 한 번 실행해, 분류를 실제 동작에 고정합니다.
func TestClassifyEgressRouteMatchesProxyAddr(t *testing.T) {
	const (
		poolURL   = "http://pool-user:pool-pass@10.0.0.5:8080"
		globalURL = "http://global-user:global-pass@10.0.0.9:3128"
	)
	pool := []traffic.PoolEntry{{URL: poolURL, Name: "p1", Enabled: true, Weight: 1}}
	cases := []struct {
		name       string
		captureOn  bool
		pool       []traffic.PoolEntry
		markBad    bool
		strict     bool
		fallback   bool
		global     string
		wantKind   string
		wantNoAddr bool
	}{
		{name: "capture_on", captureOn: true, pool: pool, wantKind: egressKindRecordingProxy},
		{name: "pool", pool: pool, wantKind: egressKindProxyPool},
		{name: "global", global: globalURL, wantKind: egressKindGlobalProxy},
		{name: "direct", wantKind: egressKindDirect, wantNoAddr: true},
		{name: "pool_broken_not_strict", pool: pool, markBad: true, wantKind: egressKindDirect, wantNoAddr: true},
		{name: "strict_no_global", pool: pool, markBad: true, strict: true, wantKind: egressKindStrictBlock, wantNoAddr: true},
		{name: "strict_with_global", pool: pool, markBad: true, strict: true, global: globalURL, wantKind: egressKindGlobalProxy},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := newEgressTestTraffic(t)
			if len(c.pool) > 0 {
				if err := tr.SetProxyPool(c.pool, "sticky_host"); err != nil {
					t.Fatalf("set pool: %v", err)
				}
				if c.markBad {
					tr.ProxyPoolMarkBad(c.pool[0].URL, time.Hour)
				}
			}
			tr.SetStrictEgress(c.strict)
			tr.SetDirectRecordFallback(c.fallback)
			if c.global != "" {
				if err := tr.SetUpstreamProxy(c.global); err != nil {
					t.Fatalf("set upstream: %v", err)
				}
			}
			m := &Manager{traffic: tr, trafficOn: c.captureOn, globalProxy: c.global}

			addr := m.ProxyAddr() // 실제 판정 트리
			if c.captureOn && addr != tr.ProxyAddr() {
				t.Fatalf("捕获开时 ProxyAddr = %q, want 记录代理 %q", addr, tr.ProxyAddr())
			}
			in := taskEgressInput{
				CaptureEnabled:       c.captureOn,
				CaptureInjected:      c.captureOn,
				CaptureEffective:     false, // 리스닝을 시작하지 않았습니다; 이 테스트는 분류만 검증합니다
				StrictEgress:         tr.StrictEgress(),
				DirectRecordFallback: tr.DirectRecordFallback(),
				PoolConfigured:       tr.ProxyPoolConfigured(),
				PoolAvailable:        tr.ProxyPoolAvailable(),
				PoolStrategy:         tr.ProxyPoolStrategy(),
				GlobalProxy:          c.global,
				MITMUpstream:         tr.UpstreamProxy(),
				Roles:                map[string]string{"worker": addr, "planner": addr, "mainagent": addr},
			}
			snap := buildTaskEgressSnapshot(in)
			if snap.Egress.Kind != c.wantKind {
				t.Fatalf("ProxyAddr=%q 分类为 %q, want %q", addr, snap.Egress.Kind, c.wantKind)
			}
			if c.wantNoAddr && snap.Egress.Address != "" {
				t.Fatalf("无代理场景不应展示地址: %q", snap.Egress.Address)
			}
			if !c.wantNoAddr && snap.Egress.Address == "" {
				t.Fatalf("有代理场景地址为空（addr=%q）", addr)
			}
			blob, _ := json.Marshal(snap)
			for _, banned := range []string{"pool-user", "pool-pass", "global-user", "global-pass"} {
				if strings.Contains(string(blob), banned) {
					t.Fatalf("快照泄漏凭据 %q: %s", banned, blob)
				}
			}
		})
	}
}

// capture.effective는 실제 리스닝을 반영해야 하며, ‘traffic 객체가 존재함’이 아니어야 합니다.
func TestCaptureTaskEgressReflectsListenerLiveness(t *testing.T) {
	tr := newEgressTestTraffic(t)
	m := &Manager{traffic: tr, trafficOn: true}
	s := &Server{m: m}

	snap := s.captureTaskEgress(tr.ProxyAddr(), tr.CACertPath(), tr.ProxyAddr(), tr.CACertPath(), tr.ProxyAddr(), tr.CACertPath())
	if snap == nil {
		t.Fatal("captureTaskEgress = nil")
	}
	if !snap.Capture.Enabled || !snap.Capture.Injected || snap.Capture.Effective {
		t.Fatalf("未启动监听时 capture = %+v, want enabled && injected && !effective", snap.Capture)
	}

	done := make(chan error, 1)
	go func() { done <- tr.Start() }()
	deadline := time.Now().Add(10 * time.Second)
	for !tr.Running() && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if !tr.Running() {
		t.Fatal("记录代理未在 10s 内进入运行状态")
	}
	snap = s.captureTaskEgress(tr.ProxyAddr(), tr.CACertPath(), tr.ProxyAddr(), tr.CACertPath(), tr.ProxyAddr(), tr.CACertPath())
	if !snap.Capture.Effective {
		t.Fatalf("监听中就应 effective: %+v", snap.Capture)
	}
	if !strings.Contains(snap.Capture.Note, "透明隧道") {
		t.Fatalf("capture note 未说明 passthrough 盲区: %q", snap.Capture.Note)
	}

	if err := tr.Close(); err != nil {
		t.Fatalf("close traffic: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("Close 后 Start 未返回")
	}
	if tr.Running() {
		t.Fatal("Close 后 Running 仍为 true")
	}
}

func TestTaskEgressPlatformSurfaces(t *testing.T) {
	p := taskEgressPlatform()
	if len(p.Surfaces) == 0 || p.Note == "" {
		t.Fatal("旁路执行面声明为空")
	}
	byID := map[string]TaskEgressPlatformSurface{}
	for _, s := range p.Surfaces {
		byID[s.ID] = s
	}
	for _, id := range []string{"custom_http_tool", "auth_check", "enrich"} {
		s, ok := byID[id]
		if !ok || s.Egress != "live_proxy_addr" {
			t.Fatalf("%s = %+v, want live_proxy_addr", id, s)
		}
	}
}

func TestTaskEgressUA(t *testing.T) {
	ua := taskEgressUA()
	if ua.TaskLevelOverride != "none" || ua.Observation != "declaration_only" {
		t.Fatalf("ua 语义 = %q/%q", ua.TaskLevelOverride, ua.Observation)
	}
	if len(ua.Surfaces) == 0 {
		t.Fatal("UA 声明表为空")
	}
	byID := map[string]TaskEgressUASurface{}
	for _, s := range ua.Surfaces {
		byID[s.ID] = s
	}
	if got := byID["http_request"]; got.Class != "platform_fixed" || got.Value == "" {
		t.Fatalf("http_request = %+v", got)
	}
	for _, id := range []string{"http_probe", "api_contract", "diff_responses"} {
		got := byID[id]
		if got.Class != "runtime_default" {
			t.Fatalf("%s class = %q, want runtime_default", id, got.Class)
		}
		if got.Value != "" {
			t.Fatalf("%s 不应声明固定 UA: %q", id, got.Value)
		}
	}
}

// Handler 의미론: 401/404/200 built=false/200 built=true; 스냅샷은 그대로 전달.
func TestTaskEgressHandler(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("database unavailable (%v) — skipping", err)
	}
	if m.pg == nil {
		t.Skip("postgres unavailable — skipping")
	}
	td := t.TempDir()
	s := newTestServer(t, context.Background(), m, td, td, td)
	h := s.Handler()
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	task, err := m.CreateTask("egress handler", "goal", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	taskID, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { _ = m.pg.DeleteTask(taskID) })

	do := func(path, token string) (int, map[string]any) {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if token != "" {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, r)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	if code, _ := do("/api/tasks/"+task.ID+"/egress", ""); code != http.StatusUnauthorized {
		t.Fatalf("no auth code = %d, want 401", code)
	}
	if code, _ := do("/api/tasks/999999999/egress", tok); code != http.StatusNotFound {
		t.Fatalf("unknown task code = %d, want 404", code)
	}
	code, out := do("/api/tasks/"+task.ID+"/egress", tok)
	if code != http.StatusOK || out["built"] != false || out["reason"] != "not_built" {
		t.Fatalf("not-built response = %d %v", code, out)
	}

	snap := buildTaskEgressSnapshot(taskEgressInput{
		CapturedAt:       time.Date(2026, 11, 23, 12, 0, 0, 0, time.UTC),
		CaptureEnabled:   false,
		CaptureEffective: false,
		Roles: map[string]string{
			"worker":    "http://user:pw@10.0.0.5:8080",
			"planner":   "http://user:pw@10.0.0.5:8080",
			"mainagent": "http://user:pw@10.0.0.5:8080",
		},
		PoolConfigured: true,
		PoolAvailable:  1,
		PoolStrategy:   "sticky_host",
	})
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatalf("marshal snapshot: %v", err)
	}
	if err := m.pg.SetTaskEgressSnapshot(taskID, raw); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}
	code, out = do("/api/tasks/"+task.ID+"/egress", tok)
	if code != http.StatusOK || out["built"] != true {
		t.Fatalf("built response = %d %v", code, out)
	}
	snapshot, _ := out["snapshot"].(map[string]any)
	egress, _ := snapshot["egress"].(map[string]any)
	if egress["kind"] != "proxy_pool" || egress["address"] != "http://10.0.0.5:8080" {
		t.Fatalf("egress = %v", egress)
	}
	body, _ := json.Marshal(out)
	if bytes.Contains(body, []byte("user:pw")) || bytes.Contains(body, []byte("pw@")) {
		t.Fatalf("响应泄漏代理凭据: %s", body)
	}
}
