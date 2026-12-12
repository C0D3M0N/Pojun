package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTLSUrls(t *testing.T) {
	urls := tlsURLs(":8787")
	if len(urls) == 0 {
		t.Fatal("应至少给出一个访问地址")
	}
	for _, u := range urls {
		if !strings.HasPrefix(u, "https://") || !strings.HasSuffix(u, ":8787") {
			t.Fatalf("地址格式错误: %s", u)
		}
		if strings.Contains(u, "127.0.0.1") || strings.Contains(u, "[::1]") {
			t.Fatalf("不应包含回环地址: %s", u)
		}
	}
	if tlsURLs("bad") != nil {
		t.Fatal("无端口应返回 nil")
	}
}

func TestSchemeForTLS(t *testing.T) {
	if got := schemeForTLS("off", true); got != "http" {
		t.Fatalf("off 应为 http，得到 %q", got)
	}
	if got := schemeForTLS("acme", false); got != "http" {
		t.Fatalf("证书未生效（回落明文）应为 http，得到 %q", got)
	}
	if got := schemeForTLS("selfsigned", true); got != "https" {
		t.Fatalf("TLS 已生效应为 https，得到 %q", got)
	}
	if got := tlsURLsWithScheme(":9000", "http"); len(got) == 0 || !strings.HasPrefix(got[0], "http://") || !strings.HasSuffix(got[0], ":9000") {
		t.Fatalf("http urls=%v", got)
	}
}

func TestIsHostdUnavailable(t *testing.T) {
	if isHostdUnavailable(nil) {
		t.Fatal("nil 不应判为不可用")
	}
	if !isHostdUnavailable(errors.New("dial unix /run/pojun/hostd.sock: connect: no such file or directory")) {
		t.Fatal("缺少 socket 应判为不可用")
	}
	if isHostdUnavailable(errors.New("宿主助手返回 HTTP 500")) {
		t.Fatal("业务错误不应被吞掉")
	}
}

func TestSecurityHeadersHSTSGate(t *testing.T) {
	old := tlsHSTS.Load()
	defer tlsHSTS.Store(old)

	h := securityHeaders(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.TLS = &tls.ConnectionState{}
	w := httptest.NewRecorder()
	tlsHSTS.Store(true)
	h.ServeHTTP(w, req)
	if w.Header().Get("Strict-Transport-Security") == "" {
		t.Fatal("开启时应下发 HSTS")
	}

	w = httptest.NewRecorder()
	tlsHSTS.Store(false)
	h.ServeHTTP(w, req)
	if got := w.Header().Get("Strict-Transport-Security"); got != "" {
		t.Fatalf("关闭时不应下发 HSTS，得到 %q", got)
	}

	// 평문 요청은 절대 내려보내지 않습니다.
	w = httptest.NewRecorder()
	tlsHSTS.Store(true)
	plain := httptest.NewRequest(http.MethodGet, "/", nil)
	h.ServeHTTP(w, plain)
	if w.Header().Get("Strict-Transport-Security") != "" {
		t.Fatal("明文请求不应下发 HSTS")
	}
}

func TestTLSSaveSkipsTrialBindOnRuntimeAddr(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)

	// 실제 포트 하나를 점유하고 이를 “현재 실행 주소”로 선언하여 -addr과 저장된 설정이 불일치하는 상황을 시뮬레이션
	// 상태 페이지: 입력란에 실행 주소가 표시되며, 사용자가 HSTS만 수정해도 해당 주소가 전체 제출됩니다.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	addr := ln.Addr().String()
	s.SetTLSRuntime(addr)

	body := fmt.Sprintf(`{"mode":"selfsigned","https_addr":%q}`, addr)
	req := httptest.NewRequest(http.MethodPost, "/api/tls/settings", strings.NewReader(body))
	w := httptest.NewRecorder()
	s.tlsSaveSettings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("保存设置应跳过对运行地址的试绑，得到 %d: %s", w.Code, w.Body.String())
	}

	// 역방향 보호: 실제로 점유되어 있으면서 실행 주소는 아닌 포트를 제출해도 여전히 400이어야 하며 롤백해야 합니다.
	ln2, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen2: %v", err)
	}
	defer ln2.Close()
	before := s.TLSSettings().HTTPSAddr
	body2 := fmt.Sprintf(`{"mode":"selfsigned","https_addr":%q}`, ln2.Addr().String())
	req2 := httptest.NewRequest(http.MethodPost, "/api/tls/settings", strings.NewReader(body2))
	w2 := httptest.NewRecorder()
	s.tlsSaveSettings(w2, req2)
	if w2.Code != http.StatusBadRequest {
		t.Fatalf("占用端口应 400，得到 %d: %s", w2.Code, w2.Body.String())
	}
	if after := s.TLSSettings().HTTPSAddr; after != before {
		t.Fatalf("失败后应回滚地址：before=%s after=%s", before, after)
	}
}

// HTTPS는 명시적 opt-in입니다: tls_mode가 없으면 off를 유지하고, 업그레이드 시 자동으로 활성화하지 않습니다.
// selfsigned를 명시적으로 저장한 후(PUT /api/tls/settings 또는 POST /api/tls/selfsigned)
// 재시작/Ensure 시에만 인증서를 생성하며, -tls=off는 이번 프로세스에만 적용되고 DB에 기록하지 않습니다.
func TestTLSDefaultsOffUntilExplicitlyEnabled(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 공유 테스트 DB에 다른 테스트 케이스가 Server를 만들어 TLS 설정이 이미 있을 수 있으니 먼저 정리하세요.
	if _, err := m.pg.Exec(`DELETE FROM settings WHERE key IN ($1,$2,$3,$4,$5,$6,$7)`,
		settingTLSMode, settingTLSAddr, settingTLSHSTS, settingTLSSANs,
		settingTLSFirewallAuto, settingTLSACME, "tls_migration_https_v1"); err != nil {
		t.Fatalf("清理设置: %v", err)
	}
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	if got := s.TLSSettings().Mode; got != "off" {
		t.Fatalf("默认应为 off（纯 HTTP），得到 %q", got)
	}
	if _, ok, _ := m.pg.GetSetting("tls_migration_https_v1"); ok {
		t.Fatal("不应再写入自动启用迁移标记")
	}
	if addr := s.TLSEffectiveAddr("127.0.0.1:9999"); addr != "127.0.0.1:9999" {
		t.Fatalf("off 模式应沿用 -addr，得到 %q", addr)
	}

	// 명시적 PUT 설정(설정 페이지 '설정 저장') → DB 저장, 재시작 후에도 selfsigned 유지.
	req := httptest.NewRequest(http.MethodPut, "/api/tls/settings", strings.NewReader(`{"mode":"selfsigned"}`))
	w := httptest.NewRecorder()
	s.tlsSaveSettings(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("保存 selfsigned 失败: %d %s", w.Code, w.Body.String())
	}
	if got := s.TLSSettings().Mode; got != "selfsigned" {
		t.Fatalf("保存后应为 selfsigned，得到 %q", got)
	}
	s2 := newTestServer(t, context.Background(), m, td, td, td)
	if got := s2.TLSSettings().Mode; got != "selfsigned" {
		t.Fatalf("显式启用后重启应保持 selfsigned，得到 %q", got)
	}
	// 메인 프로그램은 리스닝 전에 EnsureTLS를 호출합니다: 자체 서명 인증서는 이때 생성됩니다.
	s2.EnsureTLS(context.Background())
	if info := s2.TLSManager().CertInfo(); info == nil || info.Source != "selfsigned" {
		t.Fatalf("显式启用后应生成自签证书，得到 %+v", info)
	}

	// 설정 페이지의 「HTTPS 사용(자체 서명)」 버튼은 POST /api/tls/selfsigned를 호출해 즉시 생성하고 DB에 저장합니다.
	s3 := newTestServer(t, context.Background(), m, td, td, td)
	req2 := httptest.NewRequest(http.MethodPost, "/api/tls/selfsigned", strings.NewReader(`{"sans":[]}`))
	w2 := httptest.NewRecorder()
	s3.tlsSelfSigned(w2, req2)
	if w2.Code != http.StatusOK {
		t.Fatalf("selfsigned 端点失败: %d %s", w2.Code, w2.Body.String())
	}
	if info := s3.TLSManager().CertInfo(); info == nil || info.Source != "selfsigned" {
		t.Fatalf("一键启用后应有自签证书，得到 %+v", info)
	}

	// -tls=off 탈출 밸브: 메모리만 덮어쓰고, DB의 selfsigned는 그대로 유지됩니다.
	if err := s3.OverrideTLSMode("off"); err != nil {
		t.Fatal(err)
	}
	if got := s3.TLSSettings().Mode; got != "off" {
		t.Fatalf("override 后应为 off，得到 %q", got)
	}
	if v, _, _ := m.pg.GetSetting(settingTLSMode); v != "selfsigned" {
		t.Fatalf("override 不应写库，库中 mode=%q", v)
	}
	if addr := s3.TLSEffectiveAddr("127.0.0.1:9999"); addr != "127.0.0.1:9999" {
		t.Fatalf("override off 后应沿用 -addr，得到 %q", addr)
	}
	// EnsureTLS는 off에서 메모리 인증서를 비우고, main은 평문 리스닝을 사용합니다.
	s3.EnsureTLS(context.Background())
	if info := s3.TLSManager().CertInfo(); info != nil {
		t.Fatalf("off 模式不应持有证书，得到 %+v", info)
	}
}
