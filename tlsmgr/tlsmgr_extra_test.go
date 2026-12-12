package tlsmgr

// 보충 테스트: ACME 챌린지의 HTTP-01 서비스와 방화벽 임대(전부 오프라인, 실제 CA에 접속하지 않음),
// 인증서 핫 리로드. 핵심 동작(자체 서명 SAN/가져오기 검증/스니핑/리다이렉트/갱신 판정)은 tlsmgr_test.go에 있습니다.

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestHTTP01ProviderServesToken(t *testing.T) {
	p := newHTTP01Provider()
	if err := p.Present(context.Background(), "panel.example.com", "tok-1", "key-auth-1"); err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok-1", nil)
	w := httptest.NewRecorder()
	p.ServeHTTP(w, req)
	if w.Code != http.StatusOK || w.Body.String() != "key-auth-1" {
		t.Fatalf("code=%d body=%q", w.Code, w.Body.String())
	}
	// 알 수 없는 token / 기타 경로는 모두 404이며, 다른 곳의 내용을 챌린지 응답으로 사용하면 안 됩니다.
	for _, path := range []string{"/.well-known/acme-challenge/missing", "/api/health"} {
		w = httptest.NewRecorder()
		p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if w.Code != http.StatusNotFound {
			t.Errorf("%s: code=%d", path, w.Code)
		}
	}
	_ = p.CleanUp(context.Background(), "panel.example.com", "tok-1", "key-auth-1")
	w = httptest.NewRecorder()
	p.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/.well-known/acme-challenge/tok-1", nil))
	if w.Code != http.StatusNotFound {
		t.Fatalf("清理后 token 应失效，code=%d", w.Code)
	}
}

type fakeFirewall struct {
	mu     sync.Mutex
	opens  []int
	closed []string
	fail   error
}

func (f *fakeFirewall) Open(_ context.Context, port int, _ time.Duration) (string, bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return "", false, f.fail
	}
	f.opens = append(f.opens, port)
	return "lease-1", true, nil
}

func (f *fakeFirewall) Close(_ context.Context, leaseID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.closed = append(f.closed, leaseID)
	return nil
}

func TestStartChallengeOpensAndClosesFirewallLease(t *testing.T) {
	m := newTestManager(t)
	fw := &fakeFirewall{}
	m.SetFirewall(fw)
	if err := m.ApplySettings(Settings{Mode: ModeACME, HTTPSAddr: ":8787", FirewallAuto: true}); err != nil {
		t.Fatal(err)
	}
	// 127.0.0.1:0에서 대기: 실제 80 포트를 선점하지 않고, 방화벽은 80 기준으로 집계.
	cfg := NormalizeACME(ACMEConfig{
		Identifiers: []string{"panel.example.com"}, Email: "a@example.com",
		Challenge: "http-01", HTTPAddr: "127.0.0.1:0",
	})
	stop, err := m.startChallenge(context.Background(), cfg, newHTTP01Provider())
	if err != nil {
		t.Fatalf("startChallenge: %v", err)
	}
	fw.mu.Lock()
	if len(fw.opens) != 1 || fw.opens[0] != 80 {
		t.Fatalf("应按 80 端口申请放行，得到 %v", fw.opens)
	}
	fw.mu.Unlock()
	stop()
	fw.mu.Lock()
	defer fw.mu.Unlock()
	if len(fw.closed) != 1 || fw.closed[0] != "lease-1" {
		t.Fatalf("stop 应撤销租约，得到 %v", fw.closed)
	}
}

// 방화벽 허용 실패 시 요청은 규칙을 변경하기 전에 중단되어야 합니다: 그렇지 않으면 '포트가 여전히 차단되어 있을 수 있음'을 안고
// 잘못 가정해 주문하면 Let's Encrypt 오리진 타임아웃 후 사용자는 뭉뚱그려진 검증 실패만 보게 됩니다.
func TestStartChallengeFirewallErrorAborts(t *testing.T) {
	m := newTestManager(t)
	m.SetFirewall(&fakeFirewall{fail: errors.New("permission denied")})
	if err := m.ApplySettings(Settings{Mode: ModeACME, HTTPSAddr: ":8787", FirewallAuto: true}); err != nil {
		t.Fatal(err)
	}
	cfg := NormalizeACME(ACMEConfig{
		Identifiers: []string{"panel.example.com"}, Email: "a@example.com",
		Challenge: "http-01", HTTPAddr: "127.0.0.1:0",
	})
	if _, err := m.startChallenge(context.Background(), cfg, newHTTP01Provider()); err == nil ||
		!strings.Contains(err.Error(), "permission denied") {
		t.Fatalf("防火墙失败应中止申请，得到 %v", err)
	}
}

// Host 화이트리스트 밖의 원격 평문 요청을 공격자 도메인으로 301할 수 없어야 함; 명시적으로 설정한 와일드카드는 적용되어야 함.
func TestRedirectHandlerWildcardAllowlist(t *testing.T) {
	h := RedirectHandler(http.NotFoundHandler(), ":8787", "*.example.com")
	req := httptest.NewRequest(http.MethodGet, "http://panel.example.com/x", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Host = "panel.example.com"
	w := httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusMovedPermanently || w.Header().Get("Location") != "https://panel.example.com:8787/x" {
		t.Fatalf("通配符主机应 301，code=%d loc=%q", w.Code, w.Header().Get("Location"))
	}
	// 접미사 위장(evilexample.com)은 *.example.com에 매칭되면 안 됩니다.
	req = httptest.NewRequest(http.MethodGet, "http://evilexample.com/x", nil)
	req.RemoteAddr = "203.0.113.9:5555"
	req.Host = "evilexample.com"
	w = httptest.NewRecorder()
	h.ServeHTTP(w, req)
	if w.Code != http.StatusBadRequest {
		t.Fatalf("后缀伪装应拒绝，code=%d loc=%q", w.Code, w.Header().Get("Location"))
	}
}

// 새 인증서를 가져오면 즉시 적용(핫 로드), 재시작 불필요; key.pem은 반드시 0600이어야 한다.
func TestImportHotReloadsAndKeyIsRestrictive(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.GenerateSelfSigned([]string{"old.example.test"}); err != nil {
		t.Fatal(err)
	}
	old := m.CertInfo()
	certPEM, keyPEM := mustPair(t, time.Now().Add(-time.Hour), time.Now().Add(48*time.Hour))
	info, err := m.Import(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	if old.NotAfter.Equal(info.NotAfter) {
		t.Fatal("导入后应换成新证书")
	}
	pair, err := m.GetCertificate(nil)
	if err != nil || pair == nil || pair.Leaf == nil {
		t.Fatalf("GetCertificate: %v", err)
	}
	if !pair.Leaf.NotAfter.Equal(info.NotAfter) {
		t.Fatalf("热加载未生效：leaf=%v info=%v", pair.Leaf.NotAfter, info.NotAfter)
	}
	if os.PathSeparator == '\\' {
		return // Windows는 POSIX 파일 모드를 유지하지 않는다
	}
	fi, err := os.Stat(m.path("key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		t.Fatalf("私钥权限过宽: %v", fi.Mode().Perm())
	}
}

// 초 단위 검사: 인증서/개인 키가 실제로 TLS 핸드셰이크를 완료할 수 있는지(GetCertificate가 반환한 pair 사용 가능).
func TestGetCertificateCompletesHandshake(t *testing.T) {
	m := newTestManager(t)
	if _, err := m.GenerateSelfSigned([]string{"127.0.0.1"}); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		tc := tls.Server(conn, &tls.Config{GetCertificate: m.GetCertificate, MinVersion: tls.VersionTLS12})
		_ = tc.Handshake()
		_ = tc.Close()
	}()
	client, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if len(client.ConnectionState().PeerCertificates) == 0 {
		t.Fatal("服务端未出示证书")
	}
	_ = client.Close()
}
