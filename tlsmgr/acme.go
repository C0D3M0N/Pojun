package tlsmgr

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v5/acme"
	"github.com/go-acme/lego/v5/certcrypto"
	"github.com/go-acme/lego/v5/certificate"
	"github.com/go-acme/lego/v5/challenge/tlsalpn01"
	"github.com/go-acme/lego/v5/lego"
	"github.com/go-acme/lego/v5/registration"
	"golang.org/x/net/idna"
)

// NormalizeACME trims and deduplicates identifiers/email/challenge.
// It is exported so the API layer can persist exactly what will be requested.
func NormalizeACME(c ACMEConfig) ACMEConfig {
	seen := map[string]bool{}
	ids := make([]string, 0, len(c.Identifiers))
	for _, raw := range c.Identifiers {
		id := normalizeIdentifier(raw)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		ids = append(ids, id)
	}
	c.Identifiers = ids
	c.Email = strings.TrimSpace(c.Email)
	c.Challenge = strings.ToLower(strings.TrimSpace(c.Challenge))
	if c.Challenge == "" {
		c.Challenge = "http-01"
	}
	c.HTTPAddr = strings.TrimSpace(c.HTTPAddr)
	c.TLSAddr = strings.TrimSpace(c.TLSAddr)
	return c
}

// normalizeIdentifier는 식별자를 ACME에 제출할 형식으로 정규화: 끝점 제거, IP는 별도 분기
// 표준 표기, 도메인은 소문자 punycode로 변환. ACME/CSR은 ASCII IA5String만 허용하므로 바로 제출
// 중국어 도메인은 발급 단계에서 "SAN dNSName is malformed"를 보고합니다; 대소문자/끝점 불일치도 또한
// certMatchesIdentifiers가 '식별자가 변경됨'으로 판정하게 하여 반복적으로 재주문하게 만듭니다.
func normalizeIdentifier(id string) string {
	id = strings.TrimSuffix(strings.TrimSpace(id), ".")
	if id == "" {
		return ""
	}
	if ip := net.ParseIP(id); ip != nil {
		return ip.String()
	}
	if ascii, err := idna.Lookup.ToASCII(id); err == nil && ascii != "" {
		id = ascii
	}
	return strings.ToLower(id)
}

// validateACME checks identifiers, email, challenge and ports.
func validateACME(c ACMEConfig) error {
	if len(c.Identifiers) == 0 {
		return errors.New("IP 또는 도메인이 하나 이상 필요합니다")
	}
	if len(c.Identifiers) > 25 {
		return errors.New("식별자 최대 25개")
	}
	ipCount, domainCount := 0, 0
	for _, id := range c.Identifiers {
		id = strings.TrimSpace(id)
		if id == "" {
			return errors.New("식별자는 비워 둘 수 없습니다")
		}
		if net.ParseIP(id) != nil {
			ipCount++
		} else {
			domainCount++
		}
		if net.ParseIP(id) == nil {
			if numericDotted(id) {
				return fmt.Errorf("잘못된 IP 주소: %s", id)
			}
			if strings.HasPrefix(id, "*.") {
				return fmt.Errorf("와일드카드는 지원되지 않습니다(HTTP-01/TLS-ALPN-01 검증 불가): %s", id)
			}
			if strings.Contains(id, ":") {
				return fmt.Errorf("식별자에 포트를 포함하지 마세요: %s", id)
			}
			if strings.Contains(id, "_") {
				return fmt.Errorf("식별자에는 밑줄을 포함할 수 없습니다: %s", id)
			}
			if !validDNSName(id) {
				return fmt.Errorf("유효하지 않은 IP/도메인: %s", id)
			}
		}
	}
	// LE의 IP 인증서는 shortlived profile을 사용하며, 도메인 인증서와는 두 개의 발급 경로다; 섞어 입력하면
	// 전체 주문이 IP 인증서로 처리되고 도메인 부분은 거부되었습니다(사용자가 페이지에서 보는 것은 "합법적인 식별자를 입력했는데 전체 주문이 실패"입니다).
	if ipCount > 0 && domainCount > 0 {
		return errors.New("IP와 도메인은 같은 신청에 혼합할 수 없습니다: 분리하여 신청하세요(IP 인증서는 shortlived 사용, 유효 기간 약 6일)")
	}
	email := strings.TrimSpace(c.Email)
	if email == "" {
		return errors.New("ACME에는 유효한 이메일이 필요합니다")
	}
	if addr, err := mail.ParseAddress(email); err != nil || addr.Address != email {
		return fmt.Errorf("ACME 이메일이 유효하지 않습니다: %s", email)
	}
	switch c.Challenge {
	case "", "http-01":
		if c.HTTPAddr == "" {
			c.HTTPAddr = ":80"
		}
		if h, _, err := net.SplitHostPort(c.HTTPAddr); err != nil {
			return fmt.Errorf("HTTP-01 수신 주소가 유효하지 않습니다(host:port 필요, 예: :80): %w", err)
		} else if h == "localhost" {
			return errors.New("HTTP-01은 localhost/루프백 주소에 바인딩할 수 없습니다(Let's Encrypt가 공인 인터넷에서 원본에 접속).")
		} else if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return errors.New("HTTP-01은 루프백 주소에 바인딩할 수 없습니다(Let's Encrypt가 공인망에서 원본으로 접속).")
		}
		if p := acmePort(c.HTTPAddr, 80); p != 80 {
			return fmt.Errorf("HTTP-01은 80 포트만 수신할 수 있습니다(Let's Encrypt는 항상 80에서 원본으로 접속), 현재 %d", p)
		}
	case "tls-alpn-01":
		if c.TLSAddr == "" {
			c.TLSAddr = ":443"
		}
		if h, _, err := net.SplitHostPort(c.TLSAddr); err != nil {
			return fmt.Errorf("TLS-ALPN-01 리스닝 주소가 유효하지 않습니다(host:port 필요, 예: :443): %w", err)
		} else if h == "localhost" {
			return errors.New("TLS-ALPN-01은 localhost/루프백 주소에 바인딩할 수 없습니다(Let's Encrypt는 공인 인터넷에서 원본으로 접속)")
		} else if ip := net.ParseIP(h); ip != nil && ip.IsLoopback() {
			return errors.New("TLS-ALPN-01은 루프백 주소에 바인딩할 수 없습니다 (Let's Encrypt가 공용 네트워크에서 원본으로 접속)")
		}
		if p := acmePort(c.TLSAddr, 443); p != 443 {
			return fmt.Errorf("TLS-ALPN-01은 443 포트만 수신할 수 있습니다. 현재 %d", p)
		}
	default:
		return fmt.Errorf("지원되지 않는 챌린지 방식: %s", c.Challenge)
	}
	return nil
}

// acmeProfile returns the required profile: IP identifiers need shortlived.
func acmeProfile(ids []string) string {
	for _, id := range ids {
		if net.ParseIP(strings.TrimSpace(id)) != nil {
			return "shortlived"
		}
	}
	return ""
}

func acmePort(addr string, def int) int {
	if _, p, err := net.SplitHostPort(addr); err == nil {
		if n, err := net.LookupPort("tcp", p); err == nil && n > 0 {
			return n
		}
	}
	return def
}

// IssueACME obtains a new certificate. It starts a temporary challenge listener
// (and optionally opens the host firewall) and closes both before returning.
func (m *Manager) IssueACME(ctx context.Context, cfg ACMEConfig) (CertInfo, error) {
	cfg = NormalizeACME(cfg)
	if err := validateACME(cfg); err != nil {
		return CertInfo{}, err
	}
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	return m.obtainACME(ctx, cfg)
}

func (m *Manager) obtainACME(ctx context.Context, cfg ACMEConfig) (CertInfo, error) {
	ctx, cancel := context.WithCancel(ctx)
	m.setACMECancel(cancel)
	defer m.clearACMECancel()
	defer cancel()
	m.setRunning(true)
	defer m.setRunning(false)
	provider := newHTTP01Provider()
	stop, err := m.startChallenge(ctx, cfg, provider)
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	defer stop()

	client, err := m.acmeClient(ctx, cfg)
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	if cfg.Challenge == "tls-alpn-01" {
		host, port := splitAddr(cfg.TLSAddr, ":443")
		if err := client.Challenge.SetTLSALPN01Provider(tlsalpn01.NewProviderServer(host, port)); err != nil {
			m.setLastErr(err.Error())
			return CertInfo{}, err
		}
	} else {
		if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
			m.setLastErr(err.Error())
			return CertInfo{}, err
		}
	}
	res, err := client.Certificate.Obtain(ctx, acmeObtainRequest(cfg))
	if err != nil {
		m.setLastErr("ACME 신청 실패: " + err.Error())
		return CertInfo{}, fmt.Errorf("ACME 신청 실패: %w", err)
	}
	info, err := m.installPair(res.Certificate, res.PrivateKey, "acme")
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	m.setLastErr("")
	m.setNext(nextRenewTime(info))
	return info, nil
}

func acmeObtainRequest(cfg ACMEConfig) certificate.ObtainRequest {
	return certificate.ObtainRequest{
		Domains: cfg.Identifiers,
		KeyType: certcrypto.EC256,
		Profile: acmeProfile(cfg.Identifiers),
		Bundle:  true,
	}
}

// RenewACME renews the current certificate in place.
func (m *Manager) RenewACME(ctx context.Context, cfg ACMEConfig) (CertInfo, error) {
	cfg = NormalizeACME(cfg)
	if err := validateACME(cfg); err != nil {
		return CertInfo{}, err
	}
	// Renew는 기존 인증서 SAN에서 도메인을 추론합니다. 자체 서명/가져온 인증서이거나 식별자가 변경된 경우
	// 반드시 Obtain을 다시 수행해야 하며, 그렇지 않으면 로컬 자체 서명 SAN으로 ACME 주문을 시도해 실패합니다.
	if !shouldRenewACME(m.CertInfo(), cfg.Identifiers, cfg.Staging) {
		m.renewMu.Lock()
		defer m.renewMu.Unlock()
		return m.obtainACME(ctx, cfg)
	}
	m.renewMu.Lock()
	defer m.renewMu.Unlock()
	ctx, cancel := context.WithCancel(ctx)
	m.setACMECancel(cancel)
	defer m.clearACMECancel()
	defer cancel()
	certPEM, err := os.ReadFile(m.path("cert.pem"))
	if err != nil {
		return m.obtainACME(ctx, cfg)
	}
	keyPEM, err := os.ReadFile(m.path("key.pem"))
	if err != nil {
		return m.obtainACME(ctx, cfg)
	}
	m.setRunning(true)
	defer m.setRunning(false)
	provider := newHTTP01Provider()
	stop, err := m.startChallenge(ctx, cfg, provider)
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	defer stop()
	client, err := m.acmeClient(ctx, cfg)
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	if cfg.Challenge == "tls-alpn-01" {
		host, port := splitAddr(cfg.TLSAddr, ":443")
		if err := client.Challenge.SetTLSALPN01Provider(tlsalpn01.NewProviderServer(host, port)); err != nil {
			m.setLastErr(err.Error())
			return CertInfo{}, err
		}
	} else {
		if err := client.Challenge.SetHTTP01Provider(provider); err != nil {
			m.setLastErr(err.Error())
			return CertInfo{}, err
		}
	}
	res, err := client.Certificate.Renew(ctx, certificate.Resource{
		Domains: cfg.Identifiers, PrivateKey: keyPEM, Certificate: certPEM,
	}, &certificate.RenewOptions{Profile: acmeProfile(cfg.Identifiers), Bundle: true})
	if err != nil {
		m.setLastErr("ACME 갱신 실패: " + err.Error())
		return CertInfo{}, fmt.Errorf("ACME 갱신 실패: %w", err)
	}
	info, err := m.installPair(res.Certificate, res.PrivateKey, "acme")
	if err != nil {
		m.setLastErr(err.Error())
		return CertInfo{}, err
	}
	m.setLastErr("")
	m.setNext(nextRenewTime(info))
	return info, nil
}

func nextRenewTime(info CertInfo) time.Time {
	lifetime := info.NotAfter.Sub(info.NotBefore)
	if lifetime <= 0 {
		return time.Now().Add(24 * time.Hour)
	}
	return info.NotAfter.Add(-lifetime / 2)
}

// startChallenge starts the temporary HTTP-01 listener and the firewall lease.
// TLS-ALPN uses lego's own listener; only the firewall lease is managed here.
func (m *Manager) startChallenge(ctx context.Context, cfg ACMEConfig, provider *http01Provider) (func(), error) {
	var closers []func()
	closeAll := func() {
		for i := len(closers) - 1; i >= 0; i-- {
			closers[i]()
		}
	}
	if cfg.Challenge != "tls-alpn-01" {
		addr := cfg.HTTPAddr
		if addr == "" {
			addr = ":80"
		}
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return nil, fmt.Errorf("ACME HTTP-01 포트 %s를 수신 대기할 수 없습니다: %w (포트 사용/권한/방화벽을 확인하세요)", addr, err)
		}
		srv := &http.Server{Handler: provider, ReadHeaderTimeout: 10 * time.Second}
		go func() { _ = srv.Serve(ln) }()
		closers = append(closers, func() { _ = srv.Close() })
	}
	s := m.Settings()
	if s.FirewallAuto && m.firewall != nil {
		port := acmePort(cfg.HTTPAddr, 80)
		if cfg.Challenge == "tls-alpn-01" {
			port = acmePort(cfg.TLSAddr, 443)
		}
		lease, changed, err := m.firewall.Open(ctx, port, 15*time.Minute)
		if err != nil {
			closeAll()
			return nil, fmt.Errorf("방화벽 포트 %d 임시 허용 실패: %w", port, err)
		}
		if changed && lease != "" {
			closers = append(closers, func() {
				c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
				defer cancel()
				_ = m.firewall.Close(c, lease)
			})
		}
	}
	return closeAll, nil
}

type acmeUser struct {
	Email string
	Key   *ecdsa.PrivateKey
	Reg   *acme.ExtendedAccount
}

func (u *acmeUser) GetEmail() string                       { return u.Email }
func (u *acmeUser) GetRegistration() *acme.ExtendedAccount { return u.Reg }
func (u *acmeUser) GetPrivateKey() crypto.Signer           { return u.Key }

func (m *Manager) acmeClient(ctx context.Context, cfg ACMEConfig) (*lego.Client, error) {
	key, err := m.acmeAccountKey(cfg.Staging)
	if err != nil {
		return nil, err
	}
	user := &acmeUser{Email: cfg.Email, Key: key}
	config := lego.NewConfig(user)
	if cfg.Staging {
		config.CADirURL = lego.DirectoryURLLetsEncryptStaging
	}
	config.UserAgent = "pojun-tls"
	client, err := lego.NewClient(config)
	if err != nil {
		return nil, err
	}
	reg, err := client.Registration.Register(ctx, registration.RegisterOptions{TermsOfServiceAgreed: true})
	if err != nil {
		return nil, fmt.Errorf("ACME 계정 등록 실패: %w", err)
	}
	user.Reg = reg
	return client, nil
}

func (m *Manager) acmeAccountKey(staging bool) (*ecdsa.PrivateKey, error) {
	dir := m.path("acme")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	name := "account.key"
	if staging {
		name = "account-staging.key"
	}
	path := filepath.Join(dir, name)
	if b, err := os.ReadFile(path); err == nil {
		if block, _ := pem.Decode(b); block != nil {
			if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				return k, nil
			}
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, err
	}
	if err := atomicWrite(path, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), 0o600); err != nil {
		return nil, err
	}
	return key, nil
}

type http01Provider struct {
	mu     sync.RWMutex
	tokens map[string]string
}

func newHTTP01Provider() *http01Provider {
	return &http01Provider{tokens: map[string]string{}}
}

func (p *http01Provider) Present(_ context.Context, _ string, token, keyAuth string) error {
	p.mu.Lock()
	p.tokens[token] = keyAuth
	p.mu.Unlock()
	return nil
}

func (p *http01Provider) CleanUp(_ context.Context, _ string, token, _ string) error {
	p.mu.Lock()
	delete(p.tokens, token)
	p.mu.Unlock()
	return nil
}

func (p *http01Provider) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	const prefix = "/.well-known/acme-challenge/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		http.NotFound(w, r)
		return
	}
	token := strings.TrimPrefix(r.URL.Path, prefix)
	p.mu.RLock()
	keyAuth, ok := p.tokens[token]
	p.mu.RUnlock()
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "text/plain")
	_, _ = w.Write([]byte(keyAuth))
}

func splitAddr(addr, def string) (string, string) {
	if strings.TrimSpace(addr) == "" {
		addr = def
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "", strings.TrimPrefix(addr, ":")
	}
	return host, port
}

// numericDotted는 'IP처럼 보이지만 파싱에 실패한' 입력(예: 999.1.1.1)을 식별합니다,
// ACME에 합법 도메인으로 제출되는 것을 피합니다.
func numericDotted(s string) bool {
	if !strings.Contains(s, ".") {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && r != '.' {
			return false
		}
	}
	return true
}
