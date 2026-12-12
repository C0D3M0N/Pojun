// Package tlsmgr manages POJUN's TLS certificates: self-signed CA, imported
// PEM certificates, and Let's Encrypt ACME (including IP certificates).
//
// The manager owns files under <data>/tls and never exposes private key bytes
// through Status or any API. It is safe for concurrent GetCertificate calls.
package tlsmgr

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Mode selects how the HTTPS listener obtains its certificate.
type Mode string

const (
	ModeOff        Mode = "off"
	ModeSelfSigned Mode = "selfsigned"
	ModeImport     Mode = "import"
	ModeACME       Mode = "acme"
)

// ACMEConfig is the persisted ACME request configuration.
type ACMEConfig struct {
	Identifiers []string `json:"identifiers"`
	Email       string   `json:"email"`
	Staging     bool     `json:"staging"`
	Challenge   string   `json:"challenge"` // http-01 | tls-alpn-01
	HTTPAddr    string   `json:"http_addr"`
	TLSAddr     string   `json:"tls_addr"`
}

// Settings is the TLS-related subset of system settings.
type Settings struct {
	Mode           Mode       `json:"mode"`
	HTTPSAddr      string     `json:"https_addr"`
	HSTS           bool       `json:"hsts"`
	SelfSignedSANs []string   `json:"self_signed_sans"`
	FirewallAuto   bool       `json:"firewall_auto"`
	ACME           ACMEConfig `json:"acme"`
}

// CertInfo is the non-secret description of the active certificate.
type CertInfo struct {
	Subject   string    `json:"subject"`
	Issuer    string    `json:"issuer"`
	SANs      []string  `json:"sans"`
	NotBefore time.Time `json:"not_before"`
	NotAfter  time.Time `json:"not_after"`
	Source    string    `json:"source"`
}

// Status is returned to the settings UI.
type Status struct {
	Mode         Mode       `json:"mode"`
	HTTPSAddr    string     `json:"https_addr"`
	Cert         *CertInfo  `json:"cert,omitempty"`
	CAvailable   bool       `json:"ca_available"`
	LastError    string     `json:"last_error,omitempty"`
	NeedsRestart bool       `json:"needs_restart"`
	ACME         ACMEStatus `json:"acme"`
}

// ACMEStatus is the live ACME state.
type ACMEStatus struct {
	Running     bool      `json:"running"`
	LastError   string    `json:"last_error,omitempty"`
	NextRenew   time.Time `json:"next_renew,omitempty"`
	Identifiers []string  `json:"identifiers,omitempty"`
	Email       string    `json:"email,omitempty"`
	Staging     bool      `json:"staging,omitempty"`
	Challenge   string    `json:"challenge,omitempty"`
}

// Firewall is implemented by the hostd-backed firewall helper. A nil firewall
// means "do not touch the host firewall".
type Firewall interface {
	// Open temporarily allows port (TCP) for ttl and returns a lease id.
	// changed is false when the port was already allowed.
	Open(ctx context.Context, port int, ttl time.Duration) (leaseID string, changed bool, err error)
	Close(ctx context.Context, leaseID string) error
}

// Manager owns certificate state for one data directory.
type Manager struct {
	dir string

	mu       sync.RWMutex
	cert     *tls.Certificate
	info     *CertInfo
	caPEM    []byte
	settings Settings
	lastErr  string
	running  bool
	nextRun  time.Time
	acmeStop context.CancelFunc
	renewMu  sync.Mutex
	// installMu는 Import/GenerateSelfSigned/ACME의 인증서 쓰기를 직렬화해 key/cert
	// 교차 쓰기와 .bak 롤백이 서로 덮어씀; caMu는 로컬 CA의 최초 생성을 별도로 보호.
	installMu sync.Mutex
	caMu      sync.Mutex

	firewall Firewall
}

// New creates a manager rooted at <dataDir>/tls.
func New(dataDir string) (*Manager, error) {
	dir := filepath.Join(dataDir, "tls")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("TLS 디렉터리 생성: %w", err)
	}
	_ = os.Chmod(dir, 0o700)
	m := &Manager{dir: dir, settings: Settings{Mode: ModeOff, HTTPSAddr: ":8787"}}
	if err := m.Load(); err != nil {
		// A corrupt file is reported through Status, not fatal: the operator can
		// regenerate/import from the UI.
		m.setLastErr(err.Error())
	}
	m.loadMetaLastErr()
	return m, nil
}

// SetFirewall installs the optional host firewall helper.
func (m *Manager) SetFirewall(f Firewall) { m.firewall = f }

// CancelACME cancels the in-flight ACME request (API-triggered, startup or
// renewal loop). Returns false when nothing is running.
func (m *Manager) CancelACME() bool {
	m.mu.Lock()
	cancel := m.acmeStop
	m.mu.Unlock()
	if cancel == nil {
		return false
	}
	cancel()
	return true
}

func (m *Manager) setACMECancel(cancel context.CancelFunc) {
	m.mu.Lock()
	m.acmeStop = cancel
	m.mu.Unlock()
}

func (m *Manager) clearACMECancel() {
	m.mu.Lock()
	m.acmeStop = nil
	m.mu.Unlock()
}

// Dir returns the TLS storage directory.
func (m *Manager) Dir() string { return m.dir }

// Settings returns a copy of the current settings.
func (m *Manager) Settings() Settings {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.settings
}

// ApplySettings validates and stores settings. Certificate generation/loading is
// done by Ensure; changing mode or HTTPSAddr requires a restart.
func (m *Manager) ApplySettings(s Settings) error {
	s.Mode = Mode(strings.ToLower(strings.TrimSpace(string(s.Mode))))
	switch s.Mode {
	case ModeOff, ModeSelfSigned, ModeImport, ModeACME:
	default:
		return fmt.Errorf("알 수 없는 TLS 모드: %s", s.Mode)
	}
	if strings.TrimSpace(s.HTTPSAddr) == "" {
		s.HTTPSAddr = ":8787"
	}
	if _, _, err := splitHostPort(s.HTTPSAddr); err != nil {
		return fmt.Errorf("HTTPS 수신 주소가 잘못됨: %w", err)
	}
	// TLS-ALPN-01은 lego가 443을 단독으로 점유해 챌린지 수신을 시작합니다. 패널이 443도 수신하면 재시작 후
	// 갱신할 때마다 bind가 실패합니다(6시간 주기로 조용히 재시도를 소모). 저장할 때 거부하므로,
	// 사용자가 HTTP-01로 전환하거나 패널을 다른 포트로 옮기게 하세요.
	if s.Mode == ModeACME && strings.EqualFold(strings.TrimSpace(s.ACME.Challenge), "tls-alpn-01") {
		if _, port, err := splitHostPort(s.HTTPSAddr); err == nil {
			if n, convErr := strconv.Atoi(port); convErr == nil && n == 443 {
				return errors.New("TLS-ALPN-01은 443 포트를 독점해야 하지만 HTTPS 리스너도 443으로 구성되어 있습니다. HTTP-01로 변경하거나 HTTPS 리스너를 다른 포트로 옮기세요")
			}
		}
	}
	// ACME는 빈 구성 저장을 먼저 허용합니다(페이지를 ACME로 전환했지만 식별자를 아직 입력하지 않은 경우). 이때 신청하지 않으며,
	// 자체 서명으로 폴백; 실제 신청 시 IssueACME가 전체 검증한다.
	if s.Mode == ModeACME && len(s.ACME.Identifiers) > 0 {
		if err := validateACME(s.ACME); err != nil {
			return err
		}
	}
	m.mu.Lock()
	m.settings = s
	m.mu.Unlock()
	return nil
}

// Load reads cert.pem/key.pem from disk if present. A missing pair is not an
// error (Status.Cert stays nil); a malformed pair is.
func (m *Manager) Load() error {
	certPEM, err := os.ReadFile(m.path("cert.pem"))
	if errors.Is(err, os.ErrNotExist) {
		m.mu.Lock()
		m.cert, m.info = nil, nil
		m.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	keyPEM, err := os.ReadFile(m.path("key.pem"))
	if err != nil {
		return fmt.Errorf("개인 키 읽기: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("인증서/개인 키가 일치하지 않거나 형식이 잘못되었습니다: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return fmt.Errorf("인증서 파싱: %w", err)
	}
	cert.Leaf = leaf
	source := "file"
	if b, err := os.ReadFile(m.path("meta.json")); err == nil {
		var mt meta
		if json.Unmarshal(b, &mt) == nil {
			if mt.Source != "" {
				source = mt.Source
			}
			if mt.LastError != "" {
				m.setLastErr(mt.LastError)
			}
		}
	}
	if source == "file" && strings.Contains(strings.ToLower(leaf.Issuer.String()), "let's encrypt") {
		// meta.json이 유실되거나 백업에서 복원될 때 발급자로 ACME 출처를 추론해 매번 재시작하는 것을 피합니다
		// 모두 재주문하면 Let's Encrypt 한도를 소모합니다.
		source = "acme"
	}
	info := certInfoFromLeaf(leaf, source)
	ca, _ := os.ReadFile(m.path("ca.pem"))
	m.mu.Lock()
	m.cert, m.info, m.caPEM = &cert, &info, ca
	m.mu.Unlock()
	if source == "acme" {
		m.setNext(nextRenewTime(info))
	}
	return nil
}

// Ensure prepares the active certificate according to settings. It is called
// before the HTTPS listener starts.
func (m *Manager) Ensure(ctx context.Context) error {
	s := m.Settings()
	switch s.Mode {
	case ModeOff:
		m.mu.Lock()
		m.cert, m.info = nil, nil
		m.mu.Unlock()
		return nil
	case ModeSelfSigned:
		return m.EnsureSelfSigned(s.SelfSignedSANs)
	case ModeImport:
		if err := m.Load(); err != nil {
			return err
		}
		info := m.CertInfo()
		if info == nil {
			return errors.New("가져오기 모드에 인증서가 없습니다. 먼저 인증서와 개인 키를 업로드하세요")
		}
		if info.NotAfter.Before(time.Now()) {
			return fmt.Errorf("가져온 인증서가 만료되었습니다(NotAfter=%s). 다시 가져오세요", info.NotAfter.Format(time.RFC3339))
		}
		return nil
	case ModeACME:
		// ACME 인증서가 있고 갱신 기간이 아니면 서비스를 바로 시작합니다. 자체 서명/가져온 인증서는 최후 수단일 뿐,
		// "ACME 완료"로 간주해서는 안 됩니다—그렇지 않으면 모드를 전환하거나 지난 신청이 실패한 뒤 재시작이 영원히
		// 더 이상 ACME 요청을 보내지 않습니다.
		_ = m.Load()
		now := time.Now()
		info := m.CertInfo()
		plan := planACMEStart(info, s.ACME.Identifiers, s.ACME.Staging, now)
		if plan == acmeStartNone {
			return nil
		}
		// 인증서가 없거나 만료된 경우 먼저 자체 서명하여 패널이 뜨도록 보장하고, 이후에도 plan에 따라 ACME를 발급합니다.
		if info == nil || info.NotAfter.Before(now) {
			if err := m.EnsureSelfSigned(s.SelfSignedSANs); err != nil {
				return err
			}
		}
		if len(s.ACME.Identifiers) > 0 {
			go func(plan acmeStartAction) {
				var err error
				if plan == acmeStartRenew {
					_, err = m.RenewACME(ctx, s.ACME)
				} else {
					_, err = m.IssueACME(ctx, s.ACME)
				}
				if err != nil {
					log.Printf("[tls] 시작 시 ACME 발급/갱신 실패(기존 인증서로 계속 서비스 중): %v", err)
				}
			}(plan)
		}
		return nil
	default:
		return fmt.Errorf("알 수 없는 TLS 모드: %s", s.Mode)
	}
}

// acmeStartAction은 시작 시 ACME 처리 방식입니다: none=유효한 ACME 인증서가 이미 있음;
// issue=새 신청 필요(인증서 없음/자체 서명/가져오기/만료); renew=기존 ACME 인증서 갱신.
type acmeStartAction int

const (
	acmeStartNone acmeStartAction = iota
	acmeStartIssue
	acmeStartRenew
)

// planACMEStart는 인증서 출처, 식별자 집합, 남은 수명만 확인하고 네트워크 요청을 보내지 않아 단위 테스트에 용이합니다.
func planACMEStart(info *CertInfo, ids []string, staging bool, now time.Time) acmeStartAction {
	if info == nil || info.Source != "acme" {
		return acmeStartIssue
	}
	if !certMatchesIdentifiers(info, ids) || !certMatchesStaging(info, staging) {
		return acmeStartIssue
	}
	if info.NotAfter.Before(now) {
		return acmeStartIssue
	}
	if acmeRenewDue(info, now) {
		return acmeStartRenew
	}
	return acmeStartNone
}

// acmeRenewDue는 “남은 수명 ≤ 수명의 절반”으로 갱신을 판정한다(LE 및 설계 문서 기준): 90일
// 인증서는 45일째 갱신, 6일 IP 인증서는 3일째 갱신. 기존 구현은 마지막 24시간에만 갱신했고, 6시간
// 한 라운드에 최대 4번의 기회가 있으며, 하나라도 실패하면 바로 만료됩니다; HSTS가 이미 전송된 경우 브라우저는 되돌릴 수 없습니다.
// 동시에 24h 이내의 '긴급' 판정을 유지하여 인증서 수명 이상 시 갱신하지 않는 상황을 방지합니다.
//
// NotBefore가 없으면(구 meta/0값) LE 일반 90일로 추정 — NotAfter-0값을 직접 계산
// 수천 년 수명을 얻게 되어, 갱신이 영원히 트리거되지 않습니다.
func acmeRenewDue(info *CertInfo, now time.Time) bool {
	if info == nil {
		return false
	}
	lifetime := info.NotAfter.Sub(info.NotBefore)
	if info.NotBefore.IsZero() || lifetime <= 0 {
		lifetime = 90 * 24 * time.Hour
	}
	left := info.NotAfter.Sub(now)
	return left <= lifetime/2 || left <= 24*time.Hour
}

// certMatchesIdentifiers는 인증서 SAN과 이번 ACME 식별자가 완전히 일치하는지 판단합니다.
// Renew는 인증서 SAN에서 도메인을 다시 도출합니다. 집합이 일치하지 않는데 Renew를 계속하면 이전/불필요한 식별자를 신청하게 됩니다.
func certMatchesIdentifiers(info *CertInfo, ids []string) bool {
	if info == nil {
		return false
	}
	want := map[string]bool{}
	for _, id := range ids {
		id = normalizeIdentifier(id)
		if id != "" {
			want[id] = true
		}
	}
	if len(want) == 0 {
		return false
	}
	have := map[string]bool{}
	for _, s := range info.SANs {
		have[normalizeIdentifier(s)] = true
	}
	if len(have) != len(want) {
		return false
	}
	for id := range want {
		if !have[id] {
			return false
		}
	}
	return true
}

// shouldRenewACME는 lego의 Renew를 사용할 수 있는지 결정합니다. 자체 서명/가져온 인증서 또는 식별자 변경 시에는 반드시 Obtain을 다시 수행해야 합니다.
func shouldRenewACME(info *CertInfo, ids []string, staging bool) bool {
	return info != nil && info.Source == "acme" && certMatchesIdentifiers(info, ids) && certMatchesStaging(info, staging)
}

func certMatchesStaging(info *CertInfo, staging bool) bool {
	if info == nil {
		return false
	}
	isStaging := strings.Contains(strings.ToUpper(info.Issuer), "STAGING")
	return isStaging == staging
}

// GetCertificate implements tls.Config.GetCertificate.
func (m *Manager) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.cert == nil {
		return nil, errors.New("TLS 인증서가 아직 준비되지 않았습니다")
	}
	return m.cert, nil
}

// CertInfo returns a copy of the active certificate description.
func (m *Manager) CertInfo() *CertInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.info == nil {
		return nil
	}
	cp := *m.info
	cp.SANs = append([]string(nil), m.info.SANs...)
	return &cp
}

// CA returns the self-signed CA certificate PEM, if present.
func (m *Manager) CA() []byte {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]byte(nil), m.caPEM...)
}

// Status returns the UI-facing status.
func (m *Manager) Status() Status {
	m.mu.RLock()
	defer m.mu.RUnlock()
	st := Status{
		Mode:       m.settings.Mode,
		HTTPSAddr:  m.settings.HTTPSAddr,
		CAvailable: m.settings.Mode == ModeSelfSigned && len(m.caPEM) > 0,
		LastError:  m.lastErr,
		ACME: ACMEStatus{
			Running:     m.running,
			LastError:   m.lastErr,
			NextRenew:   m.nextRun,
			Identifiers: append([]string(nil), m.settings.ACME.Identifiers...),
			Email:       m.settings.ACME.Email,
			Staging:     m.settings.ACME.Staging,
			Challenge:   m.settings.ACME.Challenge,
		},
	}
	if m.info != nil {
		cp := *m.info
		cp.SANs = append([]string(nil), m.info.SANs...)
		st.Cert = &cp
	}
	return st
}

// RenewDue reports whether the active certificate is past half of its lifetime.
func (m *Manager) RenewDue(now time.Time) bool {
	return acmeRenewDue(m.CertInfo(), now)
}

// StartRenewLoop runs a 6-hour renewal check for ACME mode. settingsFn returns
// the current settings and whether ACME is enabled.
func (m *Manager) StartRenewLoop(ctx context.Context, settingsFn func() (Settings, bool)) {
	go func() {
		t := time.NewTicker(6 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s, ok := settingsFn()
				if !ok {
					continue
				}
				switch s.Mode {
				case ModeSelfSigned:
					// 호스트 이름/네트워크 인터페이스 IP 변경을 처리합니다; 갱신 주기가 아니고 SAN이 그대로면 no-op입니다.
					if err := m.EnsureSelfSigned(s.SelfSignedSANs); err != nil {
						m.setLastErr("자체 서명 인증서 검사 실패: " + err.Error())
					}
				case ModeACME:
					// 최초 신청 실패 후 자체 서명 폴백에 머무르면, RenewDue는 397일에 대해
					// 자체 서명은 항상 false이며, 여기서는 출처/식별자/수명에 따라 issue/renew를 통합 결정한다,
					// 6시간 루프가 계속 재시도하도록 합니다.
					plan := planACMEStart(m.CertInfo(), s.ACME.Identifiers, s.ACME.Staging, time.Now())
					if plan == acmeStartNone {
						continue
					}
					var err error
					if plan == acmeStartRenew {
						_, err = m.RenewACME(ctx, s.ACME)
					} else {
						_, err = m.IssueACME(ctx, s.ACME)
					}
					if err != nil {
						m.setLastErr("ACME 신청/갱신 실패: " + err.Error())
					}
				}
			}
		}
	}()
}

// SetLastError는 시작 흐름이 '인증서 준비 실패'의 실제 원인을 기록하도록 함(재시작 후 상태 페이지에서 확인 가능).
// 내부 setLastErr와 동일한 소스: 메모리 + meta 영속화.
func (m *Manager) SetLastError(msg string) { m.setLastErr(msg) }

func (m *Manager) setLastErr(msg string) {
	m.mu.Lock()
	m.lastErr = msg
	source := ""
	if m.info != nil {
		source = m.info.Source
	}
	m.mu.Unlock()
	// 마지막 오류를 영속화하여 재시작 후에도 상태 페이지에서 실패 원인을 볼 수 있습니다(meta에는 진단 정보만 포함).
	// 아직 인증서가 없어도 디스크에 기록해야 합니다: 최초 신청 실패(포트 점유/검증 실패)가 가장 필요한
	// 재시작 후에도 원인을 확인할 수 있는 상황; "none"은 단순한 자리 표시자이며, 이후 installPair가 덮어씀.
	if source == "" {
		source = "none"
	}
	m.writeMeta(source, msg)
}

func (m *Manager) setRunning(v bool) {
	m.mu.Lock()
	m.running = v
	m.mu.Unlock()
}

func (m *Manager) setNext(t time.Time) {
	m.mu.Lock()
	m.nextRun = t
	m.mu.Unlock()
}

func (m *Manager) path(name string) string { return filepath.Join(m.dir, name) }

func certInfoFromLeaf(leaf *x509.Certificate, source string) CertInfo {
	sans := append([]string(nil), leaf.DNSNames...)
	for _, ip := range leaf.IPAddresses {
		sans = append(sans, ip.String())
	}
	if len(sans) == 0 && leaf.Subject.CommonName != "" {
		sans = []string{leaf.Subject.CommonName}
	}
	return CertInfo{
		Subject:   leaf.Subject.String(),
		Issuer:    leaf.Issuer.String(),
		SANs:      sans,
		NotBefore: leaf.NotBefore,
		NotAfter:  leaf.NotAfter,
		Source:    source,
	}
}

func splitHostPort(addr string) (host, port string, err error) {
	host, port, err = net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return "", "", err
	}
	if port == "" {
		return "", "", errors.New("포트가 비어 있습니다")
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 {
		return "", "", fmt.Errorf("잘못된 포트: %s", port)
	}
	if host != "" {
		if ip := net.ParseIP(host); ip == nil && !validDNSName(host) {
			return "", "", fmt.Errorf("리스닝 주소 호스트가 유효하지 않음: %s", host)
		}
	}
	return host, port, nil
}

// meta is persisted next to the certificate for diagnostics. It never contains
// private key material.
type meta struct {
	Source    string    `json:"source"`
	UpdatedAt time.Time `json:"updated_at"`
	LastError string    `json:"last_error,omitempty"`
}

// loadMetaLastErr는 아직 인증서가 없을 때(cert.pem이 없어 Load가 조기 반환됨)에도 ...를
// 지난 실패 원인을 Status에 함께 반환해, 사용자가 재시작 후 “오류 없음”만 보는 일을 방지합니다.
func (m *Manager) loadMetaLastErr() {
	m.mu.RLock()
	existing := m.lastErr
	m.mu.RUnlock()
	if existing != "" {
		return
	}
	b, err := os.ReadFile(m.path("meta.json"))
	if err != nil {
		return
	}
	var mt meta
	if json.Unmarshal(b, &mt) != nil || mt.LastError == "" {
		return
	}
	m.mu.Lock()
	if m.lastErr == "" {
		m.lastErr = mt.LastError
	}
	m.mu.Unlock()
}

func (m *Manager) writeMeta(source string, lastErr string) {
	b, _ := json.MarshalIndent(meta{Source: source, UpdatedAt: time.Now().UTC(), LastError: lastErr}, "", "  ")
	_ = atomicWrite(m.path("meta.json"), b, 0o600)
}
