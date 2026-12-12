// Package port_oast는 대역 외 콜백 탐지(OAST)의 HTTP 수신 엔드포인트를 구현하며, 다음에서 이식됨
// failsafe-artex/oast(HTTP-only 단계).
//
// 원리: agent는 oast_token으로 추측 불가능한 작업 바인딩 콜백 토큰을 발행하고, 휴대하는
// token의 URL/호스트명을 payload에 주입; 대상(또는 해당 서버 구성 요소)이 리스너로 다시 연결하면 입증됩니다.
// 요청 성립 — WAF가 응답 반향을 삼키거나 애플리케이션 계층에 반향이 없는 시나리오(블라인드 SSRF, XXE, 무반향
// SQLi/RCE의 HTTP 외부 전송)에서 "보이지 않음 = 불확실" 문제. 콜백은 oast_poll을 통해 회수하며,
// 히트 후 서버가 주입한 훅이 Pojun 발견 초안(finding draft)을 자동 생성합니다.
//
// 보안 속성(원본 구현 상속):
//   - 기본적으로 꺼져 있으며, 운영자가 config.json의 oast 섹션에서 명시적으로 켭니다.
//   - 리스너는 모든 비 loopback 주소 바인딩을 거부합니다. 공인 접근성은 운영자가 터널/포트 포워딩으로
//     직접 해결(external_base가 공인 진입점 구성), 리스너 자체는 절대 공인망에 직접 바인딩하지 않는다.
//   - 알 수 없거나 만료되었거나 속도가 초과된 콜백은 정상 응답을 반환하지만 DB에 기록하지 않으므로, 데이터베이스는 인증되지 않은 노이즈로
//     채움; 요청 본문 저장 전 절단 상한.
//   - Pojun의 기존 listener(재연결 수신기)와 책임 구분: listener는 agent가 필요에 따라 시작
//     TCP 세션 수신기(리버스 shell/OOB 연결을 받음); port_oast는 시작 시 구성에서 켜집니다
//     HTTP token 콜백 증명기. 두 가지는 포트, 테이블, 도구가 완전히 독립적이며 공존할 수 있습니다.
//
// DNS/SMTP 리스닝은 원본 저장소에서도 의도된 후속 작업이라 이번에도 하지 않음: HTTP 콜백은 이미
// 에코 없는 시나리오의 대부분(약 90%)을 커버합니다.
package port_oast

import (
	"context"
	"crypto/rand"
	"encoding/base32"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/db"
)

// TokenLength는 콜백 token의 base32 문자 수입니다. 12자는 60비트 엔트로피를 담으며, 짧은 수명
// 주기적 작업 token은 추측 범위를 훨씬 초과합니다.
const TokenLength = 12

const (
	// DefaultTTL은 token을 발급할 때의 기본 유효 기간입니다.
	DefaultTTL = time.Hour
	// MaxTTL은 token 발급 시 최대 유효 기간입니다.
	MaxTTL = 24 * time.Hour
	// MaxBodyBytes는 콜백 요청 본문을 저장하기 전 자르는 상한입니다.
	MaxBodyBytes = 64 << 10
	// maxTokenPerSec / maxGlobalPerSec는 콜백 속도 제한입니다(token당 초당 / 전역 초당).
	maxTokenPerSec = 20
	maxGlobalPerS  = 200
)

// tokenAlphabet는 소문자 base32 문자 집합(a-z2-7)을 생성합니다.
var tokenAlphabet = base32.StdEncoding.WithPadding(base32.NoPadding)

// Store는 port_oast에 필요한 저장 기능이며 *db.DB가 이를 충족합니다. 인터페이스로 정의한 것은 패키지 내
// 테스트는 인메모리 구현으로 전체 의미론을 실행할 수 있다(PostgreSQL에 의존하지 않음).
type Store interface {
	EnsureOASTTables() error
	InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error
	LookupOASTToken(token string) (db.OASTToken, bool, error)
	InsertOASTInteraction(in db.OASTInteraction) (int64, error)
	ListOASTInteractions(token string, afterID int64, limit int) ([]db.OASTInteraction, error)
	MarkOASTInteractionFinding(id, findingID int64) error
}

// Config는 리스너와 콜백 주소 구성을 제어합니다.
type Config struct {
	// ListenAddr는 리슨 주소이며, 루프백 호스트(127.0.0.1 / ::1 / localhost)만 허용합니다.
	ListenAddr string
	// ExternalBase는 외부에서 접근 가능한 콜백 기본 주소이다(예: 운영자가 직접 구축한 터널의 HTTPS 엔드포인트).
	// 비어 있을 때 생성되는 URL은 loopback 리스너를 가리키며, 같은 머신에서만 테스트 가능하다.
	ExternalBase string
	// Zone 선택 사항: 설정하면 host 형태 콜백(token.zone)을 생성하며, 호스트명만 필요한 경우에 적합
	// payload. DNS 리스너를 시작하지 않으며, 운영자가 와일드카드 도메인을 터널로 연결해야 합니다.
	Zone string
}

// Token은 이미 발급된 콜백 token과 agent가 주입해야 할 주소입니다.
type Token struct {
	Token        string    `json:"token"`
	CallbackURL  string    `json:"callback_url"`
	CallbackHost string    `json:"callback_host,omitempty"`
	ExpiresAt    time.Time `json:"expires_at"`
}

// CallbackHook은 콜백 적중이 저장된 후 호출되며, 이를 위해 생성된 발견 초안 id를 반환합니다(<=0은
// 이번에는 연동하지 않음). server가 findings를 주입해 구현을 기록하여 패키지 의존성 역전을 피합니다.
type CallbackHook func(it db.OASTInteraction) (findingID int64, err error)

// OAST는 실행 중인 HTTP 콜백 리스너이며, 뒤에는 OAST 테이블이 있습니다.
type OAST struct {
	store   Store
	cfg     Config
	server  *http.Server
	ln      net.Listener
	limiter *rateLimiter
	now     func() time.Time

	hookMu sync.RWMutex
	hook   CallbackHook

	closeOnce sync.Once
	done      chan struct{}
}

// Open은 설정을 검증하고 OAST 테이블이 존재하도록 보장하며 loopback 리스너를 시작합니다. Close로 중지합니다.
func Open(store Store, cfg Config) (*OAST, error) {
	if store == nil {
		return nil, errors.New("port_oast: store is required")
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	if err := store.EnsureOASTTables(); err != nil {
		return nil, fmt.Errorf("port_oast: ensure tables: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		return nil, fmt.Errorf("port_oast: listen on %s: %w", cfg.ListenAddr, err)
	}
	o := &OAST{
		store:   store,
		cfg:     cfg,
		ln:      ln,
		limiter: newRateLimiter(maxGlobalPerS, maxTokenPerSec),
		now:     time.Now,
		done:    make(chan struct{}),
	}
	o.server = &http.Server{
		Handler:           http.HandlerFunc(o.handle),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		defer close(o.done)
		if err := o.server.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[oast] listener stopped: %v", err)
		}
	}()
	return o, nil
}

func validateConfig(cfg *Config) error {
	host, port, err := net.SplitHostPort(cfg.ListenAddr)
	if err != nil {
		return fmt.Errorf("port_oast: invalid listen addr %q: %w", cfg.ListenAddr, err)
	}
	if !isLoopbackHost(host) {
		return fmt.Errorf("port_oast: listen host %q is not loopback; expose the listener through a tunnel instead", host)
	}
	if port != "" {
		p, err := strconv.Atoi(port)
		if err != nil || p < 0 || p > 65535 {
			return fmt.Errorf("port_oast: invalid listen port %q", port)
		}
	}
	cfg.ListenAddr = net.JoinHostPort(host, port)

	if cfg.ExternalBase != "" {
		u, err := url.Parse(cfg.ExternalBase)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return fmt.Errorf("port_oast: external_base must be an absolute http(s) URL")
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return fmt.Errorf("port_oast: external_base must use http or https")
		}
		cfg.ExternalBase = strings.TrimRight(cfg.ExternalBase, "/")
	}
	if cfg.Zone != "" {
		if strings.ContainsAny(cfg.Zone, "/: \t") || !strings.Contains(cfg.Zone, ".") {
			return fmt.Errorf("port_oast: zone must be a bare DNS zone such as oast.example.com")
		}
		cfg.Zone = strings.TrimSuffix(strings.ToLower(cfg.Zone), ".")
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}

// Close는 리스너를 중지하며, 반복 호출할 수 있습니다.
func (o *OAST) Close() error {
	var err error
	o.closeOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		err = o.server.Shutdown(ctx)
		<-o.done
	})
	return err
}

// Addr는 실제 바인딩된 수신 주소를 반환합니다(ListenAddr에 :0을 사용할 때 유용).
func (o *OAST) Addr() string { return o.ln.Addr().String() }

// ExternalBase는 설정된 외부 콜백 기본 주소를 반환하며, 비어 있음 = loopback만.
func (o *OAST) ExternalBase() string { return o.cfg.ExternalBase }

// SetCallbackHook는 콜백 적중 훅을 주입함(server가 발견 초안 작성에 사용). 스레드 안전하며 nil 설정으로 취소 가능.
func (o *OAST) SetCallbackHook(h CallbackHook) {
	o.hookMu.Lock()
	o.hook = h
	o.hookMu.Unlock()
}

func (o *OAST) hookFn() CallbackHook {
	o.hookMu.RLock()
	defer o.hookMu.RUnlock()
	return o.hook
}

// Mint는 작업을 위해 새 token을 발행한다. ttl은 [1분, 24시간]으로 절단된다.
func (o *OAST) Mint(taskID int64, label string, ttl time.Duration) (Token, error) {
	if ttl <= 0 {
		ttl = DefaultTTL
	}
	if ttl > MaxTTL {
		ttl = MaxTTL
	}
	if ttl < time.Minute {
		ttl = time.Minute
	}
	label = strings.TrimSpace(label)
	if len(label) > 200 {
		label = label[:200]
	}

	var lastErr error
	for range 5 {
		token, err := randomToken()
		if err != nil {
			return Token{}, err
		}
		expires := o.now().Add(ttl)
		if err := o.store.InsertOASTToken(token, taskID, label, expires); err != nil {
			lastErr = err
			continue
		}
		out := Token{Token: token, ExpiresAt: expires}
		if o.cfg.ExternalBase != "" {
			out.CallbackURL = o.cfg.ExternalBase + "/t/" + token
		} else {
			out.CallbackURL = "http://" + o.Addr() + "/t/" + token
		}
		if o.cfg.Zone != "" {
			out.CallbackHost = token + "." + o.cfg.Zone
		}
		return out, nil
	}
	return Token{}, fmt.Errorf("port_oast: could not allocate a token: %w", lastErr)
}

// Poll은 afterID 이후의 token에 대한 콜백을 반환합니다. taskID가 0이 아니면 token은 해당 작업에 속해야 합니다.
func (o *OAST) Poll(taskID int64, token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	if !validToken(token) {
		return nil, errors.New("port_oast: malformed token")
	}
	row, ok, err := o.store.LookupOASTToken(token)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, errors.New("port_oast: unknown token")
	}
	if taskID != 0 && row.TaskID != 0 && row.TaskID != taskID {
		return nil, errors.New("port_oast: token belongs to another task")
	}
	return o.store.ListOASTInteractions(token, afterID, limit)
}

func randomToken() (string, error) {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("port_oast: random token: %w", err)
	}
	out := strings.ToLower(tokenAlphabet.EncodeToString(buf))
	if len(out) < TokenLength {
		return "", errors.New("port_oast: random token is too short")
	}
	return out[:TokenLength], nil
}

func validToken(token string) bool {
	if len(token) != TokenLength {
		return false
	}
	for _, r := range token {
		if (r < 'a' || r > 'z') && (r < '2' || r > '7') {
			return false
		}
	}
	return true
}

func (o *OAST) handle(w http.ResponseWriter, r *http.Request) {
	// 최대 MaxBodyBytes바이트까지 읽으며, 초대형 본문은 전체를 버퍼링하지 않습니다.
	body, _ := readLimited(r.Body, MaxBodyBytes)
	token := tokenFromRequest(r)
	if !validToken(token) {
		ok(w)
		return
	}
	if !o.limiter.allow(token, o.now()) {
		ok(w)
		return
	}

	row, found, err := o.store.LookupOASTToken(token)
	if err != nil {
		log.Printf("[oast] token lookup: %v", err)
		ok(w)
		return
	}
	if !found || o.now().After(row.ExpiresAt) {
		ok(w)
		return
	}

	bodyText := strings.ToValidUTF8(string(body), "�")
	if len(bodyText) > MaxBodyBytes {
		bodyText = bodyText[:MaxBodyBytes]
	}
	it := db.OASTInteraction{
		Token:     token,
		TaskID:    row.TaskID,
		Proto:     "http",
		Method:    truncate(r.Method, 16),
		Host:      truncate(r.Host, 255),
		Path:      truncate(r.URL.RequestURI(), 2048),
		Peer:      truncate(remoteHost(r.RemoteAddr), 64),
		UserAgent: truncate(r.UserAgent(), 512),
		Body:      bodyText,
		Received:  o.now(),
	}
	id, err := o.store.InsertOASTInteraction(it)
	if err != nil {
		log.Printf("[oast] record interaction: %v", err)
		ok(w)
		return
	}
	// 콜백 적중 → 발견 초안 연동(server 주입). 훅 실패는 로그만 기록: 증거는 이미 DB에 저장됨,
	// 초안 연동은 덤일 뿐이므로 리스너 가용성에 영향을 주지 않도록 합니다.
	if id > 0 {
		if h := o.hookFn(); h != nil {
			it.ID = id
			if fid, err := h(it); err != nil {
				log.Printf("[oast] finding draft hook: %v", err)
			} else if fid > 0 {
				if err := o.store.MarkOASTInteractionFinding(id, fid); err != nil {
					log.Printf("[oast] link finding draft: %v", err)
				}
			}
		}
	}
	ok(w)
}

func ok(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// tokenFromRequest: 요청에서 콜백 token 식별: 경로 /t/<token>/... 또는 호스트명 첫 레이블
// <token>.zone(포트가 포함된 Host 헤더).
func tokenFromRequest(r *http.Request) string {
	path := strings.Trim(r.URL.Path, "/")
	if strings.HasPrefix(path, "t/") {
		first, _, _ := strings.Cut(strings.TrimPrefix(path, "t/"), "/")
		return strings.ToLower(first)
	}
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	first, _, _ := strings.Cut(strings.ToLower(host), ".")
	if validToken(first) {
		return first
	}
	return ""
}

func remoteHost(addr string) string {
	if h, _, err := net.SplitHostPort(addr); err == nil {
		return h
	}
	return addr
}

func readLimited(r io.Reader, limit int) ([]byte, error) {
	return io.ReadAll(io.LimitReader(r, int64(limit)))
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// rateLimiter는 전역 및 토큰별 초당 예산을 적용합니다. 속도 초과 콜백은 버려지고 DB에 기록되지 않습니다.
type rateLimiter struct {
	mu      sync.Mutex
	second  int64
	global  int
	per     map[string]int
	globalM int
	tokenM  int
}

func newRateLimiter(globalMax, tokenMax int) *rateLimiter {
	return &rateLimiter{per: map[string]int{}, globalM: globalMax, tokenM: tokenMax}
}

func (l *rateLimiter) allow(token string, now time.Time) bool {
	sec := now.Unix()
	l.mu.Lock()
	defer l.mu.Unlock()
	if sec != l.second {
		l.second = sec
		l.global = 0
		l.per = map[string]int{}
	}
	if l.global >= l.globalM || l.per[token] >= l.tokenM {
		return false
	}
	l.global++
	l.per[token]++
	return true
}
