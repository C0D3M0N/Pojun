package server

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/golang-jwt/jwt/v5"
	"golang.org/x/crypto/bcrypt"
)

const (
	jwtKeyFilename = "jwt.key"
	authPassKey    = "auth.password_hash"
	jwtTTL         = 7 * 24 * time.Hour
	keyChars       = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

	// 하한은 setup 페이지의 프런트엔드 검증과 일치합니다—검증을 프런트엔드에만 두면 없는 것과 같아서, API를 직접 호출하면
	// 우회합니다. 상한은 bcrypt의 하드 제한입니다: 72바이트를 초과하면 GenerateFromPassword가 반환합니다
	// ErrPasswordTooLong, 사용자가 의미 불명의 '비밀번호 암호화 실패'를 받는 것보다 미리 막는 편이 낫습니다.
	minPasswordRunes = 8
	maxPasswordBytes = 72
)

// errDataSourceUnavailable은 비밀번호 관련 읽기 작업 실패 시의 통일된 응답입니다. 이 handler들은 절대
// ‘읽을 수 없음’을 ‘설정되지 않음’으로 간주: authInit이 이 때문에 DB 오류 시 통과시켜 미인증 요청이 덮어쓰게 했습니다
// 기존 관리자 비밀번호를 제거합니다.
const errDataSourceUnavailable = "데이터 소스를 일시적으로 사용할 수 없습니다. 나중에 다시 시도하세요"

// validatePassword는 빈 문자열을 반환하면 통과, 그렇지 않으면 사용자에게 바로 표시할 수 있는 중국어 사유를 반환한다.
func validatePassword(pw string) string {
	if utf8.RuneCountInString(pw) < minPasswordRunes {
		return fmt.Sprintf("비밀번호 길이는 최소 %d자 이상이어야 합니다", minPasswordRunes)
	}
	if len(pw) > maxPasswordBytes {
		return fmt.Sprintf("비밀번호 길이는 %d바이트를 초과할 수 없습니다", maxPasswordBytes)
	}
	return ""
}

// loadOrCreateJWTKey reads the 32-byte signing key from keyDir/jwt.key. keyDir is
// the project base dir (next to the executable), NOT the browsable workspace root
// (dataDir) — the signing key must never be listable/downloadable via the file
// manager. Legacy installs kept it at dataDir/jwt.key; if present there and not yet
// at the new location, it is migrated (key preserved, so sessions stay valid) and
// the old file removed so it disappears from the workspace. On first run a random
// key is generated and persisted.
func loadOrCreateJWTKey(keyDir, dataDir string) ([]byte, error) {
	path := filepath.Join(keyDir, jwtKeyFilename)
	// one-time migration out of the old in-workspace location.
	if legacy := filepath.Join(dataDir, jwtKeyFilename); legacy != path {
		if _, err := os.Stat(path); os.IsNotExist(err) {
			if data, rerr := os.ReadFile(legacy); rerr == nil {
				if werr := os.WriteFile(path, data, 0o600); werr == nil {
					_ = os.Remove(legacy)
					log.Printf("[auth] JWT key가 %s에서 %s로 마이그레이션되었습니다(탐색 가능한 작업 공간 밖으로 이동)", legacy, path)
				}
			}
		}
	}
	if data, err := os.ReadFile(path); err == nil && len(strings.TrimSpace(string(data))) >= 32 {
		return []byte(strings.TrimSpace(string(data))), nil
	}
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return nil, fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(path, buf, 0600); err != nil {
		return nil, fmt.Errorf("write jwt key: %w", err)
	}
	log.Printf("[auth] 새 JWT key가 %s에 기록되었습니다", path)
	return buf, nil
}

// currentJWTKey는 현재 서명 key를 원자적으로 읽습니다(비밀번호 변경 후 로테이션되면 즉시 변함).
func (s *Server) currentJWTKey() []byte {
	if v, ok := s.jwtKey.Load().([]byte); ok {
		return v
	}
	return nil
}

// rotateJWTKey는 새 key를 생성해 원자적으로 교체하고 디스크에 기록합니다: **이미 발급된 모든 token이 즉시 무효화됩니다**.
// 비밀번호 변경 시 반드시 로테이션해야 합니다. 그렇지 않으면 공중망에 유출된 이전 token이 7일 자연 만료까지 계속 사용될 수 있습니다.
// ‘비밀번호를 바꿔 공격자를 쫓아낸다’는 말은 공허한 말이 됩니다.
func (s *Server) rotateJWTKey() error {
	buf := make([]byte, 32)
	for i := range buf {
		n, err := rand.Int(rand.Reader, big.NewInt(int64(len(keyChars))))
		if err != nil {
			return fmt.Errorf("generate jwt key: %w", err)
		}
		buf[i] = keyChars[n.Int64()]
	}
	if err := os.WriteFile(filepath.Join(s.keyDir, jwtKeyFilename), buf, 0o600); err != nil {
		return fmt.Errorf("write jwt key: %w", err)
	}
	s.jwtKey.Store(buf)
	log.Printf("[auth] JWT key가 교체됨(비밀번호 변경), 모든 이전 세션 무효화됨")
	return nil
}

// clientIP는 클라이언트 IP를 추출합니다: 리버스 프록시 배포에서는 X-Forwarded-For의 첫 번째 세그먼트를 사용합니다(배포 매뉴얼 요구 사항
// 리버스 프록시가 해당 헤더를 덮어씀), 직접 연결 시 RemoteAddr 사용. XFF는 위조될 수 있으므로 속도 제한기에는 별도 전역 제한
// 폴백으로서——무한 개의 IP를 위조해도 전역 임계값을 넘을 수 없습니다.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		if i := strings.Index(xff, ","); i > 0 {
			return strings.TrimSpace(xff[:i])
		}
		return strings.TrimSpace(xff)
	}
	if xr := r.Header.Get("X-Real-IP"); xr != "" {
		return strings.TrimSpace(xr)
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// loginLimiter는 로그인/초기화 API의 프로세스 수준 브루트포스 방지 게이트입니다:
//   - IP별: 10분 창 내 5회 실패 → 15분 잠금;
//   - 전역: 1분 내 30회 실패 → 전역 잠금 5분(XFF 위조 및 분산 저속 대응).
//
// 인메모리 상태면 충분합니다: 재시작 시 초기화는 공격자의 대기 시간에만 영향을 줄 뿐 정확성에는 영향이 없습니다.
// (허용, 남은 잠금 시간)을 반환한다.
type loginLimiter struct {
	mu          sync.Mutex
	fails       map[string][]time.Time // ip → 실패 시간 시계열(슬라이딩 윈도우)
	lockedUntil map[string]time.Time   // ip → 잠금 기한
	globalFails []time.Time
	globalUntil time.Time
}

var loginLimit = &loginLimiter{fails: map[string][]time.Time{}, lockedUntil: map[string]time.Time{}}

const (
	loginMaxFailsPerIP   = 5
	loginFailWindow      = 10 * time.Minute
	loginLockoutPerIP    = 15 * time.Minute
	loginGlobalMaxFails  = 30
	loginGlobalWindow    = time.Minute
	loginGlobalLockout   = 5 * time.Minute
	loginFailureMinDelay = 300 * time.Millisecond // 실패 응답의 인위적 하한으로, 타이밍 차이를 평준화
)

// perIPLocked는 per-IP 잠금만 조회합니다(전역 포함 안 함)——authLogin의 「전역 잠금 상태에서도 올바른 비밀번호로 여전히 시도
// 한 번」 경로는 이 두 가지 잠금을 구분해야 합니다.
func (l *loginLimiter) perIPLocked(ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.lockedUntil[ip]; ok && now.Before(until) {
		return true, until.Sub(now)
	}
	return false, 0
}

func (l *loginLimiter) allow(ip string) (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if until, ok := l.lockedUntil[ip]; ok && now.Before(until) {
		return false, until.Sub(now)
	}
	if now.Before(l.globalUntil) {
		return false, l.globalUntil.Sub(now)
	}
	// 만료된 윈도우를 지연 정리해 스캔 트래픽에 따라 map이 무한히 커지는 것을 방지합니다.
	for k, until := range l.lockedUntil {
		if now.After(until) && len(l.fails[k]) == 0 {
			delete(l.lockedUntil, k)
		}
	}
	return true, 0
}

func (l *loginLimiter) recordFail(ip string) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	// per-IP 슬라이딩 윈도.
	f := append(l.fails[ip], now)
	cut := now.Add(-loginFailWindow)
	i := 0
	for i < len(f) && f[i].Before(cut) {
		i++
	}
	f = f[i:]
	l.fails[ip] = f
	if len(f) >= loginMaxFailsPerIP {
		l.lockedUntil[ip] = now.Add(loginLockoutPerIP)
		l.fails[ip] = nil
	}
	// 전역 슬라이딩 윈도우.
	l.globalFails = append(l.globalFails, now)
	gcut := now.Add(-loginGlobalWindow)
	j := 0
	for j < len(l.globalFails) && l.globalFails[j].Before(gcut) {
		j++
	}
	l.globalFails = l.globalFails[j:]
	if len(l.globalFails) >= loginGlobalMaxFails {
		l.globalUntil = now.Add(loginGlobalLockout)
		l.globalFails = nil
	}
}

func (l *loginLimiter) recordSuccess(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.fails, ip)
	delete(l.lockedUntil, ip)
	// v0.4.96(내부 버전 v0.9.56): 로그인 성공 시 전역 카운트도 함께 초기화—올바른 비밀번호가 신원을 증명하며,
	// 크리덴셜 스터핑으로 인한 전역 잠금이 이미 검증된 관리자를 계속 막아서는 안 된다.
	l.globalFails = nil
	l.globalUntil = time.Time{}
}

// globallyLocked는 전역 락이 살아 있는지와 남은 시간을 보고합니다(authLogin의 「전역 락 아래 올바른 비밀번호」
// 여전히 한 번 시도」 경로에 사용).
func (l *loginLimiter) globallyLocked() (bool, time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	if now.Before(l.globalUntil) {
		return true, l.globalUntil.Sub(now)
	}
	return false, 0
}

// loginGuard는 login/init의 브루트포스 방지 의미를 일괄적으로 감쌉니다: 한도 초과 시 바로 429, 실패는 한 건 기록하고
// 응답을 인위적으로 지연. false 반환은 응답이 이미 기록되었음을 뜻하며 호출자는 바로 return.
func loginGuard(w http.ResponseWriter, r *http.Request, action string) bool {
	ip := clientIP(r)
	if ok, wait := loginLimit.allow(ip); !ok {
		log.Printf("[auth] %s 속도 제한 트리거됨 ip=%s 남음=%s", action, ip, wait.Truncate(time.Second))
		writeErr(w, http.StatusTooManyRequests, "시도가 너무 많습니다. 잠시 후 다시 시도하세요")
		return false
	}
	if action == "login-fail" {
		loginLimit.recordFail(ip)
		log.Printf("[auth] 로그인 실패 ip=%s", ip)
		time.Sleep(loginFailureMinDelay)
	}
	return true
}

// signJWT는 사용자 POJUN에 대해 7일 HS256 토큰을 발급합니다. jti(감사 B1)는 세션 식별자입니다:
// '현재 세션 폐기'는 해당 세션만 정확히 무효화하고 다른 기기 로그인에는 영향 없음.
func signJWT(key []byte) (string, error) {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generate jti: %w", err)
	}
	return jwt.NewWithClaims(jwt.SigningMethodHS256, jwt.RegisteredClaims{
		Subject:   "POJUN",
		ID:        hex.EncodeToString(buf),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(jwtTTL)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}).SignedString(key)
}

// parseJWT validates signature/expiry and returns the parsed token (iat/jti
// claim accessors live in auth_revoke.go).
func parseJWT(tokenStr string, key []byte) (*jwt.Token, error) {
	return jwt.Parse(tokenStr, func(t *jwt.Token) (any, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("unexpected signing method")
		}
		return key, nil
	})
}

// verifyJWT returns true when tokenStr is a valid, non-expired HS256 token.
func verifyJWT(tokenStr string, key []byte) bool {
	_, err := parseJWT(tokenStr, key)
	return err == nil
}

// sseQueryTokenPaths는 ?token= 쿼리 파라미터를 허용하는 유일한 엔드포인트 화이트리스트입니다: 브라우저 EventSource
// Authorization 헤더를 붙일 수 없어, 이러한 URL에 직접 연결하는 SSE 스트림 엔드포인트는 역사적으로 query token으로 인증해 왔습니다.
// 기타 모든 경로는 더 이상 query에서 token을 가져오지 않음(N1 수렴) — token은 액세스 로그/X-Forwarded 헤더/로 들어간다
// Referer, cookie를 사용할 수 있는(프런트엔드에 이미 구성된) 경로는 이 위험을 남겨 두면 안 됩니다. EventSource는 동일 출처에서 기본으로 전송합니다
// cookie,query는 cookie를 사용할 수 없을 때의 대체 수단일 뿐입니다. side-questions의 events 엔드포인트는 요청 id를 포함합니다,
// queryTokenAllowed의 접두사+접미사 검사로 판단이 처리됩니다.
var sseQueryTokenPaths = map[string]bool{
	"/api/exploration/activity/stream": true,
	"/api/logs/stream":                 true,
	"/api/update/stream":               true,
}

// queryTokenAllowed reports whether ?token= may be trusted for this request:
// only the four URL-direct SSE stream endpoints (see sseQueryTokenPaths).
func queryTokenAllowed(r *http.Request) bool {
	if sseQueryTokenPaths[r.URL.Path] {
		return true
	}
	// side-questions events는 요청 id에 따라 동적으로: /api/side-questions/<id>/events
	return strings.HasPrefix(r.URL.Path, "/api/side-questions/") && strings.HasSuffix(r.URL.Path, "/events")
}

// extractToken reads the JWT from Authorization: Bearer header, or the
// pojun_token cookie. ?token= query is only honored on the SSE stream endpoints
// (queryTokenAllowed) — elsewhere the token would leak into access logs and
// Referer headers without giving up anything the cookie doesn't already do.
func extractToken(r *http.Request) string {
	if h := r.Header.Get("Authorization"); strings.HasPrefix(h, "Bearer ") {
		return strings.TrimPrefix(h, "Bearer ")
	}
	if c, err := r.Cookie("pojun_token"); err == nil && c.Value != "" {
		return c.Value
	}
	if queryTokenAllowed(r) {
		return r.URL.Query().Get("token")
	}
	return ""
}

// requireAuth wraps h with JWT validation.
// /api/auth/* and /api/health are exempt.
func (s *Server) requireAuth(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		if strings.HasPrefix(p, "/api/auth/") || p == "/api/health" {
			h.ServeHTTP(w, r)
			return
		}
		tok := extractToken(r)
		if tok == "" {
			writeErr(w, 401, "권한 없음")
			return
		}
		key := s.currentJWTKey()
		if !verifyJWT(tok, key) {
			writeErr(w, 401, "token이 유효하지 않거나 만료되었습니다")
			return
		}
		// 감사 B1: 서명/만료 외에 세션 폐기도 확인합니다(센티널 iat / jti 집합, 메모리 캐시).
		iat, jti, _ := parseTokenClaims(tok, key)
		if s.revocations().revoked(jti, iat) {
			writeErr(w, 401, "세션이 해지되었습니다. 다시 로그인하세요.")
			return
		}
		h.ServeHTTP(w, r)
	})
}

// setupTokenFilename은 최초 초기화 토큰 파일 이름입니다(dataDir 아래, 0600).
// 감사 B2: 공용 인터넷 배포 후 관리자가 /setup을 완료하기 전까지 선점 창이 존재 — 미인증자가 먼저 선점 가능
// POST /api/auth/init은 자체 비밀번호를 설정해 인스턴스를 인수합니다. 초기화는 해당 token을 반드시 포함하도록 변경되었습니다.
const setupTokenFilename = "setup-token"

// ensureSetupToken은 '비밀번호 미초기화' 인스턴스가 일회성 setup token을 보유하도록 보장합니다:
// 파일이 없으면 생성하고(32바이트 hex, 0600), 있으면 재사용합니다. 비밀번호가 이미 설정된 인스턴스에서는 생성하지 않습니다.
// (token, 파일 경로, err)를 반환합니다.
func ensureSetupToken(dataDir string) (string, string, error) {
	if strings.TrimSpace(dataDir) == "" {
		return "", "", errors.New("dataDir이 비어 있어 setup token을 생성할 수 없습니다")
	}
	path := filepath.Join(dataDir, setupTokenFilename)
	if b, err := os.ReadFile(path); err == nil {
		if tok := strings.TrimSpace(string(b)); tok != "" {
			return tok, path, nil
		}
	}
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		return "", "", err
	}
	tok := hex.EncodeToString(key)
	if err := os.WriteFile(path, []byte(tok), 0o600); err != nil {
		return "", "", err
	}
	return tok, path, nil
}

// GET /api/auth/status — reports whether the admin password has been initialised.
// 읽기 실패 시 반드시 503을 반환해야 하며 initialized:false가 아니어야 한다: 프런트엔드는 initialized:false일 때 사용자를
// /setup으로 보내 비밀번호를 설정하게 합니다(login/page.tsx). 데이터베이스 장애를 200으로 포장하는 것은 사용자를 ...로 밀어넣는 것과 같습니다
// 기존 비밀번호 덮어쓰기 쪽으로 밀어붙이는 중.
func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	hash, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	writeJSON(w, 200, map[string]any{"initialized": hash != ""})
}

// POST /api/auth/init — sets the password for the first time; rejected if already set.
func (s *Server) authInit(w http.ResponseWriter, r *http.Request) {
	if !loginGuard(w, r, "init") {
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	existing, _, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if existing != "" {
		writeErr(w, 403, "비밀번호가 설정되었습니다")
		return
	}
	// 감사 B2: 초기화되지 않은 인스턴스는 반드시 setup token(data/setup-token, 0600)을 포함해야 하며,
	// 그렇지 않으면 공용 인터넷에서 먼저 도착한 모든 요청이 비밀번호를 설정해 인스턴스를 탈취할 수 있습니다. 성공 후 파일을 삭제합니다.
	token, tokenPath, terr := ensureSetupToken(s.dataDir)
	if terr != nil {
		writeErr(w, 503, "setup token 생성 실패: "+terr.Error())
		return
	}
	if r.Header.Get("X-Setup-Token") != token {
		w.Header().Set("X-Setup-Token-Path", tokenPath)
		writeErr(w, 403, "최초 초기화에는 setup token이 필요합니다: 서버에 있는 "+tokenPath+
			", 요청 헤더 X-Setup-Token에 넣고 다시 시도하세요(로컬 배포는 시작 로그 참조)")
		return
	}
	var req struct {
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil || req.Password == "" {
		writeErr(w, 400, "비밀번호는 비워 둘 수 없습니다")
		return
	}
	if msg := validatePassword(req.Password); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "비밀번호 암호화 실패")
		return
	}
	// INSERT ... ON CONFLICT DO NOTHING을 사용하고 upsert는 사용하지 않는다: 위의 GetSetting은 단지
	// 빠른 실패 경로이며, 실제 "최초 1회만 설정 가능" 보장은 기본 키 제약에 있음. bcrypt는 수십 밀리초 걸리고,
	// 이 기간에 다른 요청이 먼저 비밀번호를 설정할 수 있고, 읽기 검사 자체도 장애로 인해 무효화될 수 있습니다.
	inserted, err := pg.InsertSettingIfAbsent(authPassKey, string(hash))
	if err != nil {
		writeErr(w, 500, "저장 실패: "+err.Error())
		return
	}
	if !inserted {
		writeErr(w, 403, "비밀번호가 설정되었습니다")
		return
	}
	_ = os.Remove(filepath.Join(s.dataDir, setupTokenFilename))
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		writeErr(w, 500, "token 생성 실패")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}

// POST /api/auth/change-password — changes the admin password. Requires a valid
// token (this route is under /api/auth/* which requireAuth exempts, so the token
// is validated here) AND the current password.
func (s *Server) authChangePassword(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !verifyJWT(extractToken(r), s.currentJWTKey()) {
		writeErr(w, 401, "권한 없음")
		return
	}
	var req struct {
		OldPassword string `json:"old_password"`
		NewPassword string `json:"new_password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if req.NewPassword == "" {
		writeErr(w, 400, "새 비밀번호는 비어 있을 수 없습니다")
		return
	}
	if msg := validatePassword(req.NewPassword); msg != "" {
		writeErr(w, 400, msg)
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "비밀번호가 초기화되지 않았습니다. 먼저 비밀번호를 설정하세요")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.OldPassword)); err != nil {
		writeErr(w, 401, "현재 비밀번호가 올바르지 않습니다")
		return
	}
	newHash, err := bcrypt.GenerateFromPassword([]byte(req.NewPassword), bcrypt.DefaultCost)
	if err != nil {
		writeErr(w, 500, "비밀번호 암호화 실패")
		return
	}
	if err := pg.SetSetting(authPassKey, string(newHash)); err != nil {
		writeErr(w, 500, "저장 실패: "+err.Error())
		return
	}
	// 서명 key 교체: 이전 비밀번호는 이미 유출되었을 수 있습니다(비밀번호 변경 자체가 흔히 유출을 의심하는 행동입니다),
	// 교체하지 않으면 이전 token을 사용하는 세션은 모두 자연 만료될 때까지 유지됩니다.
	if err := s.rotateJWTKey(); err != nil {
		// 비밀번호 변경은 성공, 교체는 실패: 롤백하지 않음(바꾸는 것이 안 바꾸는 것보다 안전), 하지만 명시적 경고 필요.
		log.Printf("[auth] 비밀번호 변경 후 JWT key 로테이션 실패: %v (기존 token이 여전히 유효하므로 서비스를 재시작해 강제 로테이션하세요)", err)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// POST /api/auth/login — validates username/password and returns a JWT.
func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	// v0.4.96(내부 버전 v0.9.56): per-IP 잠금을 앞세운 강제 차단; 전역 잠금이 살아 있어도 비밀번호를 한 번 실행
	// 검증 — 올바른 비밀번호는 신원을 증명하고 전역 잠금을 해제하여 통과시키며, 잘못된 비밀번호일 때만 429입니다. 그렇지 않으면 크리덴셜 스터핑 트래픽이
	// 전역 잠금 창 내에서 관리자를 영구적으로 차단합니다(관리자 DoS).
	globalLocked, globalWait := loginLimit.globallyLocked()
	if ipLocked, ipWait := loginLimit.perIPLocked(clientIP(r)); ipLocked {
		writeErr(w, 429, fmt.Sprintf("시도가 너무 빈번합니다(IP 잠금 %s). 잠시 후 다시 시도하세요.", ipWait.Truncate(time.Second)))
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Username string `json:"username"`
		Password string `json:"password"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if req.Username != "POJUN" && req.Username != "ARTEX" { // v0.4.19 이름 변경: 구 사용자 이름 호환
		writeErr(w, 401, "사용자 이름 또는 비밀번호가 올바르지 않습니다")
		return
	}
	hash, ok, err := pg.GetSetting(authPassKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	if !ok || hash == "" {
		writeErr(w, 403, "비밀번호가 초기화되지 않았습니다. 먼저 비밀번호를 설정하세요")
		return
	}
	if err := bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)); err != nil {
		if globalLocked {
			// 전역 잠금 유지: 잘못된 비밀번호는 per-IP 실패로만 기록하고 429(전역 잠금을 연장하지 않아 공격자
			// 쓰레기 요청으로 영구적으로 잠금을 연장); 올바른 비밀번호는 위 경로에서 이미 허용되었습니다.
			loginLimit.recordFail(clientIP(r))
			time.Sleep(loginFailureMinDelay)
			writeErr(w, 429, fmt.Sprintf("시도가 너무 많습니다(전역 잠금 %s) —— 올바른 비밀번호는 다음 시도에서 허용됩니다", globalWait.Truncate(time.Second)))
			return
		}
		loginGuard(w, r, "login-fail")
		writeErr(w, 401, "사용자 이름 또는 비밀번호가 올바르지 않습니다")
		return
	}
	loginLimit.recordSuccess(clientIP(r))
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		writeErr(w, 500, "token 생성 실패")
		return
	}
	writeJSON(w, 200, map[string]any{"token": tok})
}
