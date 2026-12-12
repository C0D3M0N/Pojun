package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/golang-jwt/jwt/v5"
)

// 감사 B1: 세션 폐기 메커니즘. 비밀번호 변경(key 순환) 외에도 관리자는 비밀번호를 바꾸지 않고 세션을 강제로 끊을 수 있어야 합니다.
// 이미 발급된 7일 token; 「현재 세션 폐기」는 jti 기준으로 정확히 무효화하여 다른 기기에 영향 없음.
func newRevokeTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	key := []byte("0123456789abcdef0123456789abcdef")
	s := &Server{m: &Manager{pg: d}, dataDir: t.TempDir()}
	s.jwtKey.Store(key)
	// 남아 있을 수 있는 폐기 상태를 지워 테스트 케이스의 독립성을 보장합니다.
	_ = d.SetSetting(authRevokeAllBeforeKey, "")
	_ = d.SetSetting(authRevokedJtisKey, "")
	t.Cleanup(func() {
		_ = d.SetSetting(authRevokeAllBeforeKey, "")
		_ = d.SetSetting(authRevokedJtisKey, "")
	})
	return s, d
}

func authedRequest(tok, path string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("Authorization", "Bearer "+tok)
	return req
}

func authedRequestWithBody(tok, path string, body []byte) *http.Request {
	req := httptest.NewRequest(http.MethodPost, path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	return req
}

func requireAuthCode(s *Server, tok string) int {
	ok := false
	h := s.requireAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { ok = true }))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, authedRequest(tok, "/api/stats"))
	_ = w
	if ok {
		return http.StatusOK
	}
	return w.Code
}

// TestSessionRevokeAll — confirm 없이는 거부; 폐기 후 이전 token(jti 없는 기존 token 포함)
// 전부 401; 폐기 후 새로 발급된 token은 정상입니다(1.1s 대기해 초를 넘겨야 iat가 엄격히 센티널보다 큽니다).
func TestSessionRevokeAll(t *testing.T) {
	s, _ := newRevokeTestServer(t)
	oldTok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	legacyClaims := jwt.RegisteredClaims{
		Subject:   "POJUN",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
	legacyTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacyClaims).SignedString(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}

	// 1) confirm 누락: 400
	body, _ := json.Marshal(map[string]any{})
	w := httptest.NewRecorder()
	s.sessionRevokeAll(w, authedRequestWithBody(oldTok, "/api/sessions/revoke-all", body))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("缺 confirm 应 400，得 %d：%s", w.Code, w.Body.String())
	}

	// 2) confirm 포함: 200; 기존 token은 전부 무효화됩니다(jti 없는 레거시 token 포함).
	body, _ = json.Marshal(map[string]any{"confirm": true})
	w = httptest.NewRecorder()
	s.sessionRevokeAll(w, authedRequestWithBody(oldTok, "/api/sessions/revoke-all", body))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke-all 应 200，得 %d：%s", w.Code, w.Body.String())
	}
	if code := requireAuthCode(s, oldTok); code != http.StatusUnauthorized {
		t.Fatalf("吊销后旧 token 应 401，得 %d", code)
	}
	if code := requireAuthCode(s, legacyTok); code != http.StatusUnauthorized {
		t.Fatalf("吊销后无 jti 历史 token 应 401（哨兵覆盖），得 %d", code)
	}

	// 3) 센티널은 초 단위입니다: 1초를 넘긴 뒤 새로 발급된 token은 반드시 살아 있어야 합니다
	time.Sleep(1100 * time.Millisecond)
	newTok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	if code := requireAuthCode(s, newTok); code != http.StatusOK {
		t.Fatalf("吊销后新签发 token 应 200，得 %d", code)
	}
}

// TestSessionRevokeCurrent — 폐기는 jti 기준으로 정확히 적용됩니다: A는 폐기되어 401, B는 여전히 200;
// jti 없는 기존 token은 개별 폐기 불가(400은 revoke-all로 안내).
func TestSessionRevokeCurrent(t *testing.T) {
	s, _ := newRevokeTestServer(t)
	tokA, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	legacyClaims := jwt.RegisteredClaims{
		Subject:   "POJUN",
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
		IssuedAt:  jwt.NewNumericDate(time.Now()),
	}
	legacyTok, err := jwt.NewWithClaims(jwt.SigningMethodHS256, legacyClaims).SignedString(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}

	// 1) 기존 token에 jti 없음: 400
	w := httptest.NewRecorder()
	s.sessionRevokeCurrent(w, authedRequest(legacyTok, "/api/sessions/revoke-current"))
	if w.Code != http.StatusBadRequest {
		t.Fatalf("无 jti 应 400，得 %d：%s", w.Code, w.Body.String())
	}

	// 2) 현재 세션 폐기: 200, A는 무효화되고 새로 발급된 B는 유지됨
	time.Sleep(1100 * time.Millisecond) // 후속 새 token과 초 단위 iat 하나만큼 분리
	tokB, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	w = httptest.NewRecorder()
	s.sessionRevokeCurrent(w, authedRequest(tokA, "/api/sessions/revoke-current"))
	if w.Code != http.StatusOK {
		t.Fatalf("revoke-current 应 200，得 %d：%s", w.Code, w.Body.String())
	}
	if code := requireAuthCode(s, tokA); code != http.StatusUnauthorized {
		t.Fatalf("被吊销会话应 401，得 %d", code)
	}
	if code := requireAuthCode(s, tokB); code != http.StatusOK {
		t.Fatalf("其他会话应不受牵连（200），得 %d", code)
	}
}

// TestSignJWTJtiUnique — 발급할 때마다 jti가 고유함(「현재 세션 폐기」의 전제).
func TestSignJWTJtiUnique(t *testing.T) {
	key := []byte("0123456789abcdef0123456789abcdef")
	a, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	b, err := signJWT(key)
	if err != nil {
		t.Fatal(err)
	}
	_, jtiA, ok := parseTokenClaims(a, key)
	if !ok || jtiA == "" {
		t.Fatalf("token 应带非空 jti，ok=%v jti=%q", ok, jtiA)
	}
	_, jtiB, _ := parseTokenClaims(b, key)
	if jtiA == jtiB {
		t.Fatalf("两次签发的 jti 不应相同：%s", jtiA)
	}
}
