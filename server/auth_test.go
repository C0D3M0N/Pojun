package server

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// GetSetting은 "키 없음"과 "읽기 오류"의 반환값이 error 하나만 다름: 두 경우 모두 value는
// 빈 문자열. 비밀번호 관련 handler가 error를 "아직 비밀번호 미설정"으로 처리하는 순간, DB 흔들림 동안
// 초기화 진입점을 열어둠——authInit은 인증되지 않은 요청 하나를 허용해 기존 관리자 비밀번호를 덮어씀,
// authStatus는 프런트엔드를 곧바로 /setup으로 보내 그대로 하게 합니다.
//
// 이 두 테스트는 handler의 연결 풀을 꺼서 읽기 실패를 만들고, 두 곳 모두 fail closed를 단언합니다.
func TestAuthStatusFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	// 풀을 닫아 이후 GetSetting이 sql.ErrNoRows 대신 error를 반환하게 합니다.
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	s.authStatus(w, httptest.NewRequest("GET", "/api/auth/status", nil))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败被当成未初始化会把用户送去 /setup 覆盖密码); body=%s", w.Code, w.Body.String())
	}
	var payload struct {
		Initialized *bool `json:"initialized"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &payload); err == nil && payload.Initialized != nil {
		t.Fatalf("读失败时不应回答 initialized，得到 %v", *payload.Initialized)
	}
}

func TestAuthInitFailsClosedWhenDataSourceUnavailable(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	if err := m.pg.Close(); err != nil {
		t.Fatal(err)
	}

	s := &Server{m: m}
	w := httptest.NewRecorder()
	body := strings.NewReader(`{"password":"correct horse battery"}`)
	s.authInit(w, httptest.NewRequest("POST", "/api/auth/init", body))

	if w.Code != 503 {
		t.Fatalf("status=%d want 503 (读失败时放行会让未认证请求覆盖已有密码); body=%s", w.Code, w.Body.String())
	}
	if strings.Contains(w.Body.String(), "token") {
		t.Fatalf("读失败时不应签发 token: %s", w.Body.String())
	}
}

func TestValidatePassword(t *testing.T) {
	for _, tc := range []struct {
		name, pw string
		wantErr  bool
	}{
		{"空", "", true},
		{"七位", "1234567", true},
		{"八位", "12345678", false},
		{"八个汉字按字符数而非字节数计", "密码密码密码密码", false},
		{"三个汉字够 9 字节但只有 3 个字符", "密码强", true},
		{"72 字节", strings.Repeat("a", 72), false},
		{"73 字节超出 bcrypt 上限", strings.Repeat("a", 73), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := validatePassword(tc.pw); (got != "") != tc.wantErr {
				t.Fatalf("validatePassword(%q)=%q, wantErr=%v", tc.pw, got, tc.wantErr)
			}
		})
	}
}

// testKey는 서명 key가 장착된 Server를 구성함(atomic.Value 필드는 리터럴에서
// 직접 초기화하며, 테스트는 모두 여기를 거칩니다).
func testKey(k []byte) *Server {
	s := &Server{}
	s.jwtKey.Store(k)
	return s
}

// 로그인 브루트포스 방지: IP당 10분 창 내 5회 실패 → 15분 잠금; 성공 시 초기화;
// 다른 IP는 영향을 받지 않으며, 전역 임계값이 XFF 위조를 보완합니다.
func TestLoginLimiterPerIPLockout(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}, lockedUntil: map[string]time.Time{}}
	for i := 0; i < loginMaxFailsPerIP; i++ {
		l.recordFail("1.2.3.4")
	}
	ok, wait := l.allow("1.2.3.4")
	if ok {
		t.Fatal("连续失败后应锁定")
	}
	if wait <= 0 || wait > loginLockoutPerIP {
		t.Fatalf("锁定剩余时长=%v，应在 (0,%v] 内", wait, loginLockoutPerIP)
	}
	if ok, _ := l.allow("5.6.7.8"); !ok {
		t.Fatal("其他 IP 不应被牵连锁定")
	}
	l.recordSuccess("1.2.3.4")
	if ok, _ := l.allow("1.2.3.4"); !ok {
		t.Fatal("成功登录后应清零解锁")
	}
}

// 성공 후 실패 카운트는 0부터 시작합니다: 초기화하지 않으면 정상 사용자도 가끔 한 번씩 틀리다가 점차 누적되어 잠금이 됩니다.
func TestLoginLimiterSuccessResetsWindow(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}, lockedUntil: map[string]time.Time{}}
	for i := 0; i < loginMaxFailsPerIP-1; i++ {
		l.recordFail("9.9.9.9")
	}
	l.recordSuccess("9.9.9.9")
	for i := 0; i < loginMaxFailsPerIP-1; i++ {
		l.recordFail("9.9.9.9")
	}
	if ok, _ := l.allow("9.9.9.9"); !ok {
		t.Fatal("成功清零后未达阈值不应锁定")
	}
	l.recordFail("9.9.9.9")
	if ok, _ := l.allow("9.9.9.9"); ok {
		t.Fatal("清零后再次连续失败达阈值应锁定")
	}
}

// 전역 폴백: IP마다 각각 1회 실패하여 전역 임계값에 도달 → 전역 잠금(완전히 새로운 IP 포함).
func TestLoginLimiterGlobalBackstop(t *testing.T) {
	l := &loginLimiter{fails: map[string][]time.Time{}, lockedUntil: map[string]time.Time{}}
	for i := 0; i < loginGlobalMaxFails; i++ {
		l.recordFail(fmt.Sprintf("10.0.0.%d", i))
	}
	if ok, _ := l.allow("10.9.9.9"); ok {
		t.Fatal("达到全局失败阈值后，全新 IP 也应被全局锁定兜住")
	}
}

// /api/health는 유일한 미인증 활성 확인 엔드포인트입니다: 응답 본문에 service 이름과
// 버전 번호——그것은 공인 인터넷 매핑 엔진에서 가장 손쉬운 body 지문입니다. 버전 조회는 인증이 필요한 /api/version을 사용합니다.
func TestHealthResponseHasNoIdentity(t *testing.T) {
	s := &Server{}
	w := httptest.NewRecorder()
	s.health(w, httptest.NewRequest("GET", "/api/health", nil))
	body := w.Body.String()
	for _, banned := range []string{"pojun", "POJUN", "version", "0.3"} {
		if strings.Contains(strings.ToLower(body), strings.ToLower(banned)) {
			t.Fatalf("health 响应包含指纹信息 %q: %s", banned, body)
		}
	}
	if !strings.Contains(body, "\"ok\":true") {
		t.Fatalf("health 应保留 ok 探活字段: %s", body)
	}
}

// 보안 헤더 미들웨어: nosniff / DENY / no-referrer는 반드시 있어야 하고, /api/*에는 no-store가 반드시 포함되어야 합니다.
func TestSecurityHeadersApplied(t *testing.T) {
	next := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	h := securityHeaders(next)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest("GET", "/api/tasks", nil))
	if rec.Header().Get("X-Content-Type-Options") != "nosniff" {
		t.Fatal("缺少 X-Content-Type-Options: nosniff")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("缺少 X-Frame-Options: DENY")
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("/api/* 缺少 Cache-Control: no-store")
	}
	if rec.Header().Get("Access-Control-Allow-Origin") != "" {
		t.Fatal("不应再放行任意跨域读取（ACAO 已移除）")
	}
}
