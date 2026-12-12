package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

// TestTOTPCode는 RFC 6238 SHA1 테스트 벡터로 구현을 고정합니다(키 "12345678901234567890"
// 의 Base32 형식; T=59s일 때 8자리 코드 94287082 → 6자리는 뒤 6자리 287082).
func TestTOTPCode(t *testing.T) {
	code, err := totpCode("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
	if err != nil {
		t.Fatal(err)
	}
	if code != "287082" {
		t.Fatalf("totp=%s want 287082", code)
	}
	if _, err := totpCode("not-base32!!!", time.Now()); err == nil {
		t.Fatal("invalid base32 must error")
	}
}

// TestRunAuthCheck는 로컬 httptest로 세 가지 로그인 형태와 성공 판정을 검증하고, 결과를 확인합니다
// 비밀번호를 다시 표시하지 않습니다(로그/상세 어디에도 없음). 대상 사이트는 실제 네트워크가 필요하지 않습니다.
func TestRunAuthCheck(t *testing.T) {
	var gotUser, gotPass, gotTOTP string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if stringsHasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
			_ = r.ParseForm()
			gotUser, gotPass, gotTOTP = r.PostForm.Get("user"), r.PostForm.Get("pass"), r.PostForm.Get("totp")
		} else {
			var body map[string]string
			_ = json.NewDecoder(r.Body).Decode(&body)
			gotUser, gotPass, gotTOTP = body["user"], body["pass"], body["totp"]
		}
		if gotUser == "alice" && gotPass == "s3cret" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"token":"ok-token"}`))
			return
		}
		w.WriteHeader(401)
		_, _ = w.Write([]byte(`{"error":"bad credentials"}`))
	}))
	defer srv.Close()

	base := &db.TaskAuthConfig{
		Enabled: true, LoginURL: srv.URL + "/login", Method: "POST",
		ContentType: "json", UsernameField: "user", PasswordField: "pass",
		Username: "alice", Password: "s3cret", SuccessContains: "token",
	}
	res := runAuthCheck(base, "", "")
	if !res.OK || res.StatusCode != 200 {
		t.Fatalf("json login should pass: %+v", res)
	}
	if gotTOTP != "" {
		t.Fatal("totp must not be sent when unconfigured")
	}

	// 실패 자격 증명: 401 + token 누락 → 통과하지 못하며, 상세 정보에 비밀번호가 포함되지 않음.
	bad := *base
	bad.Password = "wrong-pass"
	res = runAuthCheck(&bad, "", "")
	if res.OK {
		t.Fatalf("bad credentials must fail: %+v", res)
	}
	if stringsContains(res.Detail, "wrong-pass") {
		t.Fatal("detail leaked password")
	}

	// form 형태
	form := *base
	form.ContentType = "form"
	res = runAuthCheck(&form, "", "")
	if !res.OK || gotUser != "alice" || gotPass != "s3cret" {
		t.Fatalf("form login should pass: %+v user=%s pass=%s", res, gotUser, gotPass)
	}

	// 미활성화: 성공으로 오판하지 않고 명확히 설명합니다.
	off := db.TaskAuthConfig{}
	if res := runAuthCheck(&off, "", ""); res.OK {
		t.Fatal("disabled config must not report ok")
	}
}

// TestRunAuthCheckUsesProxy는 로그인 자체 점검이 로컬 실제 IP가 아니라 플랫폼 출구 프록시를 경유하는지 확인합니다.
// 직접 연결 대상: 프록시가 반환한 응답이 적중해야만 인정되며, 대상 서버는 요청을 받지 않아야 합니다.
func TestRunAuthCheckUsesProxy(t *testing.T) {
	var directHits int
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		directHits++
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"token":"direct"}`))
	}))
	defer target.Close()

	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte(`{"token":"proxied"}`))
	}))
	defer proxy.Close()

	cfg := &db.TaskAuthConfig{
		Enabled: true, LoginURL: target.URL + "/login", Method: "POST",
		ContentType: "json", UsernameField: "user", PasswordField: "pass",
		Username: "alice", Password: "s3cret", SuccessContains: "token",
	}
	// host:port 형식: Manager.ProxyAddr의 두 가지 표기 모두 사용 가능해야 합니다(참조
	// TestProxyTransportAcceptsBothSpellings）。
	res := runAuthCheck(cfg, strings.TrimPrefix(proxy.URL, "http://"), "")
	if !res.OK {
		t.Fatalf("proxy login should pass: %+v", res)
	}
	if directHits != 0 {
		t.Fatalf("auth check dialed the target directly %d time(s)", directHits)
	}
}

func stringsHasPrefix(s, p string) bool { return len(s) >= len(p) && s[:len(p)] == p }
func stringsContains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// #24: basic/bearer/cookie 세 가지 Token 모드도 동일한 자체 검사를 거쳐야 합니다.
func TestRunAuthCheckTokenModes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Header.Get("Authorization") == "Bearer tok":
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("Authorization") == "Basic dXNlcjpwYXNz":
			w.WriteHeader(http.StatusOK)
		case r.Header.Get("Cookie") == "session=ok":
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusUnauthorized)
		}
	}))
	defer srv.Close()

	cases := []*db.TaskAuthConfig{
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "bearer", Token: "tok"},
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "basic", Username: "user", Password: "pass"},
		{Enabled: true, LoginURL: srv.URL, Method: "GET", AuthMode: "cookie", Token: "session=ok"},
	}
	for _, cfg := range cases {
		res := runAuthCheck(cfg, "", "")
		if !res.OK {
			t.Fatalf("mode %s failed: %+v", cfg.AuthMode, res)
		}
	}
}
