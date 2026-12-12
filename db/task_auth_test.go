package db

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestNormalizeTaskAuth는 검증과 기본값을 고정합니다: 활성화된 설정만 검증하며, URL은 반드시
// http/https; 메서드/요청 본문 형식/필드 이름에는 안전한 기본값이 있고, 사용자 비밀번호는 필수입니다.
func TestNormalizeTaskAuth(t *testing.T) {
	ok := &TaskAuthConfig{Enabled: true, LoginURL: "https://t.example.com/login", Username: "u", Password: "p"}
	if err := ok.Normalize(); err != nil {
		t.Fatal(err)
	}
	if ok.Method != "POST" || ok.ContentType != "json" || ok.UsernameField != "username" || ok.PasswordField != "password" {
		t.Fatalf("defaults missing: %+v", ok)
	}
	if !ok.HasPassword {
		t.Fatal("HasPassword must be derived")
	}

	bad := []*TaskAuthConfig{
		{Enabled: true, LoginURL: "ftp://t/login", Username: "u", Password: "p"},
		{Enabled: true, LoginURL: "https://t/login", Method: "PUT", Username: "u", Password: "p"},
		{Enabled: true, LoginURL: "https://t/login", ContentType: "xml", Username: "u", Password: "p"},
		{Enabled: true, LoginURL: "https://t/login", Username: "u"},
		{Enabled: true, LoginURL: "https://t/login", Password: "p"},
	}
	for _, b := range bad {
		if err := b.Normalize(); err == nil {
			t.Fatalf("expected error for %+v", b)
		}
	}
	// 비활성화된 설정은 검증하지 않음(초안 저장 가능).
	if err := (&TaskAuthConfig{Enabled: false, LoginURL: "not-a-url"}).Normalize(); err != nil {
		t.Fatal("disabled config must not be validated")
	}
}

// TestTaskAuthSecretsNotSerialized는 보안 경계: 모든 JSON 직렬화(API 응답)
// password / totp_secret은 모두 나타나면 안 됩니다; DB 접근은 DBValue를 거칠 때만 비밀을 가집니다.
func TestTaskAuthSecretsNotSerialized(t *testing.T) {
	a := &TaskAuthConfig{
		Enabled: true, LoginURL: "https://t/login", Username: "alice", Password: "s3cret",
		TOTPSecret: "GEZDGNBV", HasPassword: true, HasTOTP: true,
	}
	raw, err := json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "s3cret") || strings.Contains(string(raw), "GEZDGNBV") {
		t.Fatalf("API JSON leaked secrets: %s", raw)
	}

	dbRaw, err := a.DBValue()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(dbRaw), "s3cret") || !strings.Contains(string(dbRaw), "GEZDGNBV") {
		t.Fatalf("DBValue must persist secrets: %s", dbRaw)
	}
	back := ParseTaskAuth(dbRaw)
	if back == nil || back.Password != "s3cret" || back.TOTPSecret != "GEZDGNBV" || !back.HasPassword || !back.HasTOTP {
		t.Fatalf("roundtrip failed: %+v", back)
	}
	if ParseTaskAuth([]byte("null")) != nil || ParseTaskAuth(nil) != nil {
		t.Fatal("empty config must parse to nil")
	}
}

// TestTaskAuthPromptBlock worker는 로그인하려면 평문 비밀번호가 필요하지만, 블록에는 명확한 규율이 있어야 합니다:
// 보고서에는 비밀번호/TOTP를 기재하면 안 됩니다.
func TestTaskAuthPromptBlock(t *testing.T) {
	a := &TaskAuthConfig{Enabled: true, LoginURL: "https://t/login", Method: "POST", ContentType: "json",
		UsernameField: "user", PasswordField: "pass", Username: "alice", Password: "s3cret",
		SuccessStatus: 200, SuccessContains: "token"}
	a.HasPassword = true
	block := a.PromptBlock()
	for _, want := range []string{"https://t/login", "alice", "s3cret", "token", "不要在报告里写出密码"} {
		if !strings.Contains(block, want) {
			t.Fatalf("prompt block missing %q:\n%s", want, block)
		}
	}
	if (&TaskAuthConfig{}).PromptBlock() != "" {
		t.Fatal("disabled config must render empty block")
	}
}
