package db

import (
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
)

// TaskAuthConfig는 작업의 '대상 로그인 자격 증명' 구성입니다(v0.4.8, Shannon의
// authentication 모델）：worker가 이를 받아 먼저 로그인한 뒤 세션 내에서 테스트합니다. 생성 후에는
// 로그인 자체 점검을 한 번 트리거해, 자격 증명을 사용할 수 없을 때 스캔 시작 전에 알 수 있게 하고 worker가 맹목적으로 탐색하지 않도록 합니다.
//
// 보안 경계: Password / TOTPSecret는 json:"-"로 표시 — API 응답에 절대 반환되지 않음
// 시크릿; DB 접근은 DBValue를 통해(명시적으로 시크릿 포함). HasPassword/HasTOTP는 읽기 전용 파생 플래그,
// 프런트엔드가 "비밀번호가 설정됨"을 알 수 있게 하되 내용은 노출하지 않습니다.
type TaskAuthConfig struct {
	Enabled         bool              `json:"enabled"`
	LoginURL        string            `json:"login_url"`
	Method          string            `json:"method"`       // POST|GET
	ContentType     string            `json:"content_type"` // json|form
	UsernameField   string            `json:"username_field,omitempty"`
	PasswordField   string            `json:"password_field,omitempty"`
	Username        string            `json:"username,omitempty"`
	Password        string            `json:"-"`
	HasPassword     bool              `json:"has_password,omitempty"`
	AuthMode        string            `json:"auth_mode,omitempty"` // form|json|basic|bearer|cookie; 비어 있음=form
	Token           string            `json:"-"`
	HasToken        bool              `json:"has_token,omitempty"`
	TOTPSecret      string            `json:"-"`
	HasTOTP         bool              `json:"has_totp,omitempty"`
	ExtraFields     map[string]string `json:"extra_fields,omitempty"`
	Headers         map[string]string `json:"headers,omitempty"`
	SuccessStatus   int               `json:"success_status,omitempty"`   // 0=상태 코드를 검증하지 않음
	SuccessContains string            `json:"success_contains,omitempty"` // 응답 본문에 포함되면 성공으로 간주
}

// authWire는 DB 저장 형태입니다: TaskAuthConfig의 json:"-"는 API용이므로 DB는 명시적으로
// password / totp_secret 두 비밀 필드를 함께 전달합니다.
type authWire struct {
	TaskAuthConfig
	Password   string `json:"password,omitempty"`
	TOTPSecret string `json:"totp_secret,omitempty"`
	Token      string `json:"token,omitempty"`
}

// DBValue는 비밀 필드가 포함된 JSON을 직렬화합니다(tasks.auth_config에 기록).
func (a *TaskAuthConfig) DBValue() ([]byte, error) {
	if a == nil {
		return nil, nil
	}
	return json.Marshal(authWire{TaskAuthConfig: *a, Password: a.Password, TOTPSecret: a.TOTPSecret, Token: a.Token})
}

// ParseTaskAuth는 DB의 auth_config를 파싱합니다; 비어 있거나 nil이면 nil을 반환합니다. 파싱에 성공하면 파생
// HasPassword/HasTOTP는 프런트엔드 표시용.
func ParseTaskAuth(raw []byte) *TaskAuthConfig {
	raw = []byte(strings.TrimSpace(string(raw)))
	if len(raw) == 0 || string(raw) == "null" || string(raw) == "{}" {
		return nil
	}
	// Use a fresh alias (not TaskAuthConfig, which has a custom UnmarshalJSON) so
	// DB storage can carry the secret fields explicitly without double-decoding.
	type authPlain TaskAuthConfig
	var w struct {
		authPlain
		Password   string `json:"password,omitempty"`
		TOTPSecret string `json:"totp_secret,omitempty"`
		Token      string `json:"token,omitempty"`
	}
	if err := json.Unmarshal(raw, &w); err != nil {
		return nil
	}
	a := TaskAuthConfig(w.authPlain)
	a.Password = w.Password
	a.TOTPSecret = w.TOTPSecret
	a.Token = w.Token
	a.HasPassword = a.Password != ""
	a.HasTOTP = a.TOTPSecret != ""
	a.HasToken = a.Token != ""
	return &a
}

// Normalize는 검증하고 기본값을 보충합니다. 활성화된 설정만 검증합니다: 비활성화된 설정은 그대로 유지합니다(편의를 위해
// 사용자가 먼저 초안을 저장한 뒤 활성화합니다).
func (a *TaskAuthConfig) Normalize() error {
	if a == nil || !a.Enabled {
		return nil
	}
	u, err := url.Parse(strings.TrimSpace(a.LoginURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("로그인 주소는 완전한 http/https URL이어야 합니다")
	}
	a.LoginURL = strings.TrimSpace(a.LoginURL)
	a.Method = strings.ToUpper(strings.TrimSpace(a.Method))
	if a.Method == "" {
		a.Method = "POST"
	}
	if a.Method != "POST" && a.Method != "GET" {
		return fmt.Errorf("로그인 방법은 POST / GET만 지원합니다")
	}
	a.ContentType = strings.ToLower(strings.TrimSpace(a.ContentType))
	if a.ContentType == "" {
		a.ContentType = "json"
	}
	if a.ContentType != "json" && a.ContentType != "form" {
		return fmt.Errorf("로그인 요청 본문은 json / form만 지원")
	}
	if strings.TrimSpace(a.UsernameField) == "" {
		a.UsernameField = "username"
	}
	if strings.TrimSpace(a.PasswordField) == "" {
		a.PasswordField = "password"
	}
	a.AuthMode = strings.ToLower(strings.TrimSpace(a.AuthMode))
	if a.AuthMode == "" {
		a.AuthMode = "form"
	}
	switch a.AuthMode {
	case "form", "json":
		if strings.TrimSpace(a.Username) == "" || a.Password == "" {
			return fmt.Errorf("form/json 모드에는 사용자 이름과 비밀번호가 필요합니다")
		}
	case "basic":
		if (strings.TrimSpace(a.Username) == "" || a.Password == "") && strings.TrimSpace(a.Token) == "" {
			return fmt.Errorf("basic 모드에는 사용자 이름+비밀번호 또는 token이 필요합니다")
		}
	case "bearer", "cookie":
		if strings.TrimSpace(a.Token) == "" {
			return fmt.Errorf("%s 모드에는 token이 필요합니다", a.AuthMode)
		}
	default:
		return fmt.Errorf("auth_mode는 form / json / basic / bearer / cookie만 지원")
	}
	if a.SuccessStatus != 0 && (a.SuccessStatus < 100 || a.SuccessStatus > 599) {
		return fmt.Errorf("성공 상태 코드는 100–599 사이여야 합니다(0은 검사 안 함)")
	}
	a.HasPassword = a.Password != ""
	a.HasTOTP = strings.TrimSpace(a.TOTPSecret) != ""
	a.HasToken = a.Token != ""
	return nil
}

// PromptBlock은 worker system prompt에 주입되는 텍스트 블록으로 렌더링됩니다. 중립적 설명, 출력하지 않음
// 비밀번호 평문 — 자격 증명은 '필드 목록 + 값' 형식으로 제공되며, worker가 이를 직접 사용해 로그인합니다.
func (a *TaskAuthConfig) PromptBlock() string {
	if a == nil || !a.Enabled {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n━━ 대상 로그인 자격 증명(작업 수준 구성)━━\n")
	b.WriteString("대상 사이트에 로그인 자격 증명이 구성되어 있습니다. 테스트 전에 먼저 이를 사용하여 로그인하고 세션 내에서 인증 상태를 유지하세요. 보고서에 비밀번호나 TOTP 키를 작성하지 마세요.\n")
	b.WriteString("로그인 주소:" + a.LoginURL + "\n")
	b.WriteString("요청 메서드:" + a.Method + ", 요청 본문 형식:" + a.ContentType + "\n")
	b.WriteString("사용자 이름 필드:" + a.UsernameField + " = " + a.Username + "\n")
	b.WriteString("비밀번호 필드:" + a.PasswordField + " = " + a.Password + "\n")
	if a.HasTOTP {
		b.WriteString("TOTP 키(Base32):" + a.TOTPSecret + "(현재 시간 기준 6자리 동적 코드를 생성하여 동적 코드 필드에 입력)\n")
	}
	if len(a.ExtraFields) > 0 {
		keys := make([]string, 0, len(a.ExtraFields))
		for k := range a.ExtraFields {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("추가 폼 필드:")
		for i, k := range keys {
			if i > 0 {
				b.WriteString("，")
			}
			b.WriteString(k + "=" + a.ExtraFields[k])
		}
		b.WriteString("\n")
	}
	if len(a.Headers) > 0 {
		b.WriteString("추가 요청 헤더:")
		first := true
		for k, v := range a.Headers {
			if !first {
				b.WriteString("，")
			}
			first = false
			b.WriteString(k + ": " + v)
		}
		b.WriteString("\n")
	}
	if a.SuccessStatus > 0 {
		b.WriteString(fmt.Sprintf("성공 판정: 응답 상태 코드 %d", a.SuccessStatus))
		if a.SuccessContains != "" {
			b.WriteString(fmt.Sprintf(", 응답 본문에 %q 포함", a.SuccessContains))
		}
		b.WriteString("\n")
	} else if a.SuccessContains != "" {
		b.WriteString(fmt.Sprintf("성공 판정: 응답 본문에 %q 포함\n", a.SuccessContains))
	}
	b.WriteString("로그인 성공 후 응답 헤더/응답 본문에서 세션 자격 증명(Set-Cookie/token)을 추출하고, 이후 요청에 이를 포함합니다. 로그인 실패 시 실패 원인을 사실대로 기록하고 다른 자격 증명을 추측하지 마세요.")
	return b.String()
}

// UnmarshalJSON accepts the write-only secret fields (password/token/totp_secret)
// from API requests while keeping them out of API responses (the struct tags are
// json:"-"). DBValue/ParseTaskAuth remain the explicit storage path.
func (a *TaskAuthConfig) UnmarshalJSON(data []byte) error {
	if a == nil {
		return nil
	}
	type plain TaskAuthConfig
	var w struct {
		plain
		Password   string `json:"password"`
		Token      string `json:"token"`
		TOTPSecret string `json:"totp_secret"`
	}
	if err := json.Unmarshal(data, &w); err != nil {
		return err
	}
	*a = TaskAuthConfig(w.plain)
	a.Password = w.Password
	a.Token = w.Token
	a.TOTPSecret = w.TOTPSecret
	a.HasPassword = a.Password != ""
	a.HasToken = a.Token != ""
	a.HasTOTP = a.TOTPSecret != ""
	return nil
}
