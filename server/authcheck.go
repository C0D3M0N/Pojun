package server

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base32"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// totpCode는 RFC 6238에 따라 현재 시간 창의 6자리 동적 코드를 생성합니다(HMAC-SHA1, 30s).
// 표준 로그인 시나리오만 지원하면 됩니다: Base32 키(공백과 대소문자 무시).
func totpCode(secret string, at time.Time) (string, error) {
	normalized := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(secret), " ", ""))
	key, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(normalized)
	if err != nil {
		return "", fmt.Errorf("TOTP 키가 유효한 Base32가 아닙니다: %w", err)
	}
	counter := uint64(at.Unix() / 30)
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(buf[:])
	sum := mac.Sum(nil)
	offset := sum[len(sum)-1] & 0x0f
	code := (binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff) % 1000000
	return fmt.Sprintf("%06d", code), nil
}

// authCheckResult는 로그인 자체 점검 결과입니다(자격 증명은 전혀 출력하지 않음).
type authCheckResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Matched    bool   `json:"matched"` // 성공 판정 조건 충족
	Detail     string `json:"detail"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	UsedTOTP   bool   `json:"used_totp,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// runAuthCheck는 작업에 구성된 로그인 자격 증명으로 실제 로그인 요청을 한 번 보내고 성공 여부를 판정한다.
// 판정 규칙은 worker prompt에 주어진 것과 일치한다: SuccessStatus(0=검증 안 함)와
// SuccessContains가 모두 충족되어야 성공; 둘 다 설정되지 않으면 2xx/3xx를 성공으로 간주.
// 상세 반환 시 비밀번호/TOTP/응답 본문은 포함하지 않습니다(상태 코드와 적중 설명만 제공).
// proxyAddr / caCert는 플랫폼 출구(레코딩 프록시 / 프록시 풀 / 전역 프록시); 빈 문자열=직접 연결(테스트).
func runAuthCheck(cfg *db.TaskAuthConfig, proxyAddr, caCert string) authCheckResult {
	res := authCheckResult{CheckedAt: time.Now().UTC().Format(time.RFC3339)}
	start := time.Now()
	if cfg == nil || !cfg.Enabled {
		res.Detail = "로그인 자격 증명 미설정"
		return res
	}
	mode := strings.ToLower(strings.TrimSpace(cfg.AuthMode))
	if mode == "" {
		mode = "form"
	}
	fields := map[string]string{}
	if mode == "form" || mode == "json" {
		fields[cfg.UsernameField] = cfg.Username
		fields[cfg.PasswordField] = cfg.Password
	}
	for k, v := range cfg.ExtraFields {
		fields[k] = v
	}
	if cfg.HasTOTP && (mode == "form" || mode == "json") {
		code, err := totpCode(cfg.TOTPSecret, time.Now())
		if err != nil {
			res.Detail = err.Error()
			return res
		}
		res.UsedTOTP = true
		// 동적 코드 필드명이 별도로 구성되지 않은 경우 일반적인 이름 totp/code/otp로 채웁니다.
		names := []string{"totp", "otp", "code"}
		for _, n := range names {
			if _, exists := fields[n]; !exists {
				fields[n] = code
				break
			}
		}
	}

	var req *http.Request
	var err error
	switch mode {
	case "basic":
		req, err = http.NewRequest(cfg.Method, cfg.LoginURL, nil)
		if err == nil {
			if cfg.Token != "" && cfg.Username == "" {
				req.Header.Set("Authorization", "Basic "+cfg.Token)
			} else {
				req.SetBasicAuth(cfg.Username, cfg.Password)
			}
		}
	case "bearer":
		req, err = http.NewRequest(cfg.Method, cfg.LoginURL, nil)
		if err == nil {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}
	case "cookie":
		req, err = http.NewRequest(cfg.Method, cfg.LoginURL, nil)
		if err == nil {
			tok := cfg.Token
			if !strings.Contains(tok, "=") {
				tok = "session=" + tok
			}
			req.Header.Set("Cookie", tok)
		}
	default:
		if cfg.Method == "GET" {
			q := url.Values{}
			for k, v := range fields {
				q.Set(k, v)
			}
			u := cfg.LoginURL
			if strings.Contains(u, "?") {
				u += "&" + q.Encode()
			} else {
				u += "?" + q.Encode()
			}
			req, err = http.NewRequest(http.MethodGet, u, nil)
		} else if cfg.ContentType == "form" {
			form := url.Values{}
			for k, v := range fields {
				form.Set(k, v)
			}
			req, err = http.NewRequest(http.MethodPost, cfg.LoginURL, strings.NewReader(form.Encode()))
			if err == nil {
				req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			}
		} else {
			body, _ := json.Marshal(fields)
			req, err = http.NewRequest(http.MethodPost, cfg.LoginURL, bytes.NewReader(body))
			if err == nil {
				req.Header.Set("Content-Type", "application/json")
			}
		}
	}
	if err != nil {
		res.Detail = "로그인 요청 생성 실패:" + err.Error()
		return res
	}
	for k, v := range cfg.Headers {
		req.Header.Set(k, v)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if tr := proxyTransport(proxyAddr, caCert); tr != nil {
		client.Transport = tr
	}
	resp, err := client.Do(req)
	res.ElapsedMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Detail = "로그인 요청 실패:" + err.Error()
		return res
	}
	defer resp.Body.Close()
	res.StatusCode = resp.StatusCode
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256<<10))

	statusOK := cfg.SuccessStatus == 0 || resp.StatusCode == cfg.SuccessStatus
	if cfg.SuccessStatus == 0 {
		statusOK = resp.StatusCode >= 200 && resp.StatusCode < 400
	}
	containsOK := cfg.SuccessContains == "" || strings.Contains(string(body), cfg.SuccessContains)
	res.Matched = statusOK && containsOK
	res.OK = res.Matched
	switch {
	case res.OK && cfg.SuccessStatus > 0:
		res.Detail = fmt.Sprintf("로그인 성공(HTTP %d, 성공 상태 코드 일치)", resp.StatusCode)
	case res.OK && cfg.SuccessContains != "":
		res.Detail = fmt.Sprintf("로그인 성공(HTTP %d, 응답에 판정 문자열 포함)", resp.StatusCode)
	case res.OK:
		res.Detail = fmt.Sprintf("로그인 성공(HTTP %d)", resp.StatusCode)
	default:
		parts := []string{fmt.Sprintf("HTTP %d", resp.StatusCode)}
		if cfg.SuccessStatus > 0 && resp.StatusCode != cfg.SuccessStatus {
			parts = append(parts, fmt.Sprintf("기대 상태 코드 %d와 불일치", cfg.SuccessStatus))
		}
		if cfg.SuccessContains != "" && !containsOK {
			parts = append(parts, "응답에 판정 문자열이 포함되지 않음"+strconv.Quote(cfg.SuccessContains))
		}
		res.Detail = "로그인 실패:" + strings.Join(parts, "，")
	}
	return res
}

// taskAuthCheck는 작업 구성의 로그인 자격 증명으로 실제 로그인 자체 점검을 한 번 수행한다.
// POST /api/tasks/{id}/auth-check
func (s *Server) taskAuthCheck(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || s.m.PG() == nil {
		writeErr(w, 400, "invalid task id")
		return
	}
	t, err := s.m.PG().GetTask(id)
	if err != nil || t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if t.AuthConfig == nil || !t.AuthConfig.Enabled {
		writeErr(w, 400, "이 작업에는 로그인 자격 증명이 구성되지 않았습니다")
		return
	}
	writeJSON(w, 200, runAuthCheck(t.AuthConfig, s.m.ProxyAddr(), s.m.ProxyCACert()))
}
