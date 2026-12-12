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

// totpCode 按 RFC 6238 生成当前时间窗的 6 位动态码（HMAC-SHA1，30s）。
// 只需支持标准登录场景：Base32 密钥（忽略空格与大小写）。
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

// authCheckResult 是登录自检的结果（不回显任何凭据）。
type authCheckResult struct {
	OK         bool   `json:"ok"`
	StatusCode int    `json:"status_code,omitempty"`
	Matched    bool   `json:"matched"` // 命中成功判定条件
	Detail     string `json:"detail"`
	ElapsedMS  int64  `json:"elapsed_ms"`
	UsedTOTP   bool   `json:"used_totp,omitempty"`
	CheckedAt  string `json:"checked_at"`
}

// runAuthCheck 用任务配置的登录凭据发一次真实登录请求并判定是否成功。
// 判定规则与 worker prompt 里给的一致：SuccessStatus（0=不校验）与
// SuccessContains 都满足才算成功；都没配时以 2xx/3xx 作为成功。
// 返回详情时不带密码/TOTP/响应正文（只给状态码与命中说明）。
// proxyAddr / caCert 是平台出口（记录代理 / 代理池 / 全局代理）；空串=直连（测试）。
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
		// 动态码字段名未单独配置时按常见命名填 totp/code/otp。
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

// taskAuthCheck 对任务配置的登录凭据做一次真实登录自检。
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
