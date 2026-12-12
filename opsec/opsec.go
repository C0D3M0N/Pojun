// Package opsec 提供执行器层的流量身份统一（OPSEC 第二批，移植自内部版
// v0.10.13/15 的 identity_command/identity_env + v0.10.12 的 netegress env）。
//
// 与 v0.4.126 提示词层（ops_tails「工具特征统一」硬尾巴）的关系：提示词是
// 引导，这里是兜底——模型忘带 UA 参数时，Bash 命令在执行前被重写补齐；
// curl/sqlmap 走 CURL_HOME/SQLMAP_AGENT 环境兜底；原生 HTTP 走 transport 兜底。
// 三层同一份 UA（DefaultUserAgent），任务内一致，跨任务不随机。
//
// 回滚开关：POJUN_IDENTITY_INJECT=off 恢复命令原文；POJUN_CHILD_ENV_INHERIT_ALL=1
// 恢复子进程继承平台凭据的旧行为。
package opsec

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
)

// DefaultUserAgent 是平台统一浏览器身份 UA（与 agent.DefaultTargetUserAgent 同值，
// 测试钉住两处不漂移）。版本号刻意与提示词层模板同源，避免「UA 与 TLS/头集矛盾」。
const DefaultUserAgent = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"

// DefaultAcceptLanguage 与 UA 的地理画像一致（简化版不做出口 IP 地理对齐）。
const DefaultAcceptLanguage = "en-US,en;q=0.9"

// ── 扫描器 UA 命令注入 ──

type identityCommandRule struct {
	name    string
	re      *regexp.Regexp
	uaCheck *regexp.Regexp
	flags   func(ua string) []string
	applies func(string) bool
}

var identityCommandRules = []identityCommandRule{
	{
		name:    "nuclei",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?nuclei(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "ffuf",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?ffuf(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "katana",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?katana(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)user-agent\s*:|random-agent`),
		flags: func(ua string) []string {
			return []string{"-H", shellQuote("User-Agent: " + ua)}
		},
	},
	{
		name:    "arjun",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?arjun(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)(user-agent"?\s*:)|random-agent`),
		flags: func(ua string) []string {
			// arjun 的 --headers 只接受 JSON（`{"User-Agent": "..."}`），
			// "User-Agent: ..." 这种 curl 形式会被它判为非法参数直接退出。
			return []string{"--headers", shellQuote(`{"User-Agent":"` + ua + `"}`)}
		},
	},
	{
		name:    "sqlmap",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?sqlmap(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|--random-agent`),
		flags: func(ua string) []string {
			return []string{"--user-agent=" + shellQuote(ua)}
		},
	},
	{
		name:    "nmap",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?nmap(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--script-args|http\.useragent`),
		applies: func(cmd string) bool {
			// 纯端口扫描没有 HTTP 面；只在要求 NSE/版本探测时注入。
			re := regexp.MustCompile(`(?i)(^|\s)(-sC|-sV|-A|--script)(\s|=|$)`)
			return re.MatchString(cmd)
		},
		flags: func(ua string) []string {
			return []string{"--script-args", shellQuote("http.useragent=" + ua)}
		},
	},
	{
		name:    "gobuster",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?gobuster(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--useragent|(^|\s)-a(\s|=|$)`),
		flags: func(ua string) []string {
			return []string{"--useragent", shellQuote(ua)}
		},
	},
	{
		name:    "feroxbuster",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?feroxbuster(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|(^|\s)-a(\s|=|$)`),
		flags: func(ua string) []string {
			return []string{"--user-agent", shellQuote(ua)}
		},
	},
	{
		name:    "dalfox",
		re:      regexp.MustCompile(`(?i)(^|[;&|]\s*|\s)(sudo\s+)?dalfox(\s|$)`),
		uaCheck: regexp.MustCompile(`(?i)--user-agent|(^|\s)-a(\s|=|$)`),
		applies: func(cmd string) bool {
			// `dalfox scan|file|pipe|url` 才是产生请求的子命令。
			return regexp.MustCompile(`(?i)(^|\s)(scan|file|pipe|url)(\s|$)`).MatchString(cmd)
		},
		flags: func(ua string) []string {
			return []string{"--user-agent", shellQuote(ua)}
		},
	},
}

// IdentityInjectEnabled reports whether identity header injection is on.
// POJUN_IDENTITY_INJECT=off restores the pre-injection command text exactly.
func IdentityInjectEnabled() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("POJUN_IDENTITY_INJECT"))) {
	case "off", "0", "false", "no":
		return false
	}
	return true
}

// NormalizeIdentity injects the platform browser User-Agent into known scanner
// commands. It never touches curl/python/unknown commands; existing explicit UA
// flags win; repeated calls are idempotent. The second return value explains
// why no change was made (empty = changed or nothing to say).
func NormalizeIdentity(cmd string) (string, string) {
	if !IdentityInjectEnabled() || strings.TrimSpace(cmd) == "" {
		return cmd, ""
	}
	parts := splitCommandSegments(cmd)
	changed := false
	reason := ""
	for i, part := range parts {
		next, why := normalizeIdentityOne(DefaultUserAgent, part)
		if why != "" && reason == "" {
			reason = why
		}
		if next != part {
			changed = true
		}
		parts[i] = next
	}
	if !changed {
		return cmd, reason
	}
	return strings.Join(parts, ""), ""
}

func normalizeIdentityOne(ua, cmd string) (string, string) {
	if strings.TrimSpace(cmd) == "" {
		return cmd, ""
	}
	name, end, ok := commandAt(cmd)
	if !ok {
		return cmd, ""
	}
	for _, rule := range identityCommandRules {
		if rule.name != name {
			continue
		}
		if rule.uaCheck != nil && rule.uaCheck.MatchString(cmd) {
			return cmd, "already has UA"
		}
		if rule.applies != nil && !rule.applies(cmd) {
			continue
		}
		flags := rule.flags(ua)
		if len(flags) == 0 {
			continue
		}
		return cmd[:end] + " " + strings.Join(flags, " ") + " " + cmd[end:], ""
	}
	return cmd, ""
}

// commandAt finds the executed command at the start of a shell segment, skipping
// assignments and common wrappers (sudo/env/timeout/nice/nohup/command/exec).
// It deliberately returns false for `which/grep/pkill/rm nuclei`: injecting a
// flag there corrupts a query or file operation instead of scanning.
func commandAt(segment string) (name string, end int, ok bool) {
	s := strings.TrimLeft(segment, " \t")
	off := len(segment) - len(s)
	for {
		word, next := shellWord(s)
		if word == "" {
			return "", 0, false
		}
		// Leading shell assignments (`FOO=bar nuclei ...`) are not commands.
		if strings.Contains(word, "=") && !strings.HasPrefix(word, "-") {
			s = s[next:]
			off += next
			continue
		}
		base := commandBase(word)
		switch base {
		case "sudo", "doas":
			var consumed int
			s, consumed = skipOptions(s[next:], map[string]bool{"-u": true, "-g": true, "-p": true, "-C": true, "-h": true, "-r": true, "-t": true})
			off += next + consumed
			continue
		case "env":
			var consumed int
			s, consumed = skipOptions(s[next:], map[string]bool{"-u": true, "-C": true})
			off += next + consumed
			// env assignments before the command
			for {
				w, n := shellWord(s)
				if w == "" || !strings.Contains(w, "=") {
					break
				}
				s = s[n:]
				off += n
			}
			continue
		case "timeout":
			s = s[next:]
			off += next
			// duration
			if _, n := shellWord(s); n > 0 {
				s = s[n:]
				off += n
			}
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-s": true, "-k": true})
			off += consumed
			continue
		case "nice":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, map[string]bool{"-n": true})
			off += consumed
			continue
		case "nohup", "exec":
			s = s[next:]
			off += next
			var consumed int
			s, consumed = skipOptions(s, nil)
			off += consumed
			continue
		case "command":
			s = s[next:]
			off += next
			w, _ := shellWord(s)
			if w == "-v" || w == "-V" {
				return "", 0, false
			}
			var consumed int
			s, consumed = skipOptions(s, nil)
			off += consumed
			continue
		default:
			return base, off + next, true
		}
	}
}

func shellWord(s string) (string, int) {
	lead := len(s) - len(strings.TrimLeft(s, " \t"))
	s = s[lead:]
	i := 0
	var quote byte
	for i < len(s) {
		c := s[i]
		if quote != 0 {
			if c == quote {
				quote = 0
			}
			i++
			continue
		}
		if c == '\'' || c == '"' {
			quote = c
			i++
			continue
		}
		if c == ' ' || c == '\t' || c == ';' || c == '|' || c == '&' {
			break
		}
		i++
	}
	word := strings.Trim(s[:i], `'"`)
	return word, lead + i
}

func commandBase(word string) string {
	word = strings.TrimSpace(word)
	word = strings.TrimPrefix(word, "./")
	word = strings.TrimPrefix(word, ".\\")
	if i := strings.LastIndexAny(word, `/\`); i >= 0 {
		word = word[i+1:]
	}
	word = strings.TrimSuffix(strings.ToLower(word), ".exe")
	return word
}

func skipOptions(s string, withValue map[string]bool) (string, int) {
	total := 0
	for {
		lead := len(s) - len(strings.TrimLeft(s, " \t"))
		s = s[lead:]
		total += lead
		if !strings.HasPrefix(s, "-") {
			return s, total
		}
		w, n := shellWord(s)
		if w == "" {
			return s, total
		}
		s = s[n:]
		total += n
		if withValue[w] {
			if _, n2 := shellWord(s); n2 > 0 {
				s = s[n2:]
				total += n2
			}
		}
	}
}

func splitCommandSegments(cmd string) []string {
	var out []string
	start := 0
	var quote byte
	escaped := false
	for i := 0; i < len(cmd); i++ {
		ch := cmd[i]
		if escaped {
			escaped = false
			continue
		}
		if ch == '\\' && quote != '\'' {
			escaped = true
			continue
		}
		if quote != 0 {
			if ch == quote {
				quote = 0
			}
			continue
		}
		switch ch {
		case '\'', '"':
			quote = ch
		case ';', '|', '&', '\n':
			out = append(out, cmd[start:i+1])
			start = i + 1
		}
	}
	out = append(out, cmd[start:])
	return out
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// ── curl / sqlmap 身份环境 ──

var (
	identityHomeMu sync.RWMutex
	identityHome   string
)

// SetIdentityHome records the directory holding curl's identity config.
// EnsureIdentityHome normally calls it; tests may set a temp dir directly.
func SetIdentityHome(dir string) {
	identityHomeMu.Lock()
	identityHome = strings.TrimSpace(dir)
	identityHomeMu.Unlock()
}

// IdentityHome returns the configured identity config directory.
func IdentityHome() string {
	identityHomeMu.RLock()
	defer identityHomeMu.RUnlock()
	return identityHome
}

// IdentityChildEnv returns CURL_HOME/SQLMAP_AGENT entries for child processes.
// CURL_HOME makes plain `curl` commands (including scripts run by Bash) read a
// .curlrc with the platform UA; SQLMAP_AGENT covers sqlmap.
func IdentityChildEnv() []string {
	if !IdentityInjectEnabled() {
		return nil
	}
	home := IdentityHome()
	if home == "" {
		return nil
	}
	return []string{
		"CURL_HOME=" + home,
		"SQLMAP_AGENT=" + DefaultUserAgent,
	}
}

// IsIdentityEnvKey reports whether a user-supplied env entry would override the
// platform identity values. job_start drops these before appending its own.
func IsIdentityEnvKey(key string) bool {
	switch strings.ToLower(strings.TrimSpace(key)) {
	case "curl_home", "sqlmap_agent":
		return true
	}
	return false
}

// EnsureIdentityHome creates dir and writes curl config for the default
// browser identity. It is idempotent and safe to call on every start.
// Windows curl reads `_curlrc`, so both names are written.
func EnsureIdentityHome(dir string) error {
	dir = strings.TrimSpace(dir)
	if dir == "" {
		return fmt.Errorf("identity home이 비어 있습니다")
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	content := "user-agent = \"" + DefaultUserAgent + "\"\n" +
		"header = \"Accept-Language: " + DefaultAcceptLanguage + "\"\n"
	for _, name := range []string{".curlrc", "_curlrc"} {
		path := filepath.Join(dir, name)
		if b, err := os.ReadFile(path); err == nil && string(b) == content {
			continue
		}
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			return err
		}
	}
	SetIdentityHome(dir)
	return nil
}

// ── 原生 HTTP 浏览器头兜底 ──

// BrowserHeaders returns the coherent browser identity as request headers.
// Caller-provided headers always win; this only fills the gaps.
func BrowserHeaders(ua string) http.Header {
	h := make(http.Header, 7)
	h.Set("User-Agent", ua)
	h.Set("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8")
	h.Set("Accept-Language", DefaultAcceptLanguage)
	h.Set("Sec-Ch-Ua", `"Chromium";v="131", "Not_A Brand";v="24"`)
	h.Set("Sec-Ch-Ua-Mobile", "?0")
	h.Set("Sec-Ch-Ua-Platform", `"Windows"`)
	h.Set("Upgrade-Insecure-Requests", "1")
	return h
}

// browserHeaderTransport fills missing identity headers right before the
// request leaves the process. Existing caller headers win; this covers clients
// that were built without explicit identity headers (validators, payment).
type browserHeaderTransport struct {
	base http.RoundTripper
	ua   string
}

// WrapBrowserHeaders wraps base so every request carries the platform browser
// identity in missing headers. A nil base or empty UA is returned unchanged.
func WrapBrowserHeaders(base http.RoundTripper, ua string) http.RoundTripper {
	if base == nil || strings.TrimSpace(ua) == "" {
		return base
	}
	return &browserHeaderTransport{base: base, ua: ua}
}

func (t *browserHeaderTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	for k, vs := range BrowserHeaders(t.ua) {
		if r.Header.Get(k) == "" {
			r.Header[k] = vs
		}
	}
	return t.base.RoundTrip(r)
}

// ── 子进程凭据剥离（内部版 v0.10.12 netegress/env.go 移植）──

// ChildEnvInheritAll restores the pre-strip child-environment behavior.
// POJUN_CHILD_ENV_INHERIT_ALL=1; nothing else changes.
func ChildEnvInheritAll() bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("POJUN_CHILD_ENV_INHERIT_ALL"))) {
	case "1", "true", "yes", "on":
		return true
	}
	return false
}

// SensitiveEnvKey reports whether key carries a platform credential. The list
// is deliberately explicit plus a small suffix set: wide patterns such as bare
// "_KEY" would also match path-like variables (SSH_KEY) and break tools.
func SensitiveEnvKey(key string) bool {
	k := strings.ToUpper(strings.TrimSpace(key))
	if k == "" {
		return false
	}
	switch k {
	case "POJUN_PG_DSN", "POJUN_VAULT_KEY", "POJUN_JWT_KEY",
		"PGPASSWORD", "DATABASE_URL",
		"GITHUB_TOKEN", "GH_TOKEN", "FOFA_KEY",
		"ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN",
		"OPENAI_API_KEY", "TAVILY_API_KEY", "BRAVE_API_KEY":
		return true
	}
	for _, suffix := range []string{"_API_KEY", "_ACCESS_KEY", "_SECRET", "_TOKEN", "_PASSWORD", "_DSN"} {
		if strings.HasSuffix(k, suffix) {
			return true
		}
	}
	return false
}

// ScrubEnv returns "KEY=" entries for every sensitive key in env. The caller
// appends them to an extra environment list (BashEnv、job_start、自定义工具):
// the extra list applies last, so an empty value shadows the inherited
// credential while leaving proxy/CA handling untouched. Values are never
// copied into the result — only the key name appears.
func ScrubEnv(env []string) []string {
	if len(env) == 0 || ChildEnvInheritAll() {
		return nil
	}
	seen := make(map[string]bool, 4)
	var out []string
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if !ok || key == "" || !SensitiveEnvKey(key) {
			continue
		}
		canonical := strings.ToUpper(key)
		if seen[canonical] {
			continue
		}
		seen[canonical] = true
		out = append(out, key+"=")
	}
	return out
}

// ScrubCredentials removes sensitive keys from an environment slice entirely
// (job_start / custom tool children that take a full env list).
func ScrubCredentials(env []string) []string {
	if len(env) == 0 || ChildEnvInheritAll() {
		return env
	}
	out := make([]string, 0, len(env))
	for _, kv := range env {
		key, _, ok := strings.Cut(kv, "=")
		if ok && SensitiveEnvKey(key) {
			continue
		}
		out = append(out, kv)
	}
	return out
}
