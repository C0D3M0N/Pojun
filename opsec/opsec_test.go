package opsec

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestMain(m *testing.M) {
	os.Exit(m.Run())
}

// TestNormalizeIdentityCommandPosition: 주입은 「실제로 실행할 명령」의 위치만 인정한다——
// which/grep/pkill/rm nuclei는 조회 또는 파일 작업이므로, 재작성하면 명령이 바로 깨집니다(내부 버전
// v0.10.15에서 수정된 회귀).
func TestNormalizeIdentityCommandPosition(t *testing.T) {
	cases := []struct {
		name string
		in   string
		want string // "" = 재작성 안 함
	}{
		{"查询命令不改写", "which nuclei", ""},
		{"grep 不改写", "grep -r nuclei /opt", ""},
		{"pkill 不改写", "pkill -f nuclei", ""},
		{"裸调用注入", "nuclei -u http://x -silent", "-H"},
		{"已有 UA 不改写", `nuclei -u http://x -H "User-Agent: foo"`, ""},
		{"random-agent 不改写", "nuclei -u http://x -random-agent", ""},
		{"sudo 透传注入", "sudo nuclei -u http://x", "-H"},
		{"sudo -u 透传注入", "sudo -u postgres sqlmap -u http://x", "--user-agent="},
		{"env 包装注入", "env FOO=1 ffuf -u http://x/FUZZ -w w.txt", "-H"},
		{"timeout 包装注入", "timeout 300 nuclei -u http://x", "-H"},
		{"nohup 包装注入", "nohup gobuster dir -u http://x -w w.txt", "--useragent"},
		{"赋值前缀注入", "FOO=1 sqlmap -u http://x --batch", "--user-agent="},
	}
	for _, tc := range cases {
		got, _ := NormalizeIdentity(tc.in)
		if tc.want == "" {
			if got != tc.in {
				t.Fatalf("%s: 不应改写\n  in:  %s\n  out: %s", tc.name, tc.in, got)
			}
			continue
		}
		if !strings.Contains(got, tc.want) {
			t.Fatalf("%s: 缺 %q\n  in:  %s\n  out: %s", tc.name, tc.want, tc.in, got)
		}
		if got == tc.in {
			t.Fatalf("%s: 应注入但未改写: %s", tc.name, tc.in)
		}
	}
}

// TestNormalizeIdentityAppliesGuard: nmap은 NSE/버전 탐지 시에만 주입합니다(순수 포트 스캔
// HTTP 표면 없음); dalfox는 요청을 생성하는 하위 명령에만 주입합니다; sqlmap blind 느린 스캔에는 --delay가 추가되지 않습니다.
func TestNormalizeIdentityAppliesGuard(t *testing.T) {
	if got, _ := NormalizeIdentity("nmap -sS -p 1-1000 http://x"); strings.Contains(got, "script-args") {
		t.Fatalf("纯端口扫描不应注入 UA: %s", got)
	}
	if got, _ := NormalizeIdentity("nmap -sV http://x"); !strings.Contains(got, "http.useragent=") {
		t.Fatalf("-sV 应注入 NSE UA: %s", got)
	}
	if got, _ := NormalizeIdentity("dalfox url http://x"); !strings.Contains(got, "--user-agent") {
		t.Fatalf("dalfox url 应注入: %s", got)
	}
	if got, _ := NormalizeIdentity("dalfox --help"); got != "dalfox --help" {
		t.Fatalf("dalfox 无子命令不应注入: %s", got)
	}
	if got, _ := NormalizeIdentity("sqlmap -u http://x --batch"); strings.Contains(got, "--delay") {
		t.Fatalf("sqlmap 注入不得携带 --delay（blind 取数被拖长）: %s", got)
	}
	// 멱등: 연속 두 번 결과가 일치한다.
	once, _ := NormalizeIdentity("nuclei -u http://x")
	twice, _ := NormalizeIdentity(once)
	if once != twice {
		t.Fatalf("注入不幂等:\n once=%s\ntwice=%s", once, twice)
	}
	// UA는 플랫폼 통일 값과 일치함.
	if got, _ := NormalizeIdentity("sqlmap -u http://x"); !strings.Contains(got, DefaultUserAgent[:20]) {
		t.Fatalf("注入 UA 应为平台统一值: %s", got)
	}
}

// TestIdentityInjectOff: 환경 스위치 복원 명령 원문.
func TestIdentityInjectOff(t *testing.T) {
	t.Setenv("POJUN_IDENTITY_INJECT", "off")
	in := "nuclei -u http://x"
	if got, _ := NormalizeIdentity(in); got != in {
		t.Fatalf("off 模式不应改写: %s", got)
	}
}

// TestEnsureIdentityHomeAndChildEnv: .curlrc/_curlrc 멱등 쓰기 + 자식 환경 항목.
func TestEnsureIdentityHomeAndChildEnv(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "identity")
	if err := EnsureIdentityHome(dir); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{".curlrc", "_curlrc"} {
		b, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if !strings.Contains(string(b), DefaultUserAgent) {
			t.Fatalf("%s 缺平台 UA", name)
		}
	}
	// 멱등성: 다시 작성해도 내용은 같습니다(mtime은 달라질 수 있지만 내용이 일치하면 됨).
	if err := EnsureIdentityHome(dir); err != nil {
		t.Fatal(err)
	}
	env := IdentityChildEnv()
	if len(env) != 2 {
		t.Fatalf("IdentityChildEnv = %v, want 2 entries", env)
	}
	if !strings.HasPrefix(env[0], "CURL_HOME=") || !strings.HasPrefix(env[1], "SQLMAP_AGENT=") {
		t.Fatalf("child env keys wrong: %v", env)
	}
}

// TestScrubEnv: 명시적 키 목록 + 접미사 인식 + 빈 값 마스킹(값은 외부로 내보내지 않음) + 프록시/CA 키 유지.
func TestScrubEnv(t *testing.T) {
	env := []string{
		"PATH=/usr/bin",
		"POJUN_PG_DSN=postgres://secret",
		"FOFA_KEY=abc",
		"MY_TOOL_API_KEY=xyz",
		"DB_PASSWORD=hunter2",
		"HTTP_PROXY=http://127.0.0.1:8788",
		"SSH_KEY=/home/u/.ssh/id_ed25519", // bare _KEY는 제거 범위에 없습니다(경로형 변수를 잘못 건드릴 수 있음)
	}
	got := ScrubEnv(env)
	joined := strings.Join(got, "\n")
	if strings.Contains(joined, "secret") || strings.Contains(joined, "hunter2") || strings.Contains(joined, "abc") {
		t.Fatalf("遮蔽条目不得携带值: %s", joined)
	}
	for _, want := range []string{"POJUN_PG_DSN=", "FOFA_KEY=", "MY_TOOL_API_KEY=", "DB_PASSWORD="} {
		if !strings.Contains(joined, want) {
			t.Fatalf("缺遮蔽条目 %q: %s", want, joined)
		}
	}
	if strings.Contains(joined, "PATH=") {
		t.Fatal("非敏感键不应出现")
	}
	if strings.Contains(joined, "HTTP_PROXY=") || strings.Contains(joined, "SSH_KEY=") {
		t.Fatalf("代理/路径类键不应剥离: %s", joined)
	}
	// ScrubCredentials는 키 전체를 제거.
	full := ScrubCredentials(env)
	for _, kv := range full {
		if strings.HasPrefix(kv, "POJUN_PG_DSN=") || strings.HasPrefix(kv, "MY_TOOL_API_KEY=") {
			t.Fatalf("ScrubCredentials 应整键移除: %s", kv)
		}
	}
}

// TestWrapBrowserHeaders: 기본 헤더 보충, 명시적 UA 유지.
func TestWrapBrowserHeaders(t *testing.T) {
	var seen http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = r.Header.Clone()
	}))
	defer srv.Close()

	client := &http.Client{Transport: WrapBrowserHeaders(http.DefaultTransport, DefaultUserAgent)}
	req, _ := http.NewRequest(http.MethodGet, srv.URL, nil)
	req.Header.Set("User-Agent", "explicit-ua")
	if _, err := client.Do(req); err != nil {
		t.Fatal(err)
	}
	if seen.Get("User-Agent") != "explicit-ua" {
		t.Fatalf("显式 UA 应保留，got %q", seen.Get("User-Agent"))
	}
	if seen.Get("Accept-Language") == "" || seen.Get("Sec-Ch-Ua") == "" {
		t.Fatalf("缺省浏览器头未补齐: %v", seen)
	}
	// 빈 UA는 그대로 전달됩니다.
	if got := WrapBrowserHeaders(http.DefaultTransport, "  "); got == nil {
		t.Fatal("nil base 应原样返回，非 nil UA 为空也应原样返回")
	}
}
