package agent

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestProxyEnvIncludesExplicitProxy(t *testing.T) {
	env := proxyEnv("http://127.0.0.1:18080", "/tmp/ca.pem")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"HTTP_PROXY=http://127.0.0.1:18080",
		"ALL_PROXY=http://127.0.0.1:18080",
		"EGRESS_PROXY=http://127.0.0.1:18080",
		"EGRESS_PROXY_CA=/tmp/ca.pem",
		"REQUESTS_CA_BUNDLE=/tmp/ca.pem",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("proxyEnv 缺少 %q\n%s", want, joined)
		}
	}
}

// socks5 아웃바운드(투명 프록시 포워딩 모드): HTTP(S)_PROXY를 작성하지 않음(curl이 socks 주소를
// HTTP 프록시로 잘못 사용), ALL_PROXY를 socks5h://로 변경(도메인을 프록시 원격에서 해석하도록 맡기며, 로컬
// SOCKS5 서버의 socks5h 의미와 일치), EGRESS_PROXY는 도구에 명시적 인자 전달을 위해 원래 값을 보존합니다.
func TestProxyEnvSocks5OnlyWritesALLProxy(t *testing.T) {
	env := proxyEnv("socks5://127.0.0.1:1080", "")
	joined := strings.Join(env, "\n")
	for _, want := range []string{
		"ALL_PROXY=socks5h://127.0.0.1:1080",
		"EGRESS_PROXY=socks5://127.0.0.1:1080",
		"NODE_USE_ENV_PROXY=1",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("proxyEnv(socks5) 缺少 %q\n%s", want, joined)
		}
	}
	if strings.Contains(joined, "HTTP_PROXY=socks5") || strings.Contains(joined, "HTTPS_PROXY=") {
		t.Errorf("socks5 出口不应写 HTTP(S)_PROXY：\n%s", joined)
	}
}

func TestMergeProxyEnvOverridesParent(t *testing.T) {
	base := []string{"PATH=/bin", "HTTP_PROXY=http://old:1", "https_proxy=http://old:1", "NO_PROXY=*"}
	merged := mergeProxyEnv(base, "http://127.0.0.1:18080", "/tmp/ca.pem")
	joined := strings.Join(merged, "\n")
	if strings.Contains(joined, "http://old:1") {
		t.Fatalf("父进程旧代理变量未被剔除：\n%s", joined)
	}
	if !strings.Contains(joined, "HTTP_PROXY=http://127.0.0.1:18080") || !strings.Contains(joined, "EGRESS_PROXY=http://127.0.0.1:18080") {
		t.Fatalf("平台出口未注入：\n%s", joined)
	}
	if !strings.Contains(joined, "PATH=/bin") || !strings.Contains(joined, "NO_PROXY=*") {
		t.Fatalf("无关环境变量被误删：\n%s", joined)
	}
	// 프록시가 구성되지 않으면 원래 환경을 그대로 유지한다
	if got := mergeProxyEnv(base, "", ""); strings.Join(got, "\n") != strings.Join(base, "\n") {
		t.Fatalf("空代理不应改写父环境")
	}
}

// 네이티브 http_request는 서비스 프로세스의 환경 변수가 아니라 반드시 ToolSet의 egressProxy를 거쳐야 한다.
func TestHTTPRequestUsesEgressProxy(t *testing.T) {
	var proxied int
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied++
		if r.URL.Host != "target.invalid" {
			t.Errorf("代理收到非预期目标：%s", r.URL.String())
		}
		_, _ = w.Write([]byte("via-proxy"))
	}))
	defer proxy.Close()

	ts := &ToolSet{}
	ts.SetEgressProxy(proxy.URL, "")
	res, err := ts.httpRequest().Call(context.Background(),
		json.RawMessage(`{"url":"http://target.invalid/check","timeout":5}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("http_request 失败：%s", res.Flatten())
	}
	if proxied != 1 {
		t.Fatalf("请求未经过 egressProxy，代理命中 %d 次", proxied)
	}
	if !strings.Contains(res.Flatten(), "via-proxy") {
		t.Fatalf("响应不是代理返回的内容：%s", res.Flatten())
	}
}

// 백그라운드 작업은 반드시 작업 이그레스 프록시를 상속해야 합니다(issue: job_start는 os.Environ만 가져옴).
func TestJobStartInheritsEgressProxy(t *testing.T) {
	taskDir := filepath.Join(t.TempDir(), "tasks", "1")
	if err := os.MkdirAll(taskDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{runDir: taskDir, ownerNode: 1}
	ts.SetEgressProxy("http://127.0.0.1:18080", "")
	if _, err := ts.jobStart().Call(context.Background(), json.RawMessage(
		`{"name":"proxyenv","command":"echo \"$HTTP_PROXY|$EGRESS_PROXY\""}`), nil); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(taskDir, "shared", "jobs", "proxyenv.log")
	rcPath := filepath.Join(taskDir, "shared", "jobs", "proxyenv.rc")
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		if b, err := os.ReadFile(rcPath); err == nil && strings.TrimSpace(string(b)) != "" {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatal(err)
	}
	log := string(b)
	if !strings.Contains(log, "http://127.0.0.1:18080|http://127.0.0.1:18080") {
		t.Fatalf("作业未继承出口代理，日志：\n%s", log)
	}
	// 남아 있을 수 있는 프로세스 정리
	if m, ok := readJobMeta(filepath.Join(taskDir, "shared", "jobs"), "proxyenv"); ok {
		_ = jobKillGroup(m.PID)
		jobWaitGone(m.PID, 2*time.Second)
	}
}
