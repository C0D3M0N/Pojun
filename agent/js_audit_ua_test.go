package agent

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"
)

var (
	jsAuditUAHeadRE = regexp.MustCompile(`(?s)UA = \{(.*?)\}`)
	jsAuditUAPairRE = regexp.MustCompile(`"([A-Za-z-]+)":\s*"([^"]*)"`)
	// tools_http.go에서 http_request의 기본 UA / Accept 할당 형태.
	platformUARE     = regexp.MustCompile(`Header\.Set\("User-Agent",\s*"([^"]+)"\)`)
	platformAcceptRE = regexp.MustCompile(`Header\.Set\("Accept",\s*"([^"]+)"\)`)
	// 실제 Chrome의 UA 제품 토큰 순서: 플랫폼 표식 + AppleWebKit + (KHTML, like Gecko) + 4단계 버전.
	chromeUARe = regexp.MustCompile(`^Mozilla/5\.0 \(Windows NT 10\.0; Win64; x64\) AppleWebKit/537\.36 \(KHTML, like Gecko\) Chrome/\d+\.0\.0\.0 Safari/537\.36$`)
)

func jsAuditHeaders(t *testing.T) map[string]string {
	t.Helper()
	m := jsAuditUAHeadRE.FindStringSubmatch(jsAuditScript)
	if m == nil {
		t.Fatal("内嵌脚本里找不到 UA = {...} 头字典")
	}
	h := map[string]string{}
	for _, kv := range jsAuditUAPairRE.FindAllStringSubmatch(m[1], -1) {
		h[kv[1]] = kv[2]
	}
	return h
}

// platformDefaultUA는 tools_http.go 소스에서 플랫폼 기본 UA를 가져와, 테스트에 사본을 또 저장하지 않도록 합니다,
// 따라서 '스크립트 UA가 플랫폼 기본값에서 벗어남'이 양방향 모두 이 단언에 걸리게 됩니다.
func platformDefaultUA(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("tools_http.go")
	if err != nil {
		t.Fatalf("读 tools_http.go: %v", err)
	}
	m := platformUARE.FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("tools_http.go 里找不到 http_request 的默认 UA 字面量")
	}
	return m[1]
}

// platformAccept도 마찬가지로 tools_http.go를 다시 읽어 "*/*"를 또 복사해 양쪽이 어긋나는 것을 놓치지 않게 합니다.
func platformAccept(t *testing.T) string {
	t.Helper()
	src, err := os.ReadFile("tools_http.go")
	if err != nil {
		t.Fatalf("读 tools_http.go: %v", err)
	}
	m := platformAcceptRE.FindStringSubmatch(string(src))
	if m == nil {
		t.Fatal("tools_http.go 里找不到 http_request 的默认 Accept 字面量")
	}
	return m[1]
}

func TestJsAuditScriptHeaders(t *testing.T) {
	got := jsAuditHeaders(t)
	// UA와 Accept 재조회는 tools_http.go에서 교차 검증하며, 여기에는 사본을 저장하지 않음; Accept-Language /
	// Accept-Encoding은 이 도구가 의도적으로 보완하는 브라우저 일반 헤더입니다(http_request는 Language를 보내지 않으며,
	// AE는 Go transport가 gzip을 자동 보충), 차이는 tools_jsaudit.go 주석에 명시됨.
	want := map[string]string{
		"User-Agent":      platformDefaultUA(t),
		"Accept":          platformAccept(t),
		"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
		"Accept-Encoding": "gzip, deflate",
	}
	if len(got) != len(want) {
		t.Fatalf("头集合 = %#v，期望恰好 %d 项（多余的头同样是指纹）", got, len(want))
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("头 %s = %q，期望 %q", k, got[k], v)
		}
	}
	if !chromeUARe.MatchString(want["User-Agent"]) {
		t.Fatalf("平台默认 UA 不是合法 Chrome 形态：%q", want["User-Agent"])
	}
	ps, err := os.ReadFile("poc_scaffold.go")
	if err != nil {
		t.Fatalf("读 poc_scaffold.go: %v", err)
	}
	if !strings.Contains(string(ps), want["User-Agent"]) {
		t.Fatalf("poc_scaffold.go 的 UA 与平台默认不一致：期望包含 %q", want["User-Agent"])
	}
	for _, enc := range []string{"br", "zstd"} {
		if strings.Contains(got["Accept-Encoding"], enc) {
			t.Fatalf("Accept-Encoding 声明了 stdlib 无法解码的 %q：%q", enc, got["Accept-Encoding"])
		}
	}
	if !strings.Contains(jsAuditScript, "zlib.decompressobj") ||
		!strings.Contains(jsAuditScript, `_decode(raw, r.headers.get("Content-Encoding"), cap)`) {
		t.Fatal("Accept-Encoding 声明了 gzip/deflate，但 fetch 未解压")
	}
}

func pythonBinary(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("未找到 python3/python，跳过内嵌脚本的 python 侧校验")
	return ""
}

func TestJsAuditScriptCompiles(t *testing.T) {
	py := pythonBinary(t)
	p := filepath.Join(t.TempDir(), "js_audit.py")
	if err := os.WriteFile(p, []byte(jsAuditScript), 0o600); err != nil {
		t.Fatalf("写脚本: %v", err)
	}
	if out, err := exec.Command(py, "-m", "py_compile", p).CombinedOutput(); err != nil {
		t.Fatalf("py_compile 失败: %v\n%s", err, out)
	}
}

func noProxyEnv() []string {
	var env []string
	for _, kv := range os.Environ() {
		k := strings.ToUpper(strings.SplitN(kv, "=", 2)[0])
		switch k {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY":
			continue
		}
		env = append(env, kv)
	}
	return append(env, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
}

func TestJsAuditDecodesCompressedBodies(t *testing.T) {
	py := pythonBinary(t)
	routes := map[string]string{
		"/":           `<html><script src="/app.js"></script></html>`,
		"/app.js":     "var k='AKIAABCDEFGHIJKLMNOP';\n//# sourceMappingURL=app.js.map\n",
		"/app.js.map": `{"version":3,"sources":["src/main.js"],"sourcesContent":["const k=1;"],"mappings":""}`,
	}
	// Accept-Encoding은 여기서 단언하지 않습니다. identity 대조군이 의도적으로 이를 identity로 바꾸기 때문입니다,
	// 인코딩 협상이 적용되는지는 gzip/identity 두 그룹 결과의 일치 여부로 검증합니다.
	wantHeaders := map[string]string{
		"User-Agent":      platformDefaultUA(t),
		"Accept":          platformAccept(t),
		"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 실제로 전송된 헤더만 유효합니다: 스크립트 소스에만 정규식 단언을 적용할 때는 headers=UA를 다음으로 변경
		// headers={}(또는 Request 후 UA 재정의)여도 여전히 전부 통과되어 원래 결함이 조용히 재발합니다.
		for h, want := range wantHeaders {
			if got := r.Header.Get(h); got != want {
				t.Errorf("链路头 %s = %q，期望 %q", h, got, want)
			}
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		if strings.Contains(r.Header.Get("Accept-Encoding"), "gzip") {
			w.Header().Set("Content-Encoding", "gzip")
			gz := gzip.NewWriter(w)
			_, _ = gz.Write([]byte(body))
			_ = gz.Close()
			return
		}
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	run := func(script string) map[string]any {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "js_audit.py")
		if err := os.WriteFile(p, []byte(script), 0o600); err != nil {
			t.Fatalf("写脚本: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, py, p, "--out", filepath.Join(dir, "out"), srv.URL+"/")
		cmd.Env = noProxyEnv()
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("脚本执行失败: %v\n%s", err, raw)
		}
		var summary map[string]any
		for _, line := range strings.Split(string(raw), "\n") {
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil {
				continue
			}
			if ev["type"] == "summary" {
				summary = ev
			}
		}
		if summary == nil {
			t.Fatalf("没有 summary 事件:\n%s", raw)
		}
		return summary
	}

	identity := strings.Replace(jsAuditScript,
		`"Accept-Encoding": "gzip, deflate"`, `"Accept-Encoding": "identity"`, 1)
	if identity == jsAuditScript {
		t.Fatal("构造 identity 对照组失败：脚本头字典里没有 Accept-Encoding: gzip, deflate")
	}
	for name, summary := range map[string]map[string]any{
		"gzip":     run(jsAuditScript),
		"identity": run(identity),
	} {
		if got := summary["sourcemaps_found"]; got != float64(1) {
			t.Fatalf("%s: sourcemaps_found = %v，期望 1（解压路径与原文路径结果必须一致）", name, got)
		}
		if n, _ := summary["secret_signals"].(float64); n < 1 {
			t.Fatalf("%s: secret_signals = %v，期望 >=1（解压后必须扫得到明文）", name, summary["secret_signals"])
		}
	}
}

// TestJsAuditDecodeVariants는 내장 스크립트의 _decode를 직접 구동한다: 엔드투엔드에서는 gzip만 실행되었으므로 여기서 채운다.
// zlib 헤더 deflate / raw deflate / x-gzip / identity, 그리고 다중 값 인코딩과 손상된 데이터에 대한 경고 다운그레이드.
func TestJsAuditDecodeVariants(t *testing.T) {
	py := pythonBinary(t)
	dir := t.TempDir()
	scriptPath := filepath.Join(dir, "js_audit.py")
	if err := os.WriteFile(scriptPath, []byte(jsAuditScript), 0o600); err != nil {
		t.Fatalf("写脚本: %v", err)
	}
	harness := `import contextlib, importlib.util, io, json, sys, zlib
spec = importlib.util.spec_from_file_location("js_audit", sys.argv[1])
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
data = b"var k='AKIAABCDEFGHIJKLMNOP';" * 40
def comp(wbits):
    c = zlib.compressobj(9, zlib.DEFLATED, wbits)
    return c.compress(data) + c.flush()
gz = comp(16 + zlib.MAX_WBITS)
gz2 = gz + comp(16 + zlib.MAX_WBITS)
out = {
    "gzip": m._decode(gz, "gzip", len(data)) == data,
    "x_gzip": m._decode(gz, "x-gzip", len(data)) == data,
    "zlib_deflate": m._decode(comp(zlib.MAX_WBITS), "deflate", len(data)) == data,
    "raw_deflate": m._decode(comp(-zlib.MAX_WBITS), "deflate", len(data)) == data,
    "identity": m._decode(data, "identity", len(data)) == data,
    "multi_member": m._decode(gz2, "gzip", 2 * len(data)) == data + data,
}
buf = io.StringIO()
with contextlib.redirect_stdout(buf):
    multi = m._decode(gz, "gzip, br", len(data))
    broken = m._decode(b"not-gzip", "gzip", len(data))
out["multi_value_raw"] = multi == gz
out["broken_raw"] = broken == b"not-gzip"
out["warn_events"] = len([w for w in (json.loads(l) for l in buf.getvalue().splitlines() if l.strip())
                          if w.get("type") == "warn"])
print(json.dumps(out))
`
	hp := filepath.Join(dir, "decode_check.py")
	if err := os.WriteFile(hp, []byte(harness), 0o600); err != nil {
		t.Fatalf("写 harness: %v", err)
	}
	raw, err := exec.Command(py, hp, scriptPath).CombinedOutput()
	if err != nil {
		t.Fatalf("python 校验失败: %v\n%s", err, raw)
	}
	var res map[string]any
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "{") {
			var one map[string]any
			if json.Unmarshal([]byte(line), &one) == nil {
				res = one
			}
		}
	}
	if res == nil {
		t.Fatalf("解析 harness 输出失败:\n%s", raw)
	}
	for _, k := range []string{"gzip", "x_gzip", "zlib_deflate", "raw_deflate", "identity", "multi_member", "multi_value_raw", "broken_raw"} {
		if res[k] != true {
			t.Errorf("%s = %v，期望 true", k, res[k])
		}
	}
	if res["warn_events"] != float64(2) {
		t.Errorf("warn_events = %v，期望 2（多值编码与损坏数据各一次）", res["warn_events"])
	}
}

// --ua 엔드투엔드: 대상 측이 받은 User-Agent가 사용자 지정 값과 같고, Accept/Accept-Language/
// Accept-Encoding은 플랫폼 원래 값을 유지하고, sourcemaps_found는 파라미터 불일치로 흔들리지 않습니다;
// --ua를 전달하지 않아도 여전히 플랫폼 기본 Chrome/131을 받습니다.
func TestJsAuditUserAgentEndToEnd(t *testing.T) {
	py := pythonBinary(t)
	routes := map[string]string{
		"/":           `<html><script src="/app.js"></script></html>`,
		"/app.js":     "var k=1;\n//# sourceMappingURL=app.js.map\n",
		"/app.js.map": `{"version":3,"sources":["src/main.js"],"sourcesContent":["const k=1;"],"mappings":""}`,
	}
	const customUA = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_1 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.1 Mobile/15E148 Safari/604.1"
	type hit struct {
		path string
		ua   string
		acc  string
		lang string
		enc  string
	}
	hits := make(chan hit, 16)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits <- hit{
			path: r.URL.Path, ua: r.Header.Get("User-Agent"),
			acc: r.Header.Get("Accept"), lang: r.Header.Get("Accept-Language"),
			enc: r.Header.Get("Accept-Encoding"),
		}
		body, ok := routes[r.URL.Path]
		if !ok {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/javascript")
		_, _ = w.Write([]byte(body))
	}))
	defer srv.Close()

	wantHeaders := map[string]string{
		"Accept":          platformAccept(t),
		"Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
	}
	run := func(ua string) (map[string]any, []hit) {
		t.Helper()
		dir := t.TempDir()
		p := filepath.Join(dir, "js_audit.py")
		if err := os.WriteFile(p, []byte(jsAuditScript), 0o600); err != nil {
			t.Fatalf("写脚本: %v", err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
		defer cancel()
		args := []string{p, "--out", filepath.Join(dir, "out")}
		if ua != "" {
			args = append(args, "--ua", ua)
		}
		args = append(args, srv.URL+"/")
		cmd := exec.CommandContext(ctx, py, args...)
		cmd.Env = noProxyEnv()
		raw, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("脚本执行失败: %v\n%s", err, raw)
		}
		var summary map[string]any
		for _, line := range strings.Split(string(raw), "\n") {
			var ev map[string]any
			if json.Unmarshal([]byte(line), &ev) != nil {
				continue
			}
			if ev["type"] == "summary" {
				summary = ev
			}
		}
		if summary == nil {
			t.Fatalf("没有 summary 事件:\n%s", raw)
		}
		got := make([]hit, 0, len(hits))
		for {
			select {
			case h := <-hits:
				got = append(got, h)
			default:
				return summary, got
			}
		}
	}

	// 사용자 지정 UA: 세 번의 요청(html/js/map)에서 UA가 모두 사용자 지정 값과 같고, 나머지 헤더는 변경되지 않습니다.
	summary, got := run(customUA)
	if summary["sourcemaps_found"] != float64(1) {
		t.Fatalf("sourcemaps_found = %v，期望 1（--ua 不应吞掉 URL 或破坏流程）", summary["sourcemaps_found"])
	}
	if len(got) < 3 {
		t.Fatalf("目标侧应至少收到 3 次请求（html/js/map），实际 %d", len(got))
	}
	for _, h := range got {
		if h.ua != customUA {
			t.Fatalf("path=%s 的 User-Agent = %q，期望自定义值", h.path, h.ua)
		}
		if h.acc != wantHeaders["Accept"] || h.lang != wantHeaders["Accept-Language"] {
			t.Fatalf("path=%s 的 Accept/Accept-Language 被改动: %q / %q", h.path, h.acc, h.lang)
		}
		if !strings.Contains(h.enc, "gzip") {
			t.Fatalf("path=%s 的 Accept-Encoding 应仍声明 gzip: %q", h.path, h.enc)
		}
	}

	// 전달하지 않으면: 여전히 플랫폼 기본 UA.
	summary, got = run("")
	if summary["sourcemaps_found"] != float64(1) {
		t.Fatalf("默认路径 sourcemaps_found = %v，期望 1", summary["sourcemaps_found"])
	}
	wantDefault := platformDefaultUA(t)
	for _, h := range got {
		if h.ua != wantDefault {
			t.Fatalf("path=%s 的默认 User-Agent = %q，期望平台 %q", h.path, h.ua, wantDefault)
		}
	}
}
