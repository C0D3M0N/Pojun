package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/intercept"
)

// 차분의 핵심 기준: **구조적** 차이만 남기고 노이즈는 걸러냅니다.
func TestDiffResponseDetectsKeySetDifference(t *testing.T) {
	bodyA := `{"id":1,"name":"a","secret_field":"x"}`
	bodyB := `{"id":1,"name":"a"}`
	d := diffResponse(200, 200, bodyA, bodyB)

	if len(d.KeysOnlyInA) != 1 || d.KeysOnlyInA[0] != "secret_field" {
		t.Errorf("应识别出只在 A 侧的键，实际 %v", d.KeysOnlyInA)
	}
	if d.SameShape {
		t.Error("键集合不同，SameShape 应为 false")
	}
	if !d.Enumerable {
		t.Error("键集合不同应支持可枚举判断")
	}
}

// 키 순서 차이는 JSON 의미상 동일——차이로 간주하지 않습니다.
func TestDiffResponseIgnoresKeyOrder(t *testing.T) {
	bodyA := `{"a":1,"b":2,"c":3}`
	bodyB := `{"c":3,"b":2,"a":1}`
	d := diffResponse(200, 200, bodyA, bodyB)

	if !d.SameShape {
		t.Error("键顺序不同不应改变形状")
	}
	if len(d.ValueDiffs) != 0 {
		t.Errorf("键顺序不同不应产生值差异，实际 %v", d.ValueDiffs)
	}
	if d.Enumerable {
		t.Error("仅键顺序不同不应支持可枚举判断")
	}
}

// 타임스탬프/trace id 같은 노이즈는 걸러야 합니다——그렇지 않으면 매 요청이 "차이 있음"이 됩니다.
func TestDiffResponseFiltersNoiseValues(t *testing.T) {
	bodyA := `{"created_at":"2026-10-22T10:00:00Z","trace":"a1b2c3d4e5f60718293a4b5","id":1}`
	bodyB := `{"created_at":"2026-10-22T10:00:03Z","trace":"f6e5d4c3b2a1908776655443","id":1}`
	d := diffResponse(200, 200, bodyA, bodyB)

	if len(d.ValueDiffs) != 0 {
		t.Errorf("噪声字段不应产生值差异，实际 %v", d.ValueDiffs)
	}
	if len(d.NoiseKeys) != 2 {
		t.Errorf("应标出 2 个噪声字段，实际 %v", d.NoiseKeys)
	}
}

// **한쪽만** 노이즈처럼 보이는 것은 노이즈가 아닙니다—그것은 다른 쪽 값이 의미 있는 차이임을 의미합니다.
func TestDiffResponseOneSidedNoiseIsRealDifference(t *testing.T) {
	bodyA := `{"id":"2026-10-22T10:00:00Z"}`
	bodyB := `{"id":"42"}`
	d := diffResponse(200, 200, bodyA, bodyB)

	if len(d.ValueDiffs) != 1 {
		t.Errorf("单边噪声应算真实差异，实际 %d 条: %v", len(d.ValueDiffs), d.ValueDiffs)
	}
	if len(d.NoiseKeys) != 0 {
		t.Errorf("单边噪声不应进噪声清单，实际 %v", d.NoiseKeys)
	}
}

// 타입 변경은 구조 차이—모델이 반드시 봐야 함(숫자 1이 문자열 "1"로).
func TestDiffResponseTypeChangeIsDifference(t *testing.T) {
	d := diffResponse(200, 200, `{"id":1}`, `{"id":"1"}`)
	if len(d.ValueDiffs) != 1 {
		t.Fatalf("类型变化应产生值差异，实际 %d 条", len(d.ValueDiffs))
	}
	vd := d.ValueDiffs[0]
	if vd.KindA != "number" || vd.KindB != "string" {
		t.Errorf("类型标注错误: %s -> %s", vd.KindA, vd.KindB)
	}
}

// 중첩 객체/배열의 값은 정확히 비교해야 합니다—map을 바이트 단위로 비교하면 반복 순서 때문에 잘못 판단할 수 있습니다.
func TestDiffResponseComparesNestedStructures(t *testing.T) {
	same := diffResponse(200, 200, `{"o":{"x":1,"y":2}}`, `{"o":{"y":2,"x":1}}`)
	if len(same.ValueDiffs) != 0 {
		t.Errorf("嵌套对象键序不同不应算差异，实际 %v", same.ValueDiffs)
	}
	diff := diffResponse(200, 200, `{"o":{"x":1}}`, `{"o":{"x":2}}`)
	if len(diff.ValueDiffs) != 1 {
		t.Errorf("嵌套对象值不同应算 1 条差异，实际 %d 条", len(diff.ValueDiffs))
	}
}

// v0.4.37: 자격 증명 계열 필드는 여전히 Sensitive 표시가 붙지만, 값은 그대로 표시합니다(퍼스트파티 증거는 추적 가능해야 함).
func TestDiffResponseKeepsSensitiveValuesPlaintext(t *testing.T) {
	d := diffResponse(200, 200, `{"access_token":"aaa111","id":1}`, `{"access_token":"bbb222","id":2}`)

	var found bool
	for _, vd := range d.ValueDiffs {
		if vd.Key == "access_token" {
			found = true
			if !vd.Sensitive {
				t.Error("access_token 应标记为敏感")
			}
			if vd.PreviewA != "aaa111" || vd.PreviewB != "bbb222" {
				t.Errorf("敏感值应保留明文: %q / %q", vd.PreviewA, vd.PreviewB)
			}
		}
	}
	if !found {
		t.Fatalf("access_token 应出现在值差异里，实际 %v", d.ValueDiffs)
	}
}

// 민감 키 판정이 오탐을 내면 안 됩니다: monkey / keyword처럼 "key"를 포함한 비즈니스 필드는 자격 증명이 아닙니다.
func TestSensitiveKeyDoesNotOverMatch(t *testing.T) {
	notSensitive := []string{"monkey", "keyword", "user", "name", "id", "cache_key", "sort_key", "session_count", "session_duration"}
	for _, k := range notSensitive {
		if isSensitiveKey(k) {
			t.Errorf("%q 不应被判为敏感键", k)
		}
	}
	sensitive := []string{
		"token", "access_token", "accessToken", "refreshToken",
		"password", "passwd", "pwd", "passphrase",
		"api_key", "apiKey", "APIKey", "API_KEY", "secret_key", "client_secret",
		"sessionId", "session_id", "auth_header", "authorization", "cookie",
		"jwt", "credentials", "private_key",
	}
	for _, k := range sensitive {
		if !isSensitiveKey(k) {
			t.Errorf("%q 应被判为敏感键", k)
		}
	}
}

// 상태 코드를 알 수 없을 때 0==0으로 "상태 코드 동일"을 가장할 수 없다.
func TestDiffResponseUnknownStatusIsNotSameStatus(t *testing.T) {
	d := diffResponse(0, 0, `{"a":1}`, `{"a":1}`)
	if d.StatusKnown {
		t.Error("两边都没状态码时 StatusKnown 应为 false")
	}
	if d.Enumerable {
		t.Error("状态码未知且结构相同时不应判定可枚举")
	}
	if !strings.Contains(d.Note, "状态码未知") {
		t.Errorf("提示应说明状态码未知，实际 %q", d.Note)
	}
}

// 비 JSON 응답(HTML/텍스트)은 길이와 동등성만 비교할 수 있다.
func TestDiffResponseNonJSON(t *testing.T) {
	d := diffResponse(200, 404, "<html>a</html>", "<html>b</html>")
	if d.SameShape {
		t.Error("非 JSON 且内容不同，SameShape 应为 false")
	}
	if !d.Enumerable {
		t.Error("状态码不同应支持可枚举判断")
	}
}

// stripHTTPHeader: curl -i로 저장한 전체 응답에서 헤더를 벗기고 상태 코드를 추출할 수 있어야 합니다.
func TestStripHTTPHeader(t *testing.T) {
	raw := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"
	body, status := stripHTTPHeader(raw)
	if status != 200 {
		t.Errorf("状态码应为 200，实际 %d", status)
	}
	if body != `{"a":1}` {
		t.Errorf("响应体剥离错误: %q", body)
	}

	// HTTP 헤더가 없을 때(순수 응답 본문)는 그대로 반환되며, 상태 코드는 알 수 없습니다.
	body2, status2 := stripHTTPHeader(`{"a":1}`)
	if status2 != 0 {
		t.Errorf("无 HTTP 头时状态码应为 0，实际 %d", status2)
	}
	if body2 != `{"a":1}` {
		t.Errorf("无 HTTP 头时不应改动内容: %q", body2)
	}
}

// 파일 모드: 도구가 파일을 읽어 diff를 직접 계산, 네트워크 연결 없음, 스크립트 작성 없음.
func TestDiffResponsesFileModeComputesDiffInProcess(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "a.json"), []byte(`{"id":1,"extra":"leak"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "b.json"), []byte(`{"id":1}`), 0o644); err != nil {
		t.Fatal(err)
	}

	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})

	in, _ := json.Marshal(map[string]any{"file_a": "a.json", "file_b": "b.json"})
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("工具报错: %v", res.Content)
	}
	out := toolResultJSON(t, res)
	diff, ok := out["diff"].(map[string]any)
	if !ok {
		t.Fatalf("返回里没有 diff 字段: %v", out)
	}
	keys, _ := diff["keys_only_in_a"].([]any)
	if len(keys) != 1 || keys[0] != "extra" {
		t.Errorf("应识别出 only-in-A 的键 extra，实际 %v", diff["keys_only_in_a"])
	}
	// 파일 모드에서는 명령을 생성하면 안 된다—네트워크에 연결하지 않는다.
	if _, has := out["run_with_bash"]; has {
		t.Error("文件模式不应返回 run_with_bash（不联网）")
	}
}

// URL 모드: 작업 디렉터리가 없으면 조용히 실패하지 말고 명확히 오류를 내고 대안을 제시해야 합니다.
func TestDiffResponsesURLModeRequiresWorkingDir(t *testing.T) {
	ts := &ToolSet{}
	tool := ts.diffResponses()
	// 작업 디렉터리에 바인딩하지 않습니다.
	in, _ := json.Marshal(map[string]any{"url_a": "https://a.test/x", "url_b": "https://a.test/y"})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatalf("没有工作目录时应报错，实际 %v", res.Content)
	}
	msg := toolResultText(t, res)
	if !strings.Contains(msg, "工作目录") {
		t.Errorf("错误提示应说明工作目录问题，实际 %q", msg)
	}
}

// URL 모드: 작업 디렉터리가 있으면 스크립트를 작성하고 실행 가능한 명령 하나를 반환해야 합니다.
func TestDiffResponsesURLModeWritesScript(t *testing.T) {
	dir := t.TempDir()
	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})

	in, _ := json.Marshal(map[string]any{
		"url_a": "https://a.test/x", "url_b": "https://a.test/y",
		"header_a": "Authorization: Bearer tk",
	})
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("工具报错: %v", res.Content)
	}
	out := toolResultJSON(t, res)
	cmd, _ := out["run_with_bash"].(string)
	if cmd == "" {
		t.Fatalf("应返回命令，实际 %v", out)
	}
	scriptPath, _ := out["script_path"].(string)
	if scriptPath == "" {
		t.Fatal("应返回脚本路径")
	}
	if _, err := os.Stat(scriptPath); err != nil {
		t.Fatalf("脚本应已写出: %v", err)
	}
	// 응답 본문은 작업 디렉터리에 저장하고 /tmp에는 저장하지 않습니다.
	if !strings.Contains(cmd, "resp_a_body") || !strings.Contains(cmd, "resp_b_body") {
		t.Errorf("命令应引用工作目录下的响应体文件: %s", cmd)
	}
	// 산출물은 고정된 /tmp 경로가 아니라 [이번 run의 작업 디렉터리]에 저장되어야 합니다.
	//
	// 어서션 방식: 명령의 응답 본문 경로는 작업 디렉터리 아래에 있어야 합니다.
	// "명령에 /tmp가 없다"고 단정할 수 없습니다—Linux에서 t.TempDir() 자체가 /tmp/...이므로,
	// 그렇게 하면 어서션이 테스트 임시 디렉터리까지 위반으로 판정합니다(CI에서 그렇게 실패했습니다).
	if !strings.Contains(cmd, dir) {
		t.Errorf("响应体文件应落在工作目录 %s 下: %s", dir, cmd)
	}
	// 또한 고정된 /tmp 경로도 사용하면 안 됨(플랫폼 규약이 금지하는 '중간 산출물을 /tmp에 떨어뜨리기'에 해당).
	for _, fixed := range []string{"/tmp/resp_a_body", "/tmp/resp_b_body", "/tmp/resp_diff.py"} {
		if strings.Contains(cmd, fixed) {
			t.Errorf("中间产物不应落在固定路径 %s: %s", fixed, cmd)
		}
	}
	// 인증 헤더는 이스케이프해야 합니다.
	if !strings.Contains(cmd, "'Authorization: Bearer tk'") {
		t.Errorf("认证头应被单引号包裹: %s", cmd)
	}
}

// 두 구현(Go 측 diffResponse, Python 측 스크립트)은 반드시 동등해야 함—
// URL 모드는 실제로 스크립트를 실행하고, 파일 모드는 Go 코드를 실행하므로 동작이 일관되지 않으면 모델이 혼란스러워할 수 있습니다.
//
// 검증 방식: **실제로 python을 실행**해 그 출력을 얻고, Go 쪽 결과와 필드별로 비교합니다.
func TestDiffScriptMatchesGoImplementation(t *testing.T) {
	python := pythonCommand(t)
	dir := t.TempDir()
	scriptPath, err := WriteDiffScript(dir)
	if err != nil {
		t.Fatal(err)
	}

	cases := []struct {
		name string
		a    string
		b    string
		sa   int
		sb   int
	}{
		{"键集合不同", `{"id":1,"extra":"x"}`, `{"id":1}`, 200, 200},
		{"键序不同", `{"a":1,"b":2}`, `{"b":2,"a":1}`, 200, 200},
		{"噪声字段", `{"t":"2026-10-22T10:00:00Z","id":1}`, `{"t":"2026-10-22T10:00:09Z","id":1}`, 200, 200},
		{"类型变化", `{"id":1}`, `{"id":"1"}`, 200, 200},
		{"状态码不同", `{"id":1}`, `{"id":1}`, 200, 403},
		{"凭据字段", `{"token":"aaa","id":1}`, `{"token":"bbb","id":2}`, 200, 200},
		{"单边噪声", `{"id":"2026-10-22T10:00:00Z"}`, `{"id":"42"}`, 200, 200},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			fa := filepath.Join(dir, "case_a.json")
			fb := filepath.Join(dir, "case_b.json")
			if err := os.WriteFile(fa, []byte(c.a), 0o644); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(fb, []byte(c.b), 0o644); err != nil {
				t.Fatal(err)
			}

			cmd := exec.Command(python, scriptPath, fa, fb,
				itoa(c.sa), itoa(c.sb))
			raw, err := cmd.Output()
			if err != nil {
				t.Fatalf("python 执行失败: %v", err)
			}
			var pyOut map[string]any
			if err := json.Unmarshal(raw, &pyOut); err != nil {
				t.Fatalf("python 输出不是 JSON: %v\n%s", err, raw)
			}
			goOut := diffResponse(c.sa, c.sb, c.a, c.b)

			// 필드별 비교: 키 집합, 노이즈 목록, 값 차이 개수와 내용, 열거 가능 판정.
			pyKeysA := stringsOf(pyOut["keys_only_in_a"])
			pyKeysB := stringsOf(pyOut["keys_only_in_b"])
			if !equalStrings(pyKeysA, goOut.KeysOnlyInA) {
				t.Errorf("only-in-A 不一致: python=%v go=%v", pyKeysA, goOut.KeysOnlyInA)
			}
			if !equalStrings(pyKeysB, goOut.KeysOnlyInB) {
				t.Errorf("only-in-B 不一致: python=%v go=%v", pyKeysB, goOut.KeysOnlyInB)
			}
			pyNoise := stringsOf(pyOut["noise_keys"])
			if !equalStrings(pyNoise, goOut.NoiseKeys) {
				t.Errorf("噪声清单不一致: python=%v go=%v", pyNoise, goOut.NoiseKeys)
			}
			pyDiffs, _ := pyOut["value_diffs"].([]any)
			if len(pyDiffs) != len(goOut.ValueDiffs) {
				t.Errorf("值差异条数不一致: python=%d go=%d", len(pyDiffs), len(goOut.ValueDiffs))
			} else {
				for i := range pyDiffs {
					pd, _ := pyDiffs[i].(map[string]any)
					gd := goOut.ValueDiffs[i]
					if pd["key"] != gd.Key {
						t.Errorf("第 %d 条差异的键不一致: python=%v go=%v", i, pd["key"], gd.Key)
					}
					if pd["kind_a"] != gd.KindA || pd["kind_b"] != gd.KindB {
						t.Errorf("第 %d 条差异的类型不一致: python=%v/%v go=%s/%s",
							i, pd["kind_a"], pd["kind_b"], gd.KindA, gd.KindB)
					}
					if pd["preview_a"] != gd.PreviewA || pd["preview_b"] != gd.PreviewB {
						t.Errorf("第 %d 条差异的预览不一致: python=%v/%v go=%q/%q",
							i, pd["preview_a"], pd["preview_b"], gd.PreviewA, gd.PreviewB)
					}
				}
			}
			if pyOut["enumerable"] != goOut.Enumerable {
				t.Errorf("可枚举判定不一致: python=%v go=%v", pyOut["enumerable"], goOut.Enumerable)
			}
			if pyOut["same_shape"] != goOut.SameShape {
				t.Errorf("形状判定不一致: python=%v go=%v", pyOut["same_shape"], goOut.SameShape)
			}
		})
	}
}

// Python 측도 HTTP 헤더를 벗겨내고 상태 코드를 가져올 수 있어야 함.
func TestDiffScriptStripsHTTPHeader(t *testing.T) {
	python := pythonCommand(t)
	dir := t.TempDir()
	scriptPath, err := WriteDiffScript(dir)
	if err != nil {
		t.Fatal(err)
	}
	raw := "HTTP/1.1 201 Created\r\nContent-Type: application/json\r\n\r\n{\"a\":1}"
	f := filepath.Join(dir, "h.txt")
	if err := os.WriteFile(f, []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	other := filepath.Join(dir, "h2.txt")
	if err := os.WriteFile(other, []byte(`{"a":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	out, err := exec.Command(python, scriptPath, f, other).Output()
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("输出不是 JSON: %v\n%s", err, out)
	}
	if m["status_a"] != float64(201) {
		t.Errorf("应从 HTTP 头取到状态码 201，实际 %v", m["status_a"])
	}
	if m["same_shape"] != true {
		t.Errorf("剥头后内容相同，same_shape 应为 true，实际 %v", m["same_shape"])
	}
}

// diff_responses는 반드시 세 개의 도구 세트에 들어가야 함——
// 이것은 vuln-hunting 세 차원의 공통 기반으로, agent를 하나 덜 바인딩하면 탐색 경로가 하나 줄어든다.
func TestDiffResponsesRegisteredInAllToolSets(t *testing.T) {
	ts := NewToolSet(nil, "")
	has := func(list []actool.CoreTool) bool {
		for _, c := range list {
			if c.Name() == "diff_responses" {
				return true
			}
		}
		return false
	}
	if !has(ts.WorkerTools()) {
		t.Error("worker 工具集里没有 diff_responses")
	}
	if !has(ts.PlannerTools()) {
		t.Error("planner 工具集里没有 diff_responses")
	}
	if !has(ts.MainAgentTools()) {
		t.Error("mainagent 工具集里没有 diff_responses")
	}
	if !has(ts.AllDomainTools()) {
		t.Error("AllDomainTools 里没有 diff_responses")
	}
}

// 엔드투엔드: 실제 HTTP 서비스를 띄우고(존재하는/존재하지 않는 두 엔드포인트), 실제 curl로 응답을 받아 파일로 저장합니다,
// 다시 diff_responses를 호출해 전체 흐름을 검증합니다.
//
// 왜 이 항목이 필요한가: 앞의 몇 항목은 모두 '잘 구성된 입력 → 계산된 차이'를 테스트하며,
// '저장된 파일이 생각한 것과 전혀 다르다' 같은 문제는 잡지 못합니다——예를 들어 curl이 저장한 것은
// 전체 응답(HTTP 헤더 포함)인데 도구가 순수 응답 본문으로 취급하면 상태 코드를 영원히 파싱할 수 없습니다.
func TestDiffResponsesEndToEndWithRealHTTP(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/user/1001": // 존재
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(200)
			fmt.Fprint(w, `{"id":1001,"name":"bob","email":"bob@x.com","role":"admin"}`)
		case "/user/999999": // 존재하지 않음
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(404)
			fmt.Fprint(w, `{"error":"not found"}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()

	dir := t.TempDir()
	// curl로 응답을 받아옵니다(agent의 실제 동작 모사: curl -i로 전체 응답 저장).
	for _, c := range []struct{ name, id string }{
		{"exists.txt", "1001"},
		{"missing.txt", "999999"},
	} {
		out := filepath.Join(dir, c.name)
		cmd := exec.Command("curl", "-sS", "-i", "-o", out, srv.URL+"/user/"+c.id)
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Skipf("curl 不可用: %v %s", err, b)
		}
	}

	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})
	in, _ := json.Marshal(map[string]any{"file_a": "exists.txt", "file_b": "missing.txt"})
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("工具报错: %v", res.Content)
	}
	out := toolResultJSON(t, res)
	diff, _ := out["diff"].(map[string]any)

	// 상태 코드는 반드시 HTTP 헤더에서 파싱해야 합니다(curl -i가 저장하는 것은 전체 응답입니다).
	if diff["status_a"] != float64(200) {
		t.Errorf("A 状态码应为 200，实际 %v", diff["status_a"])
	}
	if diff["status_b"] != float64(404) {
		t.Errorf("B 状态码应为 404，实际 %v", diff["status_b"])
	}
	if diff["status_known"] != true {
		t.Error("状态码应被识别为已知")
	}
	if diff["same_status"] != false {
		t.Error("状态码应不同")
	}
	// 키 집합이 다름 → 열거 가능.
	keysA := stringsOf(diff["keys_only_in_a"])
	if len(keysA) != 4 {
		t.Errorf("A 侧应多出 4 个键，实际 %v", keysA)
	}
	if diff["enumerable"] != true {
		t.Error("应判定可枚举")
	}
}

// --- 소도구 ---

// pythonCommand는 python3를 찾음(찾지 못하면 실제 python 실행이 필요한 테스트는 건너뜀).
func pythonCommand(t *testing.T) string {
	t.Helper()
	for _, name := range []string{"python3", "python"} {
		if p, err := exec.LookPath(name); err == nil {
			return p
		}
	}
	t.Skip("找不到 python，跳过脚本对照测试")
	return ""
}

func itoa(n int) string {
	return strconv.Itoa(n)
}

// toolResultText는 도구 결과의 텍스트 내용을 가져옵니다.
func toolResultText(t *testing.T, res actool.Result) string {
	t.Helper()
	var b strings.Builder
	for _, c := range res.Content {
		if c.Type == "text" {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// toolResultJSON은 도구 결과의 JSON을 파싱합니다.
func toolResultJSON(t *testing.T, res actool.Result) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(toolResultText(t, res)), &m); err != nil {
		t.Fatalf("工具结果不是 JSON: %v\n%s", err, toolResultText(t, res))
	}
	return m
}

func stringsOf(v any) []string {
	arr, _ := v.([]any)
	out := make([]string, 0, len(arr))
	for _, x := range arr {
		s, _ := x.(string)
		out = append(out, s)
	}
	return out
}

// --- user_agent（issue #41）---

// buildDiffScript의 UA golden: 빈 값은 변경 전과 바이트 단위로 동일; 비어 있지 않으면 A/B 두 번 fetch
// 각각 -A를 한 번씩 포함(합계 2회), -H는 여전히 URL 뒤에 있음(-H가 -A보다 우선하는 curl 의미론).
func TestDiffResponsesUserAgentScript(t *testing.T) {
	dir := t.TempDir()
	script := filepath.Join(dir, "resp_diff.py")
	args := diffArgs{URLA: "https://a.test/x", URLB: "https://a.test/y", HeaderA: "Authorization: Bearer tk"}

	// 빈 값 golden: 기대 문자열은 변경 전 형식에 맞춰 수동으로 구성합니다.
	fetchOld := func(url, header, out string) string {
		parts := []string{"curl", "-sS", "--max-time", "20", "-o", quoteShell(out), "-w", "%{http_code}", quoteShell(url)}
		if strings.TrimSpace(header) != "" {
			parts = append(parts, "-H", quoteShell(header))
		}
		return strings.Join(parts, " ")
	}
	wantEmpty := fmt.Sprintf("S=$(%s) ; T=$(%s) ; python3 %s %s %s \"$S\" \"$T\"",
		fetchOld(args.URLA, args.HeaderA, filepath.Join(dir, "resp_a_body")),
		fetchOld(args.URLB, "", filepath.Join(dir, "resp_b_body")),
		quoteShell(script), quoteShell(filepath.Join(dir, "resp_a_body")), quoteShell(filepath.Join(dir, "resp_b_body")))
	gotEmpty := buildDiffScript(args, script, dir)
	if gotEmpty != wantEmpty {
		t.Fatalf("空 UA 的脚本应与改动前逐字节一致:\n got: %s\nwant: %s", gotEmpty, wantEmpty)
	}

	// 비어 있지 않음: A, B 각각 -A 한 번, 위치는 --max-time 뒤, -o 앞; -H는 여전히 URL 뒤에 있습니다.
	got := buildDiffScript(diffArgs{
		URLA: "https://a.test/x", URLB: "https://a.test/y",
		HeaderA: "Authorization: Bearer tk", UserAgent: "MyUA/1.0",
	}, script, dir)
	if n := strings.Count(got, "-A 'MyUA/1.0'"); n != 2 {
		t.Fatalf("A/B 两次 fetch 应各含一次 -A（实际 %d 次）: %s", n, got)
	}
	if !strings.Contains(got, "curl -sS --max-time 20 -A 'MyUA/1.0' -o") {
		t.Fatalf("-A 应在 --max-time 之后、-o 之前: %s", got)
	}
	for _, m := range []string{
		`-A 'MyUA/1.0' -o .* -w %{http_code} 'https://a\.test/x' -H 'Authorization: Bearer tk'`,
		`-A 'MyUA/1.0' -o .* -w %{http_code} 'https://a\.test/y'`,
	} {
		if !regexp.MustCompile(m).MatchString(got) {
			t.Fatalf("-H 应在 URL 之后（%q 不匹配）: %s", m, got)
		}
	}
}

// 도구 측: 파일 모드는 유효한 UA를 무시(전달하지 않은 것과 출력 완전 동일); 잘못된 값은 어느 모드든 거부.
func TestDiffResponsesUserAgentTool(t *testing.T) {
	dir := t.TempDir()
	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})
	writeResp := func(name, body string) {
		t.Helper()
		full := "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n" + body
		if err := os.WriteFile(filepath.Join(dir, name), []byte(full), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeResp("a.json", `{"id":1,"name":"bob"}`)
	writeResp("b.json", `{"id":2,"name":"eve"}`)

	fileIn := map[string]any{"file_a": "a.json", "file_b": "b.json"}
	base, err := tool.Call(ctx, mustJSON(fileIn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if base.IsError {
		t.Fatalf("文件模式基线不应报错: %s", toolResultText(t, base))
	}
	withUA, err := tool.Call(ctx, mustJSON(map[string]any{
		"file_a": "a.json", "file_b": "b.json", "user_agent": "MyUA/1.0",
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if withUA.IsError {
		t.Fatalf("文件模式传合法 UA 不应报错: %s", toolResultText(t, withUA))
	}
	if toolResultText(t, base) != toolResultText(t, withUA) {
		t.Fatalf("文件模式合法 UA 应被忽略（输出不变）:\n%s\n%s",
			toolResultText(t, base), toolResultText(t, withUA))
	}
	// 파일 모드에는 run_with_bash가 없습니다.
	if _, ok := toolResultJSON(t, base)["run_with_bash"]; ok {
		t.Fatalf("文件模式不应返回 run_with_bash: %s", toolResultText(t, base))
	}

	// 잘못된 값: 파일 모드와 URL 모드 모두 거부된다(normalize는 모드 분기 전에 수행된다).
	for _, in := range []map[string]any{
		{"file_a": "a.json", "file_b": "b.json", "user_agent": "a\r\nX-Injected: 1"},
		{"url_a": "https://a.test/x", "url_b": "https://a.test/y", "user_agent": "a\r\nX-Injected: 1"},
	} {
		res, err := tool.Call(ctx, mustJSON(in), nil)
		if err != nil {
			t.Fatal(err)
		}
		if !res.IsError {
			t.Fatalf("CRLF UA 应被拒绝: %v", in)
		}
		if msg := toolResultText(t, res); !strings.Contains(msg, "0-based") {
			t.Fatalf("错误应带偏移: %s", msg)
		}
	}

	// URL 모드의 잘못된 값도 스크립트에 기록되지 않는다.
	urlDir := t.TempDir()
	urlTS := &ToolSet{}
	urlTool := urlTS.diffResponses()
	urlCtx := intercept.WithReviewContext(context.Background(), urlDir, intercept.ReviewBackground{})
	res, err := urlTool.Call(urlCtx, mustJSON(map[string]any{
		"url_a": "https://a.test/x", "url_b": "https://a.test/y", "user_agent": "a\r\nX-Injected: 1",
	}), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !res.IsError {
		t.Fatal("URL 模式 CRLF UA 应被拒绝")
	}
	if _, err := os.Stat(filepath.Join(urlDir, "resp_diff.py")); !os.IsNotExist(err) {
		t.Fatal("非法 UA 不应写出脚本")
	}
}

// E2E: user_agent와 header_a가 동시에 User-Agent를 가질 때 curl의 -H가 -A를 덮어씀——
// 대상 측은 header에 있는 값인 User-Agent 하나만 받는다.
func TestDiffResponsesUserAgentHeaderPriorityE2E(t *testing.T) {
	uaCh := make(chan []string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uaCh <- []string{r.Header.Get("User-Agent"), r.Header.Get("Authorization")}
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":1}`)
	}))
	defer srv.Close()

	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("未找到 bash")
	}
	dir := t.TempDir()
	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})
	in, _ := json.Marshal(map[string]any{
		"url_a":      srv.URL + "/a",
		"url_b":      srv.URL + "/b",
		"user_agent": "UATool/1.0",
		"header_a":   "User-Agent: HeaderWins/1.0",
	})
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("工具报错: %s", toolResultText(t, res))
	}
	out := toolResultJSON(t, res)
	cmd, _ := out["run_with_bash"].(string)
	run := exec.Command(sh, "-c", strings.ReplaceAll(cmd, `\`, `/`))
	run.Dir = dir
	if b, err := run.CombinedOutput(); err != nil {
		t.Fatalf("命令执行失败: %v\n%s", err, b)
	}

	// A 요청은 -H 'User-Agent: HeaderWins/1.0'를 포함하고, B 요청은 -A만 포함: 어느 요청의 UA
	// HeaderWins/1.0과 같으면 그것이 A임. 처음 두 요청(순서 무관)을 가져와 하나씩 확인.
	var gotA, gotB string
	deadline := time.After(10 * time.Second)
	for i := 0; i < 2; i++ {
		select {
		case pair := <-uaCh:
			if pair[0] == "HeaderWins/1.0" {
				gotA = pair[0]
			} else {
				gotB = pair[0]
			}
		case <-deadline:
			t.Fatal("目标侧没有收到两次请求")
		}
	}
	if gotA != "HeaderWins/1.0" {
		t.Fatalf("-H 应覆盖 -A：应有一个请求 UA=HeaderWins/1.0，实际 A=%q B=%q（完整命令 %s）", gotA, gotB, cmd)
	}
	if gotB != "UATool/1.0" {
		t.Fatalf("B 请求应沿用 -A 的 UA=UATool/1.0，实际 B=%q（完整命令 %s）", gotB, cmd)
	}
}

// E2E: user_agent만 전달할 때 대상 측의 두 요청 모두 그것을 수신한다(A/B는 동일 UA 공유).
func TestDiffResponsesUserAgentEndToEnd(t *testing.T) {
	uaCh := make(chan string, 8)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		uaCh <- r.Header.Get("User-Agent")
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprint(w, `{"id":1,"extra":"x"}`)
	}))
	defer srv.Close()

	sh, err := exec.LookPath("bash")
	if err != nil {
		t.Skip("未找到 bash")
	}
	dir := t.TempDir()
	ts := &ToolSet{}
	tool := ts.diffResponses()
	ctx := intercept.WithReviewContext(context.Background(), dir, intercept.ReviewBackground{})
	in, _ := json.Marshal(map[string]any{
		"url_a": srv.URL + "/a", "url_b": srv.URL + "/b", "user_agent": "DiffUA/2.0",
	})
	res, err := tool.Call(ctx, in, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("工具报错: %s", toolResultText(t, res))
	}
	out := toolResultJSON(t, res)
	cmd, _ := out["run_with_bash"].(string)
	run := exec.Command(sh, "-c", strings.ReplaceAll(cmd, `\`, `/`))
	run.Dir = dir
	if b, err := run.CombinedOutput(); err != nil {
		t.Fatalf("命令执行失败: %v\n%s", err, b)
	}
	for i := 0; i < 2; i++ {
		select {
		case got := <-uaCh:
			if got != "DiffUA/2.0" {
				t.Fatalf("第 %d 次请求 UA = %q，期望 DiffUA/2.0", i+1, got)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("目标侧没有收到两次请求")
		}
	}
}

// mustJSON은 map을 인코딩합니다(테스트 보조, 실패 시 Fatal).
func mustJSON(v map[string]any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	return b
}

func equalStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
