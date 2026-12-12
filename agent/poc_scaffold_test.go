package agent

import (
	"context"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// 감사 F4: cmdi 스켈레톤의 uid 판별 정규식이 이전에 이중 이스케이프되었다(r"uid=\\d+\\("),
// Python에서 '리터럴 역슬래시+숫자'를 매칭하면 uid=0(root)는 절대 잡히지 않아 위음성이 발생합니다.
func TestPocScaffoldCmdiRegexNotDoubleEscaped(t *testing.T) {
	ts := &ToolSet{runDir: t.TempDir()}
	res, err := ts.pocScaffold().Call(context.Background(), json.RawMessage(
		`{"vulnclass":"cmdi","target":"http://target.invalid/ping","param":"host","name":"cmdi-check.py"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("poc_scaffold 返回错误：%s", res.Flatten())
	}
	body := res.Flatten()
	i := strings.Index(body, `"path":"`)
	if i < 0 {
		t.Fatalf("返回缺少 path：%s", body[:300])
	}
	rest := body[i+len(`"path":"`):]
	j := strings.Index(rest, `"`)
	path := rest[:j]
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	content := string(raw)
	if strings.Contains(content, `uid=\\d`) {
		t.Fatal("cmdi 判据仍是双重转义正则（永不匹配 uid=0(root)）")
	}
	if !strings.Contains(content, `uid=\d+\(`) {
		t.Fatalf("cmdi 判据缺少正确正则 uid=\\d+\\(，脚本：\n%s", content)
	}
}
