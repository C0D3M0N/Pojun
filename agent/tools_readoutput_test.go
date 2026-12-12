package agent

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// read_output(v0.4.92): 라인 윈도우 재읽기 + 경로 클램프(basename, 경계 이탈 방지).
func TestReadOutputWindowAndScope(t *testing.T) {
	dir := t.TempDir()
	ts := &ToolSet{runDir: dir}
	outDir := cmdOutDir(dir)
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	for i := 1; i <= 250; i++ {
		b.WriteString("line-")
		b.WriteString(strings.Repeat("x", 0))
		b.WriteString(itoa2(i))
		b.WriteString("\n")
	}
	if err := os.WriteFile(filepath.Join(outDir, "output-1.txt"), []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	// 범위를 벗어난 파일(runDir 루트에 있으며 cmd-output이 아님)
	if err := os.WriteFile(filepath.Join(dir, "secret.txt"), []byte("top secret"), 0o644); err != nil {
		t.Fatal(err)
	}

	call := func(args string) string {
		res, err := ts.readOutput().Call(context.Background(), json.RawMessage(args), nil)
		if err != nil {
			t.Fatalf("Call err: %v", err)
		}
		return res.Flatten()
	}

	// 1) 기본 창(1–100)
	out := call(`{"file":"output-1.txt"}`)
	if !strings.Contains(out, "共 250 行") || !strings.Contains(out, "第 1–100 行") {
		t.Fatalf("默认窗口不符: %s", clipStrTest(out, 200))
	}
	// 2) 페이지 넘김
	out = call(`{"file":"output-1.txt","offset":200,"lines":60}`)
	if !strings.Contains(out, "第 200–250 行") || !strings.Contains(out, "line-250") {
		t.Fatalf("翻页不符: %s", clipStrTest(out, 300))
	}
	// 3) 범위를 벗어난 offset 안내
	out = call(`{"file":"output-1.txt","offset":9999}`)
	if !strings.Contains(out, "超出总行数") {
		t.Fatalf("越界 offset 应提示: %s", out)
	}
	// 4) 경로 클램핑: runDir 루트의 secret.txt 전달(basename이 cmd-output 아래에 존재하지 않음)
	out = call(`{"file":"secret.txt"}`)
	if !strings.Contains(out, "文件不存在") {
		t.Fatalf("夹逼失败（读到了目录外文件）: %s", out)
	}
	// 5) 전체 경로도 basename화 처리합니다(JSON Marshal은 Windows 역슬래시를 처리).
	fullPathArgs, _ := json.Marshal(map[string]string{"file": filepath.Join(dir, "cmd-output", "output-1.txt")})
	out = call(string(fullPathArgs))
	if !strings.Contains(out, "共 250 行") {
		t.Fatalf("完整路径应 basename 化后可读: %s", clipStrTest(out, 150))
	}
	// 6) runDir 없음
	ts2 := &ToolSet{}
	if res, _ := ts2.readOutput().Call(context.Background(), json.RawMessage(`{"file":"a.txt"}`), nil); !strings.Contains(res.Flatten(), "没有工作目录") {
		t.Fatal("无 runDir 应报错")
	}
}

// clipStr는 문자열을 잘라 Fatalf의 slice panic을 방지합니다.
func clipStrTest(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// itoa2는 테스트 내 정수→문자열 변환입니다(agent 패키지 내 도구와 이름 충돌 방지).
func itoa2(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
