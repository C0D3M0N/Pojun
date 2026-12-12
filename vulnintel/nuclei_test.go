package vulnintel

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

// newNucleiTree는 최소한의 템플릿 트리(.git + CVE 템플릿 하나)를 만들어 BuildNucleiCmd가
// 의 가용성은 os.Stat과 FindNucleiTemplates 모두 통과할 수 있습니다; 실제 템플릿을 클론하지 않고, 테스트는 네트워크를 건드리지 않으며,
// nuclei를 실행하지 않습니다.
func newNucleiTree(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}
	tmplDir := filepath.Join(dir, "http", "cves", "2021")
	if err := os.MkdirAll(tmplDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(tmplDir, "CVE-2021-41773.yaml"), []byte("id: CVE-2021-41773\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

// CountTemplates는 템플릿 트리 자가 복구의 판정 기준이다: clone/pull 실패 후 「디렉터리에 yaml 하나
// '둘 다 없음' = 손상 잔여물, 정리 후 다시 clone; 템플릿 있음 = 단순 네트워크 흔들림, 디렉터리는 보존해 다음 pull.
func TestCountTemplates(t *testing.T) {
	dir := t.TempDir()
	if n := CountTemplates(dir); n != 0 {
		t.Fatalf("empty dir: got %d, want 0", n)
	}
	// nuclei-templates 형태의 트리 생성: 하위 디렉터리 + .yaml, 그리고 집계되면 안 되는 .yml/.txt 하나
	y := filepath.Join(dir, "http", "cves", "2026")
	if err := os.MkdirAll(y, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(y, "a.yaml"), []byte("id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(y, "sub")
	if err := os.MkdirAll(sub, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(sub, "b.yaml"), []byte("id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "nope.yml"), []byte("id: y\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "README.txt"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if n := CountTemplates(dir); n != 2 {
		t.Fatalf("got %d, want 2（.yml 与非 yaml 不计）", n)
	}
}

// TestNormalizeNucleiProxy는 정규화 규칙을 고정합니다: 빈 값=직접 연결, scheme이 없을 때만 http://를 보충,
// 화이트리스트 http/https/socks5, 쉼표 fail-closed, 자격 증명과 엄격한 출구 센티널은 바이트 단위로 불변입니다.
func TestNormalizeNucleiProxy(t *testing.T) {
	cases := []struct {
		name    string
		in      string
		want    string
		wantErr string // 비어 있지 않음: 오류 메시지에 해당 부분 문자열이 포함되어야 함
	}{
		{"空串", "", "", ""},
		{"纯空白", "   ", "", ""},
		{"裸 host:port 补 http", "127.0.0.1:8788", "http://127.0.0.1:8788", ""},
		{"已带 http 原样", "http://127.0.0.1:8788", "http://127.0.0.1:8788", ""},
		{"socks5 带凭据原样", "socks5://u:p@h:1080", "socks5://u:p@h:1080", ""},
		{"严格出口哨兵逐字节不变", "http://127.0.0.1:1", "http://127.0.0.1:1", ""},
		{"首尾空白被裁剪", "  http://h:1  ", "http://h:1", ""},
		{"不支持协议", "ftp://h:21", "", "协议"},
		{"缺主机", "http://", "", "主机"},
		{"缺端口(带 scheme)", "http://proxy.internal", "", "端口"},
		{"缺端口(裸主机)", "proxy.internal", "", "端口"},
		{"含逗号", "http://a,b:1", "", "逗号"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := normalizeNucleiProxy(c.in)
			if c.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), c.wantErr) {
					t.Fatalf("normalizeNucleiProxy(%q) err=%v, want 含 %q", c.in, err, c.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatalf("normalizeNucleiProxy(%q) 意外报错: %v", c.in, err)
			}
			if got != c.want {
				t.Fatalf("normalizeNucleiProxy(%q) = %q, want %q", c.in, got, c.want)
			}
		})
	}
}

// TestEffectiveTimeout은 전체 턴 타임아웃 정규화를 고정한다: 0/음수→10m, >30m는 30m로 클램프,
// 중간값은 그대로. agent 측 GNU timeout의 초 수는 이 값에서 도출되며, 두 곳은 반드시 동일한 규칙을 써야 한다.
func TestEffectiveTimeout(t *testing.T) {
	cases := []struct {
		in   time.Duration
		want time.Duration
	}{
		{0, 10 * time.Minute},
		{-time.Minute, 10 * time.Minute},
		{5 * time.Minute, 5 * time.Minute},
		{10 * time.Minute, 10 * time.Minute},
		{30 * time.Minute, 30 * time.Minute},
		{45 * time.Minute, 30 * time.Minute},
	}
	for _, c := range cases {
		if got := EffectiveTimeout(c.in); got != c.want {
			t.Fatalf("EffectiveTimeout(%v) = %v, want %v", c.in, got, c.want)
		}
	}
}

// TestBuildNucleiCmdProxy는 -proxy가 실제로 두 개의 독립 argv 요소로 방출됨을 증명한다,
// 프록시가 없으면 기본 명령은 항목별로 그대로 유지(무회귀).
func TestBuildNucleiCmdProxy(t *testing.T) {
	dir := newNucleiTree(t)
	const target = "https://example.com"
	base := []string{"nuclei", "-target", target, "-t", dir, "-jsonl", "-silent", "-no-color", "-disable-update-check"}

	// 프록시 없음: 명령은 항목별로 기준과 같고 -proxy가 나타나지 않습니다.
	cmd, cancel, err := BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cmd.Args, base) {
		t.Fatalf("无代理 args = %v, want %v", cmd.Args, base)
	}
	cancel()

	// 프록시가 있으면: 끝에 -proxy와 그 값을 두 개의 독립 요소로 연속 출력합니다.
	cmd, cancel, err = BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: target, Proxy: "http://127.0.0.1:8788"})
	if err != nil {
		t.Fatal(err)
	}
	n := len(cmd.Args)
	if n < 2 || cmd.Args[n-2] != "-proxy" || cmd.Args[n-1] != "http://127.0.0.1:8788" {
		t.Fatalf("有代理 args 末尾 = %v", cmd.Args)
	}
	cancel()

	// CVE/severity 분기와 -proxy 조합: -proxy는 여전히 정확히 한 번, 값은 바로 뒤에,
	// -t는 전체 트리 디렉터리 + CVE에 매칭된 템플릿 두 가지.
	cmd, cancel, err = BuildNucleiCmd(context.Background(), dir, ScanArgs{
		Target:   target,
		Proxy:    "http://127.0.0.1:8788",
		CVEID:    "CVE-2021-41773",
		Severity: "critical,high",
	})
	if err != nil {
		t.Fatal(err)
	}
	proxyCount, sevCount, tmplCount := 0, 0, 0
	for i, a := range cmd.Args {
		switch a {
		case "-proxy":
			proxyCount++
			if i+1 >= len(cmd.Args) || cmd.Args[i+1] != "http://127.0.0.1:8788" {
				t.Fatalf("-proxy 后应紧跟代理值, args=%v", cmd.Args)
			}
		case "-severity":
			sevCount++
			if i+1 >= len(cmd.Args) || cmd.Args[i+1] != "critical,high" {
				t.Fatalf("-severity 后应紧跟严重度, args=%v", cmd.Args)
			}
		case "-t":
			tmplCount++
		}
	}
	if proxyCount != 1 || sevCount != 1 {
		t.Fatalf("-proxy/-severity 应各出现一次, got proxy=%d sev=%d: %v", proxyCount, sevCount, cmd.Args)
	}
	if tmplCount != 2 {
		t.Fatalf("-t 应为全树 + CVE 模板两条, got %d: %v", tmplCount, cmd.Args)
	}
	cancel()

	// 쉼표 포함: 깨진 argv 구성을 거부합니다(cmd가 nil이면 반쯤 만든 결과를 반환하지 않음).
	badCmd, badCancel, badErr := BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: target, Proxy: "http://a,b:1"})
	if badCancel != nil {
		badCancel()
	}
	if badErr == nil || badCmd != nil {
		t.Fatalf("含逗号代理应返回 err 且 cmd==nil, got cmd=%v err=%v", badCmd, badErr)
	}

	// target에 &가 포함되어도 여전히 단일 argv 요소(주입 면이 프록시 변경으로 회귀하지 않음).
	cmd, cancel, err = BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: "https://t/api?a=1&b=2"})
	if err != nil {
		t.Fatal(err)
	}
	if cmd.Args[2] != "https://t/api?a=1&b=2" {
		t.Fatalf("target 应保持单元素, got %q", cmd.Args[2])
	}
	cancel()
}

// TestBuildNucleiCmdRateLimit: 리소스 적응형 속도 저하 시 -rate-limit을 추가하고, 0일 때는 나타나지 않습니다.
// 기본 명령이 업그레이드 전과 항목별로 동일함을 보장합니다.
func TestBuildNucleiCmdRateLimit(t *testing.T) {
	dir := newNucleiTree(t)
	const target = "https://example.com"
	base := []string{"nuclei", "-target", target, "-t", dir, "-jsonl", "-silent", "-no-color", "-disable-update-check"}

	cmd, cancel, err := BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: target})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cmd.Args, base) {
		t.Fatalf("rate=0 args = %v, want untouched %v", cmd.Args, base)
	}
	cancel()

	cmd, cancel, err = BuildNucleiCmd(context.Background(), dir, ScanArgs{Target: target, RateLimit: 75})
	if err != nil {
		t.Fatal(err)
	}
	n := len(cmd.Args)
	if n < 2 || cmd.Args[n-2] != "-rate-limit" || cmd.Args[n-1] != "75" {
		t.Fatalf("rate-limited args 末尾 = %v", cmd.Args)
	}
	cancel()
}
