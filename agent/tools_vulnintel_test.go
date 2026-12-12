package agent

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/vulnintel"
)

// CWE→방법론 skill 연동(M1 클로즈드 루프): relatedSkillsFor는 히트한 CWE 기준으로 중복 제거해 반환
// skill 목록; 인덱스가 주입되지 않았거나 일치 항목이 없으면 nil을 반환합니다—도구 출력에 related_skills가 나타나지 않습니다,
// 연동은 순수 증분이므로 기존 형태가 바뀌면 안 됩니다.
func TestRelatedSkillsFor(t *testing.T) {
	// 인덱스 미주입: 항상 nil.
	if got := relatedSkillsFor([]string{"CWE-89"}); got != nil {
		t.Fatalf("未注入索引时应返回 nil，got=%v", got)
	}

	SetCweSkillIndex(map[string][]string{
		"CWE-89":  {"inj-skill"},
		"CWE-862": {"authz-skill"},
		"CWE-639": {"authz-skill"},
	})
	t.Cleanup(func() { SetCweSkillIndex(nil) })

	// 단일 CWE 적중.
	if got := relatedSkillsFor([]string{"CWE-89"}); !reflect.DeepEqual(got, []string{"inj-skill"}) {
		t.Fatalf("CWE-89 → %v", got)
	}
	// 다중 CWE 중복 제거: 두 CWE가 같은 skill을 가리키면 한 번만 나타남; 대소문자 구분 없음.
	got := relatedSkillsFor([]string{"CWE-862", "cwe-639"})
	if !reflect.DeepEqual(got, []string{"authz-skill"}) {
		t.Fatalf("CWE-862+cwe-639 → %v，应为去重后的 [authz-skill]", got)
	}
	// 일치 항목이 없으면 nil을 반환합니다.
	if got := relatedSkillsFor([]string{"CWE-999"}); got != nil {
		t.Fatalf("无命中应返回 nil，got=%v", got)
	}
}

// 연동 필드는 '없으면 누락'이어야 합니다: related_skills 가 없는 get_vuln 출력 형태와
// 기존 호출자(프롬프트에 적힌 필드 이름)와 일관성을 유지합니다.
func TestVulnDetailWithSkillsOmitsEmptyFields(t *testing.T) {
	b, err := json.Marshal(vulnDetailWithSkills{VulnDetail: nil})
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatal(err)
	}
	if _, ok := m["related_skills"]; ok {
		t.Fatal("无联动时 related_skills 不应出现在输出里")
	}
}

// TestNucleiScanArgsCarriesEgressProxy는 이그레스 배선을 고정합니다: egressProxy는 원본 그대로 들어가야 합니다
// ScanArgs.Proxy. 회귀(누락) 시 이 항목이 즉시 빨간색이 되며, 온라인 스캔이 조용히 직접 연결되기를 기다리지 않습니다.
func TestNucleiScanArgsCarriesEgressProxy(t *testing.T) {
	ts := &ToolSet{egressProxy: "http://127.0.0.1:8788"}
	a := ts.nucleiScanArgs("https://t/", "CVE-2021-41773", "critical,high")
	if a.Proxy != "http://127.0.0.1:8788" {
		t.Fatalf("Proxy = %q, want 出口代理原值", a.Proxy)
	}
	if a.TimeoutTotal != 10*time.Minute {
		t.Fatalf("TimeoutTotal = %v, want 10m", a.TimeoutTotal)
	}
	if a.Target != "https://t/" || a.CVEID != "CVE-2021-41773" || a.Severity != "critical,high" {
		t.Fatalf("入参未透传: %+v", a)
	}
	if empty := (&ToolSet{}).nucleiScanArgs("u", "", ""); empty.Proxy != "" {
		t.Fatalf("空代理应为空串, got %q", empty.Proxy)
	}
}

// TestNucleiBashCommand는 nuclei가 없고 PG가 없는 머신에서 전체 명령 문자열을 검증합니다:
// -proxy의 인접 위치, 매개변수별 작은따옴표, 빈 프록시는 내보내지 않음, 쉼표 포함 시 오류.
func TestNucleiBashCommand(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o755); err != nil {
		t.Fatal(err)
	}

	run, err := nucleiBashCommand(dir, vulnintel.ScanArgs{
		Target:       "https://t/api?a=1&b=2",
		TimeoutTotal: 10 * time.Minute,
		Proxy:        "http://127.0.0.1:8788",
	})
	if err != nil {
		t.Fatal(err)
	}
	// 접두사는 실제 환경에 따라 계산: Linux/CI에서 PATH에 GNU timeout이 있으면 앞에 붙인다
	// "'<timeout>' 600 "(CI는 ubuntu-latest이므로 반드시 이 분기를 탑니다),
	// 'nuclei'를 하드코딩하면 게이트가 결정적으로 빨간색이 됩니다.
	wantPrefix := "'nuclei'"
	tp, terr := exec.LookPath("timeout")
	if terr == nil && runtime.GOOS != "windows" {
		wantPrefix = quoteShell(tp) + " 600 'nuclei'"
	}
	if !strings.HasPrefix(run, wantPrefix) {
		t.Fatalf("命令应以 %q 开头, got %q", wantPrefix, run)
	}
	if n := strings.Count(run, "'-proxy'"); n != 1 {
		t.Fatalf("-proxy 应恰好出现一次, got %d: %q", n, run)
	}
	if !strings.Contains(run, "'-proxy' 'http://127.0.0.1:8788'") {
		t.Fatalf("缺少 -proxy 与其值相邻两段: %q", run)
	}
	if !strings.Contains(run, "'https://t/api?a=1&b=2'") {
		t.Fatalf("target 应整体单引号包裹: %q", run)
	}

	// timeout 감싸기와 -proxy의 조합 경로: 30m은 반드시 1800초로 유도되어야 하며 600으로 하드코딩할 수 없습니다.
	// Windows에는 GNU timeout 분기가 없고, 추론 규칙은 vulnintel.TestEffectiveTimeout이 담당합니다.
	if terr == nil && runtime.GOOS != "windows" {
		run30, err := nucleiBashCommand(dir, vulnintel.ScanArgs{Target: "https://t/", TimeoutTotal: 30 * time.Minute})
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(run30, quoteShell(tp)+" 1800 ") {
			t.Fatalf("30m 应推导为 timeout 1800 秒前缀, got %q", run30)
		}
	}

	run, err = nucleiBashCommand(dir, vulnintel.ScanArgs{Target: "https://t/", TimeoutTotal: 10 * time.Minute})
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(run, "-proxy") {
		t.Fatalf("无代理命令不应含 -proxy: %q", run)
	}

	if _, err := nucleiBashCommand(dir, vulnintel.ScanArgs{
		Target:       "https://t/",
		TimeoutTotal: 10 * time.Minute,
		Proxy:        "http://a,b:1",
	}); err == nil {
		t.Fatal("含逗号代理应返回错误")
	}
}

// TestNucleiEgressNote는 출구 문제 해결 안내를 고정합니다: 프록시가 구성된 경우에만 앞에 붙입니다.
// 또한 proxy_status로 부팅할 수 있어야 한다.
func TestNucleiEgressNote(t *testing.T) {
	if got := nucleiEgressNote(""); got != "" {
		t.Fatalf("空代理应返回空串, got %q", got)
	}
	if got := nucleiEgressNote("   "); got != "" {
		t.Fatalf("空白代理应返回空串, got %q", got)
	}
	got := nucleiEgressNote("http://127.0.0.1:8788")
	if !strings.Contains(got, "-proxy") || !strings.Contains(got, "proxy_status") {
		t.Fatalf("非空代理提示应含 -proxy 与 proxy_status, got %q", got)
	}
}
