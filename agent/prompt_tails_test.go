package agent

import (
	"strings"
	"testing"
)

// 하드 테일 게이트키퍼 테스트(v0.4.63): 스캐너 우선순위와 취약점 커버리지 매트릭스는 코드 주입
// 의 프롬프트는 UI 문구 변경에 따라 사라지지 않습니다; 여기서 핵심 앵커를 고정하여 이후 리팩터링에서 잃어버리지 않게 합니다.
func TestScannerAndCoverageTails(t *testing.T) {
	w := workerSystem("", "", "/tmp", "/tmp/run")
	for _, want := range []string{"扫描器优先", "ffuf -u", "/opt/SecLists", "nuclei -u", "sqlmap -u", "技能路由"} {
		if !strings.Contains(w, want) {
			t.Errorf("worker system prompt missing %q", want)
		}
	}
	// nuclei 프롬프트의 정확성: v3.11.1에는 -random-agent도 -user-agent도 없으며,
	// 예제에 이 flag가 있는데, 약한 모델이 그대로 따라 쓰면 flag provided but not defined가 됩니다.
	if strings.Contains(w, "random-agent") {
		t.Errorf("worker 提示词不得含 random-agent（nuclei v3.11.1 无此 flag，照抄必报错）")
	}
	// 아웃바운드 프록시 기준: scan_with_nuclei는 -proxy를 자동으로 포함하며, 수동 명령에서만 직접 추가해야 함을 설명합니다.
	for _, want := range []string{"-proxy", "scan_with_nuclei"} {
		if !strings.Contains(w, want) {
			t.Errorf("worker system prompt missing %q", want)
		}
	}
	p := plannerSystem("目标", "/tmp", "/tmp/run")
	for _, want := range []string{"漏洞覆盖矩阵", "SQL 注入", "SSRF/回连", "文件上传", "弱口令", "ffuf/gobuster", "授权边界与复核优先"} {
		if !strings.Contains(p, want) {
			t.Errorf("planner system prompt missing %q", want)
		}
	}
}
