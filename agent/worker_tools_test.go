package agent

import (
	"strings"
	"testing"

	"github.com/chu0119/pojun/hosttools"
)

// worker의 system prompt에는 호스트 도구 목록이 반드시 포함되어야 합니다.
//
// 회귀 배경: 도구 목록은 원래 planner의 웨이크업 프롬프트에만 들어갔다(「의도 파견 시 수단 선택」용),
// 그런데 실제로 작업하는 worker는 그것을 볼 수 없습니다—실측으로 새로 설치된 도구 세트(dalfox/feroxbuster/
// chisel/gitleaks…) 한 번도 활용되지 않았고, agent는 python3 + curl + ssh만 사용합니다.
func TestWorkerSystemIncludesHostTools(t *testing.T) {
	sys := workerSystem("127.0.0.1:8788", "", "/opt/pojun/data", "/tmp/run")
	if !strings.Contains(sys, "本机可用工具") {
		t.Fatal("worker 的 system prompt 里应注入宿主工具清单")
	}
}

// 목록이 prompt를 과도하게 부풀리면 안 됩니다—매 worker run마다 system prompt에 들어갑니다.
func TestWorkerToolListStaysCompact(t *testing.T) {
	txt := hosttools.SummaryText()
	if txt == "" {
		t.Skip("本机没有可用工具,跳过体积断言")
	}
	if len(txt) > 4000 {
		t.Errorf("工具清单 %d 字节,太大（每轮都进 system prompt）", len(txt))
	}
	// 각 줄에는 용도를 포함해야 합니다
	for _, line := range strings.Split(txt, "\n") {
		if !strings.HasPrefix(line, "✓ ") {
			continue
		}
		if !strings.Contains(line, "——") {
			t.Errorf("可用项应带用途: %q", line)
		}
	}
}

// mainagent에도 Bash 도구가 있어 직접 확인하므로, 마찬가지로 도구 목록이 필요합니다.
func TestMainAgentSystemIncludesHostTools(t *testing.T) {
	sys := mainAgentSystem("拿下目标", "/opt/pojun/data", "/tmp/run")
	if !strings.Contains(sys, "本机可用工具") {
		t.Fatal("mainagent 的 system prompt 里应注入宿主工具清单")
	}
}
