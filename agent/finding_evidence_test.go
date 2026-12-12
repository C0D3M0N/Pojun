package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// TestValidateFindingEvidence v0.4.5 증거 기준: critical/high는 최소 분량을 충족해야 하며,
// medium/low는 임계값을 두지 않음. 임계값은 문자 수 사용(중국어는 글자 수 기준), 경계는 항목별로 고정.
func TestValidateFindingEvidence(t *testing.T) {
	long := strings.Repeat("证", 200)
	mid := strings.Repeat("据", 120)
	cases := []struct {
		name     string
		severity string
		evidence string
		wantErr  bool
	}{
		{"critical-empty", "critical", "", true},
		{"critical-short", "critical", strings.Repeat("证", 199), true},
		{"critical-exact", "critical", long, false},
		{"high-short", "high", strings.Repeat("证", 119), true},
		{"high-exact", "high", mid, false},
		{"high-uppercase", " HIGH ", mid, false},
		{"medium-short", "medium", "一句话说明", false},
		{"low-empty", "low", "", false},
		{"unknown-passthrough", "unknown", "", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			msg := validateFindingEvidence(c.severity, c.evidence)
			if (msg != "") != c.wantErr {
				t.Fatalf("severity=%q len=%d: got %q, wantErr=%v", c.severity, len([]rune(c.evidence)), msg, c.wantErr)
			}
			// 반려 메시지에는 실행 가능한 두 가지 해결책(증거 보완 / 다운그레이드)을 반드시 제시해야 모델이 스스로 교정할 수 있습니다.
			if msg != "" && !strings.Contains(msg, "降为 medium") {
				t.Fatalf("打回提示缺少降级指引: %q", msg)
			}
		})
	}
}

// TestEvidenceGuidanceInjected 증거 규율은 tool guidance를 따릅니다: 두 가지 트래픽 스위치 상태 모두에서
// 주입(자동 바인딩을 끈 경우에도 보고자는 여전히 증거 기준을 통과해야 함), reporter는 추가로 보고 구조 보충을 받고,
// 보고 도구가 없는 agent에는 주입하지 않습니다.
func TestEvidenceGuidanceInjected(t *testing.T) {
	oldPolicy := FindingTrafficBindingEnabled
	t.Cleanup(func() { FindingTrafficBindingEnabled = oldPolicy })
	ts := NewToolSet(nil, "fixture")
	findingTool := []actool.CoreTool{ts.addFinding()}

	for _, enabled := range []bool{false, true} {
		FindingTrafficBindingEnabled = func() bool { return enabled }
		_, g := findingWorkflowTools("worker", findingTool)
		if !strings.Contains(g, "L3") || !strings.Contains(g, "外部运维约束") || !strings.Contains(g, "观察 ≠ 推断") {
			t.Fatalf("binding=%v: evidence discipline missing: %q", enabled, g)
		}
	}
	FindingTrafficBindingEnabled = func() bool { return true }
	// reporter의 보고서 구조 보충은 update_finding_report가 있을 때만 주입됩니다.
	fakeUpdate := writeTool("update_finding_report", "fake", map[string]any{"type": "object", "properties": map[string]any{}},
		func(context.Context, json.RawMessage) (actool.Result, error) { return actool.Text("ok"), nil })
	_, reporterG := findingWorkflowTools("reporter", append(append([]actool.CoreTool{}, findingTool...), fakeUpdate))
	if !strings.Contains(reporterG, "前置条件") || !strings.Contains(reporterG, "影响证明") {
		t.Fatalf("reporter annex missing: %q", reporterG)
	}
	_, noneG := findingWorkflowTools("worker", nil)
	if strings.Contains(noneG, "L3") || strings.Contains(noneG, "前置条件") {
		t.Fatalf("guidance leaked to agents without reporting tools: %q", noneG)
	}
}
