package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
)

// Comparison은 한 번의 A/B 실행 비교(v0.4.108). 용도는 회귀: 동일 scenario
// 코드 변경/모델 교체/예산 변경 후 다시 실행해 pass가 퇴보하는지, 비용이 통제 불능인지 확인합니다.
type Comparison struct {
	ScenarioID   string `json:"scenario_id"`
	ScenarioName string `json:"scenario_name"`
	TaskA        int64  `json:"task_a"`
	TaskB        int64  `json:"task_b"`

	PassBefore bool `json:"pass_before"`
	PassAfter  bool `json:"pass_after"`
	Regressed  bool `json:"regressed"`
	Improved   bool `json:"improved"`

	RequiredFoundDelta int     `json:"required_found_delta"`
	UnexpectedDelta    int     `json:"unexpected_delta"`
	EvidenceDelta      float64 `json:"evidence_completeness_delta"`
	StageDelta         int     `json:"stages_seen_delta"`
	TokensDelta        int64   `json:"tokens_delta"`
	CostDeltaUSD       float64 `json:"cost_delta_usd"`
	DurationDeltaMin   float64 `json:"duration_delta_minutes"`

	// NewlyMissing / NewlyFound는 vulnclass+asset 기준으로 맞춰져 있어 퇴보 지점을 바로 확인할 수 있습니다.
	NewlyMissing []string `json:"newly_missing,omitempty"`
	NewlyFound   []string `json:"newly_found,omitempty"`
}

// CompareRuns는 두 실행이 동일한 scenario에 속해야 하며, 다른 scenario는 바로 거부합니다.
func CompareRuns(a, b *RunResult) (*Comparison, error) {
	if a == nil || b == nil {
		return nil, fmt.Errorf("두 실행 결과 모두 비어 있으면 안 됩니다")
	}
	if a.ScenarioID != b.ScenarioID {
		return nil, fmt.Errorf("scenario 불일치: %s vs %s", a.ScenarioID, b.ScenarioID)
	}
	c := &Comparison{
		ScenarioID: a.ScenarioID, ScenarioName: a.ScenarioName,
		TaskA: a.TaskID, TaskB: b.TaskID,
		PassBefore: a.Pass, PassAfter: b.Pass,
		Regressed: a.Pass && !b.Pass, Improved: !a.Pass && b.Pass,
		RequiredFoundDelta: b.RequiredFound - a.RequiredFound,
		UnexpectedDelta:    b.UnexpectedN - a.UnexpectedN,
		EvidenceDelta:      b.EvidenceCompleteness - a.EvidenceCompleteness,
		StageDelta:         b.StagesSeen - a.StagesSeen,
		TokensDelta:        (b.TokensInput + b.TokensOutput) - (a.TokensInput + a.TokensOutput),
		CostDeltaUSD:       b.CostUSD - a.CostUSD,
		DurationDeltaMin:   b.DurationMinutes - a.DurationMinutes,
	}
	aMap := expectedMap(a)
	bMap := expectedMap(b)
	for k := range aMap {
		if !bMap[k] {
			c.NewlyMissing = append(c.NewlyMissing, k)
		}
	}
	for k := range bMap {
		if !aMap[k] {
			c.NewlyFound = append(c.NewlyFound, k)
		}
	}
	sort.Strings(c.NewlyMissing)
	sort.Strings(c.NewlyFound)
	return c, nil
}

func expectedMap(r *RunResult) map[string]bool {
	out := map[string]bool{}
	for _, e := range r.Expected {
		if !e.Matched {
			continue
		}
		key := e.VulnClass
		if e.Asset != "" {
			key += "@" + e.Asset
		}
		out[key] = true
	}
	return out
}

// WriteJSON 원자적 파일 쓰기(.tmp 먼저 쓰고 rename), 평가 중단 시 반쪽 결과가 남는 것을 방지.
func WriteJSON(path string, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// ReadRunResult는 평가 결과를 한 번 읽습니다.
func ReadRunResult(path string) (*RunResult, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var r RunResult
	if err := json.Unmarshal(b, &r); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if r.ScenarioID == "" {
		return nil, fmt.Errorf("%s: 유효한 RunResult가 아닙니다(scenario_id 누락)", path)
	}
	return &r, nil
}

// Markdown으로 사람이 읽을 수 있는 A/B 보고서를 렌더링.
func (c *Comparison) Markdown() string {
	var b strings.Builder
	b.WriteString("# 평가 A/B 대조\n\n")
	b.WriteString(fmt.Sprintf("- Scenario: `%s` (%s)\n", c.ScenarioID, c.ScenarioName))
	b.WriteString(fmt.Sprintf("- Task: #%d → #%d\n", c.TaskA, c.TaskB))
	b.WriteString(fmt.Sprintf("- Pass: %s → %s", boolMark(c.PassBefore), boolMark(c.PassAfter)))
	switch {
	case c.Regressed:
		b.WriteString("  **❌ 퇴보**")
	case c.Improved:
		b.WriteString("  **✅ 향상**")
	}
	b.WriteString("\n\n## 지표 변화\n\n")
	b.WriteString("| 지표 | Δ |\n|---|---:|\n")
	b.WriteString(fmt.Sprintf("| 필수 항목 적중 | %+d |\n", c.RequiredFoundDelta))
	b.WriteString(fmt.Sprintf("| 추가 발견 | %+d |\n", c.UnexpectedDelta))
	b.WriteString(fmt.Sprintf("| 증거 완전성 | %+.1f%% |\n", c.EvidenceDelta*100))
	b.WriteString(fmt.Sprintf("| 단계 커버리지 | %+d |\n", c.StageDelta))
	b.WriteString(fmt.Sprintf("| Token | %+d |\n", c.TokensDelta))
	b.WriteString(fmt.Sprintf("| 비용 USD | %+.4f |\n", c.CostDeltaUSD))
	b.WriteString(fmt.Sprintf("| 소요 분 | %+.1f |\n", c.DurationDeltaMin))
	if len(c.NewlyMissing) > 0 {
		b.WriteString("\n## 신규 누락\n\n")
		for _, x := range c.NewlyMissing {
			b.WriteString("- ❌ " + x + "\n")
		}
	}
	if len(c.NewlyFound) > 0 {
		b.WriteString("\n## 신규 적중\n\n")
		for _, x := range c.NewlyFound {
			b.WriteString("- ✅ " + x + "\n")
		}
	}
	return b.String()
}

func boolMark(v bool) string {
	if v {
		return "PASS"
	}
	return "FAIL"
}
