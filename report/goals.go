package report

import (
	"encoding/json"

	"github.com/chu0119/pojun/db"
)

// GoalLine은 보고서의 한 작업 목표와 그 달성 상황입니다(v0.6.31).
//
// 배경: 작업이 목표를 일부만 완료했을 수 있는데, 과거 보고서에는 원본 Goal 텍스트만 있어 독자가 알 수 없음
// '어떤 목표가 달성되었고 어떤 것이 안 되었는지'. 이제 Markdown/docx 모두 항목별 목표와 상태를 나열하며,
// 모두 달성되지 않은 경우 명확히 표시하여 인도 자료가 '전부 완료'처럼 보이지 않게 한다.
type GoalLine struct {
	Text     string
	State    string // open | met(goal 노드의 상태)
	Criteria string // 검증 가능한 인수 기준(비어 있을 수 있음)
}

// Met은 해당 목표가 prove_goal에 의해 항목별로 증명되었음을 의미.
func (g GoalLine) Met() bool { return g.State == "met" }

// GoalLines는 goal 노드를 보고서 행으로 변환합니다; nil/빈 입력은 nil을 반환합니다(보고서에서 해당 절 생략).
func GoalLines(nodes []*db.Node) []GoalLine {
	if len(nodes) == 0 {
		return nil
	}
	out := make([]GoalLine, 0, len(nodes))
	for _, n := range nodes {
		var p struct {
			Text     string `json:"text"`
			Criteria string `json:"criteria"`
		}
		_ = json.Unmarshal(n.Payload, &p)
		if p.Text == "" {
			continue
		}
		out = append(out, GoalLine{Text: p.Text, State: n.State, Criteria: p.Criteria})
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// GoalTally는 (달성됨, 총계)를 반환합니다.
func GoalTally(goals []GoalLine) (met, total int) {
	for _, g := range goals {
		total++
		if g.Met() {
			met++
		}
	}
	return met, total
}
