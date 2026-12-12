package agent

import (
	"encoding/json"
	"strings"

	"github.com/chu0119/pojun/db"
)

// capabilityGoalTerms는 '목표가 실제 능력/고위험 결과를 얻도록 요구'하는 키워드입니다. 이것들이 적중하면
// 단어의 목표는 「진입점 미발견」 같은 부정적 사실이나 low/medium 정보 발견으로 증명할 수 없다,
// 그렇지 않으면 planner가 prove_goal을 이용해 모든 목표를 met로 표시하고 goal_met의 마무리 게이트를 우회할 수 있음,
// 작업이 done으로 끝나지만 실제로는 요구된 능력을 얻지 못하게 합니다.
//
// 결과성 단어만 나열하고, 정찰 대상에 나타날 수 있는 「관리자」 같은 광범위한 단어는 나열하지 않습니다.
var capabilityGoalTerms = []string{
	"rce", "원격 코드 실행", "명령 실행", "코드 실행",
	"getshell", "webshell", "리버스 셸", "리버스 셸", "reverse shell",
	"제어권", "관리자 권한", "관리자 제어권", "관리자 자격 증명", "domain admin",
	"root 권한", "root 권한", "권한 상승", "privilege escalation",
	"거점", "foothold", "민감 데이터", "데이터 유출", "고위험 데이터", "무단 접근", "권한 초과 유출", "민감 정보 유출",
}

// capabilityGoalNegativePhrases는 목표가 「존재 여부 확인/조사」이며 「획득」이 아님을 나타낸다.
// 이런 목표는 부정적 fact로 증명하는 것이 타당하며, 능력형 임계값을 적용할 수 없습니다.
var capabilityGoalNegativePhrases = []string{
	"존재 여부", "가능 여부", "확인 여부", "문제 해결", "탐지", "존재 여부 평가",
	"유무", "whether", "check if", "test if", "probe for",
}

// goalRequiresCapabilityEvidence reports whether the goal text demands a
// capability/high-impact outcome rather than a yes/no existence check.
func goalRequiresCapabilityEvidence(text string) bool {
	t := strings.ToLower(strings.TrimSpace(text))
	if t == "" {
		return false
	}
	for _, neg := range capabilityGoalNegativePhrases {
		if strings.Contains(t, neg) {
			return false
		}
	}
	for _, term := range capabilityGoalTerms {
		if strings.Contains(t, term) {
			return true
		}
	}
	return false
}

// goalText extracts the human-readable text from a goal node payload.
func goalText(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p struct {
		Text string `json:"text"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Text
}

// findingSeverity extracts a finding node's severity from its payload. Finding
// nodes are created with {"severity": ...} alongside the report payload.
func findingSeverity(n *db.Node) string {
	if n == nil || n.Kind != db.KindFinding {
		return ""
	}
	var p struct {
		Severity string `json:"severity"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return strings.ToLower(strings.TrimSpace(p.Severity))
}

// capabilityEvidenceError returns a non-empty message when a capability goal is
// being proved by evidence that cannot demonstrate the claimed capability.
func capabilityEvidenceError(goal, evidence *db.Node) string {
	if !goalRequiresCapabilityEvidence(goalText(goal)) {
		return ""
	}
	if evidence == nil || evidence.Kind != db.KindFinding {
		return "해당 목표는 실제 능력/고위험 결과(예: RCE, 명령 실행, 제어권, 민감 데이터)를 확보해야 하며, evidence_id는 high/critical 취약점 노드여야 합니다. 일반 fact(예: 「진입점 미발견」과 같은 부정적 결론 포함)로는 이러한 목표를 증명할 수 없습니다. 먼저 report_finding으로 검증 가능한 high/critical 취약점을 기록한 후, prove_goal로 연결하세요."
	}
	sev := findingSeverity(evidence)
	if sev != "high" && sev != "critical" {
		return "이 대상은 실제 역량/고위험 결과를 획득해야 하며, 현재 연결된 취약점의 severity는 「" + sev + "」; high/critical 취약점 노드로 증명해야 하며, low/medium 정보 발견만으로는 능력형 목표를 증명하기에 충분하지 않습니다."
	}
	return ""
}
