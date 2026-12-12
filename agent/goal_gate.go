package agent

import (
	"encoding/json"
	"strings"

	"github.com/chu0119/pojun/db"
)

// capabilityGoalTerms 是「目标要求拿到实际能力/高危结果」的关键词。命中这些
// 词的目标不能用「未发现入口」这类否定性事实或 low/medium 信息发现来证明，
// 否则 planner 可以借 prove_goal 把所有目标标 met，绕过 goal_met 的收官闸门，
// 让任务以 done 结束而实际没有拿到要求的能力。
//
// 只列结果性词，不列「管理员」这种会出现在侦察目标里的宽泛词。
var capabilityGoalTerms = []string{
	"rce", "원격 코드 실행", "명령 실행", "코드 실행",
	"getshell", "webshell", "리버스 셸", "리버스 셸", "reverse shell",
	"제어권", "관리자 권한", "관리자 제어권", "관리자 자격 증명", "domain admin",
	"root 권한", "root 권한", "권한 상승", "privilege escalation",
	"거점", "foothold", "민감 데이터", "데이터 유출", "고위험 데이터", "무단 접근", "권한 초과 유출", "민감 정보 유출",
}

// capabilityGoalNegativePhrases 表示目标是「确认是否存在/排查」，不是「拿到」。
// 这类目标用否定性 fact 证明是合法的，不能套用能力型门槛。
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
