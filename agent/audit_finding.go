package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// VerificationAudit is the deterministic, read-only auditor result (v0.4.102).
// It is deliberately not an LLM self-assessment: the same evidence a reviewer
// would see is checked against the declared verification strategy.
type VerificationAudit struct {
	FindingID int64              `json:"finding_id"`
	Strategy  string             `json:"strategy"`
	Status    string             `json:"status"` // pass|fail|needs_human
	Checks    []VerificationStep `json:"checks,omitempty"`
	Missing   []string           `json:"missing,omitempty"`
	Note      string             `json:"note,omitempty"`
}

type VerificationStep struct {
	Name   string `json:"name"`
	Status string `json:"status"` // pass|fail|skip
	Detail string `json:"detail,omitempty"`
}

var verificationStrategies = map[string]bool{
	"http_diff": true, "dual_identity": true, "effect_proof": true,
	"poc_replay": true, "oracle": true, "manual": true,
}

// deriveVerificationStrategy picks a strategy from the evidence when the model
// omitted it. It is conservative: unknown → manual (needs human).
func deriveVerificationStrategy(evidence string, trafficCount int) string {
	if trafficCount >= 2 {
		return "http_diff"
	}
	low := strings.ToLower(evidence)
	switch {
	case containsAny(low, "oracle", "validator", "음성", "대조군", "control group"):
		return "oracle"
	case containsAny(low, "계정 a", "계정 b", "사용자a", "사용자b", "이중 계정", "different user", "another account", "a/b"):
		return "dual_identity"
	case containsAny(low, "curl ", "sqlmap", "nuclei", "python ", "http_request", "payload") &&
		containsAny(low, "200", "응답", "에코", "output", "response"):
		return "poc_replay"
	case containsAny(low, "읽기", "데이터", "주문", "잔액", "파일", "명령", "권한", "영향"):
		return "effect_proof"
	}
	return "manual"
}

func containsAny(s string, subs ...string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// auditFindingPayload is pure and unit-tested. trafficCount is the number of
// bound traffic records (baseline+proof etc.).
func auditFindingPayload(f *db.DBFinding, payload map[string]any, trafficCount int) VerificationAudit {
	strategy := strings.ToLower(strings.TrimSpace(fmt.Sprint(payload["verification_strategy"])))
	if strategy == "<nil>" {
		strategy = ""
	}
	if strategy == "" {
		strategy = deriveVerificationStrategy(f.Evidence, trafficCount)
	}
	out := VerificationAudit{FindingID: f.ID, Strategy: strategy}
	add := func(name string, ok bool, detail string) {
		st := "pass"
		if !ok {
			st = "fail"
			out.Missing = append(out.Missing, name)
		}
		out.Checks = append(out.Checks, VerificationStep{Name: name, Status: st, Detail: detail})
	}
	add("evidence_present", strings.TrimSpace(f.Evidence) != "", "검증 가능한 요청/응답 또는 명령 출력을 포함해야 합니다")
	switch strategy {
	case "http_diff":
		add("traffic_pair", trafficCount >= 2, fmt.Sprintf("최소 2개의 트래픽(baseline+proof)이 필요하며, 현재 %d개", trafficCount))
	case "dual_identity":
		add("dual_identity", containsAny(strings.ToLower(f.Evidence), "계정 a", "계정 b", "사용자a", "사용자b", "이중 계정", "different user", "another account", "a/b"),
			"A/B 이중 신원 대조 필요(두 계정의 요청/응답)")
	case "effect_proof":
		runes := len([]rune(strings.TrimSpace(f.Evidence)))
		add("impact_evidence", runes >= 120 && containsAny(strings.ToLower(f.Evidence), "읽기", "데이터", "주문", "잔액", "파일", "명령", "권한", "영향"),
			fmt.Sprintf("피해를 입증할 수 있는 영향 증거 필요(≥120자 및 영향 필드 포함), 현재 %d자", runes))
	case "poc_replay":
		low := strings.ToLower(f.Evidence)
		add("replayable_command", containsAny(low, "curl ", "sqlmap", "nuclei", "python ", "http_request", "payload") &&
			containsAny(low, "200", "응답", "에코", "output", "response"),
			"재현 가능한 명령/요청과 해당 출력 필요")
	case "oracle":
		add("oracle_evidence", containsAny(strings.ToLower(f.Evidence), "oracle", "validator", "음성", "대조군", "control"),
			"oracle/음성 대조 결과가 필요합니다")
	case "manual":
		out.Status = "needs_human"
		out.Note = "검증 정책이 manual: 증거를 수동으로 검토해야 합니다"
		return out
	default:
		add("known_strategy", false, "알 수 없는 정책; 선택 가능:"+strings.Join([]string{"http_diff", "dual_identity", "effect_proof", "poc_replay", "oracle", "manual"}, "/"))
	}
	for _, c := range out.Checks {
		if c.Status == "fail" {
			out.Status = "fail"
			out.Note = "독립 검토 미통과: missing에 따라 증거를 보완한 후 다시 보고/보고서 작성"
			return out
		}
	}
	out.Status = "pass"
	out.Note = "독립 검토 통과(결정적 검사이며 수동 최종 검토를 의미하지 않음)"
	return out
}

// auditFindingTool is a read-only auditor available to planner/main agent (not
// worker): the worker that produced the finding should not be the only reviewer.
func (t *ToolSet) auditFindingTool() actool.CoreTool {
	return readTool(
		"audit_finding",
		"등록된 취약점 1건을 독립적 읽기 전용으로 재검토(결정적, 모델 호출 없음, DB 변경 없음): finding 증거와 verification_strategy를 읽고,"+
			"해당 정책 충족 여부를 확인합니다(http_diff는 baseline+proof 두 트래픽 필요, dual_identity는 A/B 이중 신원 필요;"+
			"effect_proof에는 영향 증거가 필요함; poc_replay에는 재생 가능한 명령이 필요함; oracle에는 대조 결과가 필요함)."+
			"pass/fail/needs_human + missing을 반환합니다. critical/high 보고 후, prove_goal/보고서 생성 전에 호출합니다.",
		obj(map[string]any{"finding_id": idp("취약점 기록 ID(report_finding에서 반환된 finding_id)")}, "finding_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("audit_finding에는 작업 컨텍스트가 필요합니다"), nil
			}
			var a struct {
				FindingID int64 `json:"finding_id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id는 양의 정수여야 합니다"), nil
			}
			f, err := t.ts.Finding(a.FindingID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if f == nil {
				return actool.Errorf(fmt.Sprintf("finding %d이(가) 존재하지 않거나 이 작업에 속하지 않습니다", a.FindingID)), nil
			}
			if f.TaskID == nil || *f.TaskID != t.taskID {
				return actool.Errorf(fmt.Sprintf("finding %d이(가) 현재 작업에 속하지 않아 교차 작업 재검토가 금지됩니다", a.FindingID)), nil
			}
			var payload map[string]any
			if f.NodeID != nil {
				if n, err := t.ts.GetNode(*f.NodeID); err == nil && n != nil {
					_ = json.Unmarshal(n.Payload, &payload)
				}
			}
			audit := auditFindingPayload(f, payload, f.TrafficCount)
			return jsonResult(audit)
		})
}
