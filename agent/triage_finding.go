package agent

// 출하 전 Triage 게이트(v0.9.86, A1-2).
//
// ## 이유
//
// ARTEMIS의 방식은 보고 전에 독립 triager를 거치는 것입니다(관련성/범위/중복/재현 가능성).
// 82%의 보고서가 따라서 유효한 취약점입니다. 현재 report_finding은 '기록하는' 것만 담당하고,
// 증거가 부족하거나 범위를 벗어났거나 동일 근본 원인으로 중복된 기록도 목록과 보고서에 그대로 포함된다—수동 검토 시에만 발견된다.
//
// ## 왜 결정적인가
//
// audit_finding과 동일한 기준: **모델을 호출하지 않음**. LLM 판정자는 '전문적으로 보이는' 텍스트를 ...로 판정합니다
// 진짜 취약점이고 재현 불가능; 여기서는 열거 가능한 사실만 확인합니다(증거, 트래픽, 재검토, 중복 후보,
// 자산 소유권), 결론은 설명 가능하고 회귀 가능하다.
//
// ## 왜 경고만 하고 차단하지 않는가
//
// v0.9.85의 「evidence_warnings는 경고만 하고 거부하지 않음」과 일관되게 유지합니다: 실제 취약점은 종종 대상 환경 때문에
// 완전한 증거를 확보할 수 없음(무응답 RCE, TCP 서비스, 권한이 필요한 쓰기 작업). 차단하면 취약점을 놓치게 되므로,
// 힌트 + 보고서에 "검증 대기"를 명시하는 것이 올바른 절충입니다. verdict는 report_finding 영수증과
// triage_finding 결과로, reporter는 보고서를 작성할 때 verdict에 따라 표시 여부를 결정합니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// TriageCheck는 한 검사의 결과입니다: pass / warn / fail.
type TriageCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// TriageResult는 finding 하나의 출고 전 점검 결과입니다.
type TriageResult struct {
	FindingID  int64         `json:"finding_id"`
	Verdict    string        `json:"verdict"` // pass|review|needs_evidence|duplicate
	Checks     []TriageCheck `json:"checks"`
	Missing    []string      `json:"missing,omitempty"`
	Duplicates []int64       `json:"duplicate_candidates,omitempty"`
	Note       string        `json:"note,omitempty"`
}

const (
	TriagePass          = "pass"
	TriageReview        = "review"
	TriageNeedsEvidence = "needs_evidence"
	TriageDuplicate     = "duplicate"
)

// triageCore는 호출자가 이미 확보한 데이터에만 의존합니다(finding 행, verification_strategy,
// 트래픽 수, 동일 작업 병합 후보). 보고서 영수증과 triage_finding 도구는 이 로직을 공유,
// 두 곳의 기준이 달라지는 것을 방지합니다. 순수 함수이며 단위 테스트가 가능합니다.
func triageCore(f *db.DBFinding, payload map[string]any, trafficCount int, mergeCandidates []int64) TriageResult {
	out := TriageResult{FindingID: f.ID, Duplicates: mergeCandidates}
	add := func(name, status, detail string) {
		out.Checks = append(out.Checks, TriageCheck{Name: name, Status: status, Detail: detail})
		if status == "fail" {
			out.Missing = append(out.Missing, name)
		}
	}
	ev := strings.TrimSpace(f.Evidence)
	switch {
	case ev == "":
		add("evidence_present", "fail", "증거가 없습니다: 요청/응답이나 명령 출력이 전혀 없으므로 전달할 수 없습니다")
	default:
		runes := len([]rune(ev))
		if runes < 120 {
			add("evidence_depth", "warn", fmt.Sprintf("증거가 %d자뿐이어서 검토자가 독립적으로 재현할 수 없습니다. 원본 요청/응답(≥120자) 보완을 권장합니다", runes))
		} else {
			add("evidence_depth", "pass", fmt.Sprintf("%d자", runes))
		}
	}
	audit := auditFindingPayload(f, payload, trafficCount)
	switch audit.Status {
	case "pass":
		add("verification", "pass", "정책="+audit.Strategy)
	case "needs_human":
		add("verification", "warn", "정책=manual: "+audit.Note)
	default:
		add("verification", "fail", "정책="+audit.Strategy+" 통과하지 못함:"+strings.Join(audit.Missing, "、"))
	}
	if trafficCount > 0 {
		add("traffic_bound", "pass", fmt.Sprintf("%d개", trafficCount))
	} else {
		add("traffic_bound", "warn", "트래픽이 바인딩되지 않았습니다. HTTP 취약점은 취약점 페이지에서 원본 교환을 추가로 바인딩하세요. TCP/패킷 없음은 무시할 수 있습니다")
	}
	if len(mergeCandidates) > 0 {
		ids := make([]string, 0, len(mergeCandidates))
		for _, id := range mergeCandidates {
			ids = append(ids, fmt.Sprintf("#%d", id))
		}
		add("duplicate", "warn", "동일 작업에 동일 근본 원인으로 의심되는 기록이 있습니다:"+strings.Join(ids, "、")+"; 전달 전 확인하고 동일 출처면 병합")
	} else {
		add("duplicate", "pass", "동일 근본 원인 후보 없음")
	}
	// 판정 순서: 병합됨/중복 상태 → 증거의 하드 갭 → 나머지 힌트.
	switch {
	case f.Status == db.FindingDuplicate:
		out.Verdict = TriageDuplicate
		out.Note = "해당 레코드는 이미 중복/병합됨 상태입니다: 중복 보고하지 말고, 전달 시 대상 레코드를 기준으로 하세요."
	case len(out.Missing) > 0:
		out.Verdict = TriageNeedsEvidence
		out.Note = "증거 하드 갭:" + strings.Join(out.Missing, "、") + ". 보완한 후 전달하세요. 보고서에는 확인된 것으로 쓰지 마세요."
	default:
		out.Verdict = TriagePass
		for _, c := range out.Checks {
			if c.Status == "warn" {
				out.Verdict = TriageReview
				break
			}
		}
		if out.Verdict == TriageReview {
			out.Note = "기록은 가능하지만 인도 전 warn 항목을 보완하는 것이 좋습니다; 보고서에서는 「확인됨」과 「증거 보완 필요」를 구분하세요."
		} else {
			out.Note = "결정적 검사 통과(수동 최종 검토를 의미하지 않음)."
		}
	}
	return out
}

// triageFindingTool: planner/main 사용 가능(audit_finding과 동일 기준, worker에는 제공 안 함).
func (t *ToolSet) triageFindingTool() actool.CoreTool {
	return t.readExpTool(
		"triage_finding",
		"독립 읽기 전용 출하 전 점검(결정적, 모델 호출 없음, DB 변경 없음): 증거 재생 가능 여부, verification 정책 통과 여부,"+
			"트래픽 바인딩 여부, 동일 근본 원인 중복 존재 여부, 자산이 이 작업에 속하는지 여부. verdict=pass/review/needs_evidence/duplicate 반환,"+
			"및 missing 목록과 중복 후보.\n"+
			"용도: 납품/보고서 작성 전에 critical/high를 항목별로 한 번씩 실행; verdict는 거부가 아니며, 보고서에는 '확인됨'인지 '증빙 보완 필요'인지 사실대로 표기해야 합니다.",
		obj(map[string]any{
			"finding_id": idp("취약점 기록의 독립 ID(findings.id, 그래프 노드 ID 아님)"),
		}, "finding_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				FindingID int64 `json:"finding_id"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			if a.FindingID <= 0 {
				return actool.Errorf("finding_id는 필수입니다(findings.id)"), nil
			}
			pg := t.pg()
			if pg == nil {
				return actool.Errorf("triage_finding에는 데이터베이스 컨텍스트가 필요합니다"), nil
			}
			f, err := pg.GetFinding(a.FindingID)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("finding 읽기 실패: %v", err)), nil
			}
			if f == nil {
				return actool.Errorf("finding이 존재하지 않습니다"), nil
			}
			if f.TaskID == nil || (t.taskID > 0 && *f.TaskID != t.taskID) {
				return actool.Errorf("이 취약점은 본 작업에 속하지 않음(작업 간 triage는 무의미)"), nil
			}
			payload := map[string]any{}
			if f.NodeID != nil && t.ts != nil {
				if n, nErr := t.ts.GetNode(*f.NodeID); nErr == nil && n != nil {
					_ = json.Unmarshal(n.Payload, &payload)
				}
			}
			trafficCount := 0
			if ft, tErr := pg.GetFindingTraffic(ctx, f.ID); tErr == nil && ft != nil {
				trafficCount = len(ft.Bindings)
			}
			cands, _ := pg.FindingMergeCandidates(ctx, f.ID)
			ids := make([]int64, 0, len(cands))
			for _, c := range cands {
				ids = append(ids, c.ID)
			}
			out := triageCore(f, payload, trafficCount, ids)
			// 자산 귀속: triage 도구 고유의 검사입니다(보고서 응답에는 asset store 컨텍스트가 없습니다).
			if len(f.AssetIDs) == 0 {
				out.Checks = append(out.Checks, TriageCheck{Name: "scope_asset", Status: "warn", Detail: "finding이 어떤 자산에도 연결되어 있지 않습니다"})
				if out.Verdict == TriagePass {
					out.Verdict = TriageReview
				}
			} else if t.as != nil {
				assets, aErr := t.as.GetByIDs(f.AssetIDs)
				if aErr == nil {
					inScope := 0
					for _, asset := range assets {
						for _, tid := range asset.TaskIDs {
							if tid == *f.TaskID {
								inScope++
								break
							}
						}
					}
					if inScope == 0 {
						out.Checks = append(out.Checks, TriageCheck{Name: "scope_asset", Status: "warn", Detail: "앵커된 자산이 작업 범위와 연결되지 않았습니다(범위를 벗어났을 수 있음)"})
						if out.Verdict == TriagePass {
							out.Verdict = TriageReview
						}
					} else {
						out.Checks = append(out.Checks, TriageCheck{Name: "scope_asset", Status: "pass", Detail: fmt.Sprintf("이 작업에 속한 자산 %d개", inScope)})
					}
				}
			}
			return jsonResult(out)
		})
}

// pg는 도구 세트 뒤의 DB를 가져옵니다(테스트에서는 nil일 수 있음).
func (t *ToolSet) pg() *db.DB {
	if t.as != nil {
		return t.as.DB()
	}
	if t.ts != nil {
		return t.ts.DB()
	}
	return nil
}
