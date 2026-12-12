package agent

// 出货前 Triage 闸门（v0.9.86，A1-2）。
//
// ## 为什么
//
// ARTEMIS 的做法是：报告前先过独立 triager（相关性/范围/重复/可复现），
// 82% 的报告因此是有效漏洞。我们的现状是 report_finding 只管"写进去"，
// 证据不足、跨范围、同根因重复的记录照样进列表与报告——人工复核时才被发现。
//
// ## 为什么是确定性的
//
// 与 audit_finding 同口径：**不调模型**。LLM 判官会把"看起来很专业"的文本判成
// 真漏洞，且不可复现；这里只检查可枚举的事实（证据、流量、复核、重复候选、
// 资产归属），结论可解释、可回归。
//
// ## 为什么只提示不阻断
//
// 与 v0.9.85「evidence_warnings 只警告不拒绝」保持一致：真实漏洞常因目标环境
// 拿不到完整证据（无回显 RCE、TCP 服务、需要授权的写操作）。阻断会丢漏洞，
// 提示 + 报告里标注"待验证"才是正确取舍。verdict 会进 report_finding 回执与
// triage_finding 结果，reporter 写报告时按 verdict 决定是否标注。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// TriageCheck 是一项检查的结论：pass / warn / fail。
type TriageCheck struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// TriageResult 是一条 finding 的出货前体检结论。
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

// triageCore 只依赖调用方已取到的数据（finding 行、verification_strategy、
// 流量数、同任务合并候选）。报告回执与 triage_finding 工具共用这一份逻辑，
// 避免两处口径漂移。纯函数、可单测。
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
	// 判定顺序：已合并/重复状态 → 证据硬缺口 → 其余提示。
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

// triageFindingTool：planner/main 可用（与 audit_finding 同口径，worker 不给）。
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
			// 资产归属：triage 工具独有的检查（报告回执里没有 asset store 上下文）。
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

// pg 取工具集背后的 DB（测试里可能为 nil）。
func (t *ToolSet) pg() *db.DB {
	if t.as != nil {
		return t.as.DB()
	}
	if t.ts != nil {
		return t.ts.DB()
	}
	return nil
}
