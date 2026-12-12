package agent

// 攻击链自动续跳（v0.7.0）：report_finding 成功后，按漏洞类别自动派一条
// 「继续打穿」的意图，把「漏洞存在」推进到「拿到影响」。
//
// ## 为什么需要它
//
// 客户反馈的核心缺陷是「到瓶颈就放弃，不会自己想办法打出利用」。现场事实：
// worker 能确认漏洞（267 次 report_finding），但确认之后**没有下一步**——
// planner 下一轮看到的是「已有漏洞」，容易转去补覆盖面，而不是利用它。
//
// 这里做确定性续跳：高风险漏洞入库后立刻生成一条继任意图（维度=下一跳），
// 锚在该 finding 节点上。规划者仍然掌握全局（可 steer/kill/改编排），但
// 「从存在到影响」这一步不再取决于模型是否想起来。

import (
	"encoding/json"
	"fmt"
	"strings"
)

// chainNext 返回某维度对应的下一跳维度与目标描述（空=不续跳）。
func chainNext(dim string) (string, string) {
	switch dim {
	case dimInjection:
		return dimDataExport, "확인된 인젝션 포인트로 데이터/자격 증명을 추출(읽기 전용 포렌식): 전달 가능한 DB 테이블, 계정 또는 구성 증거를 확보하고 영향 범위를 평가합니다."
	case dimUpload, dimRCE:
		return dimCredReuse, "확인된 명령 실행/업로드 지점을 이용해 대상 호스트에서 자격 증명과 구성을 수집(읽기 전용)하고, 권한 수준과 내부 네트워크 접근 가능 범위를 확인"
	case dimAuthz:
		return dimDataExport, "확인된 권한 초과 지점으로 타인 데이터를 다시 읽고(증명에 필요한 범위 내), 상태/가격 변경의 비즈니스 영향을 검증"
	case dimSSRF:
		return dimRecon, "SSRF로 내부 서비스와 클라우드 메타데이터를 탐색해 다음 홉에서 공격할 수 있는 서비스를 찾습니다"
	case dimCredReuse:
		return dimLateral, "확보한 자격 증명으로 다음 시스템으로 횡적 이동을 시도하세요(먼저 권한 경계 내 대상인지 확인)."
	case dimPayment:
		return dimDataExport, "결제/주문 상태 머신 변조 시 실제 영향 범위 검증(테스트 주문, 금액, 콜백), 증거 확보 후 중지"
	case dimPrivesc:
		return dimDataExport, "권한 상승 후 읽기 전용 조사: 접근 가능한 민감 데이터와 지속성 위치를 확인하고 파괴적 작업은 수행하지 않음"
	default:
		return "", ""
	}
}

// dispatchChainIntent 生成继任意图。返回 (intentID, note)。intentID<=0 时 note 说明原因。
// missing 是 SRC 证据审查列出的缺口；有缺口时续跳目标优先补齐影响证明，而不是泛泛“再打穿”。
func (t *ToolSet) dispatchChainIntent(vulnclass, name, summary, severity string, assetIDs []int64, findingNodeID, intentID int64, missing []string) (int64, string) {
	sev := strings.ToLower(strings.TrimSpace(severity))
	if sev != "critical" && sev != "high" {
		return 0, ""
	}
	dim := inferDimension(vulnclass + " " + name + " " + summary)
	nextDim, goal := chainNext(dim)
	if nextDim == "" {
		if len(missing) == 0 {
			return 0, ""
		}
		// 维度不在续跳表里（如信息泄露/未知类），但证据缺口很明确：
		// 仍然派一条取数/影响证明意图，避免高危 finding 停在存在性。
		nextDim = dimDataExport
		goal = "해당 취약점의 완전한 피해 증거를 보완하세요"
	}
	// 证据缺口优先：高/危漏洞只有“存在性”时，续跳第一目标是把危害证明补齐。
	if len(missing) > 0 {
		goal = "이 취약점의 완전한 피해 증거를 보완하세요:" + strings.Join(missing, "、") +
			"; 원본 요청/응답, 실제 데이터 건수와 민감 필드, 권한 매트릭스 또는 자체 구축 테스트 객체의 쓰기 테스트 재읽기를 마스킹 없이 요구합니다; 보완할 수 없으면 차단 사유를 명확히 기록하십시오."
	}
	// 摘要必须具体：带上漏洞名与维度，避免和别的意图撞车被 dedupe 掉。
	// name 可能为空（模型只给了 summary），回落到 summary 前 40 字。
	label := strings.TrimSpace(name)
	if label == "" {
		label = trimForSummary(strings.TrimSpace(summary), 40)
	}
	sum := fmt.Sprintf("「%s」을 활용해 계속 돌파: %s", trimForSummary(label, 40), goal)
	it := intentItem{Summary: sum, Dimension: nextDim, Priority: 8}
	for _, id := range assetIDs {
		if raw, err := json.Marshal(id); err == nil {
			it.AssetIDs = append(it.AssetIDs, raw)
		}
	}
	if findingNodeID > 0 {
		if raw, err := json.Marshal(findingNodeID); err == nil {
			it.ParentIDs = append(it.ParentIDs, raw)
		}
	}
	id, err := t.addOneIntent(it)
	if err != nil {
		return 0, "공격 체인 연속 점프가 할당되지 않음: " + err.Error()
	}
	return id, fmt.Sprintf("자동으로 후속 의도 #%d(차원=%s)를 파견했습니다: 「취약점 존재」에서 「영향 확보」로 진행합니다.", id, nextDim)
}

func trimForSummary(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}
