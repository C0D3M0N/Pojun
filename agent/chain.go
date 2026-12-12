package agent

// 공격 체인 자동 연속 점프(v0.7.0): report_finding 성공 후 취약점 분류에 따라 자동으로 한 건을 배정합니다
// 「계속 파고들기」 의도로, 「취약점 존재」를 「영향 확보」까지 밀어붙입니다.
//
// ## 왜 필요한가
//
// 고객이 피드백한 핵심 결함은 「병목에 부딪히면 포기하고, 스스로 방법을 찾아 익스플로잇을 만들지 못한다」. 현장 사실:
// worker는 취약점을 확인할 수 있지만(267회 report_finding), 확인 후 **다음 단계가 없습니다**——
// planner가 다음 라운드에 보는 것은 「이미 있는 취약점」이라, 이를 활용하기보다 커버리지를 보충하러 가기 쉽습니다.
//
// 여기서는 결정론적 연속 점프를 수행합니다: 고위험 취약점이 등록되면 즉시 후속 의도(차원=다음 홉)를 하나 생성하며,
// finding 노드에 앵커링됩니다. 플래너는 여전히 전체를 장악하며(steer/kill/오케스트레이션 변경 가능), 그러나
// '존재에서 영향으로' 단계는 더 이상 모델이 떠올리는지 여부에 달려 있지 않습니다.

import (
	"encoding/json"
	"fmt"
	"strings"
)

// chainNext는 특정 차원에 대응하는 다음 홉 차원과 대상 설명을 반환합니다(빈 값=추가 점프 없음).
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

// dispatchChainIntent는 승계 의도를 생성합니다. (intentID, note)를 반환합니다. intentID<=0이면 note에 이유를 설명합니다.
// missing은 SRC 증거 검토에서 나열된 결손입니다; 결손이 있으면 이어서 이동할 목표는 영향 증명을 우선 보완하는 것이지, 막연히 “다시 뚫는” 것이 아닙니다.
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
		// 차원이 연속 점프 표에 없고(예: 정보 유출/알 수 없는 유형), 증거 격차는 분명합니다:
		// 여전히 데이터 조회/영향 증명 의도를 하나 파견해, 고위험 finding이 존재성에서 멈추지 않도록 합니다.
		nextDim = dimDataExport
		goal = "해당 취약점의 완전한 피해 증거를 보완하세요"
	}
	// 증거 공백 우선: 고위험/치명 취약점이 '존재성'만 있을 때, 이어 점프의 첫 목표는 영향 증명을 보완하는 것입니다.
	if len(missing) > 0 {
		goal = "이 취약점의 완전한 피해 증거를 보완하세요:" + strings.Join(missing, "、") +
			"; 원본 요청/응답, 실제 데이터 건수와 민감 필드, 권한 매트릭스 또는 자체 구축 테스트 객체의 쓰기 테스트 재읽기를 마스킹 없이 요구합니다; 보완할 수 없으면 차단 사유를 명확히 기록하십시오."
	}
	// 요약은 반드시 구체적으로: 취약점 이름과 차원을 포함해 다른 의도와 충돌하여 dedupe되지 않게 한다.
	// name은 비어 있을 수 있으므로(모델이 summary만 줌) summary 앞 40자로 폴백합니다.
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
