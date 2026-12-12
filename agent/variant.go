package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// 변형 분석 의도군(v0.4.94 경험 계층, 방향 조사 배치 3): validator PASS인 critical/high
// 취약점 보고 시 자산 SimHash로 동일 root_domain 내 '동일 패턴' 엔드포인트를 찾아 1-2건을 자동 할당
// '변형 검증' 의도 — Naptime 변형 분석 + 동일 계열 마이그레이션(planner.go:397)의 결정론적 하한.
// planner의 prompt 규율은 유지된다; 코드 파생 덕분에 모델이 스스로 인지하지 못해도 변형은 스캔된다.

// validateMarkerRE와 evidence_check의 기계 검증 항목은 동일한 마커 형식입니다.
var validateMarkerRE = regexp.MustCompile(`validate:[0-9a-f]{8}:pass`)

// host가 주입한 db 채널(assembly.go 배선). nil = 개입하지 않음(경험 계층 전체 비활성화).
var (
	// CapturePlaybookFn 검증을 통과한 critical/high 보고 → playbook 저장.
	CapturePlaybookFn func(taskID int64, findingID int64, marker string) (int64, error)
	// FindingAssetInfoFn은 finding에 바인딩된 자산의 클러스터 정보(root_domain/simhash/techs/URL/자산 ID)를 조회합니다.
	FindingAssetInfoFn func(findingID int64) (rootDomain string, simhash int64, techs []string, assetURL string, assetID int64, ok bool)
	// SimilarEndpointsFn 동일 클러스터 엔드포인트 조회(db.SimilarHTTPEndpoints).
	SimilarEndpointsFn func(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]db.Asset, error)
	// SimilarTechEndpointsFn 동일 기술 스택 엔드포인트 조회(db.SimilarTechEndpoints).
	SimilarTechEndpointsFn func(taskID int64, techs []string, excludeID int64, limit int) ([]db.Asset, error)
	// VariantIntentsEnabledFn settings 스위치(기본 켜짐).
	VariantIntentsEnabledFn func() bool
)

// ValidateMarkerFromEvidence는 evidence에서 기계 검증 마커를 추출합니다(첫 번째).
func ValidateMarkerFromEvidence(evidence string) string {
	if m := validateMarkerRE.FindString(evidence); m != "" {
		return m
	}
	return ""
}

// variantCandidate는 변이 후보와 그 출처 증거(SimHash 동일 클러스터 / 동일 기술 스택)입니다.
type variantCandidate struct {
	asset db.Asset
	kind  string
}

func variantCandidates(taskID int64, rootDomain string, simhash int64, techs []string, srcAssetID int64) []variantCandidate {
	var cands []variantCandidate
	seen := map[int64]bool{}
	if rootDomain != "" && simhash != 0 && SimilarEndpointsFn != nil {
		if list, err := SimilarEndpointsFn(taskID, rootDomain, simhash, srcAssetID, 2); err == nil {
			for _, a := range list {
				if a.ID != 0 && !seen[a.ID] {
					seen[a.ID] = true
					cands = append(cands, variantCandidate{asset: a, kind: "endpoint_simhash"})
				}
			}
		}
	}
	if len(cands) < 2 && len(techs) > 0 && SimilarTechEndpointsFn != nil {
		if list, err := SimilarTechEndpointsFn(taskID, techs, srcAssetID, 2-len(cands)); err == nil {
			for _, a := range list {
				if a.ID != 0 && !seen[a.ID] {
					seen[a.ID] = true
					cands = append(cands, variantCandidate{asset: a, kind: "tech_stack"})
				}
			}
		}
	}
	return cands
}

// DispatchVariantIntests는 변형 검증 의도 패밀리를 디스패치합니다(보고 콜백 호출).
// 게이트: 스위치 켬 + severity≥high + evidence에 자동 검증 PASS 표시 포함 + 바인딩된 자산 있음;
// 후보 = 동일 클러스터 엔드포인트(소스 자산 제외), 2개 선택; 중복 배정 방지는 FindSimilarOpenIntent를 재사용
// (addOneIntent의 기존 3개 게이트 경유). 디스패치 수와 힌트 반환(finding 영수증에 들어감).
func DispatchVariantIntents(ts *ToolSet, vulnClass, severity, evidence string, findingNodeID, intentID int64, assetIDs []int64) (int, string) {
	if VariantIntentsEnabledFn == nil || !VariantIntentsEnabledFn() {
		return 0, ""
	}
	if severity != "critical" && severity != "high" {
		return 0, ""
	}
	marker := ValidateMarkerFromEvidence(evidence)
	if marker == "" {
		return 0, "" // 기계 검증 증거 없으면 변형 배정 안 함—먼저 프로그래밍 검증
	}
	if FindingAssetInfoFn == nil || SimilarEndpointsFn == nil || ts == nil {
		return 0, ""
	}
	findingID := findingNodeID
	rootDomain, simhash, techs, _, srcAssetID, ok := FindingAssetInfoFn(findingID)
	if !ok || srcAssetID == 0 {
		return 0, ""
	}
	cands := variantCandidates(ts.taskID, rootDomain, simhash, techs, srcAssetID)
	if len(cands) == 0 {
		return 0, ""
	}
	dispatched, notes := 0, ""
	for _, vc := range cands {
		cand, kind := vc.asset, vc.kind
		label := cand.URL
		if label == "" {
			label = cand.Domain
		}
		if label == "" {
			label = "자산 #" + strconv.FormatInt(cand.ID, 10)
		}
		var summary, hypothesis, criteria string
		switch kind {
		case "tech_stack":
			summary = "변형 검증: ...에서 " + label + " 재현 " + vulnClass + " 동일 패턴(동일 기술 스택 자산)"
			hypothesis = "동일 기술 스택(" + strings.Join(techs, "/") + "）의 자산은 동일한 프레임워크/구현을 자주 재사용하므로 동일 취약점 변형이 존재합니다"
			criteria = "validate_finding은 해당 자산에 pass 표시를 출력(동일 취약점 유형 동일 프로브), 또는 구현이 다름/이미 수정됨을 확인하고 fact에 다시 기록"
		default:
			summary = "변형 검증: ...에서 " + label + " 재현 " + vulnClass + " 동일 모드(동일 클러스터 엔드포인트, SimHash 해밍 거리 ≤6)"
			hypothesis = "같은 root_domain 아래 동일 패턴 구조의 엔드포인트는 동일 구현을 재사용할 가능성이 높아 같은 취약점 변형이 존재합니다."
			criteria = "validate_finding이 해당 엔드포인트에서 pass 표시를 출력하거나(동일 취약점 클래스·동일 프로브), 해당 엔드포인트 구현이 다르거나 수정되었음을 확인해 fact에 기록"
		}
		item := intentItem{
			Summary:         summary,
			Dimension:       inferDimension(vulnClass + " " + summary),
			Priority:        6,
			AssetIDs:        []json.RawMessage{json.RawMessage(strconv.FormatInt(cand.ID, 10))},
			ParentIDs:       []json.RawMessage{json.RawMessage(strconv.FormatInt(findingNodeID, 10))},
			Hypothesis:      hypothesis,
			SuccessCriteria: criteria,
		}
		if nid, err := ts.addOneIntent(item); err == nil && nid > 0 {
			dispatched++
			if ts.ts != nil {
				_ = ts.ts.Link(findingNodeID, "variant_of", nid)
			}
			notes += " 변형 의도 #" + strconv.FormatInt(nid, 10) + " → " + label + "（" + kind + "）。"
		}
	}
	if dispatched > 0 {
		notes = "자동 디스패치됨 " + itoaVariant(dispatched) + " 동일 패턴 변형 검증 의도 항목 (SimHash 동일 클러스터 / 동일 기술 스택)." + notes
	}
	return dispatched, notes
}

func itoaVariant(n int) string { return strconv.Itoa(n) }

// PlaybookInjectEnabledFn settings 스위치(기본 켜짐): planner 상황에 과거 선례를 주입할지 여부.
var PlaybookInjectEnabledFn func() bool

// MatchPlaybooksFn은 선례를 검색합니다(db.MatchPlaybooks). nil = 경험 계층 비활성화.
var MatchPlaybooksFn func(taskID int64, vulnClass string, techs []string, rootDomain string, limit int) []db.Playbook

// TaskRootAndTechsFn 작업 루트 도메인과 자산 기술 스택 스냅샷(planner가 주입한 매칭 키).
var TaskRootAndTechsFn func(taskID int64) (rootDomain string, techs []string)

// renderPlaybookPriorities가 '과거 성공 선례' 상황 블록을 구성합니다(planner가 매 라운드 주입).
// 일치 없음/스위치 꺼짐/훅 미연결 → 빈 문자열.
func renderPlaybookPriorities(taskID int64) string {
	if PlaybookInjectEnabledFn == nil || !PlaybookInjectEnabledFn() || MatchPlaybooksFn == nil || TaskRootAndTechsFn == nil || taskID <= 0 {
		return ""
	}
	rootDomain, techs := TaskRootAndTechsFn(taskID)
	pbs := MatchPlaybooksFn(taskID, "", techs, rootDomain, 3) // vulnclass가 비어 있으면 → techs 교집합 우선
	if len(pbs) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【과거 성공 선례(playbook 무기고: 동일 유형 대상에서 이미 검증된 성공 공격 체인, 직접 참고하여 재사용 가능)】:\n")
	for _, p := range pbs {
		fmt.Fprintf(&b, "- %s(%s/%s, 동일 도메인=%v, 재사용 %d회):", p.Name, p.VulnClass, p.Severity, p.RootDomain == rootDomain, p.UsedCount)
		if len(p.Steps) > 0 {
			fmt.Fprintf(&b, "%s", clipStrVariant(p.Steps[0].Intent, 160))
		}
		if p.URLPattern != "" {
			fmt.Fprintf(&b, " · 경로 패턴 /%s", p.URLPattern)
		}
		b.WriteString("\n")
	}
	b.WriteString("（현재 자산 구조가 이와 동형이면 해당 전술을 우선 재사용하십시오; 참고한 선례는 다시 확인할 필요 없이 그것에 따라 검증 의도를 배포하십시오.）\n")
	return b.String()
}

// clipStrVariant는 문구를 자릅니다(경험 계층 내부용, db 계층과의 이름 중복 방지).
func clipStrVariant(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
