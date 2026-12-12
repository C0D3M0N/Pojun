package agent

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// 变体分析意图族（v0.4.94 经验层，方向调研批次三）：validator PASS 的 critical/high
// 漏洞上报时，用资产 SimHash 找同 root_domain 下「同模式」端点，自动派 1-2 条
// 「变体验证」意图——Naptime 变体分析 + 同族迁移（planner.go:397）的确定性下限。
// planner 的 prompt 纪律保留；代码派生保证哪怕模型不自觉，变体也会被扫到。

// validateMarkerRE 与 evidence_check 的机验项同一套标记格式。
var validateMarkerRE = regexp.MustCompile(`validate:[0-9a-f]{8}:pass`)

// host 注入的 db 通道（assembly.go 接线）。nil = 不介入（经验层整体关闭）。
var (
	// CapturePlaybookFn 校验通过的 critical/high 上报 → playbook 入库。
	CapturePlaybookFn func(taskID int64, findingID int64, marker string) (int64, error)
	// FindingAssetInfoFn 查 finding 绑定资产的分簇信息（root_domain/simhash/techs/URL/资产ID）。
	FindingAssetInfoFn func(findingID int64) (rootDomain string, simhash int64, techs []string, assetURL string, assetID int64, ok bool)
	// SimilarEndpointsFn 同簇端点查询（db.SimilarHTTPEndpoints）。
	SimilarEndpointsFn func(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]db.Asset, error)
	// SimilarTechEndpointsFn 同技术栈端点查询（db.SimilarTechEndpoints）。
	SimilarTechEndpointsFn func(taskID int64, techs []string, excludeID int64, limit int) ([]db.Asset, error)
	// VariantIntentsEnabledFn settings 开关（默认开）。
	VariantIntentsEnabledFn func() bool
)

// ValidateMarkerFromEvidence 提取 evidence 里的机验标记（第一个）。
func ValidateMarkerFromEvidence(evidence string) string {
	if m := validateMarkerRE.FindString(evidence); m != "" {
		return m
	}
	return ""
}

// variantCandidate 是一条变体候选与它的来源证据（SimHash 同簇 / 同技术栈）。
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

// DispatchVariantIntests 派发变体验证意图族（报告回调调用）。
// 门禁：开关开 + severity≥high + evidence 含机验 PASS 标记 + 有绑定资产；
// 候选 = 同簇端点（排除源资产），取 2 个；防重派复用 FindSimilarOpenIntent
// （经 addOneIntent 的既有三闸）。返回派发数量与提示（进 finding 回执）。
func DispatchVariantIntents(ts *ToolSet, vulnClass, severity, evidence string, findingNodeID, intentID int64, assetIDs []int64) (int, string) {
	if VariantIntentsEnabledFn == nil || !VariantIntentsEnabledFn() {
		return 0, ""
	}
	if severity != "critical" && severity != "high" {
		return 0, ""
	}
	marker := ValidateMarkerFromEvidence(evidence)
	if marker == "" {
		return 0, "" // 没有机验证据不派变体——先做程序化验证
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

// PlaybookInjectEnabledFn settings 开关（默认开）：planner 态势是否注入历史先例。
var PlaybookInjectEnabledFn func() bool

// MatchPlaybooksFn 检索先例（db.MatchPlaybooks）。nil = 经验层关闭。
var MatchPlaybooksFn func(taskID int64, vulnClass string, techs []string, rootDomain string, limit int) []db.Playbook

// TaskRootAndTechsFn 任务根域与资产技术栈快照（planner 注入的匹配键）。
var TaskRootAndTechsFn func(taskID int64) (rootDomain string, techs []string)

// renderPlaybookPriorities 组装「历史成功先例」态势块（planner 每轮注入）。
// 无匹配/开关关/钩子未接线 → 空串。
func renderPlaybookPriorities(taskID int64) string {
	if PlaybookInjectEnabledFn == nil || !PlaybookInjectEnabledFn() || MatchPlaybooksFn == nil || TaskRootAndTechsFn == nil || taskID <= 0 {
		return ""
	}
	rootDomain, techs := TaskRootAndTechsFn(taskID)
	pbs := MatchPlaybooksFn(taskID, "", techs, rootDomain, 3) // 空 vulnclass → 走 techs 交集优先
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

// clipStrVariant 截断文案（经验层内部用，避免与 db 层重名）。
func clipStrVariant(s string, n int) string {
	if len(s) > n {
		return s[:n] + "…"
	}
	return s
}
