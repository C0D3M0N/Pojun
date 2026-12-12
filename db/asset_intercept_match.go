package db

import (
	"fmt"
	"net"
	"net/url"
	"strings"
)

// 자산 인터셉트 규칙의 매칭/실행 계층. asset_intercept.go는 규칙 저장만 담당하며, 여기서는
// "대상 자산"의 도메인/IP/URL을 활성화된 규칙과 매칭합니다. agent 도구(add_intent,
// insert_assets)는 의도 하달/자산 삽입 전에 호출되며, 적중하면 거부합니다.

// AssetInterceptKindLabel은 kind의 중국어 라벨을 반환하며, agent 설명 메시지에 사용됩니다.
func AssetInterceptKindLabel(kind string) string {
	switch kind {
	case "exact_domain":
		return "도메인(완전 일치)"
	case "exact_ip":
		return "IP(완전 일치)"
	case "exact_url":
		return "URL(완전 일치)"
	case "fuzzy_domain":
		return "도메인(퍼지)"
	case "fuzzy_ip":
		return "IP(퍼지)"
	case "fuzzy_url":
		return "URL(퍼지)"
	case "cidr":
		return "CIDR 대역"
	}
	return kind
}

// Reason은 다음과 같은 사람이 읽을 수 있는 적중 사유를 반환합니다: 자산 차단 규칙 적중 [도메인(퍼지): .gov.cn](비고).
func (r AssetInterceptRule) Reason() string {
	s := fmt.Sprintf("자산 차단 규칙 적중 [%s: %s]", AssetInterceptKindLabel(r.Kind), r.Pattern)
	if note := strings.TrimSpace(r.Note); note != "" {
		s += "（" + note + "）"
	}
	return s
}

// matchOne은 단일 활성 규칙이 주어진 도메인/IP/URL 후보 문자열과 일치하는지 판단하고, 일치한 구체적인 값을 반환합니다.
func matchOne(r AssetInterceptRule, domains, ips, urls []string) (string, bool) {
	p := strings.TrimSpace(r.Pattern)
	if p == "" {
		return "", false
	}
	switch r.Kind {
	case "exact_domain":
		for _, d := range domains {
			if strings.EqualFold(strings.TrimSpace(d), p) {
				return d, true
			}
		}
	case "exact_ip":
		for _, ip := range ips {
			if strings.TrimSpace(ip) == p {
				return ip, true
			}
		}
	case "exact_url":
		for _, u := range urls {
			if strings.TrimSpace(u) == p {
				return u, true
			}
		}
	case "fuzzy_domain":
		lp := strings.ToLower(p)
		for _, d := range domains {
			if d != "" && strings.Contains(strings.ToLower(d), lp) {
				return d, true
			}
		}
	case "fuzzy_ip":
		for _, ip := range ips {
			if ip != "" && strings.Contains(ip, p) {
				return ip, true
			}
		}
	case "fuzzy_url":
		lp := strings.ToLower(p)
		for _, u := range urls {
			if u != "" && strings.Contains(strings.ToLower(u), lp) {
				return u, true
			}
		}
	case "cidr":
		_, ipnet, err := net.ParseCIDR(p)
		if err != nil {
			return "", false
		}
		for _, ip := range ips {
			if pip := net.ParseIP(strings.TrimSpace(ip)); pip != nil && ipnet.Contains(pip) {
				return ip, true
			}
		}
	}
	return "", false
}

// MatchAssetInterceptRules는 주어진 도메인/IP/URL 후보 문자열과 처음 일치하는 활성 규칙 및 일치한 구체 값을 반환합니다.
// insert_assets가 원시 입력(아직 저장되지 않은 assetInputItem)으로 매칭하는 데 쓴다.
func MatchAssetInterceptRules(rules []AssetInterceptRule, domains, ips, urls []string) (AssetInterceptRule, string, bool) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if v, ok := matchOne(r, domains, ips, urls); ok {
			return r, v, true
		}
	}
	return AssetInterceptRule{}, "", false
}

// interceptCandidates는 인터셉트 매칭에 사용할 도메인/IP/URL 후보 문자열을 위해 DB에 저장된 자산 하나를 추출합니다.
// URL의 host는 분리되어 분류되므로, 'URL만 있는' 서비스형 자산도 도메인/IP 규칙에 매칭될 수 있습니다.
func (a *Asset) interceptCandidates() (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, a.Domain)
	add(&domains, a.RootDomain)
	for _, d := range a.BoundDomains {
		add(&domains, d)
	}
	add(&ips, a.IP)
	add(&urls, a.URL)
	if a.URL != "" {
		if u, err := url.Parse(a.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// InterceptLabel은 자산의 짧은 식별자를 반환하며, agent 설명 메시지에 사용됩니다.
func (a *Asset) InterceptLabel() string {
	var target string
	switch {
	case a.Domain != "":
		target = a.Domain
	case a.URL != "":
		target = a.URL
	case a.IP != "":
		target = a.IP
	default:
		target = fmt.Sprintf("#%d", a.ID)
	}
	return fmt.Sprintf("자산#%d[%s] %s", a.ID, a.Type, target)
}

// hasEnabledRule은 규칙 집합 내에 활성화된 규칙이 하나라도 있는지 판단합니다.
func hasEnabledRule(rules []AssetInterceptRule) bool {
	for _, r := range rules {
		if r.Enabled {
			return true
		}
	}
	return false
}

// AssetGateDecision은 「먼저 차단 후 허용」 게이트가 후보 문자열 집합에 내린 판정 결과입니다.
type AssetGateDecision struct {
	Allowed bool
	Reason  string // 거부 사유(자산 식별자 제외); Allowed=true일 때 비어 있음
}

// EvaluateAssetGate는 작업 수준 게이트 판정을 수행합니다:
//  1. 활성화된 blockRules 중 하나라도 일치 → 거부(차단 사유).
//  2. 그렇지 않고 allowRules에 활성 항목이 있는데 모두 일치하지 않으면 → 거부(허용 범위 밖).
//  3. 그렇지 않으면 통과.
//
// allowRules가 비어 있거나 활성 항목이 없으면 허용 게이트가 작동하지 않음(즉, 화이트리스트를 사용하지 않고 모두 허용),
// 「허용 규칙 미설정」으로 모든 자산이 차단되는 것을 방지.
func EvaluateAssetGate(blockRules, allowRules []AssetInterceptRule, domains, ips, urls []string) AssetGateDecision {
	if rule, _, ok := MatchAssetInterceptRules(blockRules, domains, ips, urls); ok {
		return AssetGateDecision{Allowed: false, Reason: rule.Reason()}
	}
	if hasEnabledRule(allowRules) {
		if _, _, ok := MatchAssetInterceptRules(allowRules, domains, ips, urls); !ok {
			return AssetGateDecision{Allowed: false, Reason: "작업 허용(화이트리스트) 범위를 벗어나 테스트할 수 없습니다"}
		}
	}
	return AssetGateDecision{Allowed: true}
}

// AssetInterceptHit은 게이트에서 거부된 자산을 설명합니다(차단 적중 또는 허용 범위 밖).
type AssetInterceptHit struct {
	Asset  *Asset
	Reason string // 읽기 가능한 사유
}

// Describe는 읽을 수 있는 설명을 반환합니다: 자산 정보 + 원인.
func (h AssetInterceptHit) Describe() string {
	return fmt.Sprintf("%s → %s", h.Asset.InterceptLabel(), h.Reason)
}

// ListAssetInterceptRules는 *DB 동명 메서드의 패스스루로, AssetStore만 보유한 호출자가
// (예: agent 도구)도 규칙을 읽을 수 있음.
func (s *AssetStore) ListAssetInterceptRules() ([]AssetInterceptRule, error) {
	return s.db.ListAssetInterceptRules()
}

// CheckAssetsIntercept는 id로 자산을 로드한 뒤 하나씩 '먼저 차단 후 허용' 게이트 판정을 수행하고, 모두 반환
// 거부된 자산. 차단 규칙 = 전역 ∪ 작업 수준 block; 허용 규칙 = 작업 수준 allow(이 작업만).
// id가 없으면 즉시 반환. 전역 GetByIDs(작업 범위 필터 없음)를 사용해 인터셉트가 scope로 약화되지 않게 보장.
func (s *AssetStore) CheckAssetsIntercept(taskID int64, ids []int64) ([]AssetInterceptHit, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	blockRules, err := s.db.ListAssetInterceptRules()
	if err != nil {
		return nil, err
	}
	var allowRules []AssetInterceptRule
	if taskID > 0 {
		tb, ta, err := s.TaskInterceptRulesSplit(taskID)
		if err != nil {
			return nil, err
		}
		blockRules = append(blockRules, tb...)
		allowRules = ta
	}
	// 차단 규칙도 없고 활성화된 허용 규칙도 없음 → 판정 불필요, 모두 허용.
	if len(blockRules) == 0 && !hasEnabledRule(allowRules) {
		return nil, nil
	}
	assets, err := s.GetByIDs(ids)
	if err != nil {
		return nil, err
	}
	var hits []AssetInterceptHit
	for _, a := range assets {
		domains, ips, urls := a.interceptCandidates()
		if d := EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
			hits = append(hits, AssetInterceptHit{Asset: a, Reason: d.Reason})
		}
	}
	return hits, nil
}
