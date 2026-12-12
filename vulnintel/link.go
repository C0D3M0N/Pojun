package vulnintel

// 자산 그래프 연동: 동기화된 CVE를 자산(service 유형 technologies 지문)에 역매칭,
// 적중 목록을 생성하면 호출자(server)가 관련 작업에 hint를 붙입니다. 이 파일은 의도적으로 의존하지 않습니다
// agent 패키지(pkg 순환 방지): hint의 DB 저장은 server 측 콜백이 수행합니다.
//
// 매칭은 의도적으로 넓은 매칭입니다: technologies("Apache httpd 2.4.49")와 CPE product
// ("http_server") 명명 차이는 token 정규화(소문자/버전 제거/단어 분리/연결 형태)로 교집합을 취합니다;
// 과다 보고는 planner가 판독하게 하고, 조용히 누락하지 않습니다. 배치는 작업×컴포넌트로 집계해 hint 폭풍을 방지합니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// AssetVulnMatch는 자산-CVE 일치 항목 하나를 기록합니다.
type AssetVulnMatch struct {
	CVEID    string   `json:"cve_id"`
	AssetID  int64    `json:"asset_id"`
	TaskID   int64    `json:"task_id"`
	Severity string   `json:"severity"`
	KEV      bool     `json:"kev"`
	Score    *float64 `json:"cvss_score,omitempty"`
	Product  string   `json:"product"`
}

// AssetLinkResult는 한 번의 연동 통계이다.
type AssetLinkResult struct {
	ScannedAssets int
	MatchedAssets int
	Matches       []AssetVulnMatch
}

// techTokens는 기술 지문 문자열을 어간으로 정규화한다: 버전 번호 제거, 공백과 일반 구분자(슬래시/괄호/
// 밑줄, 단 하이픈은 먼저 보존), 합자 병합 형태를 보완. "Apache httpd 2.4.49" →
// [apache httpd]; "nginx/1.24" → [nginx]; "http-server" → [http-server http server httpserver]。
func techTokens(s string) []string {
	s = strings.ToLower(s)
	s = strings.NewReplacer("/", " ", "_", " ", "(", " ", ")", " ").Replace(s)
	raw := strings.Fields(s)
	toks := make([]string, 0, len(raw)*3)
	for _, f := range raw {
		f = strings.Trim(f, ".,:;!?")
		if len(f) < 2 || f == "v" || isVersionish(f) {
			continue
		}
		toks = append(toks, f)
	}
	// 하이픈 형태의 3중 명명: 원본 + 공백 (http server) + 병합 (httpserver).
	for _, f := range append([]string{}, toks...) {
		if strings.Contains(f, "-") {
			if spaced := strings.ReplaceAll(f, "-", " "); len(strings.TrimSpace(spaced)) > 0 {
				toks = append(toks, spaced)
			}
			if alt := strings.ReplaceAll(f, "-", ""); len(alt) >= 2 {
				toks = append(toks, alt)
			}
		}
	}
	seen := map[string]bool{}
	out := make([]string, 0, len(toks))
	for _, t := range toks {
		for _, sub := range strings.Fields(t) { // spaced 별칭으로 한 번 더 전환
			if !seen[sub] {
				seen[sub] = true
				out = append(out, sub)
			}
		}
	}
	// 별칭 표: tech 측의 각 token에도 흔한 CPE product 형태(밑줄 포함)를 함께 붙입니다(
	// product 전체 문자열은 집합에 넣고, 밑줄이 없는 것은 단어별로 분할).
	for _, tok := range append([]string{}, out...) {
		for _, alt := range techAliases[tok] {
			alts := []string{strings.ToLower(alt)}
			if !strings.Contains(alt, "_") {
				alts = strings.Fields(strings.ToLower(alt))
			}
			for _, sub := range alts {
				if !seen[sub] {
					seen[sub] = true
					out = append(out, sub)
				}
			}
		}
	}
	return out
}

// isVersionish: 두 숫자 + 점이 있거나 v 접두사 → "1.24", "v12", "2.4.49".
func isVersionish(s string) bool {
	digits := 0
	for _, r := range s {
		if r >= '0' && r <= '9' {
			digits++
		}
	}
	return digits >= 2 && (strings.Contains(s, ".") || strings.HasPrefix(s, "v"))
}

// cpeTokens:product 세그먼트 + 밑줄 병합 형태 + 흔한 약어 별칭.
// 약어 매핑은 필수입니다: 실제 세계의 자산 지문은 "httpd"로 쓰지만 CPE product는
// "http_server" — 순수 token 교집합은 항상 비어 있습니다. 실제 자산 목록에서 축적하며 증분 유지보수합니다.
var techAliases = map[string][]string{
	"httpd":           {"http_server"},
	"http":            {"http_server"},
	"iis":             {"internet_information_services"},
	"exchange":        {"exchange_server"},
	"sqlserver":       {"sql_server"},
	"activedirectory": {"active_directory"},
	"win":             {"windows"},
	"winserver":       {"windows"},
	"cent":            {"centos"},
	"ubuntu":          {"ubuntu_linux"},
	"debian":          {"debian_linux"},
	"vmwareesxi":      {"esxi"},
	"tomcat":          {"apache_tomcat"},
	"struts":          {"apache_struts"},
	"log4j":           {"apache_log4j"},
	"spring":          {"vmware_Spring", "pivotal_Spring", "spring_framework"},
	"nginx":           {"nginx"},
}

// cpeTokens:product 세그먼트 + 밑줄 병합 형태 + 흔한 약어 별칭.
func cpeTokens(product string) []string {
	product = strings.ToLower(product)
	toks := []string{product}
	if compact := strings.ReplaceAll(product, "_", ""); compact != product && len(compact) >= 2 {
		toks = append(toks, compact)
	}
	for _, alt := range techAliases[product] {
		toks = append(toks, strings.ToLower(alt))
	}
	// 역방향: product가 어떤 별칭의 value에 매칭되면 key를 함께 붙임("http_server" → "httpd"/"http"),
	// tech 측 "httpd"와 CPE 측 "http_server"가 동등하게 매칭되도록 합니다.
	for key, vals := range techAliases {
		for _, v := range vals {
			if v == product {
				toks = append(toks, key)
			}
		}
	}
	// 역방향: product의 첫 세그먼트(token before _)가 특정 별칭의 값이면 해당 별칭 키를 함께 포함
	// ("apache_tomcat" → "tomcat"). tech가 "tomcat"으로, CPE가 "apache_tomcat"으로 쓰는 것을 방지합니다.
	if head, _, ok := strings.Cut(product, "_"); ok {
		if alts, found := techAliases[head]; found {
			for _, alt := range alts {
				toks = append(toks, strings.ToLower(alt))
			}
			toks = append(toks, head)
		}
	}
	return toks
}

// LinkAssetsToVulns joins candidates against service assets' technologies and
// returns per-task matches. The caller (server) owns hint creation via its own
// exploration stores.
func (s *Store) LinkAssetsToVulns(ctx context.Context, since time.Time) (*AssetLinkResult, error) {
	// 후보 CVE: 새로 동기화됨; KEV 우선, 점수 다음. 수량은 끝까지 실행 가능한 수준으로 고정합니다.
	cveRows, err := s.db.QueryContext(ctx, `
SELECT c.cve_id, c.severity, c.cvss_score, c.kev, p.product
FROM vuln_cves c
JOIN vuln_cpe_products p ON p.cve_id = c.cve_id
WHERE c.kev = true OR c.modified_at > $1 OR c.kev_date_added > $1
ORDER BY c.kev DESC, COALESCE(c.cvss_score, 0) DESC
LIMIT 500`, since)
	if err != nil {
		return nil, fmt.Errorf("query candidate cves: %w", err)
	}
	type cveRow struct {
		CVEID, Severity string
		Score           *float64
		KEV             bool
		Product         string
	}
	cves := []cveRow{}
	for cveRows.Next() {
		var c cveRow
		if err := cveRows.Scan(&c.CVEID, &c.Severity, &c.Score, &c.KEV, &c.Product); err == nil {
			cves = append(cves, c)
		}
	}
	cveRows.Close()
	if len(cves) == 0 {
		return &AssetLinkResult{Matches: []AssetVulnMatch{}}, nil
	}

	// assets를 한 번에 모두 가져옵니다(전체 DB의 service 행 수가 제한적이며, fingerprint match는 Go에서 수행).
	type assetRow struct {
		ID    int64
		Techs []string
		Tasks []int64
	}
	aRows, err := s.db.QueryContext(ctx, `
SELECT a.id, COALESCE(array_to_json(a.technologies)::text, '[]'),
       COALESCE((SELECT array_to_json(array_agg(DISTINCT l.task_id)) FROM task_asset_links l WHERE l.asset_id = a.id), '[]')
FROM assets a WHERE a.type='service'`)
	if err != nil {
		return nil, fmt.Errorf("query assets: %w", err)
	}
	assets := []assetRow{}
	for aRows.Next() {
		var r assetRow
		var techs, tasks []byte
		if err := aRows.Scan(&r.ID, &techs, &tasks); err == nil {
			_ = json.Unmarshal(techs, &r.Techs)
			_ = json.Unmarshal(tasks, &r.Tasks)
			assets = append(assets, r)
		}
	}
	aRows.Close()

	res := &AssetLinkResult{ScannedAssets: len(assets), Matches: []AssetVulnMatch{}}
	// token → 해당 token에 맞는 CVE 행. 인덱스를 한 번 만들면 자산 매칭 때 O(1) 테이블 조회.
	//
	// 이전에는 여기가 O(자산 × tech × product)의 삼중 중첩 스캔이었고, cpeTokens(product)
	// 각 product마다 매 라운드 다시 계산해야 합니다. 전체 DB 4966개 자산으로 실측했을 때 이 구간은 28초 걸렸고,
	// journal에 debug 로그를 3.2만 줄 썼다——agent의 로그 신호를 전부 묻어버림(참조
	// [[pojun-obs-loop]]). 역색인은 이를 O(CVE × token + 자산 × token)로 줄입니다.
	tokIndex := map[string][]cveRow{}
	for _, c := range cves {
		for _, pt := range cpeTokens(c.Product) {
			tokIndex[pt] = append(tokIndex[pt], c)
		}
	}
	// 하나의 product는 여러 cpeToken을 가질 수 있고, 같은 CVE가 여러 token을 통해 같은 자산에 매칭될 수 있다 →
	// 자산 기준으로 중복 제거합니다(CVEID 기준). 그렇지 않으면 res.Matches에 중복 행이 생겨 DB 쓰기를 낭비합니다.
	// 주의: seenCVE는 반드시 【각 자산 내에서】 새로 만들어야 한다. CVE는 「자산×CVE」의 관계이며,
	// 자산 간 중복 제거로 인해 두 번째 자산이 동일한 CVE와 매칭되지 않습니다.
	for _, a := range assets {
		var hitCVEs []cveRow
		seenCVE := map[string]bool{}
		for _, tech := range a.Techs {
			for _, tok := range techTokens(tech) {
				for _, c := range tokIndex[tok] {
					if seenCVE[c.CVEID] {
						continue
					}
					seenCVE[c.CVEID] = true
					hitCVEs = append(hitCVEs, c)
				}
			}
		}
		if len(hitCVEs) == 0 {
			continue
		}
		res.MatchedAssets++
		for _, c := range hitCVEs {
			for _, taskID := range a.Tasks {
				res.Matches = append(res.Matches, AssetVulnMatch{
					CVEID: c.CVEID, AssetID: a.ID, TaskID: taskID,
					Severity: c.Severity, KEV: c.KEV, Score: c.Score, Product: c.Product,
				})
			}
		}
	}
	log.Printf("[vulnintel] asset link: scanned=%d matched=%d matches=%d cve=%d",
		res.ScannedAssets, res.MatchedAssets, len(res.Matches), len(cves))
	return res, nil
}

// FormatHint는 hint 텍스트 하나를 구성합니다(같은 자산의 여러 CVE는 하나로 집계하고, kev를 앞에 둡니다).
func FormatHint(m []AssetVulnMatch, assetID int64) string {
	// dedup cves(동일 자산이 여러 cve에 걸릴 수 있음)
	seen := map[string]bool{}
	list := []AssetVulnMatch{}
	for _, x := range m {
		if !seen[x.CVEID] {
			seen[x.CVEID] = true
			list = append(list, x)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[정보 연동] 자산(id=%d)의 컴포넌트 지문이 알려진 취약점 %d건에 적중:", assetID, len(list))
	for i, x := range list {
		if i >= 8 { // 컨텍스트 예산: planner가 search_vulns로 더 추적하도록
			fmt.Fprintf(&b, "등 %d건 (나머지는 search_vulns(product)로 직접 확인)", len(list))
			break
		}
		if i > 0 {
			b.WriteString("; ")
		}
		fmt.Fprintf(&b, "%s(%s", x.CVEID, x.Severity)
		if x.Score != nil {
			fmt.Fprintf(&b, " %.1f", *x.Score)
		}
		if x.KEV {
			b.WriteString(",KEV는 실제 공격에 이용됨")
		}
		fmt.Fprintf(&b, ")")
	}
	b.WriteString(". get_vuln(cve_id)로 영향 범위를 확인하고, get_poc(cve_id)로 기존 익스플로잇을 찾은 뒤, 인텐트 검증을 보낼 가치가 있는지 판단하세요.")
	return b.String()
}
