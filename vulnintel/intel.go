// Package vulnintel은 정기적으로 동기화되는 공개 취약점 정보(NVD / CISA KEV)를 유지해 agent가
// 대상 컴포넌트를 식별한 뒤 알려진 취약점과 기성 익스플로잇을 직접 검색합니다. 매번 모델이 즉석에서 떠올리는 방식이 아니라.
// 데이터는 전부 공개 소스에서 가져옵니다; 동기화 아웃바운드는 전역 이그레스 프록시를 통해 나갑니다. 테이블 구조는 db/schema.sql의
// vuln_cves / vuln_cpe_products / vuln_pocs / vuln_sync_state。
package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// Store는 취약점 정보의 쓰기(동기화기)와 검색(agent 도구)을 제공합니다.
type Store struct {
	db *db.DB
}

// New wraps an opened database. Tables live in db/schema.sql and are created
// by the idempotent startup migration, so there is no separate Ensure here.
func New(d *db.DB) *Store { return &Store{db: d} }

// CVE는 한 번의 동기 쓰기의 최소 레코드입니다.
type CVE struct {
	ID          string
	Title       string
	Description string
	Severity    string // CRITICAL/HIGH/MEDIUM/LOW/NONE/UNKNOWN
	Score       *float64
	Vector      string
	Published   time.Time
	Modified    time.Time
	Criteria    []string // cpe:2.3:... 원문(버전 범위 문법 포함)
	Refs        []string
	Ranges      []CPERange // 구조화된 버전 범위(versionStart/End 필드)로, 정확한 버전 판단에 사용
	Cwes        []string   // 약점 번호(NVD weaknesses / GHSA cwes), skill 연동용
}

// CPERange는 cpeMatch 하나의 버전 범위(빈 문자열=해당 경계 없음).
type CPERange struct {
	Criteria       string
	StartIncluding string
	StartExcluding string
	EndIncluding   string
	EndExcluding   string
}

// UpsertCVE writes one record: the row itself plus a rebuilt (vendor, product)
// inverted index. KEV columns are owned by the KEV sync and are NOT touched.
func (s *Store) UpsertCVE(ctx context.Context, c CVE) error {
	if c.ID == "" {
		return fmt.Errorf("vulnintel: empty cve id")
	}
	criteria := marshalJSONB(c.Criteria)
	refs := marshalJSONB(c.Refs)
	cwes := marshalTextArray(c.Cwes)
	rangesByCriteria := map[string]CPERange{}
	for _, r := range c.Ranges {
		rangesByCriteria[r.Criteria] = r
	}
	if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cves
		(cve_id, source, title, description, severity, cvss_score, cvss_vector,
		 published_at, modified_at, cpe_criteria, refs, cwes, synced_at)
		VALUES ($1,'nvd',$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::text[],now())
		ON CONFLICT (cve_id) DO UPDATE SET
		  title=EXCLUDED.title, description=EXCLUDED.description,
		  severity=EXCLUDED.severity, cvss_score=EXCLUDED.cvss_score,
		  cvss_vector=EXCLUDED.cvss_vector, published_at=EXCLUDED.published_at,
		  modified_at=EXCLUDED.modified_at, cpe_criteria=EXCLUDED.cpe_criteria,
		  refs=EXCLUDED.refs,
		  -- cwes 두 소스 모두 존재: 병합 후 중복 제거(NVD weaknesses와 GHSA cwes가 동일 CVE에 대한
		  -- 분류가 상호 보완적일 수 있으며, 어느 쪽이 나중에 쓰더라도 먼저 쓴 것을 지우면 안 됨).
		  cwes=(SELECT ARRAY(SELECT DISTINCT unnest(vuln_cves.cwes || EXCLUDED.cwes))),
		  synced_at=now()`,
		c.ID, c.Title, c.Description, c.Severity, c.Score, c.Vector,
		nullTime(c.Published), nullTime(c.Modified), criteria, refs, cwes); err != nil {
		return fmt.Errorf("upsert vuln_cves %s: %w", c.ID, err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vuln_cpe_products WHERE cve_id=$1`, c.ID); err != nil {
		return fmt.Errorf("clear cpe index %s: %w", c.ID, err)
	}
	seen := map[string]bool{}
	for _, cr := range c.Criteria {
		vendor, product, ok := cpeVendorProduct(cr)
		if !ok {
			continue
		}
		// 동일한 (cve,vendor,product)의 여러 cpeMatch 구간을 합집합으로 취함: 각 경계 필드
		// 모든 비어 있지 않은 값을 수집하고, 조회 시 경계 중 하나라도 맞으면 일치로 처리.
		key := vendor + "\x00" + product
		if seen[key] {
			// 기존 행: 구간 필드 병합(서로 다른 cpeMatch가 서로 다른 구간을 줄 수 있음).
			s.mergeRange(ctx, c.ID, vendor, product, rangesByCriteria[cr])
			continue
		}
		seen[key] = true
		r := rangesByCriteria[cr]
		if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cpe_products
			(cve_id, vendor, product, version_start_incl, version_start_excl, version_end_incl, version_end_excl)
			VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''))
			ON CONFLICT (cve_id, vendor, product) DO UPDATE SET
			  version_start_incl = COALESCE(vuln_cpe_products.version_start_incl, NULLIF($4,'')),
			  version_start_excl = COALESCE(vuln_cpe_products.version_start_excl, NULLIF($5,'')),
			  version_end_incl   = COALESCE(vuln_cpe_products.version_end_incl,   NULLIF($6,'')),
			  version_end_excl   = COALESCE(vuln_cpe_products.version_end_excl,   NULLIF($7,''))`,
			c.ID, vendor, product, r.StartIncluding, r.StartExcluding, r.EndIncluding, r.EndExcluding); err != nil {
			return fmt.Errorf("index cpe %s: %w", c.ID, err)
		}
	}
	return nil
}

// MarkKEV sets the in-the-wild exploitation flag. Rows unknown to the NVD sync
// (KEV moves faster than NVD sometimes) get a stub row so the flag is visible.
func (s *Store) MarkKEV(ctx context.Context, cveID string, added time.Time) error {
	return s.MarkKEVEntry(ctx, KevEntry{CVEID: cveID, DateAdded: added})
}

// MarkKEVEntry marks one KEV entry and, for CVEs the NVD sync has not reached
// yet, inserts the minimal CPE product row that makes it reachable by
// search_vulns (its JOIN would otherwise hide KEV-only records).
func (s *Store) MarkKEVEntry(ctx context.Context, e KevEntry) error {
	tag := "KEV: " + e.DateAdded.Format("2006-01-02")
	res, err := s.db.ExecContext(ctx, `UPDATE vuln_cves SET kev=true, kev_date_added=$2 WHERE cve_id=$1`, e.CVEID, nullTime(e.DateAdded))
	if err != nil {
		return fmt.Errorf("mark kev %s: %w", e.CVEID, err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		_, err = s.db.ExecContext(ctx, `INSERT INTO vuln_cves (cve_id, source, title, severity, kev, kev_date_added)
			VALUES ($1,'kev',$2,'UNKNOWN',true,$3) ON CONFLICT (cve_id) DO UPDATE SET kev=true, kev_date_added=$3`,
			e.CVEID, tag, nullTime(e.DateAdded))
		if err != nil {
			return fmt.Errorf("insert kev stub %s: %w", e.CVEID, err)
		}
	}
	vendor, product := normalizeKEVProduct(e.Vendor), normalizeKEVProduct(e.Product)
	if vendor != "" && product != "" {
		_, _ = s.db.ExecContext(ctx, `INSERT INTO vuln_cpe_products (cve_id, vendor, product)
			VALUES ($1,$2,$3) ON CONFLICT (cve_id,vendor,product) DO NOTHING`, e.CVEID, vendor, product)
	}
	return nil
}

func normalizeKEVProduct(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.NewReplacer(" ", "_", "/", "_", "\\", "_", "(", "", ")", "", ",", "").Replace(s)
	return strings.Trim(s, "_-.")
}

// VulnHit는 search_vulns의 단일 결과다(상세 필드는 의도적으로 간소화해 LLM이 먼저 요약을 보게 한다).
type VulnHit struct {
	CVEID    string   `json:"cve_id"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"cvss_score,omitempty"`
	// EPSS / EPSSPercentile은 FIRST의 30일 악용 확률(0–1)과 백분위수이며, nil=점수 없음.
	// 정렬 의미: KEV > EPSS > 버전 범위 일치 > CVSS (SearchVulns의 ORDER BY 참조).
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	// EPSSDate는 해당 점수에 대응하는 채점일(YYYY-MM-DD)입니다. 비어 있음=점수 없음.
	EPSSDate  string `json:"epss_date,omitempty"`
	KEV       bool   `json:"kev"`
	Published string `json:"published,omitempty"`
	Title     string `json:"title"`
	// 매칭된 (vendor, product) 쌍, LLM이 이를 사용해 검색어와 대상 컴포넌트가 일치하는지 확인한다.
	Matched []string `json:"matched,omitempty"`
	// version이 비어 있지 않고 특정 criteria의 버전 필드에 나타나면 설정됩니다—대략적 필터 신호,
	// 버전이 실제로 영향 범위에 들어가는지는 LLM이 criteria를 결합해 판단합니다.
	VersionSeen bool `json:"version_seen_in_criteria"`
	// VersionInRange 3상태:nil=판단 불가(구조화된 구간 없음);true/false=구조화된 구간
	// 판정 결과(어느 cpeMatch 구간이든 일치하면 true).
	VersionInRange *bool `json:"version_in_range,omitempty"`
	// Source는 이 레코드의 데이터 출처입니다: nvd / ghsa.
	//
	// 왜 표시해야 하나: GHSA의 버전 범위는 **필수**입니다(NVD는 종종 비워 둠). 양쪽이 같은 항목에 대해
	// CVE 판정은 다를 수 있습니다—모델은 "이 구간이 어느 소스에서 왔는지"를 알아야 판단할 수 있습니다.
	Source string `json:"source,omitempty"`
	// Cwes는 약점 번호(CWE-79 등)입니다. get_vuln/search_vulns가 이를 모델에 전달하고,
	// server 조립 시 주입된 CWE→skill 매핑에 따라 해당 방법론 skill을 안내합니다.
	Cwes []string `json:"cwes,omitempty"`
}

// SearchVulns는 구성 요소 이름(제조사 한정 가능)으로 알려진 취약점을 검색. product는 CPE product와 일치
// 세그먼트(대소문자 구분 없음, % 와일드카드는 ILIKE에 위임); KEV 우선, 점수는 그다음.
func (s *Store) SearchVulns(ctx context.Context, vendor, product, version string, limit int) ([]VulnHit, error) {
	product = strings.TrimSpace(product)
	if product == "" {
		return nil, fmt.Errorf("product is required")
	}
	if limit <= 0 || limit > 50 {
		limit = 20
	}
	pattern := strings.ToLower(product)
	if !strings.ContainsAny(pattern, "%_") {
		pattern = "%" + pattern + "%"
	}
	// Fixed placeholders: optional filters are always passed (empty = no filter).
	// Conditionally appended $N breaks PostgreSQL when the numbers skip a slot.
	args := []any{pattern, strings.TrimSpace(vendor), strings.TrimSpace(version), limit}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.cve_id, c.severity, c.cvss_score, c.kev, COALESCE(c.published_at::text,''),
       COALESCE(c.title,''), c.kev_date_added IS NOT NULL AS kev_row,
       COALESCE(array_to_json(c.cwes)::text,'[]'),
       c.epss, c.epss_percentile, COALESCE(to_char(c.epss_date,'YYYY-MM-DD'),''),
       COALESCE((
         SELECT string_agg(DISTINCT p.vendor || '/' || p.product, ', ')
         FROM vuln_cpe_products p WHERE p.cve_id = c.cve_id AND p.product ILIKE $1
       ), '') AS matched,
       MIN(p.product) AS hit_product,
       c.source
FROM vuln_cves c
JOIN vuln_cpe_products p ON p.cve_id = c.cve_id AND p.product ILIKE $1
                        AND ($2 = '' OR p.vendor ILIKE '%' || $2 || '%')
GROUP BY c.id
ORDER BY c.kev DESC,
         COALESCE(c.epss,0) DESC,
         (CASE WHEN $3 <> '' AND c.cpe_criteria::text LIKE '%' || $3 || '%' THEN 1 ELSE 0 END) DESC,
         c.cvss_score DESC NULLS LAST, c.published_at DESC
LIMIT $4`, args...)
	if err != nil {
		return nil, fmt.Errorf("search vulns: %w", err)
	}
	defer rows.Close()
	version = strings.TrimSpace(version)
	out := []VulnHit{}
	for rows.Next() {
		var h VulnHit
		var kevRow bool
		var matched, hitProduct, cwesJSON string
		if err := rows.Scan(&h.CVEID, &h.Severity, &h.Score, &h.KEV, &h.Published, &h.Title, &kevRow, &cwesJSON,
			&h.EPSS, &h.EPSSPercentile, &h.EPSSDate, &matched, &hitProduct, &h.Source); err != nil {
			return nil, err
		}
		h.Cwes = unmarshalStringArray([]byte(cwesJSON))
		if kevRow {
			h.KEV = true
		}
		if matched != "" {
			h.Matched = strings.Split(matched, ", ")
		}
		if version != "" && s.criteriaContains(ctx, h.CVEID, version) {
			h.VersionSeen = true
		}
		if version != "" {
			if in, comparable := s.VersionInRange(ctx, h.CVEID, hitProduct, version); comparable {
				h.VersionInRange = &in
			}
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// criteriaContains reads the stored criteria array and reports whether the
// version string appears as an exact CPE field. Deliberately exact-token
// semantics (e.g. "2.4.49" matching the version slot) — precision filtering is
// the LLM's job on the returned criteria; this only boosts ordering.
func (s *Store) criteriaContains(ctx context.Context, cveID, version string) bool {
	var raw []byte
	if err := s.db.QueryRowContext(ctx, `SELECT cpe_criteria FROM vuln_cves WHERE cve_id=$1`, cveID).Scan(&raw); err != nil || len(raw) == 0 {
		return false
	}
	var items []string
	if json.Unmarshal(raw, &items) != nil {
		return false
	}
	for _, it := range items {
		for _, part := range strings.Split(it, ":") {
			if part == version {
				return true
			}
		}
	}
	return false
}

// VulnDetail은 get_vuln의 반환값: 전체 설명, 점수 및 원본 criteria/refs.
type VulnDetail struct {
	CVEID    string   `json:"cve_id"`
	Severity string   `json:"severity"`
	Score    *float64 `json:"cvss_score,omitempty"`
	Vector   string   `json:"cvss_vector,omitempty"`
	// EPSS / EPSSPercentile / EPSSDate는 FIRST의 일일 악용 확률 점수(0–1), 백분위
	// 및 채점일; nil/비어 있음 = 아직 EPSS로 커버되지 않음(「점수 0」과 다름).
	EPSS           *float64 `json:"epss,omitempty"`
	EPSSPercentile *float64 `json:"epss_percentile,omitempty"`
	EPSSDate       string   `json:"epss_date,omitempty"`
	KEV            bool     `json:"kev"`
	Published      string   `json:"published,omitempty"`
	Modified       string   `json:"modified,omitempty"`
	Title          string   `json:"title"`
	Description    string   `json:"description"`
	Criteria       []string `json:"cpe_criteria,omitempty"`
	Refs           []string `json:"references,omitempty"`
	// Source는 데이터 출처입니다: nvd / ghsa.
	Source string `json:"source,omitempty"`
	// Cwes는 약점 번호(CWE-79 같은 것)입니다——agent 측은 이를 근거로 해당 방법론 skill을 안내합니다.
	Cwes []string `json:"cwes,omitempty"`
	// VersionRanges는 구조화된 영향받는 버전 범위입니다(각 항목은 컴포넌트 하나에 대응).
	//
	// 왜 따로 분리했나: cpe_criteria에서 NVD가 주는 것은 CPE 문자열(모델이 직접 읽어야
	// versionEndExcluding 문법), GHSA가 제시한 값은 "ghsa:composer/xxx < 3.10.0"
	// ——두 형태 모델 모두 다시 파싱해야 한다. 여기서는 **정규화된** 구간을 제시한다:
	// VersionInRange가 true이면 해당 컴포넌트가 영향을 받습니다.
	VersionRanges []VulnVersionRange `json:"version_ranges,omitempty"`
}

// VulnVersionRange는 정규화된 단일 영향 버전 범위입니다.
type VulnVersionRange struct {
	// Vendor / Product는 컴포넌트 식별자입니다.
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
	// StartIncluding / StartExcluding / EndIncluding / EndExcluding은 경계
	// (빈 문자열 = 해당 경계 없음). 의미는 NVD의 cpeMatch 범위 필드와 동일합니다.
	StartIncluding string `json:"start_including,omitempty"`
	StartExcluding string `json:"start_excluding,omitempty"`
	EndIncluding   string `json:"end_including,omitempty"`
	EndExcluding   string `json:"end_excluding,omitempty"`
	// Source는 이 구간의 출처(nvd / ghsa)입니다. 같은 CVE가 양쪽에서 모두 구간을 제공했을 수 있습니다.
	Source string `json:"source,omitempty"`
	// Raw는 원시 구간 텍스트입니다(표시용).
	Raw string `json:"raw,omitempty"`
}

// HasVersionRange는 라이브러리에 이 CVE의 **구조화된 버전 범위**가 이미 있는지 판단합니다.
//
// VersionRangeUndetermined와의 차이: 그것은 CVE 기록에 포함된 NVD 정보만 봅니다,
// 이것은 **DB에 저장된 후의 실제 상태**를 조회합니다—GHSA에서 보충된 구간도 포함됩니다.
//
// 용도: 패스트 채널 통계에서 '버전 미정'은 NVD만 보지 말고 이 병합 판정을 써야 합니다.
func (s *Store) HasVersionRange(ctx context.Context, cveID string) bool {
	var n int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM vuln_cpe_products
		WHERE cve_id=$1
		  AND (version_start_incl IS NOT NULL OR version_start_excl IS NOT NULL
		    OR version_end_incl IS NOT NULL OR version_end_excl IS NOT NULL)
		LIMIT 1`, strings.ToUpper(strings.TrimSpace(cveID))).Scan(&n)
	return err == nil && n > 0
}

// GetVuln returns the full record for one CVE (nil, nil when absent).
func (s *Store) GetVuln(ctx context.Context, cveID string) (*VulnDetail, error) {
	cveID = strings.ToUpper(strings.TrimSpace(cveID))
	var d VulnDetail
	var criteria, refs, cwes []byte
	var pub, mod *time.Time
	err := s.db.QueryRowContext(ctx, `SELECT cve_id, severity, cvss_score, COALESCE(cvss_vector,''),
		kev, published_at, modified_at, title, description, cpe_criteria, refs, source,
		COALESCE(array_to_json(cwes)::text,'[]'),
		epss, epss_percentile, COALESCE(to_char(epss_date,'YYYY-MM-DD'),'')
		FROM vuln_cves WHERE cve_id=$1`, cveID).
		Scan(&d.CVEID, &d.Severity, &d.Score, &d.Vector, &d.KEV, &pub, &mod, &d.Title, &d.Description, &criteria, &refs, &d.Source, &cwes,
			&d.EPSS, &d.EPSSPercentile, &d.EPSSDate)
	if err == nil {
		if pub != nil {
			d.Published = pub.UTC().Format(time.RFC3339)
		}
		if mod != nil {
			d.Modified = mod.UTC().Format(time.RFC3339)
		}
		d.Criteria = unmarshalStringArray(criteria)
		d.Refs = unmarshalStringArray(refs)
		d.Cwes = unmarshalStringArray(cwes)
		d.VersionRanges = s.versionRanges(ctx, cveID)
		return &d, nil
	}
	if !isNoRows(err) {
		return nil, fmt.Errorf("get vuln %s: %w", cveID, err)
	}
	// KEV stub rows may live in vuln_pocs-adjacent state before NVD catches up;
	// currently there is nothing else to read, so report absence plainly.
	return nil, nil
}

// versionRanges는 특정 CVE의 구조화된 버전 구간(정규화 후)을 읽습니다.
func (s *Store) versionRanges(ctx context.Context, cveID string) []VulnVersionRange {
	rows, err := s.db.QueryContext(ctx, `SELECT vendor, product,
		COALESCE(version_start_incl,''), COALESCE(version_start_excl,''),
		COALESCE(version_end_incl,''), COALESCE(version_end_excl,'')
		FROM vuln_cpe_products WHERE cve_id=$1
		ORDER BY vendor, product`, cveID)
	if err != nil {
		return nil
	}
	defer rows.Close()
	out := []VulnVersionRange{}
	for rows.Next() {
		var r VulnVersionRange
		if err := rows.Scan(&r.Vendor, &r.Product, &r.StartIncluding, &r.StartExcluding,
			&r.EndIncluding, &r.EndExcluding); err != nil {
			continue
		}
		if r.StartIncluding == "" && r.StartExcluding == "" &&
			r.EndIncluding == "" && r.EndExcluding == "" {
			continue // 구간 없는 인덱스 행(product만 일치)
		}
		r.Raw = r.StartIncluding
		if r.StartExcluding != "" {
			r.Raw = r.StartExcluding
		}
		if r.EndIncluding != "" {
			r.Raw = ">=" + r.StartIncluding + ", <=" + r.EndIncluding
		}
		if r.EndExcluding != "" {
			r.Raw = "<" + r.EndExcluding
		}
		out = append(out, r)
	}
	return out
}

// SyncState mirrors one vuln_sync_state row.
type SyncState struct {
	Source      string     `json:"source"`
	LastSyncAt  *time.Time `json:"last_sync_at,omitempty"`
	Cursor      string     `json:"cursor"`
	TotalSynced int64      `json:"total_synced"`
	LastError   string     `json:"last_error"`
	Enabled     bool       `json:"enabled"`
	// PageCursor는 윈도우 내 페이지네이션 진행 상황("<윈도우 시작>|<startIndex>")을 저장하여, 중단된 윈도우가
	// 끊어진 바로 그 페이지부터 이어서 실행하며, 전체 창을 다시 실행하지 않는다.
	PageCursor string `json:"page_cursor"`
}

// GetSyncState returns the row for source, zero-value (enabled=true mirrors the
// column default) when absent — callers decide their own enabled semantics.
func (s *Store) GetSyncState(ctx context.Context, source string) (SyncState, error) {
	st := SyncState{Source: source, Enabled: true}
	// to_char forces ISO-8601 on the way out; the ::text cast would return
	// Postgres's own "2024-05-06 07:08:09+00" which nothing here parses.
	var lastSync string
	err := s.db.QueryRowContext(ctx, `SELECT COALESCE(to_char(last_sync_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),''), cursor, total_synced, last_error, enabled, page_cursor
		FROM vuln_sync_state WHERE source=$1`, source).
		Scan(&lastSync, &st.Cursor, &st.TotalSynced, &st.LastError, &st.Enabled, &st.PageCursor)
	if err != nil {
		if isNoRows(err) {
			return st, nil
		}
		return st, err
	}
	if t, e := time.Parse(time.RFC3339, lastSync); e == nil {
		st.LastSyncAt = &t
	}
	return st, nil
}

// SaveSyncState upserts the watermark row.
func (s *Store) SaveSyncState(ctx context.Context, st SyncState) error {
	_, err := s.db.ExecContext(ctx, `INSERT INTO vuln_sync_state (source, last_sync_at, cursor, total_synced, last_error, enabled, page_cursor)
		VALUES ($1, $2, $3, $4, $5, $6, $7)
		ON CONFLICT (source) DO UPDATE SET
		  last_sync_at=COALESCE($2::timestamptz, vuln_sync_state.last_sync_at), cursor=EXCLUDED.cursor,
		  total_synced=EXCLUDED.total_synced, last_error=EXCLUDED.last_error, enabled=EXCLUDED.enabled,
		  page_cursor=EXCLUDED.page_cursor`,
		st.Source, st.LastSyncAt, st.Cursor, st.TotalSynced, st.LastError, st.Enabled, st.PageCursor)
	return err
}

// ---- helpers ----

// marshalTextArray는 []string을 Postgres text[] 리터럴({"a","b"})로 인코딩합니다.
// `$N::text[]` 플레이스홀더와 함께 사용합니다——db.marshalStringArray와 동일한 형태입니다.
func marshalTextArray(items []string) string {
	if len(items) == 0 {
		return "{}"
	}
	escaped := make([]string, len(items))
	for i, s := range items {
		escaped[i] = `"` + strings.ReplaceAll(s, `"`, `\"`) + `"`
	}
	return "{" + strings.Join(escaped, ",") + "}"
}

func marshalJSONB(items []string) any {
	if len(items) == 0 {
		return nil
	}
	b, err := json.Marshal(items)
	if err != nil {
		return nil
	}
	return string(b)
}

func unmarshalStringArray(raw []byte) []string {
	if len(raw) == 0 {
		return nil
	}
	var out []string
	if json.Unmarshal(raw, &out) != nil {
		return nil
	}
	return out
}

func nullTime(t time.Time) any {
	if t.IsZero() {
		return nil
	}
	return t
}

func isNoRows(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no rows in result set")
}

// cpeVendorProduct extracts (vendor, product) from a CPE 2.3 criteria string:
// cpe:2.3:part:vendor:product:version:...  Escaped colons (\:) are tolerated by
// splitting on unescaped colons only. part must be a/app/o/h (device classes we
// care about); "cpe:2.3" prefixed rows only.
func cpeVendorProduct(criteria string) (vendor, product string, ok bool) {
	if !strings.HasPrefix(criteria, "cpe:2.3:") {
		return "", "", false
	}
	parts := splitUnescapedColons(criteria)
	// cpe:2.3:<part>:<vendor>:<product>:... → indices 2,3,4
	if len(parts) < 5 {
		return "", "", false
	}
	return unescape(parts[3]), unescape(parts[4]), true
}

// splitUnescapedColons splits on ':' not preceded by '\'.
func splitUnescapedColons(s string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			cur.WriteByte(s[i])
			i++
			cur.WriteByte(s[i])
			continue
		}
		if s[i] == ':' {
			out = append(out, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(s[i])
	}
	out = append(out, cur.String())
	return out
}

func unescape(s string) string {
	return strings.ReplaceAll(s, `\`, "")
}

// mergeRange folds another cpeMatch's range bounds into an existing index row
// (different cpeMatch entries for the same product may carry different bounds;
// query semantics are "any bound set matches").
func (s *Store) mergeRange(ctx context.Context, cveID, vendor, product string, r CPERange) {
	if r == (CPERange{}) {
		return
	}
	_, _ = s.db.ExecContext(ctx, `UPDATE vuln_cpe_products SET
		  version_start_incl = COALESCE(version_start_incl, NULLIF($4,'')),
		  version_start_excl = COALESCE(version_start_excl, NULLIF($5,'')),
		  version_end_incl   = COALESCE(version_end_incl,   NULLIF($6,'')),
		  version_end_excl   = COALESCE(version_end_excl,   NULLIF($7,''))
		WHERE cve_id=$1 AND vendor=$2 AND product=$3`,
		cveID, vendor, product, r.StartIncluding, r.StartExcluding, r.EndIncluding, r.EndExcluding)
}

// VersionInRange reports whether version falls inside ANY stored range for
// (cve, product). Returns (false, false) when no comparable range exists —
// "not applicable" is distinct from "not in range".
func (s *Store) VersionInRange(ctx context.Context, cveID, product, version string) (in, comparable bool) {
	rows, err := s.db.QueryContext(ctx, `SELECT version_start_incl, version_start_excl,
		version_end_incl, version_end_excl FROM vuln_cpe_products
		WHERE cve_id=$1 AND product=$2
		  AND (version_start_incl IS NOT NULL OR version_start_excl IS NOT NULL
		    OR version_end_incl IS NOT NULL OR version_end_excl IS NOT NULL)`,
		strings.ToUpper(strings.TrimSpace(cveID)), strings.ToLower(strings.TrimSpace(product)))
	if err != nil {
		return false, false
	}
	defer rows.Close()
	any := false
	for rows.Next() {
		var si, se, ei, ee *string
		if err := rows.Scan(&si, &se, &ei, &ee); err != nil {
			continue
		}
		any = true
		ok := true
		for _, b := range []struct {
			bound *string
			cmp   int // -1: version must be > bound (excl) / >= (incl) → flip
		}{} {
			_ = b
		}
		if si != nil && cmpVersions(version, *si) < 0 {
			ok = false
		}
		if se != nil && cmpVersions(version, *se) <= 0 {
			ok = false
		}
		if ei != nil && cmpVersions(version, *ei) > 0 {
			ok = false
		}
		if ee != nil && cmpVersions(version, *ee) >= 0 {
			ok = false
		}
		if ok {
			return true, true
		}
	}
	return false, any
}

// cmpVersions compares dotted version strings leniently: numeric segments
// numerically, others lexically; missing segments count as 0 ("1.2" == "1.2.0").
// Returns -1/0/1. Non-numeric trailing suffixes ("1.0b3") sort below the bare
// number ("1.0"), matching common pre-release semantics closely enough for
// advisory ranges.
func cmpVersions(a, b string) int {
	a = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(a), "v"))
	b = strings.ToLower(strings.TrimPrefix(strings.TrimSpace(b), "v"))
	as := strings.Split(a, ".")
	bs := strings.Split(b, ".")
	for i := 0; i < len(as) || i < len(bs); i++ {
		av, bv := "0", "0" // missing segments count as 0 ("1.2" == "1.2.0")
		if i < len(as) {
			av = as[i]
		}
		if i < len(bs) {
			bv = bs[i]
		}
		if c := cmpSegment(av, bv); c != 0 {
			return c
		}
	}
	return 0
}

func cmpSegment(a, b string) int {
	an, aErr := strconv.Atoi(a)
	bn, bErr := strconv.Atoi(b)
	aNum, bNum := aErr == nil, bErr == nil
	switch {
	case aNum && bNum:
		return cmpInt(an, bn)
	case aNum:
		return 1 // numeric segment outranks suffixed ("1" > "1b3" handled per-field)
	case bNum:
		return -1
	default:
		// both non-numeric: strip trailing alpha for numeric compare then lex
		an2, aErr2 := strconv.Atoi(strings.TrimRight(a, "abcdefghijklmnopqrstuvwxyz"))
		bn2, bErr2 := strconv.Atoi(strings.TrimRight(b, "abcdefghijklmnopqrstuvwxyz"))
		if aErr2 == nil && bErr2 == nil && an2 != bn2 {
			return cmpInt(an2, bn2)
		}
		return strings.Compare(a, b)
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	default:
		return 0
	}
}
