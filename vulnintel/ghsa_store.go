package vulnintel

import (
	"context"
	"fmt"
	"strings"
	"time"
)

// GHSA 항목을 저장합니다.
//
// ## 어느 테이블에 저장할지
//
// `vuln_cves` + `vuln_cpe_products`를 재사용합니다——**새 테이블을 만들지 않습니다**.
//
// 이유: search_vulns의 검색과 버전 판정(VersionInRange)이 이미 이 두 테이블 위에 구축되어 있기 때문입니다.
// 새 테이블 생성은 곧 두 번째 쿼리, 두 번째 버전 판별, 두 번째 UI 렌더링을 작성해야 함을 의미합니다—그리고
// 두 로직이 불일치하게 됩니다(이번에 우리가 겪은 바로 그 함정입니다: 두 구현이 동기화되지 않음).
//
// `vuln_cves.source` 열은 원래 '추후 OSV 등 제2 소스 병합'을 위해 미리 마련해 둔 것임(참조
// db/schema.sql의 주석)——이 컬럼이 바로 GHSA의 대상 지점입니다.
//
// ## 충돌 시 대처법
//
// 동일한 CVE에 NVD 레코드와 GHSA 레코드가 동시에 있을 수 있습니다. 기본 키는 cve_id입니다,
// **나중에 쓴 것이 먼저 쓴 것을 덮어씁니다**. 따라서:
//   - GHSA 동기화는 NVD 동기화 **이후**에만 실행되며, NVD가 기록하지 않은 CVE만 기록합니다;
//   - 실제로 병합이 필요할 때(GHSA에는 있고 NVD에는 없는 버전 범위)는 MergeGhsaVersion을 사용합니다
//     ——버전 범위만 보충하고 NVD의 제목/설명/점수는 덮어쓰지 않습니다.

// GhsaSyncResult는 한 차례 GHSA 동기화의 결과입니다.
type GhsaSyncResult struct {
	// Fetched는 이번 라운드에서 가져온 advisory 수이다.
	Fetched int `json:"fetched"`
	// Upserted는 성공적으로 저장된 건수입니다.
	Upserted int `json:"upserted"`
	// Skipped는 NVD에 해당 CVE가 이미 있어 건너뛴 건수입니다.
	Skipped int `json:"skipped"`
	// Merged는 기존 CVE에 버전 범위를 보충한 건수입니다.
	Merged int `json:"merged"`
	// Errors는 이번 라운드의 오류입니다(소스별 집계, token 미포함).
	Errors []string `json:"errors,omitempty"`
}

// UpsertGhsa는 GHSA finding 하나를 DB에 기록합니다.
//
// "merged"를 반환하면 해당 CVE가 이미 DB에 있음(NVD가 작성)을 의미하며, 이번에는 버전 범위만 보충했습니다.
func (s *Store) UpsertGhsa(ctx context.Context, f GhsaFinding) (string, error) {
	if f.ID == "" {
		return "", fmt.Errorf("vulnintel: empty ghsa id")
	}
	exists, err := s.cveExists(ctx, f.ID)
	if err != nil {
		return "", err
	}
	if exists {
		// NVD가 이미 이 CVE를 작성했습니다 — GHSA의 버전 범위만 보충하고 NVD 내용은 덮어쓰지 않습니다.
		// NVD의 설명/평점/제목 품질이 더 높으므로 GHSA의 요약으로 덮여서는 안 된다.
		if err := s.mergeGhsaVersion(ctx, f); err != nil {
			return "", err
		}
		// CWE도 마찬가지로 보충 의미론입니다: NVD weaknesses는 종종 누락되며(특히 신규 공개), GHSA의
		// cwes를 합쳐 skill 연동에 사용하며, 기존 값은 삭제되지 않습니다.
		if err := s.mergeGhsaCWEs(ctx, f); err != nil {
			return "", err
		}
		return "merged", nil
	}

	// cpe_criteria에는 GHSA의 패키지+구간 설명을 저장합니다(CPE 문자열이 아님)—표시용입니다.
	criteria := ghsaCriteria(f)
	refs := marshalJSONB(f.Refs)
	cwes := marshalTextArray(f.Cwes)
	published := nullTime(f.Published)
	modified := nullTime(f.Updated)

	if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cves
		(cve_id, source, title, description, severity, cvss_score, cvss_vector,
		 published_at, modified_at, cpe_criteria, refs, cwes, synced_at)
		VALUES ($1,'ghsa',$2,$3,$4,$5,'',$6,$7,$8,$9,$10::text[],now())
		ON CONFLICT (cve_id) DO UPDATE SET
		  source='ghsa',
		  title=EXCLUDED.title, description=EXCLUDED.description,
		  severity=EXCLUDED.severity, cvss_score=EXCLUDED.cvss_score,
		  published_at=EXCLUDED.published_at, modified_at=EXCLUDED.modified_at,
		  cpe_criteria=EXCLUDED.cpe_criteria, refs=EXCLUDED.refs,
		  cwes=(SELECT ARRAY(SELECT DISTINCT unnest(vuln_cves.cwes || EXCLUDED.cwes))),
		  synced_at=now()`,
		f.ID, f.Title, "", f.Severity, f.Score, published, modified, criteria, refs, cwes); err != nil {
		return "", fmt.Errorf("upsert ghsa %s: %w", f.ID, err)
	}
	if _, err := s.db.ExecContext(ctx, `DELETE FROM vuln_cpe_products WHERE cve_id=$1`, f.ID); err != nil {
		return "", fmt.Errorf("clear ghsa index %s: %w", f.ID, err)
	}
	for _, p := range f.Packages {
		for _, idx := range ghsaIndexRows(p) {
			r := ghsaRangeToCPERange(p.Range)
			if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cpe_products
				(cve_id, vendor, product, version_start_incl, version_start_excl, version_end_incl, version_end_excl)
				VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''))
				ON CONFLICT (cve_id, vendor, product) DO UPDATE SET
				  version_start_incl = COALESCE(vuln_cpe_products.version_start_incl, NULLIF($4,'')),
				  version_start_excl = COALESCE(vuln_cpe_products.version_start_excl, NULLIF($5,'')),
				  version_end_incl   = COALESCE(vuln_cpe_products.version_end_incl,   NULLIF($6,'')),
				  version_end_excl   = COALESCE(vuln_cpe_products.version_end_excl,   NULLIF($7,''))`,
				f.ID, idx.vendor, idx.product, r.StartIncluding, r.StartExcluding,
				r.EndIncluding, r.EndExcluding); err != nil {
				return "", fmt.Errorf("index ghsa %s: %w", f.ID, err)
			}
		}
	}
	return "upserted", nil
}

// mergeGhsaVersion은 기존 CVE에 GHSA 버전 범위를 보완함.
//
// `vuln_cpe_products`의 범위 열만 보충합니다——**vuln_cves 내용은 변경하지 않습니다**.
// 동일 product 행이 이미 있고 구간 열이 채워져 있으면 덮어쓰지 않습니다(NVD의 구간이 더 신뢰할 만함).
func (s *Store) mergeGhsaVersion(ctx context.Context, f GhsaFinding) error {
	for _, p := range f.Packages {
		r := ghsaRangeToCPERange(p.Range)
		for _, idx := range ghsaIndexRows(p) {
			if _, err := s.db.ExecContext(ctx, `INSERT INTO vuln_cpe_products
				(cve_id, vendor, product, version_start_incl, version_start_excl, version_end_incl, version_end_excl)
				VALUES ($1,$2,$3,NULLIF($4,''),NULLIF($5,''),NULLIF($6,''),NULLIF($7,''))
				ON CONFLICT (cve_id, vendor, product) DO UPDATE SET
				  version_start_incl = COALESCE(vuln_cpe_products.version_start_incl, NULLIF($4,'')),
				  version_start_excl = COALESCE(vuln_cpe_products.version_start_excl, NULLIF($5,'')),
				  version_end_incl   = COALESCE(vuln_cpe_products.version_end_incl,   NULLIF($6,'')),
				  version_end_excl   = COALESCE(vuln_cpe_products.version_end_excl,   NULLIF($7,''))`,
				f.ID, idx.vendor, idx.product, r.StartIncluding, r.StartExcluding,
				r.EndIncluding, r.EndExcluding); err != nil {
				return fmt.Errorf("merge ghsa %s: %w", f.ID, err)
			}
		}
	}
	return nil
}

// mergeGhsaCWEs는 GHSA의 취약점 번호를 기존 행의 cwes 배열에 병합합니다(합집합, 중복 제거).
// GHSA가 CWE를 제공하지 않으면 행을 변경하지 않습니다.
func (s *Store) mergeGhsaCWEs(ctx context.Context, f GhsaFinding) error {
	if len(f.Cwes) == 0 {
		return nil
	}
	if _, err := s.db.ExecContext(ctx, `UPDATE vuln_cves SET
		cwes=(SELECT ARRAY(SELECT DISTINCT unnest(cwes || $1::text[])))
		WHERE cve_id=$2`,
		marshalTextArray(f.Cwes), f.ID); err != nil {
		return fmt.Errorf("merge ghsa cwes %s: %w", f.ID, err)
	}
	return nil
}

// cveExists는 CVE가 DB에 이미 있는지 판단.
func (s *Store) cveExists(ctx context.Context, cveID string) (bool, error) {
	var one int
	err := s.db.QueryRowContext(ctx, `SELECT 1 FROM vuln_cves WHERE cve_id=$1`, cveID).Scan(&one)
	if err != nil {
		if strings.Contains(err.Error(), "no rows") {
			return false, nil
		}
		return false, fmt.Errorf("check cve %s: %w", cveID, err)
	}
	return true, nil
}

// ghsaProductIndex는 GHSA 패키지의 역색인 내 (vendor, product) 형태입니다.
type ghsaIdxRow struct {
	vendor  string
	product string
}

// ghsaProductIndex는 GHSA 패키지를 역색인 내 후보 형태로 변환합니다.
//
// 문제: GHSA 패키지 이름은 `vendor/package`(composer) 형식이고, CPE product는
// 단일 세그먼트(`contao`, `core_bundle`). 자산의 기술 지문에는 `Contao 5.3`이라고 적혀 있습니다
// 이런 형태입니다. `contao/core-bundle`을 직접 저장하면 절대 일치하지 않습니다.
//
// 절충: **두** 가지 형태로 저장 —
//  1. vendor=슬래시 앞부분, product=슬래시 뒷부분(`contao` / `core_bundle`)
//  2. vendor=비어 있음, product=슬래시 뒤 부분에서 하이픈 제거(`corebundle`)
//
// 형태 2는 '벤더명과 기술 지문이 다른' 경우를 커버한다(예: 패키지명 `symfony/http-kernel`
// 해당 기술 지문은 `Symfony`입니다—symfony 부분은 실제로 형태 1의 vendor에 있습니다).
func ghsaIndexRows(p GhsaPackage) []ghsaIdxRow {
	name := strings.ToLower(strings.TrimSpace(p.Name))
	if name == "" {
		return nil
	}
	out := []ghsaIdxRow{}
	vendor, product := "", name
	if i := strings.Index(name, "/"); i >= 0 {
		vendor = name[:i]
		product = name[i+1:]
	}
	// 하이픈 → 밑줄: GHSA 패키지 이름은 `core-bundle`, CPE product는 `core_bundle`이다.
	// 변환하지 않으면 이 인덱스는 자산의 기술 지문과 영원히 일치하지 않는다.
	underscored := strings.ReplaceAll(product, "-", "_")
	if underscored != "" {
		out = append(out, ghsaIdxRow{vendor: vendor, product: underscored})
	}
	if underscored != product && len(underscored) >= 2 {
		// 하이픈 제거 형태: core_bundle → corebundle.
		out = append(out, ghsaIdxRow{vendor: "", product: strings.ReplaceAll(product, "-", "")})
	}
	// 전체 패키지 이름도 하나 저장합니다(vendor/package 형태의 정확한 매칭).
	if vendor != "" {
		out = append(out, ghsaIdxRow{vendor: vendor, product: name})
		// **vendor 섹션은 별도의 product로 한 행에 저장됩니다**.
		//
		// 이유: composer 패키지 이름 `contao/core-bundle`에서 에셋 기술 지문에 적힌 것은
		// "Contao" —— vendor 세그먼트만 일치합니다(package 세그먼트는 bundle/component이고,
		// 지문에는 나타나지 않습니다). 이 줄을 저장해야 GHSA가 'Contao 5.3' 같은 자산을 매칭할 수 있습니다.
		if len(vendor) >= 2 {
			out = append(out, ghsaIdxRow{vendor: "", product: vendor})
		}
	}
	return out
}

// ghsaRangeToCPERange는 GHSA의 semver 구간을 기존 CPE 구간 열로 변환합니다.
//
// 매핑: `< X` → end_excl=X; `<= X` → end_incl=X; `> X` → start_excl=X;
// `>= X` → start_incl=X; `= X` → 양쪽 모두 X로 설정(닫힌 구간 단일점).
//
// 복합 구간(AND)은 **가장 좁은 하한과 가장 좁은 상한**만 취합니다—다중 조건은 교집합을 취합니다,
// 교집합의 상한과 하한은 각 조건 중 가장 엄격한 것입니다. 얻을 수 없으면 비워 둡니다.
func ghsaRangeToCPERange(expr string) CPERange {
	conds, unknown := ParseGhsaRange(expr)
	if len(conds) == 0 || len(unknown) > 0 {
		// 해석할 수 없는 조각이 있으면 → 전체 구간을 신뢰할 수 없으므로 경계를 설정하지 않는다(상위 계층이 '비교 불가'로 판단하게).
		return CPERange{}
	}
	var r CPERange
	setStart := func(incl, excl string) {
		if incl != "" {
			if r.StartIncluding == "" || cmpVersions(incl, r.StartIncluding) > 0 {
				r.StartIncluding = incl
			}
			if r.StartExcluding != "" {
				if cmpVersions(incl, r.StartExcluding) >= 0 {
					r.StartIncluding, r.StartExcluding = incl, ""
				}
			}
		}
		if excl != "" {
			if r.StartExcluding == "" || cmpVersions(excl, r.StartExcluding) > 0 {
				r.StartExcluding = excl
			}
			if r.StartIncluding != "" {
				if cmpVersions(excl, r.StartIncluding) <= 0 {
					r.StartExcluding, r.StartIncluding = excl, ""
				}
			}
		}
	}
	setEnd := func(incl, excl string) {
		if incl != "" {
			if r.EndIncluding == "" || cmpVersions(incl, r.EndIncluding) < 0 {
				r.EndIncluding = incl
			}
			if r.EndExcluding != "" {
				if cmpVersions(incl, r.EndExcluding) <= 0 {
					r.EndIncluding, r.EndExcluding = incl, ""
				}
			}
		}
		if excl != "" {
			if r.EndExcluding == "" || cmpVersions(excl, r.EndExcluding) < 0 {
				r.EndExcluding = excl
			}
			if r.EndIncluding != "" {
				if cmpVersions(excl, r.EndIncluding) >= 0 {
					r.EndExcluding, r.EndIncluding = excl, ""
				}
			}
		}
	}
	for _, c := range conds {
		v := c.Ver
		switch c.Op {
		case ">":
			setStart("", v.String())
		case ">=":
			setStart(v.String(), "")
		case "<":
			setEnd("", v.String())
		case "<=":
			setEnd(v.String(), "")
		case "=":
			setStart(v.String(), "")
			setEnd(v.String(), "")
		}
	}
	return r
}

// ghsaCriteria는 GHSA 항목의 cpe_criteria 설명을 생성합니다(표시용이며 실제 CPE가 아닙니다).
func ghsaCriteria(f GhsaFinding) any {
	out := make([]string, 0, len(f.Packages))
	for _, p := range f.Packages {
		s := fmt.Sprintf("ghsa:%s/%s %s", p.Ecosystem, p.Name, p.Range)
		if p.PatchedVersion != "" {
			s += " (patched: " + p.PatchedVersion + ")"
		}
		out = append(out, s)
	}
	return marshalJSONB(out)
}

// SyncGhsa가 GHSA 동기화를 한 번 실행합니다.
//
// 증분: since 이후 updated된 advisory. since가 0이면 첫 페이지만 가져옴
// (전체 수행 여부는 호출자가 결정합니다).
func (s *Store) SyncGhsa(ctx context.Context, c *GhsaClient, since time.Time, maxPages int) (*GhsaSyncResult, error) {
	if c == nil {
		return nil, fmt.Errorf("vulnintel: nil ghsa client")
	}
	if maxPages <= 0 {
		maxPages = 3
	}
	res := &GhsaSyncResult{}
	for page := 1; page <= maxPages; page++ {
		advs, err := c.FetchAdvisories(ctx, since, page)
		if err != nil {
			res.Errors = append(res.Errors, fmt.Sprintf("ghsa page %d: %v", page, err))
			break
		}
		res.Fetched += len(advs)
		if len(advs) == 0 {
			break
		}
		for _, a := range advs {
			f := ParseGhsa(a)
			outcome, err := s.UpsertGhsa(ctx, f)
			if err != nil {
				res.Errors = append(res.Errors, fmt.Sprintf("%s: %v", f.ID, err))
				continue
			}
			switch outcome {
			case "merged":
				res.Merged++
			default:
				res.Upserted++
			}
		}
	}
	return res, nil
}

// GhsaVersionNote는 GHSA 버전 정보 보충 후의 안내 문구입니다.
//
// GHSA가 NVD에 없는 영향을 받는 버전 범위를 보완했다는 사실을 모델에 알리기 위한 것입니다.
func GhsaVersionNote(f GhsaFinding) string {
	if len(f.Packages) == 0 {
		return ""
	}
	parts := make([]string, 0, len(f.Packages))
	for _, p := range f.Packages {
		s := p.Name
		if p.Range != "" {
			s += " " + p.Range
		}
		if p.PatchedVersion != "" {
			s += "（수정됨: " + p.PatchedVersion + "）"
		}
		parts = append(parts, s)
	}
	return fmt.Sprintf("GitHub Advisory Database에서 추가로 제공된 영향받는 버전: %s(GHSA %s)",
		strings.Join(parts, "；"), f.GHSID)
}
