package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// GitHub Advisory Database 클라이언트.
//
// ## 왜 두 번째 소스가 필요한가
//
// NVD는 **새로 공개된** CVE에 대해 버전 범위를 자주 채우지 않습니다——실측 2026-10-22의 PHP
// CVE-2026-109618/109619, NVD의 CPE는 `cpe:2.3:a:php:php:*:*:*:*:*:*:*:*`,
// 버전 자리는 `*`입니다. 우리는 『버전 미정』으로만 표시할 수 있습니다(fastlane.go의
// VersionRangeUndetermined)——**그것은 손절이지 해법이 아니다**.
//
// GitHub Advisory Database는 다른 입력 경로를 사용합니다(메인테이너가 직접 advisory를 제출,
// 또는 GitHub 보안 팀이 수록), **버전 범위는 필수 입력**이며, 함께
// `first_patched_version`(수정 버전) — 바로 NVD에 빠진 부분입니다.
//
// ## 커버리지 경계(중요, 과대평가하지 마세요)
//
// GHSA가 커버하는 것은 **패키지 생태계를 가진 컴포넌트**: composer(PHP 애플리케이션 계층 프레임워크), npm, pip,
// maven、nuget、go、rust…
//
// **PHP 코어 자체의 CVE는 GHSA에 없습니다** — 실측 CVE-2026-109618/109619는
// GHSA API에서 빈 배열을 반환합니다. 그래서 GHSA는 **보충**이지 **대체**가 아닙니다: 그것이 보충하는 것은
// 「패키지 생태계가 있는 컴포넌트」(우리 자산의 대부분), 핵심 언어의 CVE는 여전히 NVD +에 의존해야 합니다
// 벤더 advisory.
//
// 이 또한 이 파일에 'GHSA가 PHP의 두 CVE를 해결할 수 있다' 같은 약속이 없는 이유임.

// GhsaClient  talks to the GitHub Advisory Database REST API.
//
// token 없이 공개 advisory를 읽을 수 있음(속도 제한이 비교적 완화됨); token 설정 후에는 속도 제한이 더 넓어집니다.
// token은 설정에만 기록되고 로그와 보고서에는 남지 않음.
type GhsaClient struct {
	Base   string // override for tests; default api.github.com
	Token  string
	HTTP   *http.Client
	PerPag int
}

// NewGhsaClient는 GHSA 클라이언트를 만든다.
func NewGhsaClient(token string, proxyURL string) (*GhsaClient, error) {
	transport, err := newFallbackTransport(proxyURL)
	if err != nil {
		return nil, err
	}
	return &GhsaClient{
		Base:   "https://api.github.com",
		Token:  strings.TrimSpace(token),
		HTTP:   &http.Client{Timeout: 60 * time.Second, Transport: transport},
		PerPag: 100,
	}, nil
}

// GhsaAdvisory는 GHSA API가 반환하는 advisory의 하위 집합입니다.
type GhsaAdvisory struct {
	GHSID        string            `json:"ghsa_id"`
	CVEID        string            `json:"cve_id"`
	URL          string            `json:"html_url"`
	Summary      string            `json:"summary"`
	Description  string            `json:"description"`
	Severity     string            `json:"severity"`
	CVSS         *GhsaCVSS         `json:"cvss"`
	CVSSSeverity *GhsaCVSSSeverity `json:"cvss_severity"`
	Published    string            `json:"published_at"`
	Updated      string            `json:"updated_at"`
	Withdrawn    string            `json:"withdrawn_at"`
	// Vulnerabilities는 영향을 받는 패키지와 버전 범위입니다.
	Vulnerabilities []GhsaVulnerability `json:"vulnerabilities"`
	// References는 벤더 공지 등 외부 링크입니다——모델은 이를 바탕으로 영향 범위를 확인합니다.
	//
	// 실측 결과 GitHub API는 **문자열 배열**("https://...")을 반환하며,
	// 객체 배열이 아니다. json.RawMessage로 두 가지 형태를 받는다.
	References []json.RawMessage `json:"references"`
	// Cwes는 약점 분류입니다.
	Cwes []GhsaCWE `json:"cwes"`
}

// GhsaCVSS는 advisory에 내장된 CVSS 벡터입니다(벡터가 없는 advisory에도 severity 텍스트가 있습니다).
type GhsaCVSS struct {
	VectorString string  `json:"vector_string"`
	Score        float64 `json:"score"`
}

// GhsaCVSSSeverity는 CVSS v3/v4의 하위 항목입니다.
type GhsaCVSSSeverity struct {
	Score    float64 `json:"score"`
	Severity string  `json:"severity"`
}

// GhsaVulnerability는 영향을 받는 패키지를 설명합니다.
type GhsaVulnerability struct {
	Package struct {
		Ecosystem string `json:"ecosystem"`
		Name      string `json:"name"`
	} `json:"package"`
	// VulnerableVersionRange는 semver 구간 표현식입니다. 예: "< 3.10.0",
	// ">= 1.0.0, <= 1.11.0"。
	VulnerableVersionRange string `json:"vulnerable_version_range"`
	// FirstPatchedVersion은 수정 버전입니다.
	//
	// 2026-10-22 실측 시 GitHub API는 **문자열**("3.10.0")을 반환했습니다,
	// 하지만 OSV 생태계에서는 같은 필드가 때때로 {"identifier": "..."} 객체입니다.
	// 여기서는 json.RawMessage로 두 형태 모두 받는다.
	FirstPatchedVersion json.RawMessage `json:"first_patched_version"`
}

// patchedVersionFromRaw는 first_patched_version에서 버전 번호를 추출합니다.
//
// 두 가지 형태 호환: 문자열 "3.10.0"과 객체 {"identifier": "3.10.0"}.
func patchedVersionFromRaw(raw json.RawMessage) string {
	if len(raw) == 0 {
		return ""
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		Identifier string `json:"identifier"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return strings.TrimSpace(obj.Identifier)
	}
	return ""
}

// referenceURL은 하나의 reference에서 URL을 가져옵니다.
//
// GitHub API는 실제로 문자열을 반환합니다; 객체 형태({"url": "..."})도 받습니다—
// 다른 소스(예: 내부 미러)는 객체를 사용할 수 있음.
func referenceURL(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return strings.TrimSpace(s)
	}
	var obj struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &obj); err == nil {
		return strings.TrimSpace(obj.URL)
	}
	return ""
}

// GhsaCWE는 약점 번호이다.
type GhsaCWE struct {
	CWEID string `json:"cwe_id"`
	Name  string `json:"name"`
}

// GhsaAdvisory의 시맨틱 파싱 결과.
type GhsaFinding struct {
	// ID는 기본 키: CVE 번호 우선(NVD와 병합 가능), 없으면 GHSA 번호 사용.
	ID string
	// GHSID는 GHSA 자체의 번호입니다(항상 존재).
	GHSID string
	Title string
	// Severity는 정규화된 심각도입니다(CRITICAL/HIGH/MEDIUM/LOW/NONE/UNKNOWN).
	Severity string
	// Score는 CVSS 점수입니다(없으면 nil).
	Score *float64
	// Published / Updated는 시간입니다.
	Published time.Time
	Updated   time.Time
	// Refs는 외부 참조입니다.
	Refs []string
	// Packages는 영향을 받는 패키지와 버전 범위입니다.
	Packages []GhsaPackage
	// Cwes는 약점 번호 목록입니다.
	Cwes []string
}

// GhsaPackage는 영향을 받는 패키지와 그 버전 구간입니다.
type GhsaPackage struct {
	// Ecosystem은 GHSA의 생태계 이름(composer/npm/pip/…).
	Ecosystem string
	// Name은 패키지 이름입니다(예: "contao/core-bundle").
	Name string
	// Range는 semver 범위 표현식 원문이다.
	Range string
	// PatchedVersion은 수정 버전입니다(비어 있음 = 아직 수정되지 않음).
	PatchedVersion string
}

// GhsaAffected는 「해당 패키지의 이 버전이 영향을 받음」에 대한 판정 결과를 설명합니다.
type GhsaAffected struct {
	Package GhsaPackage
	// Affected가 true이면 대상 버전이 구간 내에 있음을 의미합니다.
	Affected bool
	// Reason은 판정 근거를 설명한다(모델에게 보여 주기 위한 것).
	Reason string
}

// FetchAdvisories는 GHSA advisory 목록을 가져옵니다.
//
// 커서 의미: sort=updated&direction=desc일 때 updated_at 내림차순으로 반환,
// 호출자는 since로 updated_at > since를 필터링해 증분 처리를 할 수 있습니다.
func (c *GhsaClient) FetchAdvisories(ctx context.Context, since time.Time, page int) ([]GhsaAdvisory, error) {
	perPage := c.PerPag
	if perPage <= 0 || perPage > 100 {
		perPage = 100
	}
	q := url.Values{}
	q.Set("per_page", strconv.Itoa(perPage))
	q.Set("page", strconv.Itoa(page))
	q.Set("sort", "updated")
	q.Set("direction", "desc")

	u := c.Base + "/advisories?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)

	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghsa: status %d: %s", resp.StatusCode, snippet(body))
	}
	var out []GhsaAdvisory
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("ghsa: decode: %w", err)
	}
	// 증분 필터링: updated_at이 since 이후인 것만 남깁니다.
	if !since.IsZero() {
		kept := out[:0]
		for _, a := range out {
			if t, err := time.Parse(time.RFC3339, a.Updated); err == nil && t.After(since) {
				kept = append(kept, a)
			}
		}
		out = kept
	}
	return out, nil
}

// FetchByCVEID는 CVE 번호로 GHSA를 정확히 조회합니다.
//
// 용도: NVD에서 동기화된 CVE의 버전 범위가 정해지지 않은 경우, 이를 사용해 GHSA에서 한 번 보완한다.
// GHSA에 수록되지 않았으면 빈 슬라이스를 반환합니다(오류 아님)——「찾을 수 없음」은 일상적입니다.
func (c *GhsaClient) FetchByCVEID(ctx context.Context, cveID string) ([]GhsaAdvisory, error) {
	q := url.Values{}
	q.Set("cve_id", cveID)
	q.Set("per_page", "10")
	u := c.Base + "/advisories?" + q.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	c.setHeaders(req)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("ghsa: status %d: %s", resp.StatusCode, snippet(body))
	}
	var out []GhsaAdvisory
	if err := json.Unmarshal(body, &out); err != nil {
		return nil, fmt.Errorf("ghsa: decode: %w", err)
	}
	return out, nil
}

func (c *GhsaClient) setHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	req.Header.Set("User-Agent", "pojun-vulnintel")
	if c.Token != "" {
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
}

// snippet: 오류 본문을 잘라냄(전체 HTML 페이지를 로그에 넣지 마세요).
func snippet(b []byte) string {
	s := strings.TrimSpace(string(b))
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}

// ParseGhsa는 advisory 하나를 Finding으로 파싱합니다.
//
// 핵심 절충: **CVE 번호 없는 advisory도 보존**(ID는 GHSA 번호 사용) —
// 우리가 원하는 것은 버전 범위이므로, 'CVE에 매핑되지 않음' 때문에 버리면 안 됩니다.
func ParseGhsa(a GhsaAdvisory) GhsaFinding {
	f := GhsaFinding{
		GHSID: a.GHSID,
		Title: strings.TrimSpace(a.Summary),
		Refs:  []string{},
		Cwes:  []string{},
	}
	if f.Title == "" {
		f.Title = a.Description
	}
	if len(f.Title) > 300 {
		f.Title = f.Title[:300]
	}
	// 기본 키: CVE 우선(NVD 기록과 하나로 병합 가능).
	f.ID = strings.TrimSpace(a.CVEID)
	if f.ID == "" {
		f.ID = a.GHSID
	}
	// 심각도: 먼저 CVSS 점수를 보고, 그다음 텍스트를 봅니다.
	if a.CVSS != nil && a.CVSS.Score > 0 {
		s := a.CVSS.Score
		f.Score = &s
		f.Severity = severityFromScore(s)
	} else if a.CVSSSeverity != nil && a.CVSSSeverity.Score > 0 {
		s := a.CVSSSeverity.Score
		f.Score = &s
		f.Severity = severityFromScore(s)
	} else {
		f.Severity = severityFromText(a.Severity)
	}
	if t, err := time.Parse(time.RFC3339, a.Published); err == nil {
		f.Published = t
	}
	if t, err := time.Parse(time.RFC3339, a.Updated); err == nil {
		f.Updated = t
	}
	for _, r := range a.References {
		if u := referenceURL(r); u != "" {
			f.Refs = append(f.Refs, u)
		}
	}
	for _, cw := range a.Cwes {
		if cw.CWEID != "" {
			f.Cwes = append(f.Cwes, cw.CWEID)
		}
	}
	for _, v := range a.Vulnerabilities {
		p := GhsaPackage{
			Ecosystem: v.Package.Ecosystem,
			Name:      v.Package.Name,
			Range:     strings.TrimSpace(v.VulnerableVersionRange),
		}
		if p.Name == "" {
			continue
		}
		p.PatchedVersion = patchedVersionFromRaw(v.FirstPatchedVersion)
		f.Packages = append(f.Packages, p)
	}
	return f
}

// severityFromScore는 CVSS 점수에 따라 심각도를 정규화한다.
func severityFromScore(score float64) string {
	switch {
	case score >= 9.0:
		return "CRITICAL"
	case score >= 7.0:
		return "HIGH"
	case score >= 4.0:
		return "MEDIUM"
	case score > 0:
		return "LOW"
	default:
		return "UNKNOWN"
	}
}

// severityFromText는 텍스트 심각도로 정규화합니다(CVSS 점수가 없을 때 사용).
func severityFromText(s string) string {
	switch strings.ToUpper(strings.TrimSpace(s)) {
	case "CRITICAL":
		return "CRITICAL"
	case "HIGH":
		return "HIGH"
	case "MODERATE", "MEDIUM":
		return "MEDIUM"
	case "LOW":
		return "LOW"
	default:
		return "UNKNOWN"
	}
}
