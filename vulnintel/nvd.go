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

// NvdClient talks to the NVD CVE API 2.0. Anonymous access is rate limited to
// ~5 requests / 30s (the client honors 429 Retry-After); an apiKey lifts it to
// 50 / 30s and is optional — configured in the UI, never logged.
type NvdClient struct {
	Base   string // override for tests; default services.nvd.nist.gov
	APIKey string
	HTTP   *http.Client
}

func NewNvdClient(apiKey string, proxyURL string) (*NvdClient, error) {
	// 프록시 전송 계층 실패 시 자동으로 직결로 폴백——프록시가 일부 소스에 연결되지 않을 때 전체 라운드가 실패하면 안 됨.
	transport, err := newFallbackTransport(proxyURL)
	if err != nil {
		return nil, err
	}
	return &NvdClient{
		Base:   "https://services.nvd.nist.gov",
		APIKey: strings.TrimSpace(apiKey),
		HTTP:   &http.Client{Timeout: 60 * time.Second, Transport: transport},
	}, nil
}

// nvdResponse is the subset of the CVE API 2.0 envelope we consume.
type nvdResponse struct {
	ResultsPerPage  int          `json:"resultsPerPage"`
	StartIndex      int          `json:"startIndex"`
	TotalResults    int          `json:"totalResults"`
	Vulnerabilities []nvdWrapper `json:"vulnerabilities"`
}

type nvdWrapper struct {
	CVE nvdCVE `json:"cve"`
}

type nvdCVE struct {
	ID             string                     `json:"id"`
	Published      string                     `json:"published"`
	LastModified   string                     `json:"lastModified"`
	Descriptions   []nvdDescription           `json:"descriptions"`
	Metrics        map[string]json.RawMessage `json:"metrics"`
	Weaknesses     []nvdWeakness              `json:"weaknesses"`
	Configurations []nvdConfiguration         `json:"configurations"`
	References     []nvdReference             `json:"references"`
}

type nvdDescription struct {
	Lang  string `json:"lang"`
	Value string `json:"value"`
}

type nvdMetric struct {
	Source   string `json:"source"`
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
}

type nvdConfiguration struct {
	Nodes []struct {
		CPEMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}

type nvdReference struct {
	URL    string `json:"url"`
	Source string `json:"source"`
}

// nvdWeakness는 weaknesses 배열의 한 항목입니다(lang=en의 value는 "CWE-79" 형식).
type nvdWeakness struct {
	Description []nvdDescription `json:"description"`
}

// nvdTime parses NVD timestamps ("2024-01-02T03:04:05.678").
func nvdTime(s string) time.Time {
	t, _ := time.Parse("2006-01-02T15:04:05.000", s)
	if t.IsZero() {
		t, _ = time.Parse(time.RFC3339, s)
	}
	return t
}

// FetchPage fetches one page. modStart/modEnd bound the lastModified window
// (≤120 days per API contract, enforced by the caller); both empty = unfiltered.
func (c *NvdClient) FetchPage(ctx context.Context, startIndex, resultsPerPage int, modStart, modEnd time.Time) (*nvdResponse, error) {
	q := url.Values{}
	q.Set("startIndex", strconv.Itoa(startIndex))
	q.Set("resultsPerPage", strconv.Itoa(resultsPerPage))
	if !modStart.IsZero() {
		q.Set("lastModStartDate", modStart.UTC().Format("2006-01-02T15:04:05.000"))
	}
	if !modEnd.IsZero() {
		q.Set("lastModEndDate", modEnd.UTC().Format("2006-01-02T15:04:05.000"))
	}
	return c.fetch(ctx, q)
}

// FetchByCVEID fetches one CVE by its exact ID.
//
// 필요한 이유(2026-10-22 실측): FetchPage는 lastModifiedDate 기준으로만 창을 나눌 수 있습니다,
// 특정 CVE의 존재 여부를 확인하려면 수백 일 창을 스캔해야만 한다—실측 200일 스캔은 40분 걸렸다
// 또한 프록시 TLS 지터로 중단됩니다. cveId 매개변수는 정확 조회 한 번이라 비용은 윈도 조회의 일부입니다.
//
// 존재하지 않는 CVE는 오류가 아니라 0건을 반환합니다(NVD는 알 수 없는 ID에 totalResults=0을 반환).
func (c *NvdClient) FetchByCVEID(ctx context.Context, cveID string) (*nvdResponse, error) {
	id := strings.TrimSpace(cveID)
	if id == "" {
		return nil, fmt.Errorf("cve id는 비어 있을 수 없습니다")
	}
	return c.fetch(ctx, url.Values{"cveId": {id}})
}

// FetchPublished fetches one page of CVEs **by publication date**.
//
// FetchPage와의 차이: FetchPage는 lastModifiedDate 기준으로 창(≤120일)을 나누며,
// 그 경로에서는 "오래된 CVE의 메타데이터가 업데이트됨"도 포함되며, 커서는 120일 윈도우로 진행되고,
// 한 라운드의 MaxRuntime으로는 끝낼 수 없다 — 「방금 공개된 고위험 취약점」이 그래서 DB에 아주 늦게 들어간다.
//
// 게시 시간 기준으로 나눈 것은 작은 창으로, '새로 공개된' 것만 포함합니다 — 이것이 바로 최근 패스트 트랙이 원하는 것입니다.
//
// 실측(2026-10-22): 7일 윈도우 24513건을 17초에 가져옴; 반대로 1~3일 윈도우는
// 타임아웃(NVD는 방금 게시된 레코드를 아직 인덱싱 중이라 조회가 느림). 따라서 빠른 채널의 윈도는 다음보다 작아서는 안 됩니다
// 7일.
func (c *NvdClient) FetchPublished(ctx context.Context, startIndex, resultsPerPage int, pubStart, pubEnd time.Time) (*nvdResponse, error) {
	q := url.Values{}
	q.Set("startIndex", strconv.Itoa(startIndex))
	q.Set("resultsPerPage", strconv.Itoa(resultsPerPage))
	if !pubStart.IsZero() {
		q.Set("pubStartDate", pubStart.UTC().Format("2006-01-02T15:04:05.000"))
	}
	if !pubEnd.IsZero() {
		q.Set("pubEndDate", pubEnd.UTC().Format("2006-01-02T15:04:05.000"))
	}
	return c.fetch(ctx, q)
}

// fetch는 NVD 조회를 한 번 수행하고 디코드함.
func (c *NvdClient) fetch(ctx context.Context, q url.Values) (*nvdResponse, error) {
	base := c.Base
	if base == "" {
		base = "https://services.nvd.nist.gov"
	}
	// 공유 속도 제한 게이트: 메인 동기화와 빠른 채널은 동일한 NVD를 호출하므로 할당량을 공유합니다.
	// 여기서 대기열에 넣지 않으면 두 링크가 각자 속도로 한도를 초과합니다(실측에서 빠른 채널은 첫 페이지에서 바로
	// rate limited）。
	if err := c.waitNvdSlot(ctx); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"/rest/json/cves/2.0?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusTooManyRequests {
		// Honor Retry-After when present; the sync loop re-calls at its own pace.
		ra := resp.Header.Get("Retry-After")
		return nil, &RateLimited{RetryAfter: parseSeconds(ra)}
	}
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return nil, fmt.Errorf("nvd api status %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}
	var out nvdResponse
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return nil, fmt.Errorf("nvd api decode: %w", err)
	}
	return &out, nil
}

// recentCriticalScoreThreshold는 최근 빠른 경로의 CVSS 점수 기준입니다.
//
// 9.0을 사용합니다: NVD의 CRITICAL 등급 시작점입니다. 그보다 낮으면 빠른 채널에 들어가지 않습니다—매일 새로 공개되는 CVE
// 수만 건이라 필터링하지 않으면 라이브러리와 hint가 중·저위험에 묻혀 worker도 실제로 보지 않게 됩니다.
const recentCriticalScoreThreshold = 9.0

// isRecentCritical 은 하나의 CVE가 「최근 패스트 트랙」에 들어갈 자격이 있는지 판단한다.
//
// 판단 기준: CVSS≥9.0, **또는** CISA KEV 표시(이미 실제 공격에 악용됨——점수는 높지 않을 수 있지만 피해
// 매우 큼, KEV가 점수보다 우선).
//
// score가 nil(metrics가 비었거나 파싱할 수 없음)일 때 severity 문자열이 ...이기 때문은 **아닙니다**
// CRITICAL은 그냥 통과: severity는 NVD가 점수에서 매핑한 값인데, 점수가 없는데도 기록됨
// CRITICAL은 데이터 이상이므로 「확실히 판단하지 못하면 통과시키지 않음」으로 처리하는 편이 더 안정적입니다(늦게 DB에 들어가더라도, ... 않는 것이 낫습니다
// 잘못 표시된 배치).
func isRecentCritical(score *float64, kev bool) bool {
	if kev {
		return true
	}
	return score != nil && *score >= recentCriticalScoreThreshold
}

// RateLimited signals a 429 so the sync loop can back off without treating it
// as a source failure.
type RateLimited struct{ RetryAfter time.Duration }

func (e *RateLimited) Error() string {
	if e.RetryAfter > 0 {
		return fmt.Sprintf("nvd rate limited, retry after %s", e.RetryAfter)
	}
	return "nvd rate limited"
}

func parseSeconds(s string) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n <= 0 {
		return 0
	}
	return time.Duration(n) * time.Second
}

// parseNVDCWEs는 weaknesses의 CWE 번호(lang=en)를 추출해 중복 제거하고 정규화하여
// "CWE-79" 대문자 형태, 최대 10개. NVD는 동일한 CWE에 대해 여러 항목(서로 다른 source)을 자주 제공하며,
// 중복 제거를 하지 않으면 cwes 배열이 십여 개의 중복 값으로 부풀려집니다.
func parseNVDCWEs(ws []nvdWeakness) []string {
	seen := map[string]bool{}
	out := []string{}
	for _, w := range ws {
		for _, d := range w.Description {
			if d.Lang != "en" {
				continue
			}
			id := strings.ToUpper(strings.TrimSpace(d.Value))
			if id == "" || seen[id] {
				continue
			}
			// 표준 번호 형태만 수집; NVD 내부 자리표시자(NVD-CWE-OTHER / NVD-CWE-NOINFO /
			// CWE-OTHER 같은)은 DB에 들어가지 않습니다.
			if !strings.HasPrefix(id, "CWE-") ||
				strings.Contains(id, "NVD-CWE") ||
				id == "CWE-OTHER" {
				continue
			}
			seen[id] = true
			out = append(out, id)
			if len(out) >= 10 {
				return out
			}
		}
	}
	return out
}

// ToCVE converts an API record into the store shape. Scoring picks the first
// Primary V31, then any V31, then V30, then V2 — mirroring NVD's own precedence.
func ToCVE(w nvdWrapper) (CVE, bool) {
	c := w.CVE
	if c.ID == "" {
		return CVE{}, false
	}
	out := CVE{
		ID:        c.ID,
		Published: nvdTime(c.Published),
		Modified:  nvdTime(c.LastModified),
	}
	for _, d := range c.Descriptions {
		if d.Lang == "en" && d.Value != "" {
			out.Description = d.Value
			break
		}
	}
	out.Title = firstSentence(out.Description)
	score, vector, severity := pickScore(c.Metrics)
	out.Score, out.Vector, out.Severity = score, vector, severity
	out.Cwes = parseNVDCWEs(c.Weaknesses)
	seen := map[string]bool{}
	for _, cfg := range c.Configurations {
		for _, node := range cfg.Nodes {
			for _, m := range node.CPEMatch {
				if !m.Vulnerable || m.Criteria == "" || seen[m.Criteria] {
					continue
				}
				seen[m.Criteria] = true
				out.Criteria = append(out.Criteria, m.Criteria)
				if m.VersionStartIncluding != "" || m.VersionStartExcluding != "" ||
					m.VersionEndIncluding != "" || m.VersionEndExcluding != "" {
					out.Ranges = append(out.Ranges, CPERange{
						Criteria:       m.Criteria,
						StartIncluding: m.VersionStartIncluding,
						StartExcluding: m.VersionStartExcluding,
						EndIncluding:   m.VersionEndIncluding,
						EndExcluding:   m.VersionEndExcluding,
					})
				}
			}
		}
	}
	for _, r := range c.References {
		if r.URL != "" {
			out.Refs = append(out.Refs, r.URL)
		}
	}
	return out, true
}

// pickScore mirrors NVD precedence: Primary V31 > any V31 > V30 > V2.
func pickScore(metrics map[string]json.RawMessage) (score *float64, vector, severity string) {
	if metrics == nil {
		return nil, "", "UNKNOWN"
	}
	primary, anyHit := pickFromMetricList(metrics["cvssMetricV31"], "Primary")
	if anyHit {
		return primary.score, primary.vector, primary.severity
	}
	primary, anyHit = pickFromMetricList(metrics["cvssMetricV30"], "Primary")
	if anyHit {
		return primary.score, primary.vector, primary.severity
	}
	primary, anyHit = pickFromMetricList(metrics["cvssMetricV2"], "Primary")
	if anyHit {
		return primary.score, primary.vector, primary.severity
	}
	return nil, "", "UNKNOWN"
}

type picked struct {
	score    *float64
	vector   string
	severity string
}

func pickFromMetricList(raw json.RawMessage, wantType string) (picked, bool) {
	if len(raw) == 0 {
		return picked{}, false
	}
	var list []nvdMetric
	if json.Unmarshal(raw, &list) != nil {
		return picked{}, false
	}
	var fallback *nvdMetric
	for i := range list {
		m := list[i]
		if m.CVSSData.BaseScore == 0 && m.CVSSData.VectorString == "" {
			continue
		}
		if m.Type == wantType {
			return toPicked(m), true
		}
		if fallback == nil {
			fallback = &list[i]
		}
	}
	if fallback != nil {
		return toPicked(*fallback), true
	}
	return picked{}, false
}

func toPicked(m nvdMetric) picked {
	s := m.CVSSData.BaseScore
	p := picked{score: &s, vector: m.CVSSData.VectorString, severity: m.CVSSData.BaseSeverity}
	if p.severity == "" {
		p.severity = mapScoreToSeverity(m.CVSSData.BaseScore)
	}
	return p
}

// mapScoreToSeverity maps a numeric base score onto the v3 severity ladder.
// Used as fallback when the source doesn't carry a textual severity; the legacy
// v2 term set is intentionally folded onto this same ladder.
func mapScoreToSeverity(score float64) string {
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

// firstSentence trims the description to a one-line title: up to the first
// period followed by a space, capped at 160 runes.
func firstSentence(s string) string {
	if i := strings.Index(s, ". "); i > 0 && i < 200 {
		s = s[:i+1]
	}
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > 160 {
		return string(r[:157]) + "..."
	}
	return s
}
