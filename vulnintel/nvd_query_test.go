package vulnintel

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// NVD 클라이언트의 새 조회 차원: CVE ID로 정확히 조회, publishedDate로 '최근 공개' 조회.
//
// 왜 필요한가(2026-10-22 실측):
//
//  1. **ID로 조회**: 기존 FetchPage는 lastModifiedDate로만 구간을 나눌 수 있어, 특정
//     특정 CVE 존재 여부는 수백 일 창만 스캔할 수 있습니다(실측 200일 스캔은 40분이 걸렸고 아직 ...로 인해
//     프록시 TLS 지터로 중단). cveId 매개변수는 정확한 1회 조회이며, 비용은 범위 조회의 극히 일부입니다.
//
//  2. **publishedDate 기준 조회**: 「방금 공개된 고위험 취약점」에 필요한 것은 **공개 시각**,
//     lastModified가 아님—후자는 오래된 CVE의 메타데이터 업데이트도 포함하지만,
//     lastModified 창의 범위는 120일이고, 커서는 창 단위로 진행되므로 한 번의 순회로는 다 끝낼 수 없습니다.
//     최근 고속 채널에는 작은 윈도우와 좁은 차원의 쿼리가 필요합니다.
//
//  3. **CVSS 임계값**: 고속 채널은 고위험(CVSS≥9.0 또는 KEV)만 남겨, 수만 건을
//     중저위험도 끌어옵니다. NVD API는 점수로 필터링을 지원하지 않으므로, 가져온 뒤 직접 걸러야 합니다—
//     그래서 FetchPublished 결과에서 점수를 받을 수 있어야 함.

// nvdStub로 가짜 NVD를 띄우고, 수신한 쿼리 파라미터를 기록합니다.
func nvdStub(t *testing.T, body string, gotQuery map[string]string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for k, v := range r.URL.Query() {
			gotQuery[k] = v[0]
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

// ID로 조회하려면 cveId를 API에 전달해야 하며, 해당 ID의 레코드만 반환해야 합니다.
func TestFetchByCVEIDPassesIDAndReturnsRecord(t *testing.T) {
	body := `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"CVE-2026-109618",
		"published":"2026-10-01T00:00:00.000","descriptions":[{"lang":"en","value":"test vuln"}],
		"metrics":{}}}]}`
	q := map[string]string{}
	srv := nvdStub(t, body, q)
	c := &NvdClient{Base: srv.URL, HTTP: srv.Client()}

	got, err := c.FetchByCVEID(context.Background(), "CVE-2026-109618")
	if err != nil {
		t.Fatal(err)
	}
	if q["cveId"] != "CVE-2026-109618" {
		t.Errorf("cveId 参数=%q，应为 CVE-2026-109618", q["cveId"])
	}
	if len(got.Vulnerabilities) != 1 {
		t.Fatalf("返回 %d 条，应为 1 条", len(got.Vulnerabilities))
	}
	if got.Vulnerabilities[0].CVE.ID != "CVE-2026-109618" {
		t.Errorf("返回的 ID=%q", got.Vulnerabilities[0].CVE.ID)
	}
}

// ID로 존재하지 않는 CVE 조회 → 0건, 오류 아님.
func TestFetchByCVEIDNotFoundReturnsEmpty(t *testing.T) {
	q := map[string]string{}
	srv := nvdStub(t, `{"totalResults":0,"vulnerabilities":[]}`, q)
	c := &NvdClient{Base: srv.URL, HTTP: srv.Client()}

	got, err := c.FetchByCVEID(context.Background(), "CVE-2020-00000")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Vulnerabilities) != 0 {
		t.Errorf("不存在的 CVE 应返回 0 条，实际 %d 条", len(got.Vulnerabilities))
	}
}

// 빈 ID는 바로 오류를 내고 API를 호출하지 않음.
func TestFetchByCVEIDRejectsEmpty(t *testing.T) {
	c := &NvdClient{Base: "http://127.0.0.1:1", HTTP: http.DefaultClient}
	if _, err := c.FetchByCVEID(context.Background(), "  "); err == nil {
		t.Error("空 CVE ID 应报错")
	}
}

// 게시 시간 기준 조회는 반드시 pubStartDate/pubEndDate를 사용해야 함(lastMod*가 아님).
func TestFetchPublishedUsesPublishDateParams(t *testing.T) {
	q := map[string]string{}
	srv := nvdStub(t, `{"totalResults":0,"vulnerabilities":[]}`, q)
	c := &NvdClient{Base: srv.URL, HTTP: srv.Client()}

	start := time.Date(2026, 10, 15, 0, 0, 0, 0, time.UTC)
	end := time.Date(2026, 10, 22, 0, 0, 0, 0, time.UTC)
	if _, err := c.FetchPublished(context.Background(), 0, 2000, start, end); err != nil {
		t.Fatal(err)
	}
	if q["pubStartDate"] == "" || q["pubEndDate"] == "" {
		t.Errorf("未传 pubStartDate/pubEndDate，实际参数=%v", q)
	}
	if q["lastModStartDate"] != "" || q["lastModEndDate"] != "" {
		t.Errorf("不应传 lastMod* 参数（那是另一个维度），实际参数=%v", q)
	}
	if !strings.HasPrefix(q["pubStartDate"], "2026-10-15") {
		t.Errorf("pubStartDate=%q，应以 2026-10-15 开头", q["pubStartDate"])
	}
}

// 게시 시간 기준 조회도 페이지 넘김이 가능해야 합니다(startIndex / resultsPerPage).
func TestFetchPublishedPaginates(t *testing.T) {
	q := map[string]string{}
	srv := nvdStub(t, `{"totalResults":0,"vulnerabilities":[]}`, q)
	c := &NvdClient{Base: srv.URL, HTTP: srv.Client()}

	if _, err := c.FetchPublished(context.Background(), 4000, 500, time.Now().AddDate(0, 0, -7), time.Now()); err != nil {
		t.Fatal(err)
	}
	if q["startIndex"] != "4000" {
		t.Errorf("startIndex=%q，应为 4000", q["startIndex"])
	}
	if q["resultsPerPage"] != "500" {
		t.Errorf("resultsPerPage=%q，应为 500", q["resultsPerPage"])
	}
}

// RecentCritical은 '고위험'만 유지: CVSS≥9.0 또는 KEV.
//
// 용도는 최근 고속 채널: NVD API는 점수별 필터링을 지원하지 않으므로 가져온 뒤 직접 필터링해야 합니다—
// 필터링하지 않으면 매일 수만 건의 중저위험이 저장소와 hint를 뒤덮는다.
func TestRecentCriticalFiltersBySeverityAndKEV(t *testing.T) {
	mk := func(id, sev string, score float64, kev bool) map[string]any {
		return map[string]any{
			"id":      id,
			"metrics": map[string]any{"cvssMetricV31": []any{map[string]any{"cvssData": map[string]any{"baseScore": score, "baseSeverity": sev}}}},
			"kev":     kev,
		}
	}
	_ = mk
	// 필터 함수 자체를 직접 테스트합니다. severity 문자열은 의도적으로 판정 기준에 포함하지 않았습니다
	//("CRITICAL"인데 점수가 없는 것은 데이터 이상이므로, 이를 근거로 허용해서는 안 됩니다).
	cases := []struct {
		score  *float64
		kev    bool
		wantOK bool
	}{
		{f64(9.8), false, true},
		{f64(9.0), false, true},
		{f64(8.9), false, false},
		{f64(7.5), true, true}, // KEV 우선: 이미 실제 공격에 악용됨
		{f64(5.0), false, false},
		{f64(8.5), false, false}, // 점수 부족
	}
	for _, c := range cases {
		if got := isRecentCritical(c.score, c.kev); got != c.wantOK {
			t.Errorf("isRecentCritical(score=%v kev=%v)=%v，应为 %v",
				c.score, c.kev, got, c.wantOK)
		}
	}
}

// 점수가 없을 때(metrics 비어 있음) 고위험으로 잘못 판단해서는 안 됩니다.
func TestIsRecentCriticalHandlesMissingScore(t *testing.T) {
	if isRecentCritical(nil, false) {
		t.Error("无分数无 KEV 时不应判为高危")
	}
}

// isRecentCritical의 반환값은 '빠른 채널에 들어갈 수 있음'이어야 하며 '반드시 심각함'이어서는 안 됩니다.
func TestRecentCriticalThresholdIsDocumented(t *testing.T) {
	if recentCriticalScoreThreshold != 9.0 {
		t.Errorf("快通道的分数门槛=%v，应为 9.0", recentCriticalScoreThreshold)
	}
}

// 컴파일 시 nvdResponse의 JSON 태그가 손상되지 않았는지 확인.
func TestNVDResponseTagsUnchanged(t *testing.T) {
	b, err := json.Marshal(nvdResponse{TotalResults: 7})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"totalResults":7`) {
		t.Errorf("nvdResponse 的 JSON 标签变了: %s", b)
	}
}
