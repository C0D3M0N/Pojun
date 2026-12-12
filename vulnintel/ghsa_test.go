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

// 실제 GHSA 응답 샘플(2026-10-22 실캡처 api.github.com/advisories?cve_id=CVE-2026-85990).
//
// 원본 그대로 유지하고 "보기 좋은" 샘플을 만들지 않습니다: 실제 데이터에는 두 가지 함정이 있습니다—
//  1. first_patched_version은 **문자열** "3.10.0"이며, {"identifier": ...}가 아닙니다;
//  2. references는 **문자열 배열**이며, 객체 배열이 아님.
//
// "상상 속" 형식대로 테스트를 작성하면 두 곳 모두 잡아낼 수 없다.
const ghsaRealAdvisory = `[
  {
    "ghsa_id": "GHSA-54mm-6729-r5wp",
    "cve_id": "CVE-2026-85990",
    "html_url": "https://github.com/Leantime/leantime/security/advisories/GHSA-54mm-6729-r5wp",
    "summary": "Leantime: Any Authenticated User Can Self-Escalate to Admin via Unauthorized JSON-RPC Methods",
    "description": "Leantime 3.9.0 and below are vulnerable.",
    "severity": "high",
    "cvss": {"vector_string": "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "score": 8.8},
    "cvss_severity": null,
    "published_at": "2026-10-15T20:14:43Z",
    "updated_at": "2026-10-15T20:14:44Z",
    "withdrawn_at": null,
    "vulnerabilities": [
      {
        "package": {"ecosystem": "composer", "name": "leantime/leantime"},
        "vulnerable_version_range": "< 3.10.0",
        "first_patched_version": "3.10.0",
        "vulnerable_functions": []
      }
    ],
    "references": [
      "https://github.com/Leantime/leantime/security/advisories/GHSA-54mm-6729-r5wp",
      "https://nvd.nist.gov/vuln/detail/CVE-2026-85990"
    ],
    "cwes": [
      {"cwe_id": "CWE-269", "name": "Improper Privilege Management"},
      {"cwe_id": "CWE-862", "name": "Missing Authorization"}
    ]
  }
]`

// 실제 응답에서 패키지, 구간, 수정 버전을 파싱할 수 있다.
func TestParseGhsaFromRealAdvisory(t *testing.T) {
	var advs []GhsaAdvisory
	if err := json.Unmarshal([]byte(ghsaRealAdvisory), &advs); err != nil {
		t.Fatal(err)
	}
	if len(advs) != 1 {
		t.Fatalf("应有 1 条 advisory，实际 %d", len(advs))
	}
	f := ParseGhsa(advs[0])

	if f.ID != "CVE-2026-85990" {
		t.Errorf("主键应为 CVE 号，实际 %q", f.ID)
	}
	if f.GHSID != "GHSA-54mm-6729-r5wp" {
		t.Errorf("GHSA 号解析错误: %q", f.GHSID)
	}
	if f.Severity != "HIGH" {
		t.Errorf("严重度应为 HIGH，实际 %q", f.Severity)
	}
	if f.Score == nil || *f.Score != 8.8 {
		t.Errorf("CVSS 分数应为 8.8，实际 %v", f.Score)
	}
	if len(f.Packages) != 1 {
		t.Fatalf("应有 1 个受影响包，实际 %d", len(f.Packages))
	}
	p := f.Packages[0]
	if p.Ecosystem != "composer" || p.Name != "leantime/leantime" {
		t.Errorf("包信息错误: %+v", p)
	}
	if p.Range != "< 3.10.0" {
		t.Errorf("版本区间错误: %q", p.Range)
	}
	// 실제 API에서 first_patched_version은 문자열입니다. 이 함정은 반드시 테스트되어야 합니다.
	if p.PatchedVersion != "3.10.0" {
		t.Errorf("修复版本应为 3.10.0，实际 %q", p.PatchedVersion)
	}
	if len(f.Refs) != 2 {
		t.Errorf("应有 2 条引用，实际 %d", len(f.Refs))
	}
	if len(f.Cwes) != 2 || f.Cwes[0] != "CWE-269" {
		t.Errorf("CWE 解析错误: %v", f.Cwes)
	}
	if f.Published.IsZero() {
		t.Error("发布时间未解析")
	}
}

// CVE 번호가 없는 advisory도 남겨야 합니다—우리에게 필요한 것은 버전 범위입니다.
func TestParseGhsaKeepsAdvisoryWithoutCVE(t *testing.T) {
	f := ParseGhsa(GhsaAdvisory{GHSID: "GHSA-xxxx-yyyy-zzzz", Summary: "some issue"})
	if f.ID != "GHSA-xxxx-yyyy-zzzz" {
		t.Errorf("无 CVE 号时主键应为 GHSA 号，实际 %q", f.ID)
	}
}

// first_patched_version의 객체 형태(OSV 생태계용)도 인식해야 한다.
func TestParseGhsaAcceptsObjectPatchedVersion(t *testing.T) {
	var advs []GhsaAdvisory
	raw := `[{"ghsa_id":"GHSA-a","summary":"x","vulnerabilities":[{"package":{"ecosystem":"npm","name":"p"},"vulnerable_version_range":"< 1.2.3","first_patched_version":{"identifier":"1.2.3"}}]}]`
	if err := json.Unmarshal([]byte(raw), &advs); err != nil {
		t.Fatal(err)
	}
	f := ParseGhsa(advs[0])
	if f.Packages[0].PatchedVersion != "1.2.3" {
		t.Errorf("对象形态的修复版本应解析出，实际 %q", f.Packages[0].PatchedVersion)
	}
}

// semver 범위 판정: 적중/미적중/경계.
func TestGhsaVersionAffected(t *testing.T) {
	pkg := GhsaPackage{Ecosystem: "composer", Name: "leantime/leantime", Range: "< 3.10.0", PatchedVersion: "3.10.0"}
	cases := []struct {
		version string
		want    bool
		why     string
	}{
		{"3.9.0", true, "低于上界 → 受影响"},
		{"3.10.0", false, "等于上界（< 是排除）→ 不受影响"},
		{"3.10.1", false, "高于上界 → 不受影响"},
		{"2.0.0", true, "远低于上界 → 受影响"},
		{"3.9", true, "两段版本号 → 低于 3.10.0 → 受影响"},
		{"4.0", false, "高于上界 → 不受影响"},
	}
	for _, c := range cases {
		t.Run(c.version, func(t *testing.T) {
			got := GhsaVersionAffected(pkg, c.version)
			if got.Affected != c.want {
				t.Errorf("版本 %s: Affected=%v，应为 %v（%s）\n理由: %s",
					c.version, got.Affected, c.want, c.why, got.Reason)
			}
		})
	}
}

// 복합 구간(AND): 두 조건을 모두 만족해야 합니다.
func TestGhsaVersionAffectedCompositeRange(t *testing.T) {
	pkg := GhsaPackage{Name: "react/http", Range: ">= 1.0.0, <= 1.11.0"}
	cases := []struct {
		version string
		want    bool
	}{
		{"1.5.0", true},
		{"0.9.0", false},  // 하한 미만
		{"1.11.0", true},  // 상한과 같음(<= 포함)
		{"1.11.1", false}, // 상한보다 높음
		{"2.0.0", false},
	}
	for _, c := range cases {
		t.Run(c.version, func(t *testing.T) {
			got := GhsaVersionAffected(pkg, c.version)
			if got.Affected != c.want {
				t.Errorf("版本 %s: Affected=%v，应为 %v\n理由: %s", c.version, got.Affected, c.want, got.Reason)
			}
		})
	}
}

// **보수적 전략**: 확신이 없으면 항상 「영향을 받을 수 있음」으로 판정합니다.
//
// 판단 오류의 방향은 비대칭적입니다: '영향 없음'으로 오판하면 모델이 취약점을 곧바로 건너뜁니다—
// 바로 이 부분이 새로 공개된 CVE가 가장 쉽게 누락되는 곳입니다. 따라서 파싱 실패 시에는 '영향받을 수 있음' 쪽으로 기울여야 합니다.
func TestGhsaVersionAffectedIsConservative(t *testing.T) {
	cases := []struct {
		name    string
		pkg     GhsaPackage
		version string
	}{
		{"版本解析不出", GhsaPackage{Name: "p", Range: "< 3.10.0"}, "8.3.1-dev-build"},
		{"区间为空", GhsaPackage{Name: "p", Range: ""}, "1.0.0"},
		{"区间算子不认识", GhsaPackage{Name: "p", Range: "^2.0.0"}, "2.5.0"},
		{"区间是自然语言", GhsaPackage{Name: "p", Range: "all versions before 3.10"}, "3.0.0"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := GhsaVersionAffected(c.pkg, c.version)
			if !got.Affected {
				t.Errorf("拿不准时应判「可能受影响」，实际判了不受影响: %s", got.Reason)
			}
			if got.Reason == "" {
				t.Error("应给出判定理由")
			}
		})
	}
}

// 프리릴리스 버전은 같은 번호의 정식 버전보다 작습니다(semver 규정).
func TestSemverPreReleaseOrdering(t *testing.T) {
	a := parseSemver("1.0.0-alpha")
	b := parseSemver("1.0.0")
	if !a.Valid || !b.Valid {
		t.Fatal("解析失败")
	}
	if compareSemver(a, b) != -1 {
		t.Error("预发布版应小于正式版")
	}
	if compareSemver(b, a) != 1 {
		t.Error("正式版应大于预发布版")
	}
}

// 버전 번호 파싱: 다양한 표기법을 모두 인식해야 합니다.
func TestParseSemver(t *testing.T) {
	cases := []struct {
		in    string
		major int
		minor int
		patch int
		valid bool
	}{
		{"1.2.3", 1, 2, 3, true},
		{"v1.2.3", 1, 2, 3, true},
		{"8.3.1", 8, 3, 1, true},
		{"4.8.1", 4, 8, 1, true},
		{"1.2", 1, 2, 0, true},
		{"1", 1, 0, 0, true},
		{"1.2.3-rc1", 1, 2, 3, true},
		{"1.2.3RC1", 1, 2, 3, true},
		{"", 0, 0, 0, false},
		{"abc", 0, 0, 0, false},
	}
	for _, c := range cases {
		t.Run(c.in, func(t *testing.T) {
			got := parseSemver(c.in)
			if got.Valid != c.valid {
				t.Fatalf("valid=%v，应为 %v", got.Valid, c.valid)
			}
			if !c.valid {
				return
			}
			if got.Major != c.major || got.Minor != c.minor || got.Patch != c.patch {
				t.Errorf("解析为 %d.%d.%d，应为 %d.%d.%d",
					got.Major, got.Minor, got.Patch, c.major, c.minor, c.patch)
			}
		})
	}
}

// 버전 범위 '미확인'의 두 가지 형태.
func TestGhsaRangeUndetermined(t *testing.T) {
	noPkg := GhsaFinding{GHSID: "GHSA-a"}
	if !GhsaRangeUndetermined(noPkg) {
		t.Error("没有包信息应算未确认")
	}
	emptyRange := GhsaFinding{Packages: []GhsaPackage{{Name: "p", Range: ""}}}
	if !GhsaRangeUndetermined(emptyRange) {
		t.Error("有包但区间为空应算未确认")
	}
	withRange := GhsaFinding{Packages: []GhsaPackage{{Name: "p", Range: "< 3.10.0"}}}
	if GhsaRangeUndetermined(withRange) {
		t.Error("有明确区间不应算未确认")
	}
}

// 클라이언트: CVE로 조회하고 목록을 가져옵니다(증분 필터링).
func TestGhsaClientFetchByCVEID(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("cve_id"); got != "CVE-2026-85990" {
			t.Errorf("cve_id 参数错误: %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(ghsaRealAdvisory))
	}))
	defer srv.Close()

	c := &GhsaClient{Base: srv.URL, HTTP: srv.Client()}
	advs, err := c.FetchByCVEID(context.Background(), "CVE-2026-85990")
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 1 {
		t.Fatalf("应有 1 条，实际 %d", len(advs))
	}
	f := ParseGhsa(advs[0])
	if f.ID != "CVE-2026-85990" || f.Packages[0].Range != "< 3.10.0" {
		t.Errorf("解析结果错误: %+v", f)
	}
}

// 증분: since 이전 항목은 필터링되어야 한다.
func TestGhsaClientFetchAdvisoriesFiltersBySince(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.URL.Query().Get("sort"); got != "updated" {
			t.Errorf("sort 参数应为 updated，实际 %q", got)
		}
		if got := r.URL.Query().Get("direction"); got != "desc" {
			t.Errorf("direction 参数应为 desc，实际 %q", got)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`[
			{"ghsa_id":"GHSA-new","cve_id":"CVE-1","summary":"new","updated_at":"2026-10-22T10:00:00Z"},
			{"ghsa_id":"GHSA-old","cve_id":"CVE-2","summary":"old","updated_at":"2026-10-01T10:00:00Z"}
		]`))
	}))
	defer srv.Close()

	c := &GhsaClient{Base: srv.URL, HTTP: srv.Client()}
	since, err := time.Parse(time.RFC3339, "2026-10-20T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	advs, err := c.FetchAdvisories(context.Background(), since, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(advs) != 1 {
		t.Fatalf("应只剩 1 条（新的），实际 %d", len(advs))
	}
	if advs[0].GHSID != "GHSA-new" {
		t.Errorf("留下的应是新条目，实际 %q", advs[0].GHSID)
	}
}

// 오류 상태 코드를 보고해야 합니다("데이터 없음"으로 조용히 처리하면 안 됩니다——그러면 동기화가 성공한 것처럼 보입니다).
func TestGhsaClientReportsHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusForbidden)
		_, _ = w.Write([]byte(`{"message":"rate limit exceeded"}`))
	}))
	defer srv.Close()

	c := &GhsaClient{Base: srv.URL, HTTP: srv.Client()}
	_, err := c.FetchByCVEID(context.Background(), "CVE-2026-1")
	if err == nil {
		t.Fatal("403 应报错")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("错误信息应含状态码，实际 %q", err.Error())
	}
}

// GHSA의 버전 범위 판정과 NVD의 '버전 미정'은 같은 일의 두 출처입니다——
// 어느 출처든 확정할 수 있으면 확정된 것으로 간주합니다.
func TestGhsaAndNvdUndeterminedAreIndependent(t *testing.T) {
	// NVD 측: 버전 범위가 비어 있음 → 보류.
	nvdEmpty := CVE{ID: "CVE-1", Criteria: []string{"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"}}
	if !VersionRangeUndetermined(nvdEmpty) {
		t.Error("NVD 版本区间为空应判待定")
	}
	// GHSA 측: 명확한 구간이 있으면 → 보류하지 않음.
	f := GhsaFinding{Packages: []GhsaPackage{{Name: "p", Range: "< 3.10.0"}}}
	if GhsaRangeUndetermined(f) {
		t.Error("GHSA 有明确区间不应判待定")
	}
	// GHSA 측: 구간도 비어 있음 → 여전히 보류(두 소스 모두 정보 없음).
	f2 := GhsaFinding{Packages: []GhsaPackage{{Name: "p", Range: ""}}}
	if !GhsaRangeUndetermined(f2) {
		t.Error("GHSA 区间为空应判待定")
	}
}

// GHSA 안내 문구는 「영향을 받지 않는다는 뜻은 아님」을 분명히 밝혀야 합니다——그렇지 않으면 모델이 바로 건너뜁니다.
func TestGhsaVersionNoteWording(t *testing.T) {
	f := GhsaFinding{
		GHSID:    "GHSA-abc",
		Packages: []GhsaPackage{{Name: "leantime/leantime", Range: "< 3.10.0", PatchedVersion: "3.10.0"}},
	}
	note := GhsaVersionNote(f)
	if note == "" {
		t.Fatal("提示不应为空")
	}
	for _, want := range []string{"leantime/leantime", "3.10.0", "GHSA-abc"} {
		if !strings.Contains(note, want) {
			t.Errorf("提示应含 %q，实际 %q", want, note)
		}
	}
}
