package vulnintel

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestTechTokensAndVersionish(t *testing.T) {
	cases := []struct {
		in   string
		want string // joined expectation for readable failure output
	}{
		{"Apache httpd 2.4.49", "apache httpd http_server"},
		{"nginx/1.24", "nginx"},
		{"v12 framework", "framework"}, // leading v + digits stripped
		{"http-server", "http-server http server httpserver http_server"},
		{"Tomcat", "tomcat apache_tomcat"},
	}
	for _, tc := range cases {
		got := techTokens(tc.in)
		if strings.Join(got, " ") != tc.want {
			t.Errorf("techTokens(%q) = %v want [%s]", tc.in, got, tc.want)
		}
	}
	if !isVersionish("1.24.3") || !isVersionish("v12") || isVersionish("httpd") || isVersionish("v") {
		t.Error("isVersionish classification wrong")
	}
	// 실제 시나리오:tech "httpd"는 반드시 CPE product "http_server"와 매치되어야 한다(양방향 별칭).
	techSet := map[string]bool{}
	for _, tok := range techTokens("Apache httpd 2.4.49") {
		techSet[tok] = true
	}
	cpeSet := map[string]bool{}
	for _, tok := range cpeTokens("http_server") {
		cpeSet[tok] = true
	}
	hit := false
	for tok := range techSet {
		if cpeSet[tok] {
			hit = true
		}
	}
	if !hit {
		t.Fatalf("httpd vs http_server no intersection: tech=%v cpe=%v", techSet, cpeSet)
	}
}

func TestFormatHint(t *testing.T) {
	score := 9.8
	m := []AssetVulnMatch{
		{CVEID: "CVE-2099-0001", Severity: "CRITICAL", Score: &score, KEV: true},
		{CVEID: "CVE-2099-0002", Severity: "HIGH"},
		{CVEID: "CVE-2099-0001", Severity: "CRITICAL", Score: &score, KEV: true}, // dedup'd
	}
	got := FormatHint(m, 42)
	if !strings.Contains(got, "资产(id=42)") || !strings.Contains(got, "已知漏洞 2 条") {
		t.Fatalf("missing summary: %s", got)
	}
	if !strings.Contains(got, "CVE-2099-0001(CRITICAL 9.8,KEV 已在野利用)") {
		t.Fatalf("kev formatting broken: %s", got)
	}
	if !strings.Contains(got, "get_vuln") || !strings.Contains(got, "get_poc") {
		t.Fatalf("missing next-step guidance: %s", got)
	}
	// More than 8 matches: truncated with self-service hint.
	many := []AssetVulnMatch{}
	for i := 0; i < 12; i++ {
		many = append(many, AssetVulnMatch{CVEID: "CVE-2099-" + strings.Repeat("0", i/10) + string(rune('0'+i%10))})
	}
	gotMany := FormatHint(many, 1)
	if !strings.Contains(gotMany, "等 12 条") {
		t.Fatalf("truncation note missing: %s", gotMany)
	}
}

func TestEndToEnd(t *testing.T) {
	st := testStore(t)
	ctx := context.Background()
	const cveID = "CVE-9000-0006"
	const assetID int64 = 901

	// 지문이 일치하는 자산 두 개를 삽입(service tech "Apache httpd 2.4.49"가 http_server에 매칭)
	t.Cleanup(func() {
		_, _ = st.db.Exec(`DELETE FROM vuln_cves WHERE cve_id=$1`, cveID)
		_, _ = st.db.Exec(`DELETE FROM vuln_cpe_products WHERE cve_id=$1`, cveID)
		_, _ = st.db.Exec(`DELETE FROM assets WHERE id=$1`, assetID)
	})
	if _, err := st.db.Exec(`INSERT INTO assets (type, domain, root_domain, technologies, task_ids)
		VALUES ('service', 'svc.test', 'test.invalid', $1, '{}')`,
		[]string{"Apache httpd 2.4.49"}); err != nil {
		t.Fatal(err)
	}
	var realAsset int64
	if err := st.db.QueryRow(`SELECT id FROM assets WHERE domain='svc.test' AND type='service'`).Scan(&realAsset); err != nil {
		t.Fatal(err)
	}
	if _, err := st.db.Exec(`UPDATE assets SET technologies=$1 WHERE id=$2`, []string{"Apache httpd 2.4.49"}, realAsset); err != nil {
		t.Fatal(err)
	}

	if err := st.UpsertCVE(ctx, cve(cveID, "apache", "http_server", "2.4.49", 9.8)); err != nil {
		t.Fatal(err)
	}
	// 픽스처의 modified_at은 2024년의 오래된 값; 실제 적중 경로는 KEV이거나 최근 동기화——
	// KEV 표시를 후보 풀에 추가합니다(MarkKEV와 NVD upsert 공존 경로도 함께 커버).
	if err := st.MarkKEV(ctx, cveID, time.Now()); err != nil {
		t.Fatal(err)
	}
	// 작업 연결: Matches는 (자산×작업) 기준으로 생성되고, 작업이 없는 자산은 MatchedAssets에만 들어간다.
	task, err := st.db.CreateTask("intel link test", "verify asset-vuln linking", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = st.db.Exec(`DELETE FROM task_asset_links WHERE task_id=$1`, task.ID) })
	t.Cleanup(func() { _ = st.db.DeleteTask(task.ID) })
	if _, err := st.db.Exec(`INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
		VALUES ($1,$2,'agent','test fixture')`, task.ID, realAsset); err != nil {
		t.Fatal(err)
	}

	got, err := st.LinkAssetsToVulns(ctx, time.Now().Add(-time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, m := range got.Matches {
		if m.CVEID == cveID && m.TaskID == task.ID {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected match for %s task=%d, got %+v (scanned=%d matched=%d)", cveID, task.ID, got.Matches, got.ScannedAssets, got.MatchedAssets)
	}
}
