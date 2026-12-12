package db

import (
	"fmt"
	"testing"
)

// TestStripHostPort covers the ip:port / [ipv6]:port stripping used by the
// ip/cidr scope path so a target like "10.0.188.136:3000" no longer 404s.
func TestStripHostPort(t *testing.T) {
	cases := []struct{ in, want string }{
		{"10.0.188.136:3000", "10.0.188.136"},       // the reported IP case
		{"10.0.188.136", "10.0.188.136"},            // bare IPv4 unchanged
		{"[2001:db8::1]:8080", "2001:db8::1"},       // bracketed IPv6 + port
		{"2001:db8::1", "2001:db8::1"},              // bare IPv6 unchanged (has colons)
		{" 1.2.3.4:80 ", "1.2.3.4"},                 // trims surrounding space
		{"example.com:443", "example.com"},          // domain + port → bare host
		{"api.example.com:8080", "api.example.com"}, // subdomain + port
		{"example.com", "example.com"},              // bare domain unchanged
	}
	for _, c := range cases {
		if got := stripHostPort(c.in); got != c.want {
			t.Errorf("stripHostPort(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

// v0.4.40 자동 회사 귀속: 분포 통계 + company scope 기록 + 자산 스냅샷.
func TestScopeCompanyAttribution(t *testing.T) {
	d, as, cs := testSetup(t)
	defer d.Close()
	tk, err := d.CreateTask("自动归属测试", "目标", nil, 0, 0)
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() { _, _ = d.DeleteTaskCascade(tk.ID, true, true) })

	// 회사를 만들고 자산을 연결하세요
	comp, _, err := cs.UpsertCompany("归属测试公司", "")
	if err != nil {
		t.Fatalf("create company: %v", err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM companies WHERE id=$1`, comp) })
	for i := 0; i < 3; i++ {
		dom := fmt.Sprintf("attr-%d.example.com", i)
		if _, err := as.UpsertSubdomain(UpsertSubdomainReq{TaskID: tk.ID, Domain: dom}); err != nil {
			t.Fatalf("upsert sub: %v", err)
		}
		if _, err := d.Exec(`UPDATE assets SET company_id=$1 WHERE domain=$2`, comp, dom); err != nil {
			t.Fatalf("attach company: %v", err)
		}
	}
	// subdomain scope를 추가해 범위 내 자산을 회사에 귀속시킬 수 있게 합니다
	if _, err := d.Exec(`INSERT INTO task_scope(task_id, kind, domain, source, reason)
VALUES ($1, 'root_domain', 'example.com', 'auto', '测试用') ON CONFLICT DO NOTHING`, tk.ID); err != nil {
		t.Fatalf("add scope: %v", err)
	}

	dist, total, err := d.ScopeCompanyDistribution(tk.ID)
	if err != nil || total < 3 {
		t.Fatalf("dist=%v total=%d err=%v", dist, total, err)
	}
	// 느슨한 검증: 회사 자산이 최소 3개(와일드카드 DNS/IP 유형 무소속 자산의 노이즈는 허용 가능).
	if dist[comp] < 3 {
		t.Fatalf("归属公司资产不足: dist=%v total=%d", dist, total)
	}
	if has, _ := d.HasCompanyScope(tk.ID); has {
		t.Fatal("初始不应有 company scope")
	}
	if n, _ := d.CompanyScopeAssetCount(comp); n < 3 {
		t.Fatalf("company assets=%d want>=3", n)
	}
	if err := d.AddCompanyScopeAuto(tk.ID, comp, "测试自动归属"); err != nil {
		t.Fatalf("add auto scope: %v", err)
	}
	if has, _ := d.HasCompanyScope(tk.ID); !has {
		t.Fatal("auto scope 未写入")
	}
	// 스냅샷: 회사 자산은 작업에 들어가야 함
	var linked int
	if err := d.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1 AND source='auto'`, tk.ID).Scan(&linked); err != nil || linked < 3 {
		t.Fatalf("task_asset_links=%d err=%v", linked, err)
	}
}
