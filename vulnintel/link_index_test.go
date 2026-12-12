package vulnintel

import (
	"fmt"
	"math/rand"
	"sort"
	"testing"
)

// cveRowLite는 동등성 테스트용 최소 CVE 행입니다(CVEID와 Product만 필요).
type cveRowLite struct {
	CVEID   string
	Product string
}

// matchLegacy는 리팩터링 전의 매칭 알고리즘입니다: O(자산 × tech × product) 삼중 중첩.
// 이를 「참조 구현」으로 유지 — 새 알고리즘은 동일한 적중 집합을 내야 합니다.
func matchLegacy(assets [][]string, cves []cveRowLite) map[int][]string {
	byProduct := map[string][]cveRowLite{}
	for _, c := range cves {
		byProduct[c.Product] = append(byProduct[c.Product], c)
	}
	out := map[int][]string{}
	for i, techs := range assets {
		var hit []cveRowLite
		for _, tech := range techs {
			toks := techTokens(tech)
			if len(toks) == 0 {
				continue
			}
			for product, cs := range byProduct {
				pts := cpeTokens(product)
				for _, pt := range pts {
					for _, tok := range toks {
						if tok == pt {
							hit = append(hit, cs...)
							break
						}
					}
				}
			}
		}
		for _, c := range hit {
			out[i] = append(out[i], c.CVEID)
		}
	}
	return out
}

// matchIndexed는 리팩터링된 알고리즘입니다: token 역색인.
func matchIndexed(assets [][]string, cves []cveRowLite) map[int][]string {
	tokIndex := map[string][]cveRowLite{}
	for _, c := range cves {
		for _, pt := range cpeTokens(c.Product) {
			tokIndex[pt] = append(tokIndex[pt], c)
		}
	}
	out := map[int][]string{}
	for i, techs := range assets {
		var hit []cveRowLite
		seen := map[string]bool{}
		for _, tech := range techs {
			for _, tok := range techTokens(tech) {
				for _, c := range tokIndex[tok] {
					if seen[c.CVEID] {
						continue
					}
					seen[c.CVEID] = true
					hit = append(hit, c)
				}
			}
		}
		for _, c := range hit {
			out[i] = append(out[i], c.CVEID)
		}
	}
	return out
}

func normHits(m map[int][]string) map[int][]string {
	out := map[int][]string{}
	for k, v := range m {
		s := append([]string{}, v...)
		sort.Strings(s)
		// 중복 제거: 이전 구현은 동일 CVE에 대해 중복 append할 수 있음(동일 product가 여러 token에 히트됨)
		dedup := s[:0]
		for i, x := range s {
			if i == 0 || x != s[i-1] {
				dedup = append(dedup, x)
			}
		}
		out[k] = dedup
	}
	return out
}

// 리팩터링(역색인)은 매칭 결과를 바꿔서는 안 됩니다. 무작위 데이터 + 실제 단어 목록으로 동등성 단언을 실행하세요.
func TestIndexedMatchEqualsLegacy(t *testing.T) {
	techs := []string{
		"Apache httpd 2.4.49", "nginx", "OpenSSH", "MySQL 5.7",
		"Microsoft Windows Server 2008 R2", "Huawei AirEngine",
		"PostgreSQL 14", "redis", "Tomcat", "httpd", "http_server",
		"IIS", "VMware ESXi", "unknown-thing", "",
	}
	products := []string{
		"http_server", "apache_tomcat", "nginx", "openssh", "mysql",
		"microsoft_windows_server_2008", "ubuntu_linux", "windows_server_2008",
		"tomcat", "postgresql", "redis", "vmware_esxi", "office_excel_viewer",
		"openview_network_node_manager", "acrobat",
	}

	rng := rand.New(rand.NewSource(20261020))
	for round := 0; round < 40; round++ {
		nAsset := 1 + rng.Intn(6)
		nCVE := 1 + rng.Intn(8)
		var assets [][]string
		for i := 0; i < nAsset; i++ {
			var ts []string
			for j := 0; j < 1+rng.Intn(3); j++ {
				ts = append(ts, techs[rng.Intn(len(techs))])
			}
			assets = append(assets, ts)
		}
		var cves []cveRowLite
		for i := 0; i < nCVE; i++ {
			cves = append(cves, cveRowLite{
				CVEID:   fmt.Sprintf("CVE-2024-%05d", i),
				Product: products[rng.Intn(len(products))],
			})
		}
		got := normHits(matchIndexed(assets, cves))
		want := normHits(matchLegacy(assets, cves))
		if len(got) != len(want) {
			t.Fatalf("round %d: 命中资产数不同 got=%d want=%d", round, len(got), len(want))
		}
		for k, wv := range want {
			gv, ok := got[k]
			if !ok {
				t.Fatalf("round %d: 资产 %d 旧算法命中 %v，新算法没命中", round, k, wv)
			}
			if len(gv) != len(wv) {
				t.Fatalf("round %d: 资产 %d 命中数不同 got=%v want=%v", round, k, gv, wv)
			}
			for i := range wv {
				if gv[i] != wv[i] {
					t.Fatalf("round %d: 资产 %d 命中集合不同 got=%v want=%v", round, k, gv, wv)
				}
			}
		}
	}
}

// 역색인은 '하나의 product에 여러 cpeToken'인 중복 적중을 올바르게 처리해야 한다:
// 같은 CVE가 여러 token을 통해 동일 자산에 매칭될 때 한 번만 나타나야 합니다.
func TestIndexedMatchDedupsWithinAsset(t *testing.T) {
	// "http_server"의 cpeTokens에는 http_server / httserver / httpd 등 여러 형태가 포함되며,
	// techTokens("http_server")도 여러 형태를 생성 → 필연적으로 여러 경로가 동일 CVE에 매칭됨.
	assets := [][]string{{"http_server"}}
	cves := []cveRowLite{{CVEID: "CVE-2024-00001", Product: "http_server"}}
	got := matchIndexed(assets, cves)
	if ids := got[0]; len(ids) != 1 {
		t.Fatalf("同一 CVE 应只出现一次，实际 %v", ids)
	}
}

// 자산 간에는 서로 중복 제거할 수 없습니다: 두 자산이 같은 CVE에 걸리는 것은 두 가지 일입니다.
func TestIndexedMatchKeepsSameCVEAcrossAssets(t *testing.T) {
	assets := [][]string{{"nginx"}, {"nginx"}}
	cves := []cveRowLite{{CVEID: "CVE-2024-00001", Product: "nginx"}}
	got := matchIndexed(assets, cves)
	if len(got) != 2 {
		t.Fatalf("两个资产都应命中，实际命中 %d 个资产", len(got))
	}
	for k, ids := range got {
		if len(ids) != 1 || ids[0] != "CVE-2024-00001" {
			t.Fatalf("资产 %d 命中异常: %v", k, ids)
		}
	}
}
