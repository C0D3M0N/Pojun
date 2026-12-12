package hosttools

import "testing"

// 디렉터리의 모든 도구에는 분류가 있어야 합니다: 분류를 빠뜨린 도구는 '기타' 그룹에 들어가며 페이지 그룹화가 의미를 잃습니다.
// 새 도구를 추가할 때 이 테스트가 막아줍니다——어느 도구가 분류되지 않았는지 알려줍니다.
func TestEveryToolHasCategory(t *testing.T) {
	known := map[Category]bool{
		CatNetwork: true, CatWeb: true, CatDNS: true, CatCred: true,
		CatCode: true, CatPivot: true, CatOOB: true, CatExploit: true,
		CatMaterial: true, CatRuntime: true, CatMiddleware: true, CatMobile: true,
	}
	for _, tool := range catalog {
		if tool.Category == "" {
			t.Errorf("工具 %s 没有分类", tool.Name)
			continue
		}
		if !known[tool.Category] {
			t.Errorf("工具 %s 的分类 %q 不在已知分类集合里", tool.Name, tool.Category)
		}
	}
}

// 분류 순서는 정의된 모든 분류를 포함해야 하며 중복이 없어야 합니다 — 페이지는 categoryOrder에 따라 렌더링됩니다,
// 분류 하나를 누락하면 해당 분류의 도구는 영원히 표시되지 않습니다.
func TestCategoryOrderCoversAll(t *testing.T) {
	seen := map[Category]bool{}
	for _, c := range categoryOrder {
		if seen[c] {
			t.Errorf("categoryOrder 里 %q 重复", c)
		}
		seen[c] = true
	}
	for _, c := range []Category{
		CatNetwork, CatWeb, CatDNS, CatCred, CatCode,
		CatPivot, CatOOB, CatExploit, CatMaterial, CatRuntime, CatMiddleware,
	} {
		if !seen[c] {
			t.Errorf("分类 %q 没进 categoryOrder，页面会漏显示", c)
		}
	}
}

// 모든 분류에 태그가 있어야 한다(페이지에서 태그를 바로 그룹 제목으로 사용한다).
func TestEveryCategoryHasLabel(t *testing.T) {
	for _, c := range categoryOrder {
		if CategoryLabel(c) == "" || CategoryLabel(c) == "其他" {
			t.Errorf("分类 %q 没有专属标签（拿到的是 %q）", c, CategoryLabel(c))
		}
	}
}

// 분류는 없어도 되는 장식이 아닙니다: 디렉터리의 도구는 이 11개 분류에 분포해야 합니다,
// 하나에 전부 밀어넣는 것이 아닙니다. 이 단언은 후임자가 분류를 장식으로 취급하지 않게 합니다.
func TestCategoriesActuallyPartitionCatalog(t *testing.T) {
	counts := map[Category]int{}
	for _, tool := range catalog {
		counts[tool.Category]++
	}
	if len(counts) < 8 {
		t.Errorf("工具只分布在 %d 个分类里（%v），分类形同虚设", len(counts), counts)
	}
	for _, c := range categoryOrder {
		if counts[c] == 0 {
			t.Errorf("分类 %q 没有任何工具——要么分类错了，要么工具没归类", c)
		}
	}
}
