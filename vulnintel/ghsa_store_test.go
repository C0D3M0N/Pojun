package vulnintel

import (
	"testing"
)

// semver 범위 → CPE 범위 열로의 변환.
//
// 이 변환이 틀리면 **버전 판정이 반대로 되는 직접적인 원인**이 됩니다(영향받는 버전을 영향 없음으로 판정).
// 따라서 각 방향마다 단언이 있어야 합니다.
func TestGhsaRangeToCPERange(t *testing.T) {
	cases := []struct {
		name string
		expr string
		want CPERange
	}{
		{
			name: "小于上界",
			expr: "< 3.10.0",
			want: CPERange{EndExcluding: "3.10.0"},
		},
		{
			name: "小于等于上界",
			expr: "<= 3.10.0",
			want: CPERange{EndIncluding: "3.10.0"},
		},
		{
			name: "大于下界",
			expr: "> 1.0.0",
			want: CPERange{StartExcluding: "1.0.0"},
		},
		{
			name: "大于等于下界",
			expr: ">= 1.0.0",
			want: CPERange{StartIncluding: "1.0.0"},
		},
		{
			name: "等于某版本",
			expr: "= 2.5.0",
			want: CPERange{StartIncluding: "2.5.0", EndIncluding: "2.5.0"},
		},
		{
			name: "复合区间取交集",
			expr: ">= 1.0.0, <= 1.11.0",
			want: CPERange{StartIncluding: "1.0.0", EndIncluding: "1.11.0"},
		},
		{
			name: "有解析不了的片段时整条不可信",
			expr: "^2.0.0",
			want: CPERange{},
		},
		{
			name: "空区间",
			expr: "",
			want: CPERange{},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := ghsaRangeToCPERange(c.expr)
			if got != c.want {
				t.Errorf("区间 %q 转换错误:\n got %+v\nwant %+v", c.expr, got, c.want)
			}
		})
	}
}

// 변환된 CPE 구간을 기존 VersionInRange 로직이 정확히 판정할 수 있습니다.
//
// 이 항목이 가장 중요합니다: 변환된 경계는 cmpVersions의 비교 방향과 일치해야 합니다.
// （version_start_incl: version >= start；version_end_excl: version < end）。
func TestGhsaRangeToCPERangeSemanticsMatchVersionInRange(t *testing.T) {
	// "< 3.10.0" → 3.9.0은 영향받음, 3.10.0은 영향받지 않음.
	r := ghsaRangeToCPERange("< 3.10.0")
	if r.StartIncluding != "" || r.StartExcluding != "" {
		t.Fatalf("不该有下界: %+v", r)
	}
	if r.EndExcluding != "3.10.0" {
		t.Fatalf("上界应为排他 3.10.0: %+v", r)
	}
	// VersionInRange의 의미에 따라 수동으로 검산합니다.
	if !(cmpVersions("3.9.0", "3.10.0") < 0) {
		t.Error("3.9.0 应小于 3.10.0")
	}
	if !(cmpVersions("3.10.0", "3.10.0") >= 0) {
		t.Error("3.10.0 应等于 3.10.0（排他上界 → 不受影响）")
	}
	// ">= 1.0.0, <= 1.11.0" → 1.11.0은 영향을 받고, 1.11.1은 영향을 받지 않습니다.
	r2 := ghsaRangeToCPERange(">= 1.0.0, <= 1.11.0")
	if r2.StartIncluding != "1.0.0" || r2.EndIncluding != "1.11.0" {
		t.Fatalf("复合区间转换错误: %+v", r2)
	}
	if !(cmpVersions("1.11.0", "1.11.0") <= 0) {
		t.Error("1.11.0 应落在闭区间内")
	}
	if !(cmpVersions("1.11.1", "1.11.0") > 0) {
		t.Error("1.11.1 应超出闭区间")
	}
}

// 패키지 이름 → 역인덱스의 (vendor, product) 형태.
//
// 핵심: composer 패키지명은 `vendor/package`이고 CPE product는 단일 세그먼트입니다—
// 형태 변환을 하지 않으면 자산의 기술 핑거프린트와 영원히 매칭되지 않습니다.
func TestGhsaIndexRows(t *testing.T) {
	rows := ghsaIndexRows(GhsaPackage{Ecosystem: "composer", Name: "contao/core-bundle"})
	if len(rows) == 0 {
		t.Fatal("应产生索引行")
	}
	// vendor=contao product=core_bundle 형태가 반드시 있어야 합니다.
	found := false
	for _, r := range rows {
		if r.vendor == "contao" && r.product == "core_bundle" {
			found = true
		}
	}
	if !found {
		t.Errorf("应含 (contao, core_bundle) 形态，实际 %+v", rows)
	}
	// 하이픈 제거 형태(corebundle)도 있어야 합니다 — 기술 지문에 "Contao"라고 쓸 때 이를 최후 수단으로 사용합니다.
	foundCompact := false
	for _, r := range rows {
		if r.product == "corebundle" {
			foundCompact = true
		}
	}
	if !foundCompact {
		t.Errorf("应含 corebundle 形态，实际 %+v", rows)
	}
}

// 인덱스 형태는 기술 지문의 token과 매칭될 수 있어야 합니다(이것이 연동의 실제 판단 기준).
func TestGhsaIndexRowsMatchTechTokens(t *testing.T) {
	rows := ghsaIndexRows(GhsaPackage{Ecosystem: "composer", Name: "contao/core-bundle"})
	tech := techTokens("Contao 5.3")
	hit := false
	for _, r := range rows {
		for _, ct := range cpeTokens(r.product) {
			for _, t := range tech {
				if t == ct {
					hit = true
				}
			}
		}
	}
	if !hit {
		t.Errorf("GHSA 包 contao/core-bundle 应能与技术指纹 %v 匹配上", tech)
	}
}

// 단일 세그먼트 패키지명(슬래시 없음)도 인덱싱할 수 있어야 합니다.
func TestGhsaIndexRowsSingleSegment(t *testing.T) {
	rows := ghsaIndexRows(GhsaPackage{Ecosystem: "npm", Name: "lodash"})
	if len(rows) != 1 {
		t.Fatalf("单段包名应产生 1 行，实际 %d: %+v", len(rows), rows)
	}
	if rows[0].product != "lodash" {
		t.Errorf("product 应为 lodash，实际 %q", rows[0].product)
	}
}
