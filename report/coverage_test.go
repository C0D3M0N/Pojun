package report

import (
	"strings"
	"testing"
)

func TestMarkdownCoverageSection(t *testing.T) {
	md := Markdown(Input{
		Title: "t",
		Coverage: &CoverageSection{
			Assets: 10, Tested: 3, Findings: 1,
			Rows: []CoverageRow{{Dimension: "권한 초과/미인가", AssetType: "service", Untested: 5, Samples: "a.example.com"}},
			Note: "미검사 ≠ 취약점",
		},
	})
	for _, want := range []string{"## 포함 범위 및 제외", "범위 내 자산: **10**", "도달함: **3**", "권한 초과/미인가", "service", "5", "a.example.com", "미검사 ≠ 취약점"} {
		if !strings.Contains(md, want) {
			t.Fatalf("markdown missing %q:\n%s", want, md)
		}
	}
}
