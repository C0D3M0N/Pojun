package db

import (
	"strings"
	"testing"
)

// 위치 키는 신원이 될 수 없습니다: endpoint / param은 반드시 약한 키(rank 99)여야 합니다,
// 그렇지 않으면 동일 자산의 서로 다른 취약점이 같은 취약점으로 판정되어 같은 행에 병합된다.
func TestStrongFindingKeyRankEndpointAndParamAreWeak(t *testing.T) {
	for _, kind := range []string{FindingKeyEndpoint, FindingKeyParam} {
		if got := strongFindingKeyRank(kind); got != 99 {
			t.Fatalf("strongFindingKeyRank(%q)=%d，期望 99（弱键）", kind, got)
		}
	}
	for kind, want := range map[string]int{
		FindingKeyRoot:   1,
		FindingKeyCVE:    2,
		FindingKeyLegacy: 5,
	} {
		if got := strongFindingKeyRank(kind); got != want {
			t.Fatalf("strongFindingKeyRank(%q)=%d，期望 %d", kind, got, want)
		}
	}
}

// 베어 자산 기본 주소는 엔드포인트 키를 만들지 않음: '모두 이 사이트에 있음' 때문에 서로 다른 취약점을 하나로 합치면 안 됨.
func TestFindingDedupKeysDropsRootEndpoint(t *testing.T) {
	in := RecordFindingInput{
		VulnClass: "信息泄露",
		Name:      "订单越权",
		Summary:   "目标 http://203.0.113.10:8080 上可越权读取他人订单",
	}
	for _, k := range FindingDedupKeys(in, "") {
		if k.Kind == FindingKeyEndpoint {
			t.Fatalf("根路径不应生成端点键，得到 %q", k.Key)
		}
		if k.Kind == FindingKeyParam {
			t.Fatalf("根路径不应生成参数键，得到 %q", k.Key)
		}
	}
}

// 비루트 경로에서도 엔드포인트 키를 생성하지만, 중복 알림(약한 키)에만 사용됩니다.
func TestFindingDedupKeysKeepsNonRootEndpoint(t *testing.T) {
	in := RecordFindingInput{
		VulnClass: "信息泄露",
		Name:      "调试端点泄露",
		Summary:   "GET http://203.0.113.10:8080/debug 未授权返回数据库凭据",
	}
	var found bool
	for _, k := range FindingDedupKeys(in, "") {
		if k.Kind == FindingKeyEndpoint && k.Key == "endpoint:203.0.113.10:8080/debug" {
			found = true
		}
	}
	if !found {
		t.Fatalf("非根路径应生成端点键，得到 %+v", FindingDedupKeys(in, ""))
	}
}

// 해석할 수 없는 'URL'은 신원을 구성하지 않으며 원문 소문자로 폴백하지도 않습니다.
func TestNormalizeFindingEndpointRejectsMalformed(t *testing.T) {
	if got := normalizeFindingEndpoint("http://203.0.113.10:8080（说明文字"); got != "" {
		t.Fatalf("解析失败的 URL 应返回空，得到 %q", got)
	}
	// 유효한 URL은 여전히 정상 정규화됩니다
	if got := normalizeFindingEndpoint("http://203.0.113.10:8080/debug/"); got != "203.0.113.10:8080/debug" {
		t.Fatalf("合法 URL 归一错误，得到 %q", got)
	}
}

// URL 추출은 전각 문장 부호를 제외해야 하며, 설명 텍스트를 URL에 삼켜 넣으면 안 됩니다.
func TestFindingDedupKeysFullWidthPunctuation(t *testing.T) {
	cases := []struct{ evidence, want string }{
		{
			evidence: "目标 http://203.0.113.10:8080/debug（说明文字）返回凭据",
			want:     "endpoint:203.0.113.10:8080/debug",
		},
		{
			evidence: "目标 http://203.0.113.10:8080/debug，随后",
			want:     "endpoint:203.0.113.10:8080/debug",
		},
	}
	for _, c := range cases {
		in := RecordFindingInput{VulnClass: "信息泄露", Name: "x", Evidence: c.evidence}
		var got string
		for _, k := range FindingDedupKeys(in, "") {
			if k.Kind == FindingKeyEndpoint {
				got = k.Key
			}
		}
		if got != c.want {
			t.Fatalf("evidence=%q 得到端点键 %q，期望 %q", c.evidence, got, c.want)
		}
	}
}

// 근본 원인 키는 명시적 신원 선언입니다: 너무 짧거나 일반적인 단어는 허용하지 않습니다(없는 편이 낫습니다).
func TestNormalizeRootCauseKeyRejectsGeneric(t *testing.T) {
	for _, raw := range []string{"", "x", "ssrf", "xss", "vuln", "unknown"} {
		if got := normalizeRootCauseKey(raw); got != "" {
			t.Fatalf("normalizeRootCauseKey(%q)=%q，期望空", raw, got)
		}
	}
	for _, raw := range []string{"jwt-alg-none", "idor-order-owner", "ssrf-menu-image-url"} {
		if got := normalizeRootCauseKey(raw); got == "" {
			t.Fatalf("normalizeRootCauseKey(%q) 不应为空", raw)
		}
	}
}

// findingLocator(지문의 위치 구성요소)에도 구두점 설명을 넣으면 안 된다.
func TestFindingLocatorRejectsMalformedURL(t *testing.T) {
	in := RecordFindingInput{
		VulnClass: "信息泄露",
		Name:      "x",
		Evidence:  "http://203.0.113.10:8080（说明",
	}
	if got := findingLocator(in); strings.Contains(got, "（") || strings.Contains(got, "说明") {
		t.Fatalf("findingLocator 不应把标点说明写进指纹位置，得到 %q", got)
	}
}
