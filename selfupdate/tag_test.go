package selfupdate

import "testing"

// 버전 번호의 두 가지 표기(v 포함/v 미포함)는 서로 변환 가능해야 한다—Release tag는 v0.3.23,
// 바이너리에 주입된 버전 번호는 0.3.23이며, 어시스턴트가 후자를 기준으로 조회하면 404가 발생합니다.
func TestAlternateTag(t *testing.T) {
	cases := map[string]string{
		"v0.3.23": "0.3.23",
		"0.3.23":  "v0.3.23",
		"v1.0.0":  "1.0.0",
		"1.0.0":   "v1.0.0",
	}
	for in, want := range cases {
		if got := alternateTag(in); got != want {
			t.Errorf("alternateTag(%q)=%q，期望 %q", in, got, want)
		}
	}
}

// ValidVersionTag는 hostd /self-upgrade의 유일한 인자 검증이므로 꼼수는 반드시 차단해야 합니다.
func TestValidVersionTag(t *testing.T) {
	ok := []string{"0.3.23", "v0.3.23", "1.0.0"}
	for _, s := range ok {
		if !ValidVersionTag(s) {
			t.Errorf("%q 应被接受", s)
		}
	}
	bad := []string{"", "latest", "0.3", "0.3.23.4", "../etc/passwd", "0.3.23;id", "v0.3.23\n"}
	for _, s := range bad {
		if ValidVersionTag(s) {
			t.Errorf("%q 应被拒绝", s)
		}
	}
}
