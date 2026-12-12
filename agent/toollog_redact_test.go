package agent

import (
	"strings"
	"testing"
)

// v0.4.37부터 활동 로그의 명령 요약은 원문을 유지합니다(1차 증거는 추적 가능해야 하며, 더 이상 마스킹하지 않습니다).
func TestCmdHeadKeepsPlaintext(t *testing.T) {
	cases := []struct {
		in      string
		wantHas string
	}{
		{"sshpass -p 'dolphin!@#' ssh root@10.0.0.1", "dolphin!@#"},
		{"mysql -uroot -p'S3cret!' -h127.0.0.1", "S3cret!"},
		{"curl -H 'Authorization: Bearer abc123XYZ' http://x", "abc123XYZ"},
	}
	for _, c := range cases {
		got := cmdHead(c.in)
		if !strings.Contains(got, c.wantHas) {
			t.Errorf("命令原文被改写: in=%q got=%q want含 %q", c.in, got, c.wantHas)
		}
	}
}

// 요약은 첫 줄만 가져와 길이를 제한해, 여러 줄 스크립트 전체가 활동 스트림에 기록되는 것을 막습니다.
func TestCmdHeadFirstLineAndTruncate(t *testing.T) {
	got := cmdHead("echo one\necho two")
	if strings.Contains(got, "echo two") || !strings.Contains(got, "echo one") {
		t.Fatalf("cmdHead must keep only first line, got %q", got)
	}
	long := strings.Repeat("A", 200)
	got = cmdHead(long)
	if !strings.HasSuffix(got, "…") || len([]rune(got)) > 97 {
		t.Fatalf("cmdHead must truncate with ellipsis, got len=%d", len([]rune(got)))
	}
}
