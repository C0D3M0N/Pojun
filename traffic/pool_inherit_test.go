package traffic

import (
	"fmt"
	"testing"
)

// 저장 풀은 헬스 상태를 0으로 초기화할 수 없습니다: 같은 URL의 항목은 연속 실패 횟수와 서킷 브레이커 기간을 상속해야 합니다,
// 그렇지 않으면 페이지에서 저장할 때마다 죽은 프록시가 되살아납니다(내부 57e1e814 포팅).
func TestSetPoolInheritsBreakState(t *testing.T) {
	s := &selector{}
	entries := []PoolEntry{{URL: "http://a:1", Name: "a", Enabled: true}}
	if err := s.SetPool(entries, "round_robin"); err != nil {
		t.Fatal(err)
	}
	// 5회 연속 실패 → 10분 서킷 브레이크.
	for i := 0; i < breakAfterFails; i++ {
		s.ReportResult("http://a:1", false)
	}
	if s.Available() != 0 {
		t.Fatal("连败 5 次后应熔断")
	}
	// 같은 풀을 다시 푸시(페이지 저장 1회): 서킷 브레이커는 여전히 있어야 함.
	if err := s.SetPool(entries, "round_robin"); err != nil {
		t.Fatal(err)
	}
	if s.Available() != 0 {
		t.Fatal("保存池后熔断状态丢失（死代理复活）")
	}
	st := s.Status()
	if len(st) != 1 || st[0].BreakRemaining <= 0 {
		t.Fatalf("Status 应带熔断剩余时间，得到 %+v", st)
	}
	// URL을 바꾼 새 항목은 이전 상태를 상속하지 않습니다.
	if err := s.SetPool([]PoolEntry{{URL: "http://b:2", Name: "b", Enabled: true}}, "round_robin"); err != nil {
		t.Fatal(err)
	}
	if s.Available() != 1 {
		t.Fatal("新 URL 条目不应继承旧条目的熔断")
	}
}

// SetProxyPool은 동일한 selector를 제자리에서 갱신해야 한다: 새로 만들면 sticky_host_random의
// 고정된 관계가 모두 유실되어, 같은 대상을 한 번 저장할 때마다 출구가 바뀝니다.
func TestSetProxyPoolInPlaceKeepsSticky(t *testing.T) {
	tr := &Traffic{}
	entries := []PoolEntry{
		{URL: "http://a:1", Name: "a", Enabled: true},
		{URL: "http://b:2", Name: "b", Enabled: true},
	}
	if err := tr.SetProxyPool(entries, "sticky_host_random"); err != nil {
		t.Fatal(err)
	}
	first := tr.ProxyPoolPick("example.com:443")
	// 한 번의 풀(동일한 항목 배치)을 저장한다.
	if err := tr.SetProxyPool(entries, "sticky_host_random"); err != nil {
		t.Fatal(err)
	}
	second := tr.ProxyPoolPick("example.com:443")
	if first != second {
		t.Fatalf("保存池后 sticky 绑定丢失: %s -> %s", first, second)
	}
}

// ValidateProxyURL은 일괄 정규화합니다: 루트 경로 끝 슬래시 제거, scheme 소문자화,
// "http://a:1/"와 "http://a:1"는 풀에서 반드시 같은 항목이어야 합니다.
func TestValidateProxyURLNormalizes(t *testing.T) {
	u, err := ValidateProxyURL("HTTP://a:1/")
	if err != nil {
		t.Fatal(err)
	}
	if got := u.String(); got != "http://a:1" {
		t.Fatalf("got %q want http://a:1", got)
	}
	u2, err := ValidateProxyURL("http://a:1")
	if err != nil {
		t.Fatal(err)
	}
	if u.String() != u2.String() {
		t.Fatalf("尾斜杠归一失败: %q vs %q", u.String(), u2.String())
	}
}

// sticky_host_random 바인딩 테이블 소프트 상한: maxHostPick을 초과하면 전체를 비우고 다시 고정하여 더 이상 무한히 증가하지 않습니다.
func TestCapHostPick(t *testing.T) {
	s := &selector{}
	for i := 0; i <= maxHostPick; i++ {
		s.hostPick.Store(fmt.Sprintf("host-%d.example.test", i), "http://a:1")
	}
	// 다음 쓰기가 4096 샘플링 임계값을 넘도록 합니다.
	for s.hostPickCount.Load()%4096 != 4095 {
		s.hostPickCount.Add(1)
	}
	s.hostPick.Store("trigger.example.test", "http://a:1")
	s.capHostPick()
	n := 0
	s.hostPick.Range(func(_, _ any) bool { n++; return true })
	if n != 0 {
		t.Fatalf("超过软上限后绑定表应清空，剩 %d 条", n)
	}
}
