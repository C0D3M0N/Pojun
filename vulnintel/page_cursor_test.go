package vulnintel

import (
	"testing"
	"time"
)

// 페이지 수준 커서: NVD 동기화 창은 한 라운드에서 다 끝내기 어려울 만큼 클 수 있어, 커서를 '창' 단위로만 진행하면,
// 창 내 실패 시 창 전체를 재실행——커서가 같은 창에 계속 걸려 매 라운드가 헛돕니다.
//
// 실측(2026-10-21): NVD의 120일 윈도는 14만 건까지 도달(71페이지 × 약 17초 +
// 속도 제한 지연), 단일 라운드 30분의 MaxRuntime으로는 끝까지 실행할 수 없음; 커서가 2026-06-10에 멈춰 있음,
// 마지막 윈도가 반복적으로 타임아웃되어, 40만 건의 카탈로그가 14만 건까지 채워진 뒤 더는 채워지지 않습니다.
func TestPageCursorRoundTrip(t *testing.T) {
	winStart := time.Date(2026, 6, 9, 0, 0, 0, 0, time.UTC)
	raw := formatPageCursor(winStart, 10000)
	gotWin, gotIdx, ok := parsePageCursor(raw)
	if !ok {
		t.Fatalf("round trip failed: %q", raw)
	}
	if !gotWin.Equal(winStart) {
		t.Errorf("window = %v, want %v", gotWin, winStart)
	}
	if gotIdx != 10000 {
		t.Errorf("index = %d, want 10000", gotIdx)
	}
}

func TestParsePageCursorRejectsGarbage(t *testing.T) {
	cases := []string{
		"",
		"no-separator",
		"not-a-time|100",
		"2026-06-09T00:00:00Z|notanumber",
		"2026-06-09T00:00:00Z|-5",
		"|100",
	}
	for _, raw := range cases {
		if _, _, ok := parsePageCursor(raw); ok {
			t.Errorf("must reject %q", raw)
		}
	}
}

// 페이지 수준 커서의 윈도 시작점은 실제 윈도와 엄격히 같아야 한다——조금만 어긋나면 이전 윈도의
// 진행률이 다음 창에 덮어씌워짐(페이지 건너뛰기 = 데이터 누락).
func TestPageCursorWindowMustMatchExactly(t *testing.T) {
	winStart := time.Date(2026, 6, 9, 0, 0, 0, 0, time.UTC)
	raw := formatPageCursor(winStart, 2000)
	gotWin, _, ok := parsePageCursor(raw)
	if !ok {
		t.Fatal("parse failed")
	}
	other := winStart.AddDate(0, 0, 120)
	if gotWin.Equal(other) {
		t.Fatal("different windows must not compare equal")
	}
	// 같은 시각의 서로 다른 표현(UTC vs 로컬 시간대)도 일치시킬 수 있어야 합니다
	local := winStart.In(time.FixedZone("CST", 8*3600))
	rawLocal := formatPageCursor(local, 2000)
	gotLocal, _, ok := parsePageCursor(rawLocal)
	if !ok {
		t.Fatal("parse failed for local-zone cursor")
	}
	if !gotLocal.Equal(winStart) {
		t.Errorf("same instant in another zone must compare equal: %v vs %v", gotLocal, winStart)
	}
}
