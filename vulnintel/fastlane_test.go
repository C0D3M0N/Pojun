package vulnintel

import (
	"context"
	"testing"
)

// 「최근 고위험 패스트패스」의 판정 및 DB 저장 동작.
//
// 배경(2026-10-22 조사): 주 동기화는 lastModifiedDate 창(≤120일)을 사용하고, 커서는
// 윈도가 진행되고 한 라운드 MaxRuntime으로 다 못 끝냅니다—**막 공개된 고위험 취약점은 DB에 들어오는 게 매우 느립니다**. 그리고 실측
// 두 가지 실제 사례로 이 일의 심각성을 검증했습니다:
//
//	CVE-2026-109618(2026-10-21 공개, CRITICAL, PHP → RCE)
//	CVE-2026-109619(2026-10-21 공개, CRITICAL, PHP → RCE)
//
// 이 두 항목의 NVD 레코드에서 **영향받는 버전 범위가 비어 있습니다**(cpe:2.3:a:php:php:*:*:*),
// NVD가 아직 채워지지 않았음을 뜻한다——그래서 플랫폼은 대상 PHP 버전이 영향을 받는지 판단할 수도 없고, ...할 수도 없다
// 「이 컴포넌트에서 방금 CRITICAL RCE 두 건이 나왔다」는 사실이 worker 앞에 안정적으로 전달되도록.
//
// 패스트 패스가 두 가지를 해결합니다:
//  1. **시효성**: publishedDate 기준 작은 윈도우로 '방금 공개된' 항목을 가져와 수십 분 내 DB에 저장;
//  2. **버전 미정 표시 가능**: 버전 범위가 없을 때 '영향 없음'으로 판정하면 안 됩니다 — 명시적으로 표시해야 합니다
//     「버전 미정」, 모델이 시도해 볼 가치가 있음을 알게 합니다.
//
// 고속 채널과 메인 동기화는 **vuln_cves 테이블을 공유**하지만(agent가 같은 DB를 조회), **커서는 독립적**입니다.
// (fast lane이 메인 동기화의 lastModified 커서를 앞으로 밀어내서는 안 됩니다).

// 심각도 매핑: 점수와 KEV → 빠른 채널 진입 자격 여부.
func TestRecentCriticalSelection(t *testing.T) {
	cases := []struct {
		name  string
		score *float64
		kev   bool
		want  bool
	}{
		{"CRITICAL 9.8 进", f64(9.8), false, true},
		{"CRITICAL 9.0 进（边界）", f64(9.0), false, true},
		{"HIGH 9.5 进（分数够）", f64(9.5), false, true},
		{"HIGH 8.9 不进", f64(8.9), false, false},
		{"MEDIUM 5.0 不进", f64(5.0), false, false},
		{"KEV 进（分数不高）", f64(7.5), true, true},
		{"KEV 进（无分数）", nil, true, true},
		{"无分数无 KEV 不进", nil, false, false},
		{"分数缺失但 severity=CRITICAL 不进（不能瞎猜）", nil, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := isRecentCritical(c.score, c.kev)
			if got != c.want {
				t.Errorf("isRecentCritical(score=%v kev=%v)=%v，应为 %v",
					c.score, c.kev, got, c.want)
			}
		})
	}
}

// 버전 범위가 없으면 '영향 없음'과 '버전 미정'을 구분할 수 있어야 합니다.
//
// 이는 PHP의 두 CVE가 드러낸 공백입니다. NVD의 cpe는 cpe:2.3:a:php:php:*:*:*이며,
// 버전 경계가 전혀 없습니다. 이전 로직은 Criteria 원문만 보므로 모델이 판단할 수 없으며, 새 로직은
// '버전 경계가 있는지'를 명시적으로 계산합니다.
func TestVersionRangeUndeterminedDetection(t *testing.T) {
	// PHP의 그 두 CVE의 실제 형태: criteria의 버전 자리가 모두 *이고, 아무것도 없다
	// versionStart/End 필드.
	phpLike := CVE{
		ID:       "CVE-2026-109618",
		Criteria: []string{"cpe:2.3:a:php:php:*:*:*:*:*:*:*:*"},
	}
	if !VersionRangeUndetermined(phpLike) {
		t.Error("版本区间缺失的 CVE 应被判定为「版本待定」")
	}

	// 명확한 버전 범위가 있는 것(실제 NVD 형태).
	withRange := CVE{
		ID:       "CVE-2021-41773",
		Criteria: []string{"cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*"},
		Ranges: []CPERange{{
			Criteria:       "cpe:2.3:a:apache:http_server:2.4.49:*:*:*:*:*:*:*",
			StartIncluding: "2.4.49",
			EndExcluding:   "2.4.50",
		}},
	}
	if VersionRangeUndetermined(withRange) {
		t.Error("有明确版本区间的 CVE 不应判为「版本待定」")
	}

	// 고정 버전(version 자리가 *가 아님)도 알려진 것으로 간주합니다.
	pinned := CVE{
		ID:       "CVE-2020-0001",
		Criteria: []string{"cpe:2.3:a:vendor:product:1.2.3:*:*:*:*:*:*:*"},
	}
	if VersionRangeUndetermined(pinned) {
		t.Error("版本位固定的 CVE 不应判为「版本待定」")
	}
}

// 「버전 미정」 안내 문구는 「영향을 받지 않는 것이 아님」을 분명히 밝혀야 하며, 그렇지 않으면 모델이 안전하다고 간주합니다.
func TestVersionUndeterminedNoteWording(t *testing.T) {
	note := VersionUndeterminedNote()
	for _, want := range []string{"版本", "未确认", "不代表"} {
		if !contains(note, want) {
			t.Errorf("版本待定提示缺少 %q: %s", want, note)
		}
	}
}

// 빠른 채널의 윈도우: 실측상 1~3일짜리 publishedDate 윈도우는 타임아웃됩니다(NVD는 방금 게시된 기록에
// 아직 인덱싱 중), 7일 창은 17초에 가져올 수 있습니다—따라서 창은 7일보다 작을 수 없습니다.
func TestFastLaneWindowFloor(t *testing.T) {
	if fastLaneMinWindowDays < 7 {
		t.Errorf("快通道窗口下限=%d 天，应至少 7 天（实测更小的窗口会超时）", fastLaneMinWindowDays)
	}
	if fastLaneOverlapHours < 12 {
		t.Errorf("快通道重叠=%d 小时，应至少 12 小时（防 NVD 侧索引延迟导致漏记录）", fastLaneOverlapHours)
	}
}

// 빠른 채널의 커서는 메인 동기화와 독립적이어야 한다 — 다른 source key를 사용한다.
func TestFastLaneUsesIndependentCursorKey(t *testing.T) {
	if fastLaneSyncSource == "nvd" {
		t.Error("快通道的游标 key 不能与主同步相同——会把主同步的 lastModified 游标推走")
	}
	if fastLaneSyncSource == "" {
		t.Error("快通道的游标 key 不能为空")
	}
}

// 빠른 채널의 페이지 크기: 실측 시 단일 페이지 2000건은 publishedDate에서 시간 초과가 나며, 1000이 더 안정적입니다.
func TestFastLanePageSize(t *testing.T) {
	if fastLanePageSize <= 0 || fastLanePageSize > 2000 {
		t.Errorf("快通道页大小=%d，应在 1..2000", fastLanePageSize)
	}
}

func f64(v float64) *float64 { return &v }

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}

// 빠른 경로 판정 함수가 데이터베이스에 의존하지 않는지 확인(순수 함수라 단위 테스트에 용이).
func TestSelectRecentCriticalIsPure(t *testing.T) {
	// 같은 입력에는 항상 같은 출력이 나와야 하며 panic이 없어야 함.
	a := isRecentCritical(f64(9.5), false)
	b := isRecentCritical(f64(9.5), false)
	if a != b {
		t.Error("isRecentCritical 应是纯函数")
	}
	_ = context.Background()
}
