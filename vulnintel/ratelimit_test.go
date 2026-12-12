package vulnintel

import (
	"context"
	"testing"
	"time"
)

// NVD 속도 제한 게이트: 메인 동기화와 고속 채널이 같은 쿼터를 공유합니다.
//
// 배경(2026-10-22 실측): NVD 익명 접근 속도 제한은 약 5회/30s이며, 속도 제한은 **출구별**
// IP 계**의——메인 동기화와 패스트 채널은 두 개의 독립 링크(서로 다른 조회 차원, 서로 다른 커서, 서로 다른
// goroutine), 하지만 같은 NVD를 호출하며, 각자 자기 속도로 페이지 간격을 계산해 합치면 초과한다.
// 실측 첫 실제 실행 빠른 경로: 0페이지에서 바로 "nvd rate limited", 한 페이지도 가져오지 못했습니다.
//
// 게이트는 프로세스 수준 싱글톤이며, 두 경로가 자동으로 서로 양보합니다.

// 토큰 버킷은 반드시 고정 간격으로 허용해야 합니다.
func TestRateLimiterSpacesRequests(t *testing.T) {
	l := &rateLimiter{interval: 60 * time.Millisecond}
	ctx := context.Background()

	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := l.allow(ctx); err != nil {
			t.Fatal(err)
		}
	}
	elapsed := time.Since(start)
	// 1번째는 즉시 통과시키고, 2·3번째는 각각 한 간격씩 대기 → 최소 2개 간격.
	if elapsed < 110*time.Millisecond {
		t.Errorf("三次请求只用了 %v，间隔未生效（应至少 ~120ms）", elapsed)
	}
}

// 게이트는 ctx로 취소될 수 있어야 한다——동기 시간 초과 후에도 토큰 대기에서 멈춰 있으면 안 된다.
func TestRateLimiterRespectsContextCancel(t *testing.T) {
	l := &rateLimiter{interval: 10 * time.Second}
	// 먼저 한 번 소모시켜 다음에는 10초를 기다리게 한다.
	_ = l.allow(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	t0 := time.Now()
	if err := l.allow(ctx); err == nil {
		t.Error("ctx 超时时 allow 应返回错误")
	}
	if elapsed := time.Since(t0); elapsed > 2*time.Second {
		t.Errorf("ctx 取消后仍等了 %v，应立即返回", elapsed)
	}
}

// 같은 클라이언트의 두 요청 사이에는 반드시 간격이 있어야 합니다(그렇지 않으면 속도 제한이 무의미해집니다).
func TestNvdClientFetchRespectsRateLimit(t *testing.T) {
	// 아주 짧은 간격으로 검증한다: 게이트는 프로세스 수준 싱글톤이고, 속도는 최초 사용 시 고정되며,
	// 따라서 여기서 속도를 바꿀 수는 없고, '실제로 대기열에 들어갔는지'만 검증할 수 있습니다.
	// 게이트 자체를 직접 테스트합니다: 연속 두 fetch 사이에는 최소 하나의 interval 간격이 있어야 합니다.
	l := nvdLimiter("")
	if l == nil {
		t.Fatal("限速闸门未初始化")
	}
	interval := l.interval
	if interval <= 0 {
		t.Fatalf("闸门间隔=%v，应为正数", interval)
	}
	// key가 없으면 반드시 익명 속도 제한(5회/30s)을 따라야 하며, 0이나 1ms여서는 안 된다.
	if interval < time.Second {
		t.Errorf("匿名访问的限速间隔=%v，应按 5 次/30s 推导（~6.5s）", interval)
	}
}

// API key가 있으면 속도 제한을 완화해야 합니다(50회/30s).
func TestPageDelayForKeyAndAnonymous(t *testing.T) {
	anon := PageDelayFor("")
	withKey := PageDelayFor("some-key")
	if anon <= withKey {
		t.Errorf("匿名间隔(%v)应大于带 key 的间隔(%v)", anon, withKey)
	}
	// 실측값: 익명 6.5s, key 사용 시 0.7s.
	if anon != 6500*time.Millisecond {
		t.Errorf("匿名间隔=%v，应为 6.5s（5 次/30s）", anon)
	}
	if withKey != 700*time.Millisecond {
		t.Errorf("带 key 间隔=%v，应为 0.7s（50 次/30s）", withKey)
	}
	// 빈 key는 익명과 동일합니다.
	if PageDelayFor("   ") != anon {
		t.Error("空白 key 应按匿名限速处理")
	}
}

// 도중에 API key를 바꾸면 속도 제한 간격을 반드시 재설정해야 함: 먼저 익명으로 실행된 프로세스는 UI에서 key를 구성한 후
// 재시작을 기다리지 말고 key가 포함된 속도로 즉시 동기화해야 합니다. 회귀 배경은 참조:
// docs/项目评估报告-2026-10-29.md P2（原 sync.Once 实现注释与行为不符）。
func TestNvdLimiterRebuildsOnKeyChange(t *testing.T) {
	first := nvdLimiter("")
	if first.interval != PageDelayFor("") {
		t.Fatalf("匿名闸门间隔=%v，应按匿名推导", first.interval)
	}
	second := nvdLimiter("audit-key")
	if second == first {
		t.Fatal("换 key 后应重建闸门实例")
	}
	if second.interval != PageDelayFor("audit-key") {
		t.Fatalf("带 key 闸门间隔=%v，应按 key 推导", second.interval)
	}
	// 같은 key를 다시 가져올 때는 반드시 인스턴스를 재사용해야 한다(메인 동기화와 고속 채널이 할당량을 공유하기 위한 전제).
	if again := nvdLimiter("audit-key"); again != second {
		t.Fatal("同 key 的两次获取应返回同一实例")
	}
}
