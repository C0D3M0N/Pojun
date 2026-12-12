package vulnintel

import (
	"context"
	"sync"
	"time"
)

// NVD 속도 제한 게이트: 메인 동기화와 빠른 채널이 **동일한** 할당량을 공유합니다.
//
// ## 왜 필요한가
//
// NVD의 속도 제한은 **아웃바운드 IP 기준**이며 클라이언트 기준이 아닙니다: 익명 약 5회/30s, key가 있으면
// 약 50회/30초. 메인 동기화와 고속 채널은 두 개의 독립적인 경로입니다(서로 다른 조회 차원, 서로 다른
// 커서, 서로 다른 goroutine), 그러나 이들은 **같은 NVD**를 두드립니다——각자 자신의 속도로
// 페이지 간격을 계산하면 합쳐서 초과합니다.
//
// 실측(2026-10-22, 최초 실제 실행 빠른 채널): 메인 동기화 90s 시작, 빠른 채널 120s 시작,
// 30초 차이뿐인데 → 빠른 채널은 0페이지에서 "nvd rate limited"가 되어 한 페이지도 못 가져옴.
//
// 시작 시간을 엇갈리게 하는 것은 완화만 될 뿐 근본 해결은 아닙니다(주 동기화 1회 30분, 빠른 채널 30분 1회,
// 조만간 다시 부딪힙니다). 진짜 해결해야 할 것은 '두 링크가 할당량을 공유'한다는 점입니다.
//
// ## 메커니즘
//
// 프로세스 수준 토큰 버킷: PageDelay밀리초마다 토큰 하나를 통과시키고, 요청 전에 하나를 가져간다.
// 버킷 속도는 API key를 기준으로 산출됩니다(key 있음 50회/30s, key 없음 5회/30s).
//
// 두 링크가 동일한 버킷 인스턴스를 공유하므로 자동으로 서로 양보합니다 — 어떤 조정 로직도 필요 없습니다.

// rateLimiter는 간단한 토큰 버킷입니다(고정 간격으로 통과시킴).
type rateLimiter struct {
	mu       sync.Mutex
	interval time.Duration
	next     time.Time
}

// allow는 요청 하나를 한 번 통과시킬 수 있을 때까지 블록한다.
func (l *rateLimiter) allow(ctx context.Context) error {
	l.mu.Lock()
	now := time.Now()
	if l.next.IsZero() || l.next.Before(now) {
		l.next = now
	}
	wait := l.next.Sub(now)
	l.next = l.next.Add(l.interval)
	l.mu.Unlock()
	if wait <= 0 {
		return nil
	}
	t := time.NewTimer(wait)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// nvdLimiter는 프로세스 수준의 NVD 속도 제한 게이트입니다.
//
// 속도는 **현재 적용 중인 API key**를 기준으로 산출됩니다: 메인 동기화와 고속 채널은 요청마다 각자의
// client가 동일한 key(동일한 설정)를 가져오면, key가 변하지 않을 때 동일한 게이트 인스턴스를 재사용—.
// 두 경로가 자연스럽게 서로 양보합니다. key가 바뀌면(예: 먼저 익명으로 실행한 뒤 UI에서 key 설정)
// 그러면 새 key로 재구성되며, 프로세스 재시작 후 상태와 동일합니다.
//
// 재구성은 간격만 교체합니다. 이전 인스턴스에서 대기 중인 요청은 기존 타이머에 따라 자연스럽게 종료되며 중단되지 않습니다.
var (
	nvdLimiterMu   sync.Mutex
	nvdLimiterKey  string
	nvdLimiterInst *rateLimiter
)

// nvdLimiter returns the process-wide NVD rate limiter, rebuilding it when
// the configured API key changes.
func nvdLimiter(apiKey string) *rateLimiter {
	nvdLimiterMu.Lock()
	defer nvdLimiterMu.Unlock()
	if nvdLimiterInst == nil || nvdLimiterKey != apiKey {
		nvdLimiterKey = apiKey
		nvdLimiterInst = &rateLimiter{interval: PageDelayFor(apiKey)}
	}
	return nvdLimiterInst
}

// waitNvdSlot blocks until this request may proceed under the shared NVD
// rate limit.
//
// 이 대기는 **매 요청 전에** 발생하므로, 메인 동기화와 패스트 채널은 자연스럽게 서로 양보함.
func (c *NvdClient) waitNvdSlot(ctx context.Context) error {
	return nvdLimiter(c.APIKey).allow(ctx)
}
