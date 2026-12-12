package agent

import (
	"context"
	"iter"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
)

// 스트림 유휴 워치독(v0.4.96, 내부 버전 v0.9.50 대조): LLM 게이트웨이에서 간헐적으로 「연결은 살아 있지만 더 이상 보내지 않음
// "바이트"의 단절—SDK의 읽기 루프는 순수 블로킹이며, Pojun 측의 기존 동일 provider 재시도는 오직 "미커밋
// 출력」 시 적용되며, 멈춘 스트림은 작업 타임아웃까지 계속 매달려 있다. 데코레이터는 채널 산출 간격을 모니터링: 초과 시
// idle에 아무 이벤트도 없음 → cancel 파생 context가 하위 스트림을 끊음 → 오류가 재시도 가능한 일시 장애로 버블링,
// task_llm의 재시도 계층이 담당합니다(norma fork 무변경).
//
// Complete는 별도 장식이 필요 없습니다——전체 타임아웃과 동기 반환이 있어 '매달려 있으면서 바이트를 주지 않는' 구간이 없습니다.

const defaultStreamIdleTimeout = 180 * time.Second

// WithStreamIdleWatchdog는 provider의 Stream 경로를 유휴 워치독으로 한 겹 감쌉니다.
// idle<=0이면 기본 180s를 사용합니다. provider 빌드 체인의 내부 계층(Retry 아래)에 데코레이션되며, 스트림 중단 오류
// 재시도 계층에서 일시적 장애로 재생합니다.
func WithStreamIdleWatchdog(prov llm.Provider, idle time.Duration) llm.Provider {
	if idle <= 0 {
		idle = defaultStreamIdleTimeout
	}
	return &idleWatchdogProvider{inner: prov, idle: idle}
}

type idleWatchdogProvider struct {
	inner llm.Provider
	idle  time.Duration
}

func (w *idleWatchdogProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		// 와치독 ctx: cancel 후 하위 스트림 읽기가 즉시 오류로 종료됩니다.
		wctx, wcancel := context.WithCancel(ctx)
		defer wcancel()

		var last activityStamp
		last.store(time.Now())
		done := make(chan struct{})
		var closeOnce sync.Once
		defer closeOnce.Do(func() { close(done) })

		go func() {
			ticker := time.NewTicker(w.idle / 4)
			defer ticker.Stop()
			for {
				select {
				case <-done:
					return
				case <-wctx.Done():
					return
				case <-ticker.C:
					if time.Since(last.load()) >= w.idle {
						wcancel() // 하위 스트림 연결을 끊으면 → inner가 타임아웃 오류를 반환
						return
					}
				}
			}
		}()

		inner := w.inner.Stream(wctx, req)
		for ev, err := range inner {
			last.store(time.Now())
			if !yield(ev, err) {
				return
			}
			if err != nil {
				return
			}
		}
	}
}

func (w *idleWatchdogProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	return w.inner.Complete(ctx, req)
}

// activityStamp는 동시성 안전한 최근 활동 타임스탬프(watchdog goroutine과 스트림 소비 측이 각각 한쪽 끝을 보유).
type activityStamp struct {
	mu sync.Mutex
	t  time.Time
}

func (a *activityStamp) store(t time.Time) {
	a.mu.Lock()
	a.t = t
	a.mu.Unlock()
}

func (a *activityStamp) load() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.t
}
