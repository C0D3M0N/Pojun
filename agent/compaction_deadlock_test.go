package agent

import (
	"testing"
	"time"
)

// Compactor.tryStart 자체 데드락.
//
// 회귀 배경(2026-10-21 실서비스 사고): planner는 23번째 계획 라운드 후 **영구적으로 멈췄습니다**——
// 새로운 의도 없음, planner 로그 없음, 서비스는 정상 실행 중. goroutine dump(SIGQUIT)가 제공하는
// 스택은:
//
//	Planner.Plan (planner.go:370)
//	  → Compactor.OnPlannerRound (compaction.go:179)
//	    → Compactor.tryStart (compaction.go:435)
//	      → Compactor.cooldownFor (compaction.go:444)
//	        → sync.Mutex.Lock   ← 영구 블로킹
//
// tryStart는 이미 c.mu를 보유하고 있지만, 락을 한 번 더 잡는 cooldownFor를 호출합니다. sync.Mutex는 재진입할 수 없습니다
// 재진입 → 자기 교착.
//
// 오랫동안 드러나지 않은 이유: 이 분기는 c.lastRun[expID]가 이미 존재해야 하는데, lastRun은 오직
// 압축 goroutine이 종료(finish)될 때 기록됩니다. 따라서 어떤 탐색의 **첫 번째** 압축은 문제없고, 압축
// 실행이 끝난 뒤의 **다음 라운드 계획**은 반드시 실패합니다.
//
// ctx 타임아웃이 왜 소용없는가: 데드락된 goroutine은 절대 반환되지 않고, ctx 취소도 효과가 없습니다.
// v0.3.61에서 계획 라운드에 추가한 실제 시간 상한은 따라서 사실상 무효입니다—증상(작업 무응답)은 같지만 근본 원인은
// 전혀 업스트림이 응답하지 않는 게 아닙니다. 서비스를 재시작하면 복구되어 이전에는 계속 업스트림/네트워크 문제로 오판했습니다.
func TestCompactorTryStartDoesNotSelfDeadlock(t *testing.T) {
	c := &Compactor{
		cooldown:    60 * time.Second,
		running:     map[int64]bool{},
		lastRun:     map[int64]time.Time{},
		consecFails: map[int64]int{},
	}
	const expID = int64(7)

	// 첫 번째: lastRun이 없어 쿨다운 분기에 도달하지 않으므로 정상적으로 점유에 성공해야 합니다.
	if !c.tryStart(expID) {
		t.Fatal("first tryStart must succeed")
	}
	c.finish(expID) // 압축 goroutine 종료 시뮬레이션: lastRun에 기록

	// 두 번째: lastRun이 이미 존재하고 쿨다운 창 안이면 → false를 반환해야 하며 교착 상태가 되면 안 됩니다.
	// goroutine + 타임아웃으로 '교착 상태 없음'을 단언합니다—교착 상태이면 이 테스트는 실패가 아니라 타임아웃됩니다,
	// 따라서 select로 명확한 정보를 제공합니다.
	done := make(chan bool, 1)
	go func() { done <- c.tryStart(expID) }()
	select {
	case got := <-done:
		if got {
			t.Error("tryStart must respect the cooldown and return false")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tryStart deadlocked: it called a lock-taking method while holding c.mu")
	}

	// 쿨다운 윈도가 지나면 다시 점유할 수 있어야 합니다(쿨다운 시간은 consecFails에 따라 백오프되며, 여기에는 실패 기록이 없습니다).
	c.lastRun[expID] = time.Now().Add(-2 * c.cooldown)
	done2 := make(chan bool, 1)
	go func() { done2 <- c.tryStart(expID) }()
	select {
	case got := <-done2:
		if !got {
			t.Error("tryStart must succeed after the cooldown expired")
		}
	case <-time.After(3 * time.Second):
		t.Fatal("tryStart deadlocked on the cooldown path")
	}
}

// 연속 실패는 쿨다운을 지수 백오프시키며(최대 30분), **두 번째 잠금을 도입하면 안 됩니다**.
func TestCompactorCooldownBackoff(t *testing.T) {
	c := &Compactor{
		cooldown:    60 * time.Second,
		running:     map[int64]bool{},
		lastRun:     map[int64]time.Time{},
		consecFails: map[int64]int{},
	}
	const expID = int64(1)
	// Locked 버전(유일한 잠금 진입점)을 직접 테스트합니다.
	c.consecFails[expID] = 0
	if got := c.cooldownForLocked(expID); got != 60*time.Second {
		t.Errorf("no failures → cooldown = %v, want 60s", got)
	}
	c.consecFails[expID] = 1
	if got := c.cooldownForLocked(expID); got != 120*time.Second {
		t.Errorf("1 failure → cooldown = %v, want 120s", got)
	}
	c.consecFails[expID] = 10
	if got := c.cooldownForLocked(expID); got != 30*time.Minute {
		t.Errorf("many failures → cooldown = %v, want 30m (capped)", got)
	}
}
