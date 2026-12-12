package server

import (
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

// v0.4.92 예산 강화: nudge에 숫자 포함 / duration 차원 / hard 모드 설정됨.

func int64p(v int64) *int { x := int(v); return &x }

// token 예산이 한도에 도달: nudge에는 사용/상한 숫자가 반드시 포함되어야 함; hard 모드는 onHard를 트리거.
func TestIntentBudgetWatcherTokenNumbers(t *testing.T) {
	var steered string
	var hard atomic.Bool
	w := intentBudgetWatcher(intentBudgetConfig{Enabled: true, Tokens: 1000, Minutes: 0, HardMode: true},
		func(msg string) error { steered = msg; return nil },
		"test", time.Now(), func() { hard.Store(true) })
	if w == nil {
		t.Fatal("watcher 不应为 nil")
	}
	w(db.Activity{Kind: "usage", InputTokens: int64p(900)}) // 한도 미달: 트리거 안 됨
	if steered != "" || hard.Load() {
		t.Fatal("未到顶不应触发")
	}
	w(db.Activity{Kind: "usage", InputTokens: int64p(1200)}) // 한도 도달
	if !strings.Contains(steered, "1200") || !strings.Contains(steered, "1000") {
		t.Fatalf("nudge 应带已用/上限数字: %q", steered)
	}
	if !hard.Load() {
		t.Fatal("hard 模式应触发 onHard")
	}
	// 두 번째 usage에서는 steer를 반복하지 않음(1회 기준)
	steered = ""
	w(db.Activity{Kind: "usage", InputTokens: int64p(2000)})
	if steered != "" {
		t.Fatalf("应只提醒一次: %q", steered)
	}
}

// 벽시계 차원: startedAt이 minutes보다 이르면 → steer + hard 설정.
func TestIntentBudgetWatcherDuration(t *testing.T) {
	var steered string
	var hard atomic.Bool
	w := intentBudgetWatcher(intentBudgetConfig{Enabled: true, Tokens: 0, Minutes: 5, HardMode: true},
		func(msg string) error { steered = msg; return nil },
		"test", time.Now().Add(-6*time.Minute), func() { hard.Store(true) })
	w(db.Activity{Kind: "usage", InputTokens: int64p(1)})
	if !strings.Contains(steered, "5 分钟") || !hard.Load() {
		t.Fatalf("墙钟预算应触发: %q hard=%v", steered, hard.Load())
	}
}

// soft 모드: 상한에 도달하면 steer만 하고 플래그를 설정하지 않는다.
func TestIntentBudgetWatcherSoftMode(t *testing.T) {
	var hard atomic.Bool
	w := intentBudgetWatcher(intentBudgetConfig{Enabled: true, Tokens: 1000, HardMode: false},
		func(string) error { return nil }, "test", time.Now(), func() { hard.Store(true) })
	w(db.Activity{Kind: "usage", InputTokens: int64p(5000)})
	if hard.Load() {
		t.Fatal("soft 模式不应置位 hard")
	}
}

// hard 모드에서 steerHooks는 마무리 도구가 아닌 도구(http_request)를 차단하고, 쓰기 반영 계열(record_fact)은 통과시킨다.
func TestBudgetHardBlocksNonSettlementTools(t *testing.T) {
	var hard atomic.Bool
	hard.Store(true)
	h := steerHooks{
		budgetHard:    &hard,
		budgetLimit:   1000,
		budgetMinutes: 10,
		drain:         func() (string, bool) { return "", false },
	}
	blocked, msg, _ := h.PreToolUse(t.Context(), "http_request", []byte(`{}`))
	if !blocked || !strings.Contains(msg, "预算已耗尽") {
		t.Fatalf("hard 模式应拦截 http_request: blocked=%v msg=%q", blocked, msg)
	}
	blocked2, msg2, _ := h.PreToolUse(t.Context(), "record_fact", []byte(`{}`))
	if blocked2 {
		t.Fatalf("写回类应放行: %q", msg2)
	}
	// 미설정: 차단하지 않음
	h2 := h
	h2.budgetHard = &atomic.Bool{}
	if b, _, _ := h2.PreToolUse(t.Context(), "http_request", []byte(`{}`)); b {
		t.Fatal("未置位不应拦截")
	}
}
