package server

import (
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

// v0.4.28 중복 호출 감지(PentAGI 메커니즘 자체 개발): 동일 도구+같은 입력 인자로 연속 ≥3회면 가로챕니다,
// 동일 문자열은 최대 2회 차단 후 허용하는 폴백; 입력값이 바뀌면 즉시 리셋.
func TestRepeatTracker(t *testing.T) {
	rt := newRepeatTracker()
	in := []byte(`{"url": "https://a.example.com/x"}`)

	if _, block := rt.observe("http_probe", in); block {
		t.Fatal("1st identical call must pass")
	}
	if _, block := rt.observe("http_probe", in); block {
		t.Fatal("2nd identical call must pass")
	}
	if _, block := rt.observe("http_probe", in); !block {
		t.Fatal("3rd identical call must be blocked")
	}
	if _, block := rt.observe("http_probe", in); !block {
		t.Fatal("4th identical call must be blocked (2nd block)")
	}
	if _, block := rt.observe("http_probe", in); block {
		t.Fatal("5th identical call must pass after block cap (avoid livelock)")
	}
	// 입력 매개변수 변경 → 초기화.
	if _, block := rt.observe("http_probe", []byte(`{"url": "https://b.example.com/y"}`)); block {
		t.Fatal("changed input must reset and pass")
	}
	// 도구 이름을 바꿔도 마찬가지로 재설정됩니다.
	if _, block := rt.observe("list_assets", []byte(`{"url": "https://b.example.com/y"}`)); block {
		t.Fatal("different tool must reset and pass")
	}
}

// 공백 차이는 중복 판정을 피해서는 안 됨(JSON 정규화).
func TestRepeatTrackerWhitespaceInsensitive(t *testing.T) {
	rt := newRepeatTracker()
	rt.observe("Bash", []byte(`{"command":"id"}`))
	rt.observe("Bash", []byte(`{ "command" : "id" }`))
	if _, block := rt.observe("Bash", []byte("{\n  \"command\": \"id\"\n}")); !block {
		t.Fatal("whitespace-only differences must count as identical")
	}
}

// v0.4.28 의도 소프트 예산: usage가 누적되어 상한에 도달하면 한 번만 알림; 상한에 도달하지 않으면 방해하지 않음; 비활성화하면 무효.
func TestIntentBudgetWatcher(t *testing.T) {
	in := 700
	out := 200

	var msgs []string
	steer := func(m string) error { msgs = append(msgs, m); return nil }
	w := intentBudgetWatcher(intentBudgetConfig{Enabled: true, Tokens: 1000}, steer, "test", time.Now(), nil)
	if w == nil {
		t.Fatal("watcher must be non-nil when enabled")
	}
	// 한도에 도달하지 않은 usage는 트리거되지 않음.
	w(db.Activity{Kind: "usage", InputTokens: &in, OutputTokens: &out})
	if len(msgs) != 0 {
		t.Fatalf("below budget must not steer, got %v", msgs)
	}
	// 한도에 도달하면 한 번 트리거됩니다.
	in2 := 1200
	w(db.Activity{Kind: "usage", InputTokens: &in2, OutputTokens: &out})
	if len(msgs) != 1 {
		t.Fatalf("crossing budget must steer once, got %d", len(msgs))
	}
	// 이후 usage에서는 더 이상 반복 알림하지 않는다.
	in3 := 1500
	w(db.Activity{Kind: "usage", InputTokens: &in3, OutputTokens: &out})
	if len(msgs) != 1 {
		t.Fatalf("must steer only once per intent, got %d", len(msgs))
	}
	// usage가 아닌 활동은 영향을 주지 않습니다.
	w(db.Activity{Kind: "tool_use"})

	// 비활성화 시 watcher를 생성하지 않는다.
	if intentBudgetWatcher(intentBudgetConfig{Enabled: false, Tokens: 1000}, steer, "test", time.Now(), nil) != nil {
		t.Fatal("disabled budget must return nil watcher")
	}
}

// 설정 읽기에 실패하면 기본값을 사용하고, 예산을 절대 하드 장애로 만들지 않습니다.
func TestIntentBudgetDefaults(t *testing.T) {
	c := intentBudgetFromPG(nil)
	if !c.Enabled || c.Tokens != defaultIntentBudgetTokens {
		t.Fatalf("nil pg must yield defaults, got %+v", c)
	}
}
