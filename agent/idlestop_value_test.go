package agent

import (
	"strings"
	"testing"
	"time"
)

func TestValueScoreExtendsIdleThreshold(t *testing.T) {
	fw := &fakeWrites{}
	s := newIdleStopper(fw.get)
	ageStopper(s, time.Hour)
	// 심층 검증 동작: audit_finding이 가치 점수를 [2,5)에 떨어뜨리면 → 임계값을 5라운드로 연장합니다.
	s.observeTool("audit_finding", []byte(`{"finding_id":1}`), false)

	// 4라운드 쓰기 없이도 아직 끝내면 안 됨(임계값이 가치 점수로 5까지 연장됨).
	for i := 0; i < 4; i++ {
		s.advance()
		if prevent, _ := s.peek(); prevent {
			t.Fatalf("高价值方向第 %d 轮就被收场（应延到 %d 轮）", i+1, idleStopHighRounds)
		}
	}
	s.advance()
	if prevent, reason := s.peek(); !prevent {
		t.Fatalf("到延长阈值 %d 轮应收场", idleStopHighRounds)
	} else if !strings.Contains(reason, "价值分") {
		t.Errorf("收场原因应带价值分: %q", reason)
	}
}

func TestValueScoreHighExtendsToMax(t *testing.T) {
	s := newIdleStopper(nil)
	ageStopper(s, time.Hour)
	for i := 0; i < 5; i++ {
		s.observeTool("report_finding", []byte(`{"severity":"critical","verification_strategy":"poc_replay"}`), false)
	}
	for i := 0; i < idleStopMaxRounds; i++ {
		s.advance()
	}
	// 7라운드에 이르러서야 종료; 앞선 6라운드는 조기 종료되면 안 됨.
	s.mu.Lock()
	th := s.thresholdLocked()
	s.mu.Unlock()
	if th != idleStopMaxRounds {
		t.Fatalf("高价值阈值 = %d, want %d", th, idleStopMaxRounds)
	}
	if prevent, _ := s.peek(); !prevent {
		t.Fatalf("到 %d 轮应收场", idleStopMaxRounds)
	}
}

func TestValueScoreFailuresShortenThreshold(t *testing.T) {
	s := newIdleStopper(nil)
	ageStopper(s, time.Hour)
	for i := 0; i < 4; i++ {
		s.observeTool("http_request", []byte(`{"url":"https://x"}`), true)
	}
	s.advance()
	if prevent, _ := s.peek(); prevent {
		t.Fatal("第 1 轮不该收场")
	}
	s.advance()
	if prevent, reason := s.peek(); !prevent {
		t.Fatalf("连续工具失败应把阈值缩到 2 轮: %q", reason)
	}
}

func TestValueScoreAssetHits(t *testing.T) {
	if n := highValueAssetHits([]byte(`{"assets":[{"url":"https://x/admin/api"}]}`)); n == 0 {
		t.Fatal("admin/api 资产应算高价值命中")
	}
	if n := highValueAssetHits([]byte(`{"assets":[{"url":"https://x/static/logo.png"}]}`)); n != 0 {
		t.Fatal("静态资源不应算高价值命中")
	}
	// 일반 Bash 프로브의 민감한 진입점에 긍정 신호를 줍니다.
	if !inputHighValue(`curl https://x/api/user/export`) {
		t.Fatal("export/api 入口应被识别")
	}
}

func TestValueTrackerDecays(t *testing.T) {
	v := valueTracker{}
	v.observe("report_finding", []byte(`{"severity":"high"}`), false)
	first := v.score
	v.decay()
	if v.score >= first {
		t.Fatalf("价值分应衰减: %.2f -> %.2f", first, v.score)
	}
}

// 같은 admin 경로를 반복 스캔해도 키워드로 가치 점수를 부풀릴 수 없습니다—그것이야말로 가장 먼저 걷어내야 할 공회전입니다.
func TestRepeatedScanDoesNotExtendForever(t *testing.T) {
	s := newIdleStopper(nil)
	ageStopper(s, time.Hour)
	for i := 0; i < 3; i++ {
		s.observeTool("Bash", []byte(`curl https://x/admin/api/list`), false)
		s.advance()
	}
	// 3라운드 후에도 가치 점수가 연장 임계값보다 낮으면, 키워드로 연명하지 말고 기준 임계값에서 마무리해야 함.
	if prevent, reason := s.peek(); !prevent {
		t.Fatalf("重复扫描不应延长空转阈值: %q", reason)
	}
}

func TestPreventRoundsMoveWithExtension(t *testing.T) {
	s := newIdleStopper(nil)
	s.value.score = idleStopValueHigh
	s.mu.Lock()
	th := s.thresholdLocked()
	pr := s.preventRoundsLocked()
	s.mu.Unlock()
	if th != idleStopMaxRounds {
		t.Fatalf("threshold = %d", th)
	}
	if pr <= th {
		t.Fatalf("preventRounds(%d) 必须晚于 threshold(%d)，否则提示与终止同轮", pr, th)
	}
}
