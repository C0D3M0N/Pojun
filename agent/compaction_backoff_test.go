package agent

import (
	"testing"
	"time"
)

// 연속 실패한 압축은 반드시 백오프해야 하며, 그렇지 않으면 「1분마다 5분씩 태우는」 쓸데없는 루프가 됩니다.
//
// 배경: 압축이 한 번 실패하면 수백 초의 LLM 시간이 소모됩니다(실측 결과 사고형 모델은 긴 입력에서
// 300초 이상 생각해야 포기), 기본 쿨다운은 60초뿐입니다. 압축 실패는 메인 흐름을 막지 않습니다
// (digest가 없으면 planner가 원시 노드를 직접 봄), 따라서 백오프는 자원만 절약합니다.
func TestCompactionBackoffOnRepeatedFailure(t *testing.T) {
	c := NewCompactor(&fakeProvider{}, "m")
	base := c.cooldown

	if got := c.cooldownFor(1); got != base {
		t.Fatalf("初始冷却应为 %v,得到 %v", base, got)
	}

	// 연속 실패: 쿨다운이 지수적으로 증가
	want := []time.Duration{base * 2, base * 4, base * 8}
	for i, w := range want {
		c.recordResult(1, false)
		if got := c.cooldownFor(1); got != w {
			t.Errorf("第 %d 次失败后冷却应为 %v,得到 %v", i+1, w, got)
		}
	}

	// 한 번 성공하면 바로 0으로 초기화
	c.recordResult(1, true)
	if got := c.cooldownFor(1); got != base {
		t.Errorf("成功后冷却应回到 %v,得到 %v", base, got)
	}
}

// 백오프에는 상한(30분)이 있어 무한히 증가하지 않습니다.
func TestCompactionBackoffIsCapped(t *testing.T) {
	c := NewCompactor(&fakeProvider{}, "m")
	for i := 0; i < 20; i++ {
		c.recordResult(7, false)
	}
	if got := c.cooldownFor(7); got > 30*time.Minute {
		t.Errorf("退避应封顶 30 分钟,得到 %v", got)
	}
}

// 서로 다른 탐색은 서로 영향을 주지 않는다.
func TestCompactionBackoffIsPerExploration(t *testing.T) {
	c := NewCompactor(&fakeProvider{}, "m")
	base := c.cooldown
	c.recordResult(1, false)
	c.recordResult(1, false)
	if got := c.cooldownFor(2); got != base {
		t.Errorf("探索 2 的冷却不应受探索 1 影响,得到 %v", got)
	}
}
