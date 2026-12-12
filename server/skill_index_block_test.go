package server

import (
	"context"
	"strings"
	"testing"

	"github.com/chu0119/pojun/agent"
)

// v0.4.60: 스킬 빠른 참조 블록은 반드시 system prompt에 주입해야 합니다 — Skill은 메타 도구이므로 모델이
// system prompt에서 명시적으로 알려도 거의 호출되지 않습니다(56k 호출 중 Skill은 8회뿐, 작업 18은 0회).
func TestSkillIndexBlockCoversBindings(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := newTestServer(t, context.Background(), m, "../skills", t.TempDir(), t.TempDir())
	defer s.Close()

	worker, err := s.m.pg.GetAgentByKey("worker")
	if err != nil {
		t.Fatal(err)
	}
	// worker에 스킬 두 개를 바인딩합니다(사용자/기본 바인딩 시뮬레이션).
	if err := s.m.pg.SetAgentSkillVisibility(worker.ID, []string{"vuln-hunting", "web-attack-methods"}); err != nil {
		t.Fatal(err)
	}
	blk := agent.SkillIndexBlock("worker")
	if blk == "" {
		t.Fatal("worker 有绑定但速查块为空")
	}
	if !strings.Contains(blk, "vuln-hunting") || !strings.Contains(blk, "web-attack-methods") {
		t.Fatalf("速查块缺绑定项：%s", blk)
	}
	if !strings.Contains(blk, "Skill(") {
		t.Fatalf("速查块缺调用方式说明：%s", blk)
	}
	// agent 미바인딩(goals는 기본적으로 바인딩 없음) → 빈 블록, 프롬프트를 오염시키지 않음.
	if blk := agent.SkillIndexBlock("goals"); blk != "" {
		t.Fatalf("无绑定 agent 不应有速查块：%s", blk)
	}
}
