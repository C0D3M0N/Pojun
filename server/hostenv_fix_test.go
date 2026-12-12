package server

import (
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

// TestHostFixFirstMessage: 첫 메시지는 수정 규율과 누락 목록을 모두 포함해야 한다 — 모델이 이를 받으면
// 그 후에야 무엇을 설치할지 결정합니다.
func TestHostFixFirstMessage(t *testing.T) {
	msg := hostFixFirstMessage()
	for _, want := range []string{"请诊断并修复", "hostenv_inventory", "hostenv_install", "hostenv_job", "manual"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("first message missing %q:\n%s", want, msg)
		}
	}
}

// TestHostFixConversationIdempotent: 전역 hostfix 세션은 열기 간에 하나의 스레드를 재사용합니다
// （origin=hostenv、task_id NULL）。
func TestHostFixConversationIdempotent(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	c, err := d.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if c == nil {
		c, err = d.CreateOriginConversation(hostFixAgentKey, "AI 环境修复", nil, hostFixOrigin)
		if err != nil {
			t.Fatal(err)
		}
	}
	// 다시 조회/다시 생성할 때도 반드시 동일한 항목을 재사용해야 한다.
	got, err := d.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != c.ID {
		t.Fatalf("ensure not idempotent: first=%d got=%v", c.ID, got)
	}
	if got.TaskID != nil {
		t.Fatalf("hostfix conversation must be task-less, got task %d", *got.TaskID)
	}
	if got.Origin != hostFixOrigin {
		t.Fatalf("origin=%q want %q", got.Origin, hostFixOrigin)
	}
	t.Cleanup(func() { _ = d.DeleteConversation(got.ID) })
}
