package db

import "testing"

// 계획 교정 드로어는 열 때마다 GET을 수행하므로, 동일한 작업 세션을 재사용해야 하며 클릭할 때마다 새로 생성해서는 안 됩니다.
func TestFindTaskConversationReusesPlanReviewThread(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	task, err := d.CreateTask("规划纠偏会话", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	got, err := d.FindTaskConversation(task.ID, "planreview", "plan_review")
	if err != nil {
		t.Fatal(err)
	}
	if got != nil {
		t.Fatalf("初始不应存在规划会话")
	}
	c, err := d.CreateTaskConversation("planreview", "规划纠偏", nil, task.ID, "plan_review")
	if err != nil {
		t.Fatal(err)
	}
	got, err = d.FindTaskConversation(task.ID, "planreview", "plan_review")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ID != c.ID {
		t.Fatalf("应复用会话 #%d，实际 %+v", c.ID, got)
	}
	// 서로 다른 origin / agent는 섞이면 안 됩니다.
	if other, _ := d.FindTaskConversation(task.ID, "planreview", "expert_manual"); other != nil {
		t.Fatalf("不同 origin 不应命中同一会话: %+v", other)
	}
}
