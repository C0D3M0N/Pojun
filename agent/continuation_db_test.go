package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/chu0119/pojun/db"
)

// 연속 세대 상한은 반드시 실제 **쓰기 경로**에서 적용되어야 함——단위 테스트가 세대 계산을 커버하는 것만으로는 부족,
// addOneIntent가 초과 세대 이어받기를 거부하는지 반드시 검증해야 한다.
//
// 회귀 배경: 연속 체인에 이전엔 게이트가 없었고, 프로덕션에서 3세대 연속(#635 → #578 → #660)이 나타났습니다,
// 매 세대마다 컨텍스트를 처음부터 재구축하고, 동일한 파일을 반복해서 읽고, 동일한 자산을 반복해서 스캔합니다.
func TestAddIntentRejectsContinuationBeyondDepth(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("续代数测试", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	// 체인 하나 생성: intent1 → intent2 → intent3, 각 항목은 이전 항목을 이어받음.
	prevID, err := tools.addOneIntent(intentItem{Summary: "第一代：探某个方向"})
	if err != nil {
		t.Fatalf("第一代: %v", err)
	}
	mkID := func(id int64) json.RawMessage {
		b, _ := json.Marshal(id)
		return b
	}
	for gen := 2; gen <= maxContinuationDepth; gen++ {
		next, err := tools.addOneIntent(intentItem{
			Summary:   "接续第 " + string(rune('0'+gen)) + " 代",
			Continues: []json.RawMessage{mkID(prevID)},
		})
		if err != nil {
			t.Fatalf("第 %d 代接续应被允许（上限 %d）: %v", gen, maxContinuationDepth, err)
		}
		prevID = next
	}
	// 한 세대만 더 연결하면 초과됩니다.
	if _, err := tools.addOneIntent(intentItem{
		Summary:   "接续第 " + string(rune('0'+maxContinuationDepth+1)) + " 代",
		Continues: []json.RawMessage{mkID(prevID)},
	}); err == nil {
		t.Fatalf("接续代数超过 %d 应被拒绝", maxContinuationDepth)
	} else if !strings.Contains(err.Error(), "接续代数") {
		t.Fatalf("拒绝原因应说明是接续代数超限: %v", err)
	}
}

// 연속 세대는 반드시 **노드에 기록**되어야 planner가 읽을 수 있습니다(이는 데이터 계층에서 계산 가능하다는 전제입니다).
func TestAddIntentRecordsContinuationDepth(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("续代数记录", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	first, err := tools.addOneIntent(intentItem{Summary: "首探"})
	if err != nil {
		t.Fatal(err)
	}
	mkID := func(id int64) json.RawMessage {
		b, _ := json.Marshal(id)
		return b
	}
	second, err := tools.addOneIntent(intentItem{
		Summary:   "接续首探",
		Continues: []json.RawMessage{mkID(first)},
	})
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(second)
	if err != nil || node == nil {
		t.Fatalf("取接续意图失败: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	if got := continuationDepthOf(node); got != 2 {
		t.Fatalf("接续意图的代数应为 2,got %d", got)
	}
	if payload["continues"] == nil {
		t.Error("接续意图应记录 continues")
	}
}

// 의도 summary가 너무 길면 잘리며——planner 판단이 긴 summary 때문에 왜곡됨
// (길어짐 → '거의 다 왔다'고 더 쉽게 느낌 → 추가 파견 → 더 길어짐, 양성 피드백).
func TestAddIntentClampsLongSummary(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("summary 截断", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	long := "目标主机 10.0.0.1 的登录面探测与默认口令尝试，附带大量重复叙述" +
		strings.Repeat("补充说明细节", 200)
	id, err := tools.addOneIntent(intentItem{Summary: long})
	if err != nil {
		t.Fatal(err)
	}
	node, err := store.GetNode(id)
	if err != nil || node == nil {
		t.Fatalf("取意图失败: %v", err)
	}
	var payload map[string]any
	if err := json.Unmarshal(node.Payload, &payload); err != nil {
		t.Fatal(err)
	}
	got, _ := payload["summary"].(string)
	if utf8.RuneCountInString(got) > maxIntentSummaryRunes+40 {
		t.Fatalf("summary 未被截断: %d rune", utf8.RuneCountInString(got))
	}
	if !strings.HasPrefix(got, "目标主机 10.0.0.1") {
		t.Errorf("截断应保留头部: %q", got[:min(40, len(got))])
	}
}

// continues는 **의도** 노드만 가리킬 수 있다——fact를 가리키면 거부된다.
func TestAddIntentRejectsContinuesToNonIntent(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("continues 校验", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	factID, err := store.AddNode(db.KindFact, map[string]any{"summary": "一个事实"}, 0, "confirmed", "worker", nil)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(factID)
	if _, err := tools.addOneIntent(intentItem{
		Summary:   "接续一个 fact（非法）",
		Continues: []json.RawMessage{b},
	}); err == nil {
		t.Fatal("continues 指向 fact 应被拒绝")
	}
}

// continues가 존재하지 않는 id를 가리키면 거부되어야 합니다(조용히 무시되지 않도록).
func TestAddIntentRejectsUnknownContinues(t *testing.T) {
	d := testDB(t)
	task, err := d.CreateTask("continues 未知", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	store := d.Exploration(task.ExplorationID)
	tools := NewToolSet(store, "planner")
	tools.SetTaskID(task.ID)

	b, _ := json.Marshal(int64(999999))
	if _, err := tools.addOneIntent(intentItem{
		Summary:   "接续一个不存在的意图",
		Continues: []json.RawMessage{b},
	}); err == nil {
		t.Fatal("continues 指向不存在的节点应被拒绝")
	}
}
