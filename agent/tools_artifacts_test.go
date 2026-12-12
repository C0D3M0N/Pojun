package agent

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

// TestListArtifactsResolvesTaskFromFinding v0.4.20: reporter에는 작업 컨텍스트가 없음,
// list_artifacts는 finding_id로 작업을 역조회할 수 있어야 하며, 그렇지 않으면 항상 빈 목록을 반환함.
func TestListArtifactsResolvesTaskFromFinding(t *testing.T) {
	oldList, oldFind := ListTaskArtifacts, FindingTaskID
	defer func() { ListTaskArtifacts, FindingTaskID = oldList, oldFind }()

	var gotTask string
	ListTaskArtifacts = func(taskID string) ([]db.TaskArtifact, error) {
		gotTask = taskID
		return []db.TaskArtifact{{ID: 9, TaskID: taskID, Name: "proof.png", Kind: "image"}}, nil
	}
	FindingTaskID = func(findingID int64) (string, error) {
		if findingID != 42 {
			t.Fatalf("findingID=%d want 42", findingID)
		}
		return "7", nil
	}

	ts := NewToolSet(nil, "reporter") // 의도적으로 SetTaskID를 설정하지 않음: reporter의 chat 도구 세트 시뮬레이션
	tool := ts.listArtifacts()
	in, _ := json.Marshal(map[string]any{"finding_id": 42})
	res, err := tool.Call(context.Background(), in, nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if gotTask != "7" {
		t.Fatalf("taskID=%q want 7", gotTask)
	}
	if !strings.Contains(toolResultText(t, res), "proof.png") {
		t.Fatalf("result missing artifact: %s", toolResultText(t, res))
	}
}

// TestListArtifactsWithoutContextStaysEmpty: taskID도 finding_id도 없을 때
// 다른 작업을 잘못 조회해서는 안 됩니다(오류 대신 빈 목록을 반환).
func TestListArtifactsWithoutContextStaysEmpty(t *testing.T) {
	oldList := ListTaskArtifacts
	defer func() { ListTaskArtifacts = oldList }()
	ListTaskArtifacts = func(taskID string) ([]db.TaskArtifact, error) {
		t.Fatalf("must not query without task context, got %q", taskID)
		return nil, nil
	}
	ts := NewToolSet(nil, "reporter")
	tool := ts.listArtifacts()
	res, err := tool.Call(context.Background(), []byte(`{}`), nil)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if strings.TrimSpace(toolResultText(t, res)) != "[]" {
		t.Fatalf("want [], got %s", toolResultText(t, res))
	}
}
