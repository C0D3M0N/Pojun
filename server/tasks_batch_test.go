package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// 일괄 작업 생성: 유효한 항목은 하나씩 생성하고, 잘못된 항목(빈 설명/대상 없음)은 단건 오류로 다른 항목에 영향을 주지 않습니다;
// 상한 50.
func TestCreateTasksBatchPartialFailure(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	body := `{"shared_goal":"共享目标","items":[
		{"description":"批量任务A","goal":"验证授权范围内漏洞"},
		{"description":"  ","goal":"x"},
		{"description":"批量任务B"},
		{"description":"批量任务C","goal":" "}
	]}`
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/batch", strings.NewReader(body)))
	if rec.Code != http.StatusOK {
		t.Fatalf("batch create status=%d body=%s", rec.Code, rec.Body.String())
	}
	var out struct {
		Items []struct {
			Index int    `json:"index"`
			ID    string `json:"id"`
			Error string `json:"error"`
		} `json:"items"`
		Created int `json:"created"`
		Total   int `json:"total"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.Total != 4 || out.Created != 3 {
		t.Fatalf("created=%d total=%d（期望 3/4）: %s", out.Created, out.Total, rec.Body.String())
	}
	if out.Items[1].ID != "" || out.Items[1].Error == "" {
		t.Fatalf("空描述条目应单条失败: %+v", out.Items[1])
	}
	if out.Items[2].ID == "" || out.Items[2].Error != "" {
		t.Fatalf("无目标且无共享目标的条目应失败: %+v", out.Items[2])
	}
	if out.Items[3].ID == "" {
		t.Fatalf("shared_goal 兜底条目应成功: %+v", out.Items[3])
	}
	// 작업이 실제로 DB에 저장되었습니다(단일 작업 생성과 같은 경로).
	if got := len(m.List()); got < 3 {
		t.Fatalf("落库任务数=%d，期望 >=3", got)
	}
}

// 상한 50: 초과하면 요청 전체를 거부합니다.
func TestCreateTasksBatchLimit(t *testing.T) {
	m, err := NewManager(t.TempDir(), "")
	if err != nil {
		t.Skipf("manager unavailable (%v) - skipping", err)
	}
	defer m.Close()
	s := newAdmissionTestServer(m, nil)

	items := make([]string, 51)
	for i := range items {
		items[i] = `{"description":"t","goal":"g"}`
	}
	body := `{"items":[` + strings.Join(items, ",") + `]}`
	rec := httptest.NewRecorder()
	s.createTasksBatch(rec, httptest.NewRequest(http.MethodPost, "/api/tasks/batch", strings.NewReader(body)))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("51 条应 400，实际 %d body=%s", rec.Code, rec.Body.String())
	}
}
