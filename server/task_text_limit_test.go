package server

import (
	"net/http/httptest"
	"strings"
	"testing"
)

// 로컬 랩 실측: POST /api/tasks에는 설명 길이 상한이 없어 1 MiB 설명이 바로 201로 저장됨;
// 설명은 planner/worker의 프롬프트 접두사에 들어가고, 작업 목록에서 그대로 반환되어 매 라운드 토큰을 소모합니다.
func TestValidateTaskText(t *testing.T) {
	if err := validateTaskText("description", strings.Repeat("a", maxTaskTextLen)); err != nil {
		t.Fatalf("恰好上限应通过: %v", err)
	}
	if err := validateTaskText("description", strings.Repeat("a", maxTaskTextLen+1)); err == nil {
		t.Fatal("超限 1 字节应拒绝")
	}
	if err := validateTaskText("goal", strings.Repeat("攻", maxTaskTextLen/3)); err != nil {
		t.Fatalf("中文在上限内应通过: %v", err)
	}
}

func TestCreateTaskRejectsOversizedDescription(t *testing.T) {
	body := `{"description":"` + strings.Repeat("a", maxTaskTextLen+1) + `","goal":"g"}`
	rec := httptest.NewRecorder()
	// 검증은 모든 DB/Manager 접근 전에 수행되므로 빈 Server면 충분합니다.
	(&Server{}).createTask(rec, httptest.NewRequest("POST", "/api/tasks", strings.NewReader(body)))
	if rec.Code != 400 {
		t.Fatalf("超长描述应 400，得到 %d body=%s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "description 过长") {
		t.Fatalf("错误文案应指出字段，得到 %s", rec.Body.String())
	}
}
