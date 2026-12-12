package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/db"
)

// 개요 「목표 관리」의 수동 CRUD 인터페이스. agent 측 set_goals 도구와 같은 goal 노드들을 기록,
// 하지만 진입점은 사람이 UI에서 직접 추가/삭제/수정하는 것이며; 추가/수정 후에는 「작업 부활」 로직을 재사용한다(admitTask resume:
// 종료 상태→running, 일시정지 해제, 필요 시 대기열), 삭제는 되살리지 않음(제품 결정에 따름). 모든 변경 handler는
// beginTaskOperation/decInflight, 작업 삭제와의 경쟁 상태 방지(의도 CRUD와 일치).

// listGoals는 이 작업의 모든 목표를 반환하며(text/vulnclass/state가 분리됨), 목표 관리 카드 렌더링에 사용됩니다.
func (s *Server) listGoals(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 10000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"goals": goalDTOs(goals)})
}

// addGoal 수동으로 목표 하나 추가: DB에 저장(작업 루트 spawns 아래에 연결) → '목표가 추가됨' 기록해 웨이크업 트리거
// planner → 작업을 되살려, planner가 새 목표에 따라 달성 여부를 다시 판단하게 합니다.
func (s *Server) addGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이라 새 대상 추가 불가")
		return
	}
	defer s.engine.decInflight(t.ID)

	var body struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "대상 콘텐츠는 비어 있을 수 없습니다")
		return
	}
	if err := validateTaskText("대상 내용", text); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	payload := map[string]any{"text": text}
	if vc := strings.TrimSpace(body.VulnClass); vc != "" {
		payload["vulnclass"] = vc
	}
	id, err := t.Store.AddGoal(payload, "human")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if of, _ := t.Store.OriginFactID(); of > 0 && id > 0 {
		_ = t.Store.Link(of, db.RelSpawns, id) // goal descends from the task root (origin fact)
	}
	t.NotifyGoal([]string{text}) // 「사람이 목표 추가:…」를 기록하여 트리거하고 planner를 깨움
	s.reviveTask(t)              // 완료/일시정지된 작업을 실행 상태로 되돌려 계속 실행
	node, _ := t.Store.GetNode(id)
	if node == nil {
		writeErr(w, 500, "대상 쓰기 후 읽기 실패")
		return
	}
	writeJSON(w, 200, goalDTO(node))
}

// editGoal은 목표 텍스트(및 vulnclass)를 수동으로 수정합니다: DB 변경 → 「사용자가 목표를 old에서 new로 수정함」 기록
// planner를 깨우도록 트리거 → 작업을 되살리고, 계획자가 새 목표에 따라 방향을 조정하게 합니다.
func (s *Server) editGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이므로 대상을 수정할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	var body struct {
		Text      string `json:"text"`
		VulnClass string `json:"vulnclass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	text := strings.TrimSpace(body.Text)
	if text == "" {
		writeErr(w, 400, "대상 콘텐츠는 비어 있을 수 없습니다")
		return
	}
	if err := validateTaskText("대상 내용", text); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "대상이 존재하지 않음")
		return
	}
	oldText := goalDTO(node).Text
	if err := t.Store.UpdateGoalPayload(gid, text, strings.TrimSpace(body.VulnClass)); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalEdited(oldText, text) // 「사람이 목표를 old에서 new로 수정함」을 기록해 트리거하고 planner를 깨움
	s.reviveTask(t)                   // 신규 추가와 일치: 부활 작업은 새 목표에 따라 재판정
	updated, _ := t.Store.GetNode(gid)
	if updated == nil {
		writeErr(w, 500, "대상 업데이트 후 읽기 실패")
		return
	}
	writeJSON(w, 200, goalDTO(updated))
}

// deleteGoal 목표 하나를 수동 삭제(하드 삭제, 엣지/앵커 연쇄 삭제): DB 삭제 → 「사용자가 해당 목표 X를 삭제함」 기록
// 트리거가 planner를 깨워 이를 근거로 남은 목표를 재판단합니다. 제품 결정에 따라 삭제는 작업을 [되살리지 않습니다].
func (s *Server) deleteGoal(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이라 대상을 삭제할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)

	gid, err := strconv.ParseInt(r.PathValue("gid"), 10, 64)
	if err != nil || gid <= 0 {
		writeErr(w, 400, "bad goal id")
		return
	}
	node, err := t.Store.GetNode(gid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if node == nil || node.Kind != db.KindGoal {
		writeErr(w, 404, "대상이 존재하지 않음")
		return
	}
	text := goalDTO(node).Text
	if err := t.Store.DeleteGoal(gid); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	t.NotifyGoalDeleted(text) // 「사람이 해당 대상:…을 삭제함」을 기록하고 트리거하여 planner를 깨움(작업은 되살리지 않음)
	writeJSON(w, 200, map[string]bool{"ok": true})
}
