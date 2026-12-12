package server

import (
	"encoding/json"
	"net/http"
	"strconv"

	"github.com/chu0119/pojun/db"
)

// 기획 보정(S2는 내부 버전 plan_review.go에서 하향): 작업 상세 드로어는 동일한 task 바인딩 세션에서
// planreview agent와 대화하며 기존 계획만 조정합니다(우선순위/일시정지·재개/교정·종료/새 방향 제안),
// 대상 작업을 직접 실행하지 않음. 플래너가 여전히 유일한 의도 작성자.

const planReviewAgentKey = "planreview"
const planReviewOrigin = "plan_review"

// planReviewSnapshot is the compact plan state the drawer shows above the chat.
// It is intentionally small: the conversation agent reads the full graph with its
// own tools, this is only enough for the human to see what they are correcting.
type planReviewSnapshot struct {
	TaskID  int64            `json:"task_id"`
	Goal    string           `json:"goal,omitempty"`
	Goals   []map[string]any `json:"goals"`
	Intents []map[string]any `json:"intents"`
}

func (s *Server) planReviewState(taskID int64, t *Task) planReviewSnapshot {
	snap := planReviewSnapshot{TaskID: taskID, Goal: t.Goal, Goals: []map[string]any{}, Intents: []map[string]any{}}
	if t.Store == nil {
		return snap
	}
	if goals, err := t.Store.ListByKind(db.KindGoal, 100); err == nil {
		for _, n := range goals {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			text, _ := p["text"].(string)
			snap.Goals = append(snap.Goals, map[string]any{
				"id": n.ID, "text": text, "state": n.State, "priority": n.Priority,
			})
		}
	}
	if intents, _, err := t.Store.NodesPage(db.NodeFilter{
		Kinds:  []string{db.KindIntent},
		States: []string{"open", "running", "paused"},
	}, 1, 100); err == nil {
		for _, n := range intents {
			var p map[string]any
			_ = json.Unmarshal(n.Payload, &p)
			summary, _ := p["summary"].(string)
			snap.Intents = append(snap.Intents, map[string]any{
				"id": n.ID, "summary": summary, "state": n.State,
				"priority": n.Priority, "origin": n.Origin,
			})
		}
	}
	return snap
}

// planReviewGet handles GET /api/tasks/{id}/plan-review: reuse the task's
// plan-review thread if present, otherwise create it. Idempotent so refresh and
// two browser tabs never fork the conversation.
func (s *Server) planReviewGet(w http.ResponseWriter, r *http.Request) {
	s.planReviewEnsure(w, r, false)
}

// planReviewCreate handles POST /api/tasks/{id}/plan-review — same as GET but
// explicit, used by the drawer's "교정 시작" action.
func (s *Server) planReviewCreate(w http.ResponseWriter, r *http.Request) {
	s.planReviewEnsure(w, r, true)
}

func (s *Server) planReviewEnsure(w http.ResponseWriter, r *http.Request, create bool) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "작업이 존재하지 않거나 로드되지 않았습니다")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, http.StatusConflict, "작업이 삭제 중이므로 계획 교정을 시작할 수 없습니다")
		return
	}
	taskID, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "작업 ID가 잘못되었습니다")
		return
	}
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	c, err := s.m.pg.FindTaskConversation(taskID, planReviewAgentKey, planReviewOrigin)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if create && isTerminalStatus(t.Status) {
		writeErr(w, http.StatusConflict, "작업이 종료되어 계획 보정을 추가로 켤 수 없습니다. 계속하려면 먼저 작업을 복원하세요")
		return
	}
	if c == nil && create {
		if s.chatAgentRef() == nil {
			writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
			return
		}
		c, err = s.m.pg.CreateTaskConversation(planReviewAgentKey, "계획 교정 · "+firstLine(t.Goal, 40), nil, taskID, planReviewOrigin)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	out := map[string]any{
		"conversation": c,
		"snapshot":     s.planReviewState(taskID, t),
	}
	if c != nil {
		s.chatMu.Lock()
		out["busy"] = s.chatBusy[s.convBusyKey(c.ID)]
		s.chatMu.Unlock()
	}
	writeJSON(w, http.StatusOK, out)
}
