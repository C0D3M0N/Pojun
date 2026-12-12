package server

import (
	"errors"
	"log"
	"net/http"
	"strings"

	"github.com/chu0119/pojun/db"
)

// 일괄 작업 생성(S2, 내부 버전 908b1eee에서 하위 적용): 여러 목표 설명을 한 번에 제출하고, 하나씩 생성해 ...와 같은 흐름으로 진행
// 단일 작업과 동일한 launchTask(seed/목표 분해/동시 큐잉). 단일 항목 실패는 다른 항목에 영향을 주지 않습니다,
// 1회 상한 50. 응답은 항상 200이며, 각 항목에 id 또는 error를 포함하고 호출자가 취합해 안내합니다.
func (s *Server) createTasksBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Items []struct {
			Description string `json:"description"`
			Goal        string `json:"goal"`
			Name        string `json:"name"`
		} `json:"items"`
		SharedGoal     string `json:"shared_goal"`
		LLMProfileID   *int64 `json:"llm_profile_id"`
		Autopilot      *bool  `json:"autopilot"`
		TimeoutSeconds int    `json:"timeout_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if len(req.Items) == 0 {
		writeErr(w, 400, "items는 비어 있을 수 없습니다")
		return
	}
	if len(req.Items) > 50 {
		writeErr(w, 400, "한 번에 최대 50개 작업")
		return
	}
	var profiles []int64
	if req.LLMProfileID != nil {
		profiles = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(profiles); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	timeout := req.TimeoutSeconds
	if timeout < 0 {
		timeout = 0
	}
	type itemResult struct {
		Index int    `json:"index"`
		ID    string `json:"id,omitempty"`
		Error string `json:"error,omitempty"`
	}
	results := make([]itemResult, 0, len(req.Items))
	for i, it := range req.Items {
		desc := strings.TrimSpace(it.Description)
		if desc == "" {
			results = append(results, itemResult{Index: i, Error: "description은 비워 둘 수 없습니다"})
			continue
		}
		goal := strings.TrimSpace(it.Goal)
		if goal == "" {
			goal = strings.TrimSpace(req.SharedGoal)
		}
		if goal == "" {
			results = append(results, itemResult{Index: i, Error: "goal / shared_goal 중 최소 하나를 지정해야 합니다"})
			continue
		}
		t, err := s.m.CreateTaskWithOptions(desc, goal, db.TaskCreateOptions{
			Name: strings.TrimSpace(it.Name), LLMProfileIDs: profiles,
			TimeoutSeconds: timeout,
		})
		if err != nil {
			msg := err.Error()
			if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
				msg = "작업 분류가 존재하지 않거나 유효하지 않습니다"
			}
			results = append(results, itemResult{Index: i, Error: msg})
			continue
		}
		// 단일 작업 생성과 같은 빌드 후 체인을 사용합니다: 피크/밸리 피크 시간대에 자동 peak_hold → launchTask
		// (seed + 백그라운드 목표 분해 + 엔진 대기열) → 선택적으로 즉시 자율 진행 시작.
		s.applyPeakHoldToNewTask(t.ID)
		s.launchTask(t, desc+" "+goal, false)
		if req.Autopilot != nil && *req.Autopilot {
			if _, err := s.m.SetTaskAutopilot(t.ID, true); err != nil {
				log.Printf("[tasks-batch] #%s 자율 진행 활성화 실패: %v", t.ID, err)
			}
		}
		log.Printf("[task] 일괄 새 작업 #%s «%s» 대상: %s", t.ID, desc, goal)
		results = append(results, itemResult{Index: i, ID: t.ID})
	}
	ok := 0
	for _, r := range results {
		if r.ID != "" {
			ok++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": results, "created": ok, "total": len(results)})
}
