package server

import (
	"errors"
	"log"
	"net/http"

	"github.com/chu0119/pojun/db"
)

// SRC/크라우드테스트 program profile(v0.4.112): 작업 수준 읽기 전용 메타데이터 + 하나의 제어된 쓰기 진입점.
//
//	GET /api/tasks/{id}/program-profile -> {task_id, profile|null}
//	PUT /api/tasks/{id}/program-profile  body=ProgramProfile (빈 객체=제거)
//
// profile은 권한 부여 범위의 대체물이 아닙니다; 프롬프트, 네이티브 HTTP의 X-Bug-Bounty/RPS/에만 영향을 줍니다
// dry-run. 저장 후 invalidateTaskAgents를 호출하여 다음 planner/worker 어셈블리가 새 값을 읽도록 합니다.

func (s *Server) getTaskProgramProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	profile, found, err := pg.GetTaskProgramProfile(id)
	if err != nil {
		log.Printf("[program] task %s에서 profile 읽기 실패: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "프로그램 프로필 읽기 실패")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": id, "profile": profile})
}

func (s *Server) putTaskProgramProfile(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if _, ok := s.m.Task(id); !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var profile db.ProgramProfile
	if err := decode(r, &profile); err != nil {
		writeErr(w, http.StatusBadRequest, "매개변수 오류: "+err.Error())
		return
	}
	if err := profile.Normalize(); err != nil {
		writeErr(w, http.StatusBadRequest, "program profile이 유효하지 않습니다: "+err.Error())
		return
	}
	if err := pg.SaveTaskProgramProfile(id, &profile); err != nil {
		if errors.Is(err, db.ErrTaskNotFound) {
			writeErr(w, http.StatusNotFound, "task not found")
			return
		}
		writeErr(w, http.StatusInternalServerError, "program profile 저장 실패")
		return
	}
	// 다음 agent 조립 시 profile을 다시 읽습니다. 실행 중인 run은 변경하지 않습니다(작업 설정 변경 의미와 일치).
	s.invalidateTaskAgents()
	log.Printf("[program] task %s profile이 업데이트되었습니다(platform=%q handle=%q rps=%.2f dry_run=%v)",
		id, profile.Platform, profile.Handle, profile.RPS, profile.DryRun)
	// 빈 profile은 null로 정규화되며, 프런트엔드는 반환값을 그대로 현재 값으로 사용할 수 있습니다.
	if profile.IsZero() {
		writeJSON(w, http.StatusOK, map[string]any{"task_id": id, "profile": nil})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"task_id": id, "profile": &profile})
}
