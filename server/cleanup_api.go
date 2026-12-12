package server

import (
	"log"
	"net/http"
	"strconv"
	"time"
)

// cleanupJobView is the management API shape. payload is intentionally omitted:
// a traffic job can carry hundreds of host names, and the UI only needs the
// counts/state.
type cleanupJobView struct {
	ID        int64     `json:"id"`
	TaskID    *int64    `json:"task_id,omitempty"`
	Kind      string    `json:"kind"`
	State     string    `json:"state"`
	Attempts  int       `json:"attempts"`
	Total     int64     `json:"total"`
	Done      int64     `json:"done"`
	LastError string    `json:"last_error,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}

func (s *Server) listCleanupJobs(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	activeOnly := r.URL.Query().Get("active") == "1"
	jobs, err := s.m.pg.ListCleanupJobs(r.Context(), activeOnly)
	if err != nil {
		// 정리 큐는 운영 보조 정보입니다; 원시 데이터베이스 오류에는 SQL/연결 문자열 조각이 포함될 수 있으므로 표시하지 않습니다.
		log.Printf("[cleanup] 작업 목록 읽기 실패: %v", err)
		writeErr(w, http.StatusInternalServerError, "정리 작업 읽기 실패")
		return
	}
	out := make([]cleanupJobView, 0, len(jobs))
	for _, job := range jobs {
		out = append(out, cleanupJobView{
			ID: job.ID, TaskID: job.TaskID, Kind: job.Kind, State: job.State,
			Attempts: job.Attempts, Total: job.Total, Done: job.Done,
			LastError: job.LastError, CreatedAt: job.CreatedAt, UpdatedAt: job.UpdatedAt,
		})
	}
	writeJSON(w, 200, map[string]any{"jobs": out})
}

func (s *Server) retryCleanupJob(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, http.StatusBadRequest, "잘못된 작업 ID")
		return
	}
	ok, err := s.m.pg.RetryCleanupJob(r.Context(), id)
	if err != nil {
		log.Printf("[cleanup] 작업 %d 재시도 실패: %v", id, err)
		writeErr(w, http.StatusInternalServerError, "정리 작업 재시도 실패")
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "작업이 존재하지 않거나 실패 상태가 아닙니다")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
