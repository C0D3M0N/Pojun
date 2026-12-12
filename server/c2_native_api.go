package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// 네이티브 C2 관리면. 공인 beacon 엔드포인트는 리스너 자체 포트에 있고 requireAuth를 거치지 않습니다;
// 여기는 전부 관리자 JWT 인터페이스이다(/api 아래의 requireAuth 체인에 연결됨).
//
// 공개 버전 승인 경계: 임플란트 등록은 pending이며, 관리자가 승인
// POST /api/c2n/sessions/{id}/approve 승인/거부; 거부 시 종료 상태로 설정하고 이벤트를 기록합니다.

func c2RandHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b)
}

func (s *Server) c2ListListeners(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	rows, err := s.m.pg.ListC2Listeners(taskID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"listeners": rows})
}

func (s *Server) c2CreateListener(w http.ResponseWriter, r *http.Request) {
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "네이티브 C2가 초기화되지 않았습니다")
		return
	}
	var req struct {
		TaskID   int64  `json:"task_id"`
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		BindHost string `json:"bind_host"`
		Port     int    `json:"port"`
		BaseURL  string `json:"base_url"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, 400, "task_id는 필수입니다")
		return
	}
	var exists bool
	if err := s.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, req.TaskID).Scan(&exists); err != nil || !exists {
		writeErr(w, 400, "작업이 존재하지 않거나 삭제되었습니다")
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "" {
		kind = "http"
	}
	if kind != "http" {
		writeErr(w, 400, "v1은 kind=http만 지원(TCP 역방향 리스너는 다음 단계에서 공개)")
		return
	}
	if req.Port < 1024 || req.Port > 65535 {
		writeErr(w, 400, "포트는 1024-65535 사이여야 합니다")
		return
	}
	bind := strings.TrimSpace(req.BindHost)
	if bind == "" {
		bind = "127.0.0.1"
	}
	if !strings.HasPrefix(req.BaseURL, "http://") && !strings.HasPrefix(req.BaseURL, "https://") {
		writeErr(w, 400, "base_url은 http(s) 절대 주소여야 합니다(임플란트 콜백용)")
		return
	}
	if u, err := url.Parse(req.BaseURL); err != nil || u.Host == "" {
		writeErr(w, 400, "base_url이 유효하지 않음")
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "c2-" + strconv.FormatInt(time.Now().Unix()%100000, 10)
	}
	row := &db.C2Listener{TaskID: req.TaskID, Name: name, Kind: kind, BindHost: bind,
		Port: req.Port, PathToken: c2RandHex(16), BaseURL: strings.TrimRight(req.BaseURL, "/"),
		Status: "stopped", Config: []byte("{}")}
	if err := s.m.pg.CreateC2Listener(row); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if err := s.c2native.StartHTTP(r.Context(), row.ID); err != nil {
		_ = s.m.pg.SetC2ListenerStatus(row.ID, "error")
		_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: row.ID, Level: "error", Category: "listener", Message: err.Error()})
		writeErr(w, http.StatusConflict, "리스너가 생성되었지만 시작에 실패했습니다: "+err.Error())
		return
	}
	row.Status = "running"
	writeJSON(w, 200, map[string]any{"listener": row})
}

func (s *Server) c2StartListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "네이티브 C2가 초기화되지 않았습니다")
		return
	}
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "리스너가 존재하지 않습니다")
		return
	}
	if err := s.c2native.StartHTTP(r.Context(), id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2StopListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "네이티브 C2가 초기화되지 않았습니다")
		return
	}
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "리스너가 존재하지 않습니다")
		return
	}
	if err := s.c2native.StopHTTP(r.Context(), id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2DeleteListener(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if l == nil {
		writeErr(w, http.StatusNotFound, "리스너가 존재하지 않습니다")
		return
	}
	if s.c2native != nil {
		_ = s.c2native.StopHTTP(r.Context(), id)
	}
	if err := s.m.pg.RevokeC2Payloads(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if err := s.m.pg.DeleteC2Listener(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// c2GeneratePayload creates a fresh bootstrap secret (vault-encrypted), records
// its hash and returns the rendered script once. Neither secret nor token is
// stored in plaintext or returned again.
func (s *Server) c2GeneratePayload(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "자격 증명 보관소가 초기화되지 않아 페이로드를 생성할 수 없습니다")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	l, err := s.m.pg.GetC2Listener(id)
	if err != nil || l == nil {
		writeErr(w, http.StatusNotFound, "리스너가 존재하지 않습니다")
		return
	}
	var req struct {
		OS         string `json:"os"`
		Format     string `json:"format"`
		TTLMinutes int    `json:"ttl_minutes"`
	}
	_ = decode(r, &req)
	out, err := s.generateC2Payload(r.Context(), l, req.OS, req.Format, req.TTLMinutes, "admin")
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, 200, out)
}

func (s *Server) c2ListSessions(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	listenerID, _ := strconv.ParseInt(r.URL.Query().Get("listener_id"), 10, 64)
	rows, err := s.m.pg.ListC2Sessions(taskID, listenerID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"sessions": rows})
}

// c2SessionApprove는 승인 대기 중인 임플란트 세션 하나를 승인/거부함(공개판 승인 경계).
// 거부 시 최종 상태를 rejected로 두고 세션 키를 버리며 가짜 영수증을 남기지 않음; 둘 다 approval 이벤트에 기록함.
func (s *Server) c2SessionApprove(w http.ResponseWriter, r *http.Request) {
	if s.c2native == nil {
		writeErr(w, http.StatusServiceUnavailable, "네이티브 C2가 초기화되지 않았습니다")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Approve bool `json:"approve"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	sess, err := s.m.pg.GetC2Session(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if sess == nil {
		writeErr(w, http.StatusNotFound, "C2 세션이 존재하지 않습니다")
		return
	}
	if !req.Approve {
		if err := s.c2native.RejectSession(r.Context(), id); err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "status": "rejected"})
		return
	}
	if err := s.c2native.ApproveSession(r.Context(), id); err != nil {
		writeErr(w, http.StatusConflict, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "status": "online"})
}

func (s *Server) c2SessionTasks(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if r.Method == http.MethodPost {
		if s.c2native == nil {
			writeErr(w, http.StatusServiceUnavailable, "네이티브 C2가 초기화되지 않았습니다")
			return
		}
		var req struct {
			Command         string `json:"command"`
			RequireApproval bool   `json:"require_approval"`
		}
		if err := decode(r, &req); err != nil || strings.TrimSpace(req.Command) == "" {
			writeErr(w, 400, "command는 필수입니다")
			return
		}
		approval := "approved"
		if req.RequireApproval {
			approval = "required"
		}
		sess, err := s.m.pg.GetC2Session(id)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
		if sess == nil {
			writeErr(w, http.StatusNotFound, "C2 세션이 존재하지 않습니다")
			return
		}
		taskID, err := s.c2native.EnqueueTask(r.Context(), id, req.Command, approval)
		if err != nil {
			writeErr(w, http.StatusConflict, err.Error())
			return
		}
		writeJSON(w, 200, map[string]any{"task_id": taskID, "approval_status": approval})
		return
	}
	rows, err := s.m.pg.ListC2Tasks(id, 100)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"tasks": rows})
}

func (s *Server) c2TaskApprove(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Approve bool `json:"approve"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	exists, existsErr := s.m.pg.C2TaskExists(id)
	if existsErr != nil {
		writeInternalError(w, "api", existsErr)
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, "작업이 존재하지 않습니다")
		return
	}
	if !req.Approve {
		// 거부는 작업을 반드시 pending에서 빼내야 함: beacon은 pending+approved만 가져오므로 pending에 남으면 안 됨
		// 영원히 할 일 목록에 남게 하며, 기본적으로 다시 승인될 수 있음을 의미합니다. 최종 상태로 설정하고 이벤트를 기록해 흔적을 남깁니다.
		sessID, listenerID, err := s.m.pg.RejectC2Task(id)
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, http.StatusConflict, "작업이 더 이상 승인 대기 상태가 아닙니다")
			return
		}
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
		_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
			Level: "warn", Category: "approval", Message: fmt.Sprintf("작업 #%d이(가) 거부되었습니다", id)})
		writeJSON(w, 200, map[string]any{"ok": true, "approval_status": "rejected", "status": "cancelled"})
		return
	}
	sessID, listenerID, err := s.m.pg.ApproveC2TaskRefs(id)
	if errors.Is(err, sql.ErrNoRows) {
		writeErr(w, http.StatusConflict, "작업이 더 이상 승인 대기 상태가 아닙니다")
		return
	}
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	// 거부 분기와 대칭: 승인도 approval 이벤트를 기록한다.
	_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
		Level: "info", Category: "approval", Message: fmt.Sprintf("작업 #%d 승인됨", id)})
	writeJSON(w, 200, map[string]any{"ok": true, "approval_status": "approved"})
}

func (s *Server) c2TaskCancel(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	exists, err := s.m.pg.C2TaskExists(id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if !exists {
		writeErr(w, http.StatusNotFound, "작업이 존재하지 않습니다")
		return
	}
	if err := s.m.pg.CancelC2Task(id); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) c2ListEvents(w http.ResponseWriter, r *http.Request) {
	listenerID, _ := strconv.ParseInt(r.URL.Query().Get("listener_id"), 10, 64)
	rows, err := s.m.pg.ListC2Events(listenerID, 200)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"events": rows})
}

// c2SecretResolver lets the native manager read bootstrap secrets from the
// vault by credential id (task_id=-1 is the admin full-read path).
func (s *Server) c2SecretResolver(ctx context.Context, credID int64) (string, error) {
	if s.vault == nil {
		return "", context.Canceled
	}
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil || it == nil {
		return "", err
	}
	return it.Secret, nil
}
