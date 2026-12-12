package server

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	c2native "github.com/chu0119/pojun/c2/native"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vault"
)

// 네이티브 C2의 서버 구현(Agent 도구와 HTTP API 공용). 모든 메서드는 taskID로
// 하드 경계로: 리스너/세션/작업은 반드시 해당 작업에 속해야 합니다.

func (s *Server) createC2ListenerRow(ctx context.Context, taskID int64, name, bindHost, baseURL, kind string, port int) (*db.C2Listener, error) {
	if s.c2native == nil {
		return nil, errors.New("네이티브 C2가 초기화되지 않았습니다")
	}
	if taskID <= 0 {
		return nil, errors.New("task_id는 필수입니다")
	}
	var exists bool
	if err := s.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, taskID).Scan(&exists); err != nil || !exists {
		return nil, errors.New("작업이 존재하지 않거나 삭제되었습니다")
	}
	if kind == "" {
		kind = "http"
	}
	if kind != "http" {
		return nil, errors.New("v1은 kind=http만 지원합니다")
	}
	if port < 1024 || port > 65535 {
		return nil, errors.New("포트는 1024-65535 사이여야 합니다")
	}
	bindHost = strings.TrimSpace(bindHost)
	if bindHost == "" {
		bindHost = "127.0.0.1"
	}
	baseURL = strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if !strings.HasPrefix(baseURL, "http://") && !strings.HasPrefix(baseURL, "https://") {
		return nil, errors.New("base_url은 http(s) 절대 주소여야 합니다")
	}
	if u, err := url.Parse(baseURL); err != nil || u.Host == "" {
		return nil, errors.New("base_url이 유효하지 않음")
	}
	if strings.TrimSpace(name) == "" {
		name = "c2-" + strconv.FormatInt(time.Now().Unix()%100000, 10)
	}
	row := &db.C2Listener{TaskID: taskID, Name: strings.TrimSpace(name), Kind: kind, BindHost: bindHost,
		Port: port, PathToken: c2RandHex(16), BaseURL: baseURL, Status: "stopped", Config: []byte("{}")}
	if err := s.m.pg.CreateC2Listener(row); err != nil {
		return nil, err
	}
	if err := s.c2native.StartHTTP(ctx, row.ID); err != nil {
		_ = s.m.pg.SetC2ListenerStatus(row.ID, "error")
		_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: row.ID, Level: "error", Category: "listener", Message: err.Error()})
		return nil, fmt.Errorf("리스너가 생성되었지만 시작에 실패했습니다: %w", err)
	}
	return row, nil
}

func (s *Server) generateC2Payload(ctx context.Context, l *db.C2Listener, osName, format string, ttlMinutes int, actor string) (map[string]any, error) {
	if s.vault == nil {
		return nil, errors.New("자격 증명 보관소가 초기화되지 않아 페이로드를 생성할 수 없습니다")
	}
	if l == nil {
		return nil, errors.New("리스너가 존재하지 않습니다")
	}
	switch strings.ToLower(strings.TrimSpace(osName)) {
	case "windows", "win", "linux", "unix", "macos", "darwin", "":
	default:
		return nil, fmt.Errorf("os=%s은(는) 아직 지원되지 않습니다 (사용 가능: windows/linux)", osName)
	}
	if strings.EqualFold(strings.TrimSpace(format), "bash") {
		return nil, errors.New("v1은 Bash 임플란트를 제공하지 않습니다: python 또는 powershell을 사용하세요")
	}
	if ttlMinutes <= 0 {
		ttlMinutes = 24 * 60
	}
	if ttlMinutes > 30*24*60 {
		return nil, errors.New("payload 유효 기간 최대 30일")
	}
	payloadToken := c2RandHex(24)
	secretBytes := make([]byte, 32)
	if _, err := rand.Read(secretBytes); err != nil {
		return nil, errors.New("랜덤 키 생성 실패")
	}
	secret := base64.StdEncoding.EncodeToString(secretBytes)
	meta, _ := json.Marshal(map[string]any{"purpose": "c2-payload", "listener_id": l.ID, "host": l.BaseURL})
	credID, err := s.vault.Save(ctx, vault.SaveInput{TaskID: l.TaskID, Kind: "key",
		Username: "c2-payload", Secret: secret, Meta: meta}, actor)
	if err != nil {
		return nil, fmt.Errorf("bootstrap secret 저장 실패: %w", err)
	}
	exp := time.Now().Add(time.Duration(ttlMinutes) * time.Minute)
	p := &db.C2Payload{ListenerID: l.ID, TokenHash: c2native.TokenHash(payloadToken), SecretRef: credID,
		OS: osName, Format: format, CreatedBy: actor, ExpiresAt: &exp}
	if err := s.m.pg.CreateC2Payload(p); err != nil {
		_ = s.vault.Delete(ctx, credID, actor)
		return nil, err
	}
	script, err := c2native.GeneratePayload(osName, format, c2native.PayloadParams{
		BaseURL: l.BaseURL, PathToken: l.PathToken, PayloadToken: payloadToken, Secret: secret, PollSeconds: 5,
	})
	if err != nil {
		return nil, err
	}
	_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: l.ID, Level: "info", Category: "payload",
		Message: "페이로드 생성 #" + strconv.FormatInt(p.ID, 10) + " os=" + osName})
	return map[string]any{"payload_id": p.ID, "script": script, "expires_at": exp,
		"note": "스크립트에 bootstrap secret이 포함되어 있으며 이번 한 번만 표시됩니다. 저장/배포는 운영자가 직접 책임져야 합니다"}, nil
}

func (s *Server) c2ListenerOwned(taskID, listenerID int64) (*db.C2Listener, error) {
	l, err := s.m.pg.GetC2Listener(listenerID)
	if err != nil {
		return nil, err
	}
	if l == nil {
		return nil, errors.New("리스너가 존재하지 않습니다")
	}
	if taskID > 0 && l.TaskID != taskID {
		return nil, errors.New("리스너가 현재 작업에 속하지 않습니다")
	}
	return l, nil
}

func (s *Server) c2SessionOwned(taskID, sessionID int64) (*db.C2Session, error) {
	sess, err := s.m.pg.GetC2Session(sessionID)
	if err != nil {
		return nil, err
	}
	if sess == nil {
		return nil, errors.New("C2 세션이 존재하지 않습니다")
	}
	l, err := s.m.pg.GetC2Listener(sess.ListenerID)
	if err != nil {
		return nil, err
	}
	if l == nil || (taskID > 0 && l.TaskID != taskID) {
		return nil, errors.New("C2 세션이 현재 작업에 속하지 않습니다")
	}
	return sess, nil
}

func (s *Server) c2TaskOwned(taskID, taskRowID int64) (*db.C2Task, error) {
	var sessID int64
	if err := s.m.pg.QueryRow(`SELECT session_id FROM c2_tasks WHERE id=$1`, taskRowID).Scan(&sessID); err != nil {
		return nil, errors.New("C2 작업이 존재하지 않습니다")
	}
	if _, err := s.c2SessionOwned(taskID, sessID); err != nil {
		return nil, err
	}
	var t db.C2Task
	if err := s.m.pg.QueryRow(`SELECT id,session_id,command,status,approval_status,created_at
FROM c2_tasks WHERE id=$1`, taskRowID).Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.CreatedAt); err != nil {
		return nil, err
	}
	return &t, nil
}

// ---- agent.NativeC2Store implementation ----

func (s *Server) C2CreateListener(ctx context.Context, taskID int64, name, bindHost, baseURL string, port int) (*db.C2Listener, error) {
	return s.createC2ListenerRow(ctx, taskID, name, bindHost, baseURL, "http", port)
}

func (s *Server) C2StartListener(ctx context.Context, taskID, listenerID int64) error {
	if _, err := s.c2ListenerOwned(taskID, listenerID); err != nil {
		return err
	}
	return s.c2native.StartHTTP(ctx, listenerID)
}

func (s *Server) C2StopListener(ctx context.Context, taskID, listenerID int64) error {
	if _, err := s.c2ListenerOwned(taskID, listenerID); err != nil {
		return err
	}
	return s.c2native.StopHTTP(ctx, listenerID)
}

func (s *Server) C2GeneratePayload(ctx context.Context, taskID, listenerID int64, osName, format string, ttlMinutes int) (map[string]any, error) {
	l, err := s.c2ListenerOwned(taskID, listenerID)
	if err != nil {
		return nil, err
	}
	return s.generateC2Payload(ctx, l, osName, format, ttlMinutes, "agent")
}

func (s *Server) C2ListListeners(ctx context.Context, taskID int64) ([]db.C2Listener, error) {
	return s.m.pg.ListC2Listeners(taskID)
}

func (s *Server) C2ListSessions(ctx context.Context, taskID, listenerID int64) ([]db.C2Session, error) {
	rows, err := s.m.pg.ListC2Sessions(taskID, listenerID)
	if err != nil {
		return nil, err
	}
	if taskID > 0 && listenerID > 0 {
		if _, err := s.c2ListenerOwned(taskID, listenerID); err != nil {
			return nil, err
		}
	}
	return rows, nil
}

// C2ApproveSession / C2RejectSession은 manager를 거칩니다(메모리에 세션 키와 승인 플래그가 있음),
// 트랜잭션 경계와 가짜 영수증 방지는 db 계층의 pending 조건부 갱신으로 보장됩니다.
func (s *Server) C2ApproveSession(ctx context.Context, taskID, sessionID int64) error {
	if _, err := s.c2SessionOwned(taskID, sessionID); err != nil {
		return err
	}
	return s.c2native.ApproveSession(ctx, sessionID)
}

func (s *Server) C2RejectSession(ctx context.Context, taskID, sessionID int64) error {
	if _, err := s.c2SessionOwned(taskID, sessionID); err != nil {
		return err
	}
	return s.c2native.RejectSession(ctx, sessionID)
}

func (s *Server) C2EnqueueTask(ctx context.Context, taskID, sessionID int64, command string, requireApproval bool) (*db.C2Task, error) {
	if _, err := s.c2SessionOwned(taskID, sessionID); err != nil {
		return nil, err
	}
	approval := "approved"
	if requireApproval {
		approval = "required"
	}
	id, err := s.c2native.EnqueueTask(ctx, sessionID, command, approval)
	if err != nil {
		return nil, err
	}
	var t db.C2Task
	err = s.m.pg.QueryRow(`SELECT id,session_id,command,status,approval_status,created_at FROM c2_tasks WHERE id=$1`, id).
		Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.CreatedAt)
	return &t, err
}

func (s *Server) C2ListTasks(ctx context.Context, taskID, sessionID int64) ([]db.C2Task, error) {
	if _, err := s.c2SessionOwned(taskID, sessionID); err != nil {
		return nil, err
	}
	return s.m.pg.ListC2Tasks(sessionID, 200)
}

func (s *Server) C2ApproveTask(ctx context.Context, taskID, taskRowID int64, approve bool) error {
	if _, err := s.c2TaskOwned(taskID, taskRowID); err != nil {
		return err
	}
	if !approve {
		// HTTP 측과 동일한 의미론: 거부 시 반드시 작업을 pending에서 빼고 이벤트를 남겨야 합니다,
		// 그렇지 않으면 agent 도구가 거부된 후에도 작업이 할 일에 남아 다시 승인될 수 있다.
		sessID, listenerID, err := s.m.pg.RejectC2Task(taskRowID)
		if errors.Is(err, sql.ErrNoRows) {
			return errors.New("작업이 승인 대기 상태가 아닙니다")
		}
		if err != nil {
			return err
		}
		_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
			Level: "warn", Category: "approval", Message: fmt.Sprintf("작업 #%d이(가) 거부되었습니다", taskRowID)})
		return nil
	}
	sessID, listenerID, err := s.m.pg.ApproveC2TaskRefs(taskRowID)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("작업이 승인 대기 상태가 아닙니다")
	}
	if err != nil {
		return err
	}
	// 승인과 거부 모두 이벤트를 남겨야 합니다(감사 대칭).
	_ = s.m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessID,
		Level: "info", Category: "approval", Message: fmt.Sprintf("작업 #%d 승인됨", taskRowID)})
	return nil
}

func (s *Server) C2CancelTask(ctx context.Context, taskID, taskRowID int64) error {
	if _, err := s.c2TaskOwned(taskID, taskRowID); err != nil {
		return err
	}
	return s.m.pg.CancelC2Task(taskRowID)
}

func (s *Server) C2ListEvents(ctx context.Context, taskID, listenerID int64) ([]db.C2Event, error) {
	if listenerID > 0 {
		if _, err := s.c2ListenerOwned(taskID, listenerID); err != nil {
			return nil, err
		}
		return s.m.pg.ListC2Events(listenerID, 200)
	}
	// 작업 단위: SQL이 리스너 소속으로 직접 필터링합니다(전역 500건을 먼저 조회한 뒤 필터링하면 이 작업의 이벤트를 놓칩니다).
	return s.m.pg.ListC2EventsForTask(taskID, 500)
}
