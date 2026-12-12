package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	c2native "github.com/chu0119/pojun/c2/native"
	"github.com/chu0119/pojun/c2/protocol"
	"github.com/chu0119/pojun/db"
)

// createC2TestTask는 DB를 통해 직접 작업을 생성합니다(C2 서비스는 int64 작업 id를 하드 경계로 사용;
// HTTP API의 작업 id는 문자열 표현이며, 테스트에서는 그 계층을 거칠 필요가 없습니다).
func createC2TestTask(t *testing.T, s *Server) int64 {
	t.Helper()
	task, err := s.m.pg.CreateTask("C2 API 测试", "goal", nil, 0, 0)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { _ = s.m.pg.DeleteTask(task.ID) })
	return task.ID
}

func freeListenerPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !bytes.Contains([]byte(s), []byte(sub)) {
			return false
		}
	}
	return true
}

func c2Itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}

// 네이티브 C2 관리면: 리스너 생성 → 페이로드 생성 → 목록/이벤트 조회 가능 → 중지/삭제.
func TestNativeC2ListenerAndPayloadHTTP(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	taskID := createC2TestTask(t, s)
	tok, err := signJWT(s.currentJWTKey())
	if err != nil {
		t.Fatal(err)
	}
	do := func(method, path string, body any) (int, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}
	port := freeListenerPort(t)
	code, created := do("POST", "/api/c2n/listeners", map[string]any{
		"task_id": taskID, "name": "e2e-c2", "kind": "http", "bind_host": "127.0.0.1",
		"port": port, "base_url": "http://127.0.0.1:" + c2Itoa(port),
	})
	if code != 200 {
		t.Fatalf("create listener: %d %v", code, created)
	}
	l, _ := created["listener"].(map[string]any)
	lid := int64(l["id"].(float64))
	t.Cleanup(func() { _, _ = do("DELETE", "/api/c2n/listeners/"+c2Itoa(int(lid)), nil) })

	code, payloadOut := do("POST", "/api/c2n/listeners/"+c2Itoa(int(lid))+"/payload", map[string]any{
		"os": "linux", "format": "python",
	})
	if code != 200 {
		t.Fatalf("generate payload: %d %v", code, payloadOut)
	}
	script, _ := payloadOut["script"].(string)
	if len(script) < 500 || !containsAll(script, "register", "poll", "result") {
		t.Fatalf("payload script 不完整")
	}
	code, listed := do("GET", "/api/c2n/listeners?task_id="+c2Itoa(int(taskID)), nil)
	if code != 200 {
		t.Fatalf("list listeners: %d", code)
	}
	if rows, _ := listed["listeners"].([]any); len(rows) != 1 {
		t.Fatalf("listeners: %v", listed)
	}
	code, ev := do("GET", "/api/c2n/events?listener_id="+c2Itoa(int(lid)), nil)
	if code != 200 {
		t.Fatalf("events: %d", code)
	}
	if evs, _ := ev["events"].([]any); len(evs) == 0 {
		t.Fatalf("应有启动/载荷事件")
	}
	code, _ = do("POST", "/api/c2n/listeners/"+c2Itoa(int(lid))+"/stop", nil)
	if code != 200 {
		t.Fatalf("stop: %d", code)
	}
}

// 공개 버전 승인 경계(HTTP 측, 실제 beacon): 등록은 pending으로 떨어짐 → 승인 전에는 배포 불가
// 작업 → approve 후에만 전달 가능 → 거부는 최종 상태로 재승인 불가, 승인 이력 남음.
func TestC2SessionApprovalFlowHTTP(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	if s.c2native == nil {
		t.Fatal("c2native must be initialized when pg is available")
	}
	taskID := createC2TestTask(t, s)

	tok, _ := signJWT(s.currentJWTKey())
	do := func(method, path string, body any) (int, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	// 리스너 생성 + 페이로드 생성(API를 통해 실제 path_token과 vault secret 획득).
	port := freeListenerPort(t)
	code, created := do("POST", "/api/c2n/listeners", map[string]any{
		"task_id": taskID, "name": "appr-flow", "kind": "http", "bind_host": "127.0.0.1",
		"port": port, "base_url": "http://127.0.0.1:" + c2Itoa(port),
	})
	if code != 200 {
		t.Fatalf("create listener: %d %v", code, created)
	}
	l, _ := created["listener"].(map[string]any)
	lid := int64(l["id"].(float64))
	t.Cleanup(func() { _, _ = do("DELETE", "/api/c2n/listeners/"+c2Itoa(int(lid)), nil) })
	if s.vault == nil {
		t.Skip("vault unavailable")
	}
	code, payloadOut := do("POST", "/api/c2n/listeners/"+c2Itoa(int(lid))+"/payload", map[string]any{"os": "linux"})
	if code != 200 {
		t.Fatalf("payload: %d %v", code, payloadOut)
	}
	row, err := m.PG().GetC2Listener(lid)
	if err != nil || row == nil {
		t.Fatalf("load listener: %v", err)
	}
	var secretRef int64
	if err := m.PG().QueryRow(`SELECT secret_ref FROM c2_payloads WHERE listener_id=$1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 1`, lid).
		Scan(&secretRef); err != nil {
		t.Fatalf("load payload: %v", err)
	}
	secret, err := s.c2SecretResolver(context.Background(), secretRef)
	if err != nil || secret == "" {
		t.Fatalf("resolve secret: %v", err)
	}
	knownToken := c2RandHex(16)
	if err := m.PG().CreateC2Payload(&db.C2Payload{ListenerID: lid,
		TokenHash: c2native.TokenHash(knownToken), SecretRef: secretRef,
		OS: "linux", Format: "python", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}

	register := func(host, nonce string) (string, *db.C2Session) {
		reg, _ := json.Marshal(map[string]any{"payload_token": knownToken, "ts": time.Now().Unix(),
			"nonce": nonce, "host": host, "username": "u", "os": "linux", "arch": "amd64", "pid": 11})
		base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)
		req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
		req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var regOut struct {
			SessionID string `json:"session_id"`
		}
		_ = json.NewDecoder(resp.Body).Decode(&regOut)
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("register: %d", resp.StatusCode)
		}
		sessions, err := m.PG().ListC2Sessions(taskID, lid)
		if err != nil {
			t.Fatal(err)
		}
		for i := range sessions {
			if sessions[i].SessionID == regOut.SessionID {
				return regOut.SessionID, &sessions[i]
			}
		}
		t.Fatal("registered session row not found")
		return "", nil
	}

	// 세션 1: 승인 흐름.
	_, sess := register("lab-approve", "flow-appr-"+c2RandHex(6))
	if sess.Status != "pending" {
		t.Fatalf("registered session must be pending, got %q", sess.Status)
	}
	// pending 세션에는 작업을 내려보낼 수 없습니다.
	code, out := do("POST", "/api/c2n/sessions/"+c2Itoa(int(sess.ID))+"/tasks", map[string]any{"command": "id"})
	if code == 200 {
		t.Fatalf("enqueue to pending session must fail, got %d %v", code, out)
	}
	// 승인 → online.
	code, out = do("POST", "/api/c2n/sessions/"+c2Itoa(int(sess.ID))+"/approve", map[string]any{"approve": true})
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	got, err := m.PG().GetC2Session(sess.ID)
	if err != nil || got == nil || got.Status != "online" {
		t.Fatalf("session after approve: %v %+v", err, got)
	}
	// 온라인 후 전송 가능(manager 검증 경유).
	if _, err := s.c2native.EnqueueTask(context.Background(), sess.ID, "id", "approved"); err != nil {
		t.Fatalf("enqueue after approve: %v", err)
	}

	// 세션 2: 거부 흐름(종료 상태 + 더 이상 승인 불가 + 승인 이벤트 기록).
	_, sess2 := register("lab-reject", "flow-rej-"+c2RandHex(6))
	code, _ = do("POST", "/api/c2n/sessions/"+c2Itoa(int(sess2.ID))+"/approve", map[string]any{"approve": false})
	if code != 200 {
		t.Fatalf("reject: %d", code)
	}
	got2, _ := m.PG().GetC2Session(sess2.ID)
	if got2 == nil || got2.Status != "rejected" {
		t.Fatalf("rejected session must be terminal, got %+v", got2)
	}
	code, _ = do("POST", "/api/c2n/sessions/"+c2Itoa(int(sess2.ID))+"/approve", map[string]any{"approve": true})
	if code == 200 {
		t.Fatal("approve after reject must fail")
	}
	var n int
	if err := m.PG().QueryRow(`SELECT COUNT(*) FROM c2_events WHERE session_id=$1 AND category='approval'`, sess2.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n < 1 {
		t.Fatal("reject must write an approval event")
	}
}

// Agent 도구 표면(C2ApproveTask)과 HTTP 표면은 반드시 동일한 거부 시맨틱을 사용해야 함: 거부는 곧 종료 상태,
// 그렇지 않으면 agent가 거부한 후 작업이 pending에 남아 beacon이 여전히 가져가 실행할 수 있습니다.
func TestC2ApproveTaskRejectTerminates(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	taskID := createC2TestTask(t, s)

	tok := "agent-reject-token-" + c2RandHex(6)
	l := &db.C2Listener{TaskID: taskID, Name: "agent-reject", Kind: "http",
		BindHost: "127.0.0.1", Port: 0, PathToken: tok, Status: "stopped"}
	// 지난번 실패한 실행이 같은 token의 행을 남겼을 수 있다(path_token 고유).
	_, _ = m.PG().Exec(`DELETE FROM c2_listeners WHERE path_token=$1`, tok)
	if err := m.PG().CreateC2Listener(l); err != nil {
		t.Fatalf("create listener: %v", err)
	}
	t.Cleanup(func() { _, _ = m.PG().Exec(`DELETE FROM c2_listeners WHERE id=$1`, l.ID) })
	sess := &db.C2Session{ListenerID: l.ID, SessionID: "agent-reject-sess-" + c2RandHex(6), Host: "h", Status: "online"}
	if err := m.PG().UpsertC2Session(sess); err != nil {
		t.Fatalf("create session: %v", err)
	}
	row := &db.C2Task{SessionID: sess.ID, Command: "echo x", ApprovalStatus: "required"}
	if err := m.PG().CreateC2Task(row); err != nil {
		t.Fatalf("create task: %v", err)
	}

	if err := s.C2ApproveTask(context.Background(), taskID, row.ID, false); err != nil {
		t.Fatalf("reject via agent: %v", err)
	}
	var status, approval string
	if err := m.PG().QueryRow(`SELECT status, approval_status FROM c2_tasks WHERE id=$1`, row.ID).
		Scan(&status, &approval); err != nil {
		t.Fatal(err)
	}
	if status != "cancelled" || approval != "rejected" {
		t.Fatalf("agent reject = %s/%s, want cancelled/rejected", status, approval)
	}
	if pending, _ := m.PG().TakePendingC2Tasks(sess.ID, 10); len(pending) != 0 {
		t.Fatalf("rejected task still delivered: %+v", pending)
	}
	if err := s.C2ApproveTask(context.Background(), taskID, row.ID, false); err == nil {
		t.Fatal("second reject should fail (not pending)")
	}
	if err := s.C2ApproveTask(context.Background(), taskID, row.ID, true); err == nil {
		t.Fatal("approve after reject should fail (not pending)")
	}
}

// 승인과 거부 모두 approval 이벤트를 기록해야 한다(감사 대칭).
func TestC2ApproveWritesEvent(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	taskID := createC2TestTask(t, s)
	tok := "agent-approve-token-" + c2RandHex(6)
	l := &db.C2Listener{TaskID: taskID, Name: "agent-approve", Kind: "http",
		BindHost: "127.0.0.1", Port: 0, PathToken: tok, Status: "stopped"}
	_, _ = m.PG().Exec(`DELETE FROM c2_listeners WHERE path_token=$1`, tok)
	if err := m.PG().CreateC2Listener(l); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = m.PG().Exec(`DELETE FROM c2_listeners WHERE id=$1`, l.ID) })
	sess := &db.C2Session{ListenerID: l.ID, SessionID: "agent-approve-sess-" + c2RandHex(6), Host: "h", Status: "online"}
	if err := m.PG().UpsertC2Session(sess); err != nil {
		t.Fatal(err)
	}
	row := &db.C2Task{SessionID: sess.ID, Command: "id", ApprovalStatus: "required"}
	if err := m.PG().CreateC2Task(row); err != nil {
		t.Fatal(err)
	}
	if err := s.C2ApproveTask(context.Background(), taskID, row.ID, true); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := m.PG().QueryRow(`SELECT COUNT(*) FROM c2_events WHERE session_id=$1 AND category='approval' AND message LIKE '%已批准%'`, sess.ID).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Fatalf("approval events=%d want 1", n)
	}
}

// 실제 beacon 링크의 세션 승인(HTTP 측에서 트리거, manager 직접 호출 아님): 등록 →
// HTTP approve → poll 로 작업을 수신합니다. 동시에 bootstrap secret/token 이 이벤트에 들어가지 않는지 단언합니다.
func TestC2BeaconApprovalViaHTTP(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	td := tempDir(t)
	s := newTestServer(t, context.Background(), m, td, td, td)
	taskID := createC2TestTask(t, s)
	if s.vault == nil {
		t.Skip("vault unavailable")
	}

	tok, _ := signJWT(s.currentJWTKey())
	do := func(method, path string, body any) (int, map[string]any) {
		var rdr *bytes.Reader
		if body != nil {
			b, _ := json.Marshal(body)
			rdr = bytes.NewReader(b)
		} else {
			rdr = bytes.NewReader(nil)
		}
		req := httptest.NewRequest(method, path, rdr)
		req.Header.Set("Authorization", "Bearer "+tok)
		rec := httptest.NewRecorder()
		s.Handler().ServeHTTP(rec, req)
		var out map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &out)
		return rec.Code, out
	}

	port := freeListenerPort(t)
	code, created := do("POST", "/api/c2n/listeners", map[string]any{
		"task_id": taskID, "name": "beacon-approve", "kind": "http", "bind_host": "127.0.0.1",
		"port": port, "base_url": "http://127.0.0.1:" + c2Itoa(port),
	})
	if code != 200 {
		t.Fatalf("create listener: %d %v", code, created)
	}
	l, _ := created["listener"].(map[string]any)
	lid := int64(l["id"].(float64))
	t.Cleanup(func() { _, _ = do("DELETE", "/api/c2n/listeners/"+c2Itoa(int(lid)), nil) })
	code, payloadOut := do("POST", "/api/c2n/listeners/"+c2Itoa(int(lid))+"/payload", map[string]any{"os": "linux"})
	if code != 200 {
		t.Fatalf("payload: %d %v", code, payloadOut)
	}
	row, err := m.PG().GetC2Listener(lid)
	if err != nil || row == nil {
		t.Fatalf("load listener: %v", err)
	}

	// 모의 임플란트 등록(DB의 payload token + vault secret 읽기).
	var tokenHashStr string
	var secretRef int64
	if err := m.PG().QueryRow(`SELECT token_hash, secret_ref FROM c2_payloads WHERE listener_id=$1 AND revoked_at IS NULL ORDER BY id DESC LIMIT 1`, lid).
		Scan(&tokenHashStr, &secretRef); err != nil {
		t.Fatalf("load payload: %v", err)
	}
	secret, err := s.c2SecretResolver(context.Background(), secretRef)
	if err != nil || secret == "" {
		t.Fatalf("resolve secret: %v", err)
	}
	// 원본 token 역산: 알려진 token의 페이로드 행을 직접 생성해 대체(token hash는 단방향).
	// 간소화: 페이로드를 하나 더 생성하되 token은 직접 보유 — vault로 전환하기 전에 먼저 token 행을 생성한다.
	plaintextToken := c2RandHex(16)
	if err := m.PG().CreateC2Payload(&db.C2Payload{ListenerID: lid,
		TokenHash: c2native.TokenHash(plaintextToken), SecretRef: secretRef,
		OS: "linux", Format: "python", CreatedBy: "test"}); err != nil {
		t.Fatal(err)
	}

	reg, _ := json.Marshal(map[string]any{"payload_token": plaintextToken, "ts": time.Now().Unix(),
		"nonce": "http-appr-" + c2RandHex(6), "host": "lab-http", "username": "u", "os": "linux", "arch": "amd64", "pid": 9})
	base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)
	req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
	req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var regOut struct {
		SessionID string `json:"session_id"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&regOut)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("register: %d", resp.StatusCode)
	}

	sessions, err := m.PG().ListC2Sessions(taskID, lid)
	if err != nil || len(sessions) == 0 {
		t.Fatalf("sessions: %v %+v", err, sessions)
	}
	sessRow := sessions[0]
	if sessRow.Status != "pending" {
		t.Fatalf("session must be pending, got %q", sessRow.Status)
	}

	// HTTP 측 승인.
	code, out := do("POST", "/api/c2n/sessions/"+c2Itoa(int(sessRow.ID))+"/approve", map[string]any{"approve": true})
	if code != 200 {
		t.Fatalf("approve: %d %v", code, out)
	}
	// 작업을 내려보내고 beacon 측에서 poll.
	if _, err := s.c2native.EnqueueTask(context.Background(), sessRow.ID, "id", "approved"); err != nil {
		t.Fatal(err)
	}
	key, _ := protocol.DeriveSessionKey([]byte(secret), row.PathToken, regOut.SessionID)
	env, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": 1})
	sealed, _ := protocol.Seal(key, env)
	body, _ := json.Marshal(map[string]any{"data": sealed})
	resp, err = http.Post(base+"poll?sid="+regOut.SessionID, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	var pollOut struct {
		Data string `json:"data"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&pollOut)
	resp.Body.Close()
	pt, err := protocol.Open(key, pollOut.Data)
	if err != nil {
		t.Fatal(err)
	}
	var polled struct {
		Tasks []json.RawMessage `json:"tasks"`
	}
	_ = json.Unmarshal(pt, &polled)
	if len(polled.Tasks) != 1 {
		t.Fatalf("post-approval poll must deliver the task: %s", pt)
	}

	// bootstrap secret / payload token은 이벤트에 남지 않습니다.
	events, _ := m.PG().ListC2Events(lid, 100)
	for _, e := range events {
		if containsAll(e.Message, secret, plaintextToken) {
			t.Fatalf("secret/token leaked into event: %q", e.Message)
		}
	}
}
