// Package native implements the PoJun-native C2 for script implants: HTTP
// beacon listeners with HMAC registration and AES-GCM envelopes, task delivery
// and result collection.
//
// 公开版安全边界（与内部版的差异）：
//   - 植入体注册【不放行】：注册后写入 pending 状态，管理员（页面 / c2_session_approve
//     工具）显式 approve 后才 online；reject 置终态并丢弃会话密钥。审批前 poll
//     只回空任务表，不暴露任何能力。
//   - 会话密钥由 HKDF(payload secret, listener token, session id) 派生，服务端
//     只在内存保留；重启后 implant 需重新注册（脚本植入体生命周期很短）。
//   - 心跳过期自动置离线；离线/拒绝会话上的在途任务置 failed，不留假回执。
package native

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/c2/protocol"
	"github.com/chu0119/pojun/db"
)

const (
	maxRegisterBody = 64 << 10
	maxEnvelopeBody = protocol.MaxBody
	maxOutput       = 4 << 20
	sessionIdleTTL  = 10 * time.Minute
	// maxSessionsPerListener 是单个监听器的在内存会话上限：载荷泄露时也不能无限堆内存。
	maxSessionsPerListener = 1000
)

type SecretResolver func(ctx context.Context, credID int64) (string, error)

// Manager owns running listeners and in-memory session keys.
type Manager struct {
	pg      *db.DB
	resolve SecretResolver
	guard   *protocol.ReplayGuard

	mu sync.Mutex
	// startMu serializes listener startup: two concurrent "start" clicks used to
	// both pass the map check and race on net.Listen; the loser surfaced a
	// bind-in-use error although the listener was actually up.
	startMu   sync.Mutex
	listeners map[int64]*httpListener
	sessions  map[string]*sessionState // session_id -> key/metadata

	sweepOnce  sync.Once
	sweepClose sync.Once
	sweepStop  chan struct{}
}

type sessionState struct {
	DBID       int64
	ListenerID int64
	Key        []byte
	Remote     string
	LastSeen   time.Time
	// approved 只有内存意义：注册后 pending，管理员批准才置 true 并允许任务下发。
	// 服务端重启后密钥丢失，植入体必须重新注册走新一轮审批。
	approved bool
}

type httpListener struct {
	row    db.C2Listener
	srv    *http.Server
	ln     net.Listener
	done   chan struct{}
	closed sync.Once
}

func New(pg *db.DB, resolve SecretResolver) *Manager {
	return &Manager{pg: pg, resolve: resolve, guard: protocol.NewReplayGuard(),
		listeners: map[int64]*httpListener{}, sessions: map[string]*sessionState{},
		sweepStop: make(chan struct{})}
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// StartHTTP binds a listener and serves its beacon endpoints. Safe failure:
// a bind error leaves the DB row untouched and returns the error.
func (m *Manager) StartHTTP(ctx context.Context, listenerID int64) error {
	m.startMu.Lock()
	defer m.startMu.Unlock()
	row, err := m.pg.GetC2Listener(listenerID)
	if err != nil || row == nil {
		return fmt.Errorf("리스너가 존재하지 않습니다")
	}
	if row.Kind != "http" {
		return fmt.Errorf("리스너 %d은(는) HTTP 타입이 아닙니다", listenerID)
	}
	m.mu.Lock()
	_, exists := m.listeners[listenerID]
	m.mu.Unlock()
	if exists {
		// 已在监听：把可能残留的 error/stopped 状态纠正回来，避免页面一直显示错误。
		_ = m.pg.SetC2ListenerStatus(listenerID, "running")
		return nil
	}
	addr := net.JoinHostPort(row.BindHost, strconv.Itoa(row.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("리스닝 %s 실패: %w", addr, err)
	}
	mux := http.NewServeMux()
	prefix := "/c2/" + row.PathToken + "/"
	mux.HandleFunc(prefix+"register", m.handleRegister(row))
	mux.HandleFunc(prefix+"poll", m.handlePoll(row))
	mux.HandleFunc(prefix+"result", m.handleResult(row))
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// 只接受本监听器路径；其他路径一律 404，避免指纹与误路由。
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxEnvelopeBody)
		mux.ServeHTTP(w, r)
	}), ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 30 * time.Second}
	hl := &httpListener{row: *row, srv: srv, ln: ln, done: make(chan struct{})}
	m.mu.Lock()
	m.listeners[listenerID] = hl
	m.mu.Unlock()
	// 会话密钥只存在内存：进程重启/重新绑定后旧会话的密钥已经不存在，DB 里却
	// 还留着 online。不先置 offline 的话，页面会显示一排点不动的「在线」会话，
	// 对新会话下任务也会 401。
	if _, err := m.pg.Exec(`UPDATE c2_sessions SET status='offline' WHERE listener_id=$1 AND status='online'`, listenerID); err != nil {
		log.Printf("[c2] 리스너 %d의 이전 세션 상태 재설정 실패: %v", listenerID, err)
	}
	_ = m.pg.SetC2ListenerStatus(listenerID, "running")
	m.event(listenerID, 0, "info", "listener", "HTTP 리스너가 시작됨: "+addr)
	go func() {
		err := srv.Serve(ln)
		close(hl.done)
		m.mu.Lock()
		if m.listeners[listenerID] == hl {
			delete(m.listeners, listenerID)
		}
		m.mu.Unlock()
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("[c2] HTTP listener %d 종료: %v", listenerID, err)
			_ = m.pg.SetC2ListenerStatus(listenerID, "error")
			m.event(listenerID, 0, "error", "listener", "HTTP 리스너 종료: "+err.Error())
		}
	}()
	return nil
}

// StopHTTP closes one listener and marks its sessions offline.
func (m *Manager) StopHTTP(ctx context.Context, listenerID int64) error {
	m.mu.Lock()
	hl := m.listeners[listenerID]
	delete(m.listeners, listenerID)
	var dead []string
	for sid, s := range m.sessions {
		if s.ListenerID == listenerID {
			dead = append(dead, sid)
			delete(m.sessions, sid)
		}
	}
	m.mu.Unlock()
	if hl != nil {
		_ = hl.srv.Close()
	}
	_ = m.pg.SetC2ListenerStatus(listenerID, "stopped")
	for _, sid := range dead {
		// 会话密钥已丢弃，重放游标也必须一起清掉；否则 seqs 会随注册次数只增不减。
		m.guard.ForgetSession(sid)
	}
	_, err := m.pg.Exec(`UPDATE c2_sessions SET status='offline' WHERE listener_id=$1 AND status IN ('online','pending')`, listenerID)
	// 会话已经不可用，挂在它上面的 pending/delivered 任务永远不会再有结果；
	// 不置终态会让 UI 一直显示「待下发/已下发」，也挡住任务列表的清理。
	_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='세션이 오프라인 상태여서 작업이 완료되지 않았습니다', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (SELECT id FROM c2_sessions WHERE listener_id=$1)`, listenerID)
	m.event(listenerID, 0, "info", "listener", "HTTP 리스너가 중지되었습니다")
	return err
}

// StopAll is used on server shutdown.
func (m *Manager) StopAll() {
	m.sweepClose.Do(func() { close(m.sweepStop) })
	m.mu.Lock()
	ids := make([]int64, 0, len(m.listeners))
	for id := range m.listeners {
		ids = append(ids, id)
	}
	m.mu.Unlock()
	for _, id := range ids {
		_ = m.StopHTTP(context.Background(), id)
	}
}

// ResumeRunning restarts listeners left in running state after a process restart.
func (m *Manager) ResumeRunning(ctx context.Context) {
	rows, err := m.pg.ListC2Listeners(0)
	if err != nil {
		return
	}
	for _, l := range rows {
		// error 也要重试：上一次启动时旧进程可能还占着端口，绑定失败会留下
		// error；只在 status==running 时恢复会让监听器永久停摆，必须人工重启。
		if l.Kind == "http" && (l.Status == "running" || l.Status == "error") {
			if err := m.StartHTTP(ctx, l.ID); err != nil {
				log.Printf("[c2] 리스너 %d 복구 실패: %v", l.ID, err)
				_ = m.pg.SetC2ListenerStatus(l.ID, "error")
			}
		}
	}
	m.startStaleSweeper()
}

// SweepStaleSessions marks sessions past the heartbeat TTL as offline.
//
// DB rows were only flipped to offline when a listener stopped, so an implant
// that got killed (or a container that went away) kept showing 「在线」 forever
// in the UI. pending 会话同样按心跳判定：心跳停了意味着植入体已不在，留一条
// 永远等不到的 pending 只会诱导管理员批准一条死会话。
func (m *Manager) SweepStaleSessions() int64 {
	if m == nil || m.pg == nil {
		return 0
	}
	// 先清内存：密钥/游标不能只靠「下次注册」才回收，否则进程长时间运行会一直涨。
	m.pruneStaleSessions()
	res, err := m.pg.Exec(
		`UPDATE c2_sessions SET status='offline' WHERE status IN ('online','pending') AND last_seen < now() - make_interval(secs => $1)`,
		int(sessionIdleTTL.Seconds()))
	if err != nil {
		log.Printf("[c2] 만료 세션 오프라인 전환 실패: %v", err)
		return 0
	}
	// 过期会话上的在途任务不可能再有结果，一并置失败（幂等）。
	_, _ = m.pg.Exec(`UPDATE c2_tasks SET status='failed', error='세션 하트비트 시간 초과, 작업 미완료', finished_at=now()
WHERE status IN ('pending','delivered') AND session_id IN (
  SELECT id FROM c2_sessions WHERE status='offline' AND last_seen < now() - make_interval(secs => $1))`,
		int(sessionIdleTTL.Seconds()))
	n, err := res.RowsAffected()
	if err != nil {
		return 0
	}
	return n
}

// pruneStaleSessions drops expired in-memory sessions and their replay cursors.
func (m *Manager) pruneStaleSessions() {
	m.mu.Lock()
	defer m.mu.Unlock()
	for sid, st := range m.sessions {
		if time.Since(st.LastSeen) >= sessionIdleTTL {
			delete(m.sessions, sid)
			m.guard.ForgetSession(sid)
		}
	}
}

// startStaleSweeper runs SweepStaleSessions once a minute until StopAll.
func (m *Manager) startStaleSweeper() {
	m.sweepOnce.Do(func() {
		go func() {
			t := time.NewTicker(time.Minute)
			defer t.Stop()
			for {
				select {
				case <-m.sweepStop:
					return
				case <-t.C:
					m.SweepStaleSessions()
				}
			}
		}()
	})
}

// ApproveSession flips a pending session to online (审批放行). The in-memory key
// must still exist — a process restart throws keys away, and approving a session
// whose key is gone would hand out a 「已批准」 receipt that can never work.
func (m *Manager) ApproveSession(ctx context.Context, sessionDBID int64) error {
	m.mu.Lock()
	var st *sessionState
	for _, cand := range m.sessions {
		if cand.DBID == sessionDBID {
			st = cand
			break
		}
	}
	m.mu.Unlock()
	if st == nil {
		return errors.New("세션 키가 메모리에 없습니다(서버 재시작 또는 세션 만료 가능). 임플란트 재등록 후 승인하세요")
	}
	listenerID, who, err := m.pg.ApproveC2Session(sessionDBID)
	if err != nil {
		if errors.Is(err, db.ErrC2SessionNotPending) {
			return errors.New("세션이 승인 대기 상태가 아닙니다")
		}
		return err
	}
	m.mu.Lock()
	st.approved = true
	m.mu.Unlock()
	m.event(listenerID, sessionDBID, "info", "approval",
		fmt.Sprintf("세션 #%d (%s)이(가) 서비스 배포 승인됨", sessionDBID, who))
	return nil
}

// RejectSession flips a pending session to its terminal rejected state and
// throws the session key away: poll 401s from now on, and the operator must
// revoke the payload if the host is not expected back.
func (m *Manager) RejectSession(ctx context.Context, sessionDBID int64) error {
	listenerID, host, err := m.pg.RejectC2Session(sessionDBID)
	if err != nil {
		if errors.Is(err, db.ErrC2SessionNotPending) {
			return errors.New("세션이 승인 대기 상태가 아닙니다")
		}
		return err
	}
	m.mu.Lock()
	var sid string
	for s, cand := range m.sessions {
		if cand.DBID == sessionDBID {
			sid = s
			delete(m.sessions, s)
			break
		}
	}
	m.mu.Unlock()
	if sid != "" {
		m.guard.ForgetSession(sid)
	}
	m.event(listenerID, sessionDBID, "warn", "approval",
		fmt.Sprintf("세션 #%d (%s) 거부됨(최종 상태)", sessionDBID, host))
	return nil
}

type registerReq struct {
	PayloadToken string `json:"payload_token"`
	TS           int64  `json:"ts"`
	Nonce        string `json:"nonce"`
	Host         string `json:"host"`
	Username     string `json:"username"`
	OS           string `json:"os"`
	Arch         string `json:"arch"`
	PID          int    `json:"pid"`
}

func tokenHash(tok string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(tok)))
	return hex.EncodeToString(sum[:])
}

func (m *Manager) handleRegister(listener *db.C2Listener) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxRegisterBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var req registerReq
		if err := json.Unmarshal(body, &req); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		if err := protocol.CheckTS(req.TS); err != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		payload, pl, err := m.pg.C2PayloadByToken(tokenHash(req.PayloadToken))
		if err != nil || payload == nil || pl == nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if pl.ID != listener.ID || !constantEq(pl.PathToken, listener.PathToken) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		secret, err := m.resolve(r.Context(), payload.SecretRef)
		if err != nil || secret == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !protocol.VerifySign([]byte(secret), body, r.Header.Get("X-C2-Sign")) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		err = m.guard.UseNonce(req.Nonce, req.TS)
		m.mu.Unlock()
		if err != nil {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		// 每个监听器的在内存会话上限：有效载荷被泄露时也不能无限堆内存。
		m.mu.Lock()
		live := 0
		for sid, st := range m.sessions {
			if time.Since(st.LastSeen) >= sessionIdleTTL {
				delete(m.sessions, sid)
				m.guard.ForgetSession(sid)
				continue
			}
			if st.ListenerID == listener.ID {
				live++
			}
		}
		m.mu.Unlock()
		if live >= maxSessionsPerListener {
			http.Error(w, "too many sessions", http.StatusTooManyRequests)
			return
		}
		sessionID := randomHex(16)
		key, err := protocol.DeriveSessionKey([]byte(secret), listener.PathToken, sessionID)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		// 公开版审批边界：注册只落 pending 行 + 事件，不自动放行。植入体侧拿到
		// session_id 后照常 poll；审批前 poll 永远拿到空任务表（无能力暴露）。
		sess := db.C2Session{ListenerID: listener.ID, SessionID: sessionID, Host: req.Host,
			Username: req.Username, OS: req.OS, Arch: req.Arch, PID: req.PID,
			RemoteAddr: remoteHost(r), Status: "pending"}
		if err := m.pg.UpsertC2Session(&sess); err != nil {
			log.Printf("[c2] 세션 쓰기 실패: %v", err)
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		m.mu.Lock()
		m.sessions[sessionID] = &sessionState{DBID: sess.ID, ListenerID: listener.ID, Key: key,
			Remote: remoteHost(r), LastSeen: time.Now(), approved: false}
		m.mu.Unlock()
		m.event(listener.ID, sess.ID, "warn", "session",
			fmt.Sprintf("임플란트 등록 승인 대기 #%d %s@%s (%s/%s)", sess.ID, req.Username, req.Host, req.OS, req.Arch))
		writeJSON(w, map[string]any{"session_id": sessionID, "poll_seconds": 5,
			"server_ts": time.Now().Unix()})
	}
}

type envelope struct {
	TS  int64 `json:"ts"`
	Seq int64 `json:"seq"`
}

func (m *Manager) sessionFor(listenerID int64, sid string) (*sessionState, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.sessions[sid]
	if !ok || s.ListenerID != listenerID {
		return nil, false
	}
	if time.Since(s.LastSeen) > sessionIdleTTL {
		delete(m.sessions, sid)
		m.guard.ForgetSession(sid)
		return nil, false
	}
	return s, true
}

// touchSession updates LastSeen under the manager lock. Poll/result handlers used
// to assign it directly while register/sessionFor read it under the lock
// (data race; -race would flag it).
func (m *Manager) touchSession(sid string, s *sessionState) {
	m.mu.Lock()
	if cur, ok := m.sessions[sid]; ok && cur == s {
		s.LastSeen = time.Now()
	}
	m.mu.Unlock()
}

func (m *Manager) handlePoll(listener *db.C2Listener) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sid := r.URL.Query().Get("sid")
		s, ok := m.sessionFor(listener.ID, sid)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelopeBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var enc struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &enc) != nil {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		pt, err := protocol.Open(s.Key, enc.Data)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var env envelope
		if json.Unmarshal(pt, &env) != nil || protocol.CheckTS(env.TS) != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		m.mu.Lock()
		err = m.guard.NextSeq(sid, env.Seq)
		m.mu.Unlock()
		if err != nil {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		m.touchSession(sid, s)
		// 未审批的会话照常续心跳（pending 列表能看到它是活的），但不下发任何任务：
		// 审批是能力边界，等待审批期间对植入体只表现为「没有任务」。
		if !s.approved {
			_ = m.pg.TouchC2Session(s.DBID, s.Remote, "pending")
			resp, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "tasks": []any{}, "pending": true})
			sealed, serr := protocol.Seal(s.Key, resp)
			if serr != nil {
				http.Error(w, "internal", http.StatusInternalServerError)
				return
			}
			writeJSON(w, map[string]any{"data": sealed})
			return
		}
		_ = m.pg.TouchC2Session(s.DBID, s.Remote, "online")
		tasks, err := m.pg.TakePendingC2Tasks(s.DBID, 5)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		type wireTask struct {
			ID      int64  `json:"id"`
			Command string `json:"command"`
		}
		out := make([]wireTask, 0, len(tasks))
		for _, t := range tasks {
			out = append(out, wireTask{ID: t.ID, Command: t.Command})
		}
		resp, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "tasks": out})
		sealed, err := protocol.Seal(s.Key, resp)
		if err != nil {
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"data": sealed})
	}
}

type resultPayload struct {
	TaskID    int64  `json:"task_id"`
	Status    string `json:"status"`
	Output    string `json:"output"`
	Error     string `json:"error"`
	Truncated bool   `json:"truncated"`
}

func (m *Manager) handleResult(listener *db.C2Listener) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		sid := r.URL.Query().Get("sid")
		s, ok := m.sessionFor(listener.ID, sid)
		if !ok {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxEnvelopeBody))
		if err != nil {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		var enc struct {
			Data string `json:"data"`
		}
		if json.Unmarshal(body, &enc) != nil {
			http.Error(w, "bad envelope", http.StatusBadRequest)
			return
		}
		pt, err := protocol.Open(s.Key, enc.Data)
		if err != nil {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		var env envelope
		if json.Unmarshal(pt, &env) != nil || protocol.CheckTS(env.TS) != nil {
			http.Error(w, "stale", http.StatusUnauthorized)
			return
		}
		var res resultPayload
		if json.Unmarshal(pt, &res) != nil || res.TaskID <= 0 {
			http.Error(w, "bad result", http.StatusBadRequest)
			return
		}
		if !m.envelopeSeqOK(s, sid, env.Seq) {
			http.Error(w, "replay", http.StatusUnauthorized)
			return
		}
		m.touchSession(sid, s)
		_ = m.pg.TouchC2Session(s.DBID, s.Remote, "online")
		out, truncated := res.Output, res.Truncated
		if len(out) > maxOutput {
			out = out[:maxOutput]
			truncated = true
		}
		if err := m.pg.CompleteC2TaskForSession(s.DBID, res.TaskID, res.Status, out, res.Error, truncated); err != nil {
			if errors.Is(err, db.ErrC2TaskNotOpen) {
				http.Error(w, "task closed", http.StatusConflict)
				return
			}
			http.Error(w, "internal", http.StatusInternalServerError)
			return
		}
		writeJSON(w, map[string]any{"ok": true})
	}
}

func (m *Manager) envelopeSeqOK(s *sessionState, sid string, seq int64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.guard.NextSeq(sid, seq) == nil
}

// EnqueueTask queues one command for a session. approval should be "approved"
// (default) or "required" when the UI wants an explicit operator decision.
// 只有 online（已审批）的会话能收任务；pending/offline/rejected 一律拒绝。
func (m *Manager) EnqueueTask(ctx context.Context, sessionDBID int64, command, approval string) (int64, error) {
	command = strings.TrimSpace(command)
	if command == "" {
		return 0, errors.New("command는 필수입니다")
	}
	sess, err := m.pg.GetC2Session(sessionDBID)
	if err != nil || sess == nil {
		return 0, errors.New("C2 세션이 존재하지 않습니다")
	}
	if sess.Status != "online" {
		if sess.Status == "pending" {
			return 0, errors.New("세션 승인 대기 중: 먼저 C2 페이지에서 승인한 후 작업을 배포하세요")
		}
		return 0, errors.New("세션이 오프라인입니다")
	}
	if approval != "required" && approval != "rejected" {
		approval = "approved"
	}
	t := &db.C2Task{SessionID: sessionDBID, Command: command, ApprovalStatus: approval}
	if err := m.pg.CreateC2Task(t); err != nil {
		return 0, err
	}
	m.event(sess.ListenerID, sess.ID, "info", "task", fmt.Sprintf("작업 #%d 큐에 추가됨: %s", t.ID, firstLine(command, 80)))
	return t.ID, nil
}

func firstLine(s string, n int) string {
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}

func (m *Manager) event(listenerID, sessionID int64, level, category, msg string) {
	_ = m.pg.AppendC2Event(db.C2Event{ListenerID: listenerID, SessionID: sessionID,
		Level: level, Category: category, Message: msg})
}

func constantEq(a, b string) bool {
	return len(a) == len(b) && subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

func remoteHost(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
