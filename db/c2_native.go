package db

import (
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

// 네이티브 C2(공개 버전). 이 메서드들은 영속화만 담당하고, 리스너 생명주기는 c2/native 패키지에 있으며,
// HTTP 인증은 c2/protocol에 있습니다. 테이블 구조는 schema.sql을 참조하세요.
//
// 내부 버전과의 차이(공개 버전 보안 경계): 임플란트 등록은 pending 상태가 되며, 관리자가
// 승인(ApproveC2Session / RejectC2Session) 후에야 online 상태가 됩니다; 거부는 종료 상태입니다.

type C2Listener struct {
	ID        int64           `json:"id"`
	TaskID    int64           `json:"task_id"`
	Name      string          `json:"name"`
	Kind      string          `json:"kind"`
	BindHost  string          `json:"bind_host"`
	Port      int             `json:"port"`
	PathToken string          `json:"path_token,omitempty"` // 생성 시에만 프런트엔드/Agent에 반환됩니다.
	BaseURL   string          `json:"base_url"`
	Status    string          `json:"status"`
	Config    json.RawMessage `json:"config,omitempty"`
	CreatedAt time.Time       `json:"created_at"`
	UpdatedAt time.Time       `json:"updated_at"`
}

type C2Payload struct {
	ID         int64      `json:"id"`
	ListenerID int64      `json:"listener_id"`
	TokenHash  string     `json:"-"`
	SecretRef  int64      `json:"-"`
	OS         string     `json:"os"`
	Format     string     `json:"format"`
	CreatedBy  string     `json:"created_by"`
	ExpiresAt  *time.Time `json:"expires_at,omitempty"`
	RevokedAt  *time.Time `json:"revoked_at,omitempty"`
	CreatedAt  time.Time  `json:"created_at"`
}

type C2Session struct {
	ID         int64           `json:"id"`
	ListenerID int64           `json:"listener_id"`
	SessionID  string          `json:"session_id"`
	Host       string          `json:"host"`
	Username   string          `json:"username"`
	OS         string          `json:"os"`
	Arch       string          `json:"arch"`
	PID        int             `json:"pid"`
	RemoteAddr string          `json:"remote_addr"`
	Status     string          `json:"status"` // pending/online/offline/rejected
	FirstSeen  time.Time       `json:"first_seen"`
	LastSeen   time.Time       `json:"last_seen"`
	Meta       json.RawMessage `json:"meta,omitempty"`
}

type C2Task struct {
	ID              int64      `json:"id"`
	SessionID       int64      `json:"session_id"`
	Command         string     `json:"command"`
	Status          string     `json:"status"`
	ApprovalStatus  string     `json:"approval_status"`
	Output          string     `json:"output,omitempty"`
	OutputTruncated bool       `json:"output_truncated,omitempty"`
	Error           string     `json:"error,omitempty"`
	CreatedAt       time.Time  `json:"created_at"`
	StartedAt       *time.Time `json:"started_at,omitempty"`
	FinishedAt      *time.Time `json:"finished_at,omitempty"`
}

type C2Event struct {
	ID         int64     `json:"id"`
	ListenerID int64     `json:"listener_id,omitempty"`
	SessionID  int64     `json:"session_id,omitempty"`
	Level      string    `json:"level"`
	Category   string    `json:"category"`
	Message    string    `json:"message"`
	CreatedAt  time.Time `json:"created_at"`
}

func (d *DB) CreateC2Listener(l *C2Listener) error {
	cfg := l.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	return d.QueryRow(`INSERT INTO c2_listeners(task_id,name,kind,bind_host,port,path_token,base_url,status,config)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id, created_at, updated_at`, l.TaskID, l.Name, l.Kind, l.BindHost, l.Port,
		l.PathToken, l.BaseURL, l.Status, cfg).Scan(&l.ID, &l.CreatedAt, &l.UpdatedAt)
}

func (d *DB) UpdateC2Listener(l *C2Listener) error {
	cfg := l.Config
	if len(cfg) == 0 {
		cfg = []byte("{}")
	}
	_, err := d.Exec(`UPDATE c2_listeners SET name=$2, bind_host=$3, port=$4, base_url=$5,
status=$6, config=$7, updated_at=now(), stopped_at=CASE WHEN $6='stopped' THEN now() ELSE stopped_at END
WHERE id=$1`, l.ID, l.Name, l.BindHost, l.Port, l.BaseURL, l.Status, cfg)
	return err
}

func (d *DB) SetC2ListenerStatus(id int64, status string) error {
	_, err := d.Exec(`UPDATE c2_listeners SET status=$2, updated_at=now(),
stopped_at=CASE WHEN $2='stopped' THEN now() ELSE stopped_at END WHERE id=$1`, id, status)
	return err
}

func (d *DB) ListC2Listeners(taskID int64) ([]C2Listener, error) {
	var rows *sql.Rows
	var err error
	if taskID > 0 {
		rows, err = d.Query(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners WHERE task_id=$1 ORDER BY id DESC`, taskID)
	} else {
		rows, err = d.Query(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners ORDER BY id DESC LIMIT 200`)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Listener{}
	for rows.Next() {
		var l C2Listener
		if err := rows.Scan(&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port, &l.PathToken,
			&l.BaseURL, &l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (d *DB) GetC2Listener(id int64) (*C2Listener, error) {
	var l C2Listener
	err := d.QueryRow(`SELECT id,task_id,name,kind,bind_host,port,path_token,base_url,status,config,created_at,updated_at
FROM c2_listeners WHERE id=$1`, id).Scan(&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port,
		&l.PathToken, &l.BaseURL, &l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

func (d *DB) DeleteC2Listener(id int64) error {
	_, err := d.Exec(`DELETE FROM c2_listeners WHERE id=$1`, id)
	return err
}

func (d *DB) CreateC2Payload(p *C2Payload) error {
	var exp any
	if p.ExpiresAt != nil {
		exp = *p.ExpiresAt
	}
	return d.QueryRow(`INSERT INTO c2_payloads(listener_id,token_hash,secret_ref,os,format,created_by,expires_at)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id, created_at`,
		p.ListenerID, p.TokenHash, p.SecretRef, p.OS, p.Format, p.CreatedBy, exp).Scan(&p.ID, &p.CreatedAt)
}

// C2PayloadByToken은 해지되지 않고 만료되지 않은 페이로드를 찾고 리스너를 함께 가져옵니다(task/path_token).
func (d *DB) C2PayloadByToken(tokenHash string) (*C2Payload, *C2Listener, error) {
	var p C2Payload
	var l C2Listener
	err := d.QueryRow(`SELECT p.id,p.listener_id,p.token_hash,p.secret_ref,p.os,p.format,p.created_by,
p.expires_at,p.revoked_at,p.created_at,
l.id,l.task_id,l.name,l.kind,l.bind_host,l.port,l.path_token,l.base_url,l.status,l.config,l.created_at,l.updated_at
FROM c2_payloads p JOIN c2_listeners l ON l.id=p.listener_id
WHERE p.token_hash=$1 AND p.revoked_at IS NULL AND (p.expires_at IS NULL OR p.expires_at > now())`, tokenHash).
		Scan(&p.ID, &p.ListenerID, &p.TokenHash, &p.SecretRef, &p.OS, &p.Format, &p.CreatedBy,
			&p.ExpiresAt, &p.RevokedAt, &p.CreatedAt,
			&l.ID, &l.TaskID, &l.Name, &l.Kind, &l.BindHost, &l.Port, &l.PathToken, &l.BaseURL,
			&l.Status, &l.Config, &l.CreatedAt, &l.UpdatedAt)
	if err == sql.ErrNoRows {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	return &p, &l, nil
}

func (d *DB) RevokeC2Payloads(listenerID int64) error {
	_, err := d.Exec(`UPDATE c2_payloads SET revoked_at=now() WHERE listener_id=$1 AND revoked_at IS NULL`, listenerID)
	return err
}

// UpsertC2Session은 등록 행을 기록한다. 공개 버전 등록은 pending(승인 경계)이며, status는
// struct로 전달하며 online을 하드코딩하지 않음; 충돌(같은 session_id 재푸시) 시에도 전달된 상태를 유지함.
func (d *DB) UpsertC2Session(s *C2Session) error {
	meta := s.Meta
	if len(meta) == 0 {
		meta = []byte("{}")
	}
	return d.QueryRow(`INSERT INTO c2_sessions(listener_id,session_id,host,username,os,arch,pid,remote_addr,status,meta)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
ON CONFLICT (session_id) DO UPDATE SET host=EXCLUDED.host, username=EXCLUDED.username, os=EXCLUDED.os,
arch=EXCLUDED.arch, pid=EXCLUDED.pid, remote_addr=EXCLUDED.remote_addr, status=EXCLUDED.status,
last_seen=now(), meta=EXCLUDED.meta
RETURNING id, first_seen, last_seen`, s.ListenerID, s.SessionID, s.Host, s.Username, s.OS,
		s.Arch, s.PID, s.RemoteAddr, s.Status, meta).Scan(&s.ID, &s.FirstSeen, &s.LastSeen)
}

func (d *DB) TouchC2Session(id int64, remote, status string) error {
	if status == "" {
		status = "online"
	}
	_, err := d.Exec(`UPDATE c2_sessions SET last_seen=now(), remote_addr=$2, status=$3 WHERE id=$1`, id, remote, status)
	return err
}

func (d *DB) ListC2Sessions(taskID int64, listenerID int64) ([]C2Session, error) {
	q := `SELECT s.id,s.listener_id,s.session_id,s.host,s.username,s.os,s.arch,s.pid,s.remote_addr,
s.status,s.first_seen,s.last_seen,s.meta
FROM c2_sessions s JOIN c2_listeners l ON l.id=s.listener_id WHERE 1=1`
	var args []any
	if taskID > 0 {
		args = append(args, taskID)
		q += ` AND l.task_id=$1`
	}
	if listenerID > 0 {
		args = append(args, listenerID)
		q += ` AND s.listener_id=$` + strconvItoa(len(args))
	}
	q += ` ORDER BY s.last_seen DESC LIMIT 500`
	rows, err := d.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Session{}
	for rows.Next() {
		var s C2Session
		if err := rows.Scan(&s.ID, &s.ListenerID, &s.SessionID, &s.Host, &s.Username, &s.OS, &s.Arch,
			&s.PID, &s.RemoteAddr, &s.Status, &s.FirstSeen, &s.LastSeen, &s.Meta); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

func (d *DB) GetC2Session(id int64) (*C2Session, error) {
	var s C2Session
	err := d.QueryRow(`SELECT id,listener_id,session_id,host,username,os,arch,pid,remote_addr,status,
first_seen,last_seen,meta FROM c2_sessions WHERE id=$1`, id).
		Scan(&s.ID, &s.ListenerID, &s.SessionID, &s.Host, &s.Username, &s.OS, &s.Arch, &s.PID,
			&s.RemoteAddr, &s.Status, &s.FirstSeen, &s.LastSeen, &s.Meta)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &s, err
}

// ErrC2SessionNotPending은 세션이 없거나 더 이상 승인 대기 상태가 아님을 나타냅니다 (승인은 단회 상태 전이,
// 호출자에게 '승인됨'이라는 가짜 확인 응답을 주지 않습니다).
var ErrC2SessionNotPending = errors.New("c2 session not pending")

// ApproveC2Session은 pending 세션을 online으로 설정하고 (listener_id, "user@host")를 반환한다.
// pending만 허용: 작업이 없음/이미 승인됨/이미 거부됨은 모두 ErrC2SessionNotPending을 반환합니다.
func (d *DB) ApproveC2Session(id int64) (listenerID int64, who string, err error) {
	err = d.QueryRow(`UPDATE c2_sessions SET status='online' WHERE id=$1 AND status='pending'
RETURNING listener_id, username || '@' || host`, id).Scan(&listenerID, &who)
	if err == sql.ErrNoRows {
		return 0, "", ErrC2SessionNotPending
	}
	return listenerID, who, err
}

// RejectC2Session은 pending 세션을 rejected(종료 상태)로 설정하고 (listener_id, host)를 반환한다.
// 거부 시 반드시 pending에서 제거해야 합니다: pending에 남으면 다시 승인될 수 있고, 영구히 대기 목록에 남습니다.
func (d *DB) RejectC2Session(id int64) (listenerID int64, host string, err error) {
	err = d.QueryRow(`UPDATE c2_sessions SET status='rejected' WHERE id=$1 AND status='pending'
RETURNING listener_id, host`, id).Scan(&listenerID, &host)
	if err == sql.ErrNoRows {
		return 0, "", ErrC2SessionNotPending
	}
	return listenerID, host, err
}

func (d *DB) CreateC2Task(t *C2Task) error {
	return d.QueryRow(`INSERT INTO c2_tasks(session_id,command,status,approval_status)
VALUES($1,$2,'pending',$3) RETURNING id, created_at`, t.SessionID, t.Command, t.ApprovalStatus).
		Scan(&t.ID, &t.CreatedAt)
}

// TakePendingC2Tasks atomically marks up to limit approved tasks as delivered
// and returns them. SKIP LOCKED keeps concurrent polls from double-delivering.
func (d *DB) TakePendingC2Tasks(sessionID int64, limit int) ([]C2Task, error) {
	if limit <= 0 || limit > 20 {
		limit = 5
	}
	rows, err := d.Query(`UPDATE c2_tasks SET status='delivered', started_at=now()
WHERE id IN (SELECT id FROM c2_tasks WHERE session_id=$1 AND status='pending' AND approval_status='approved'
ORDER BY id LIMIT $2 FOR UPDATE SKIP LOCKED)
RETURNING id, session_id, command, status, approval_status, created_at`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Task{}
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

var ErrC2TaskNotOpen = errors.New("c2 task already finished")

func (d *DB) CompleteC2Task(id int64, status, output, errText string, truncated bool) error {
	if status == "" {
		status = "done"
	}
	res, err := d.Exec(`UPDATE c2_tasks SET status=$2, output=$3, error=$4, output_truncated=$5,
finished_at=now() WHERE id=$1 AND status IN ('pending','delivered','running')`,
		id, status, output, errText, truncated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrC2TaskNotOpen
	}
	return nil
}

// CompleteC2TaskForSession is the implant-facing completion path: the task must
// belong to the authenticated session, otherwise a compromised session could
// close another session's task.
func (d *DB) CompleteC2TaskForSession(sessionID, taskID int64, status, output, errText string, truncated bool) error {
	if status == "" {
		status = "done"
	}
	res, err := d.Exec(`UPDATE c2_tasks SET status=$3, output=$4, error=$5, output_truncated=$6,
finished_at=now() WHERE id=$2 AND session_id=$1 AND status IN ('delivered','running','pending')`,
		sessionID, taskID, status, output, errText, truncated)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrC2TaskNotOpen
	}
	return nil
}

func (d *DB) CancelC2Task(id int64) error {
	_, err := d.Exec(`UPDATE c2_tasks SET status='cancelled', finished_at=now()
WHERE id=$1 AND status IN ('pending','delivered','running')`, id)
	return err
}

func (d *DB) SetC2TaskApproval(id int64, approval string) error {
	_, err := d.Exec(`UPDATE c2_tasks SET approval_status=$2 WHERE id=$1 AND status='pending'`, id, approval)
	return err
}

// ApproveC2Task는 아직 pending인 작업만 승인함; 작업이 없거나 이미 종료 상태면 sql.ErrNoRows 반환,
// 호출자가 '승인됨' 가짜 영수증을 받지만 실제로는 아무 일도 일어나지 않는 상황을 방지합니다.
func (d *DB) ApproveC2Task(id int64) error {
	res, err := d.Exec(`UPDATE c2_tasks SET approval_status='approved' WHERE id=$1 AND status='pending'`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return nil
}

// RejectC2Task는 승인 대기 작업을 거부합니다: 최종 상태를 cancelled로 설정합니다(beacon은 approved인 pending만 가져오며,
// 더 이상 내려보내지 않는다), 세션/리스너를 반환해 호출자가 이벤트를 쓰게 한다. 작업이 없거나 더 이상 승인 대기 상태가 아니면
// sql.ErrNoRows를 반환합니다.
func (d *DB) RejectC2Task(id int64) (sessionID, listenerID int64, err error) {
	err = d.QueryRow(`UPDATE c2_tasks t SET status='cancelled', approval_status='rejected', finished_at=now()
FROM c2_sessions s
WHERE t.id=$1 AND t.status='pending' AND s.id=t.session_id
RETURNING t.session_id, s.listener_id`, id).Scan(&sessionID, &listenerID)
	return sessionID, listenerID, err
}

// C2TaskExists는 HTTP 계층이 '작업 없음'(404)과 '존재하지만 승인 대기 상태 아님'(409)을 구분하도록 함.
func (d *DB) C2TaskExists(id int64) (bool, error) {
	var ok bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM c2_tasks WHERE id=$1)`, id).Scan(&ok)
	return ok, err
}

func (d *DB) ListC2Tasks(sessionID int64, limit int) ([]C2Task, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	rows, err := d.Query(`SELECT id,session_id,command,status,approval_status,output,output_truncated,error,
created_at,started_at,finished_at FROM c2_tasks WHERE session_id=$1 ORDER BY id DESC LIMIT $2`, sessionID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Task{}
	for rows.Next() {
		var t C2Task
		if err := rows.Scan(&t.ID, &t.SessionID, &t.Command, &t.Status, &t.ApprovalStatus, &t.Output,
			&t.OutputTruncated, &t.Error, &t.CreatedAt, &t.StartedAt, &t.FinishedAt); err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

func (d *DB) AppendC2Event(e C2Event) error {
	_, err := d.Exec(`INSERT INTO c2_events(listener_id,session_id,level,category,message)
VALUES($1,$2,$3,$4,$5)`, e.ListenerID, e.SessionID, e.Level, e.Category, e.Message)
	return err
}

func (d *DB) ListC2Events(listenerID int64, limit int) ([]C2Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.Query(`SELECT id,listener_id,session_id,level,category,message,created_at
FROM c2_events WHERE ($1=0 OR listener_id=$1) ORDER BY id DESC LIMIT $2`, listenerID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Event{}
	for rows.Next() {
		var e C2Event
		if err := rows.Scan(&e.ID, &e.ListenerID, &e.SessionID, &e.Level, &e.Category, &e.Message, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func strconvItoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}

// ListC2EventsForTask는 작업별로 이벤트를 직접 필터링한다(JOIN 리스너), 「전역 최신 N개를 가져온 뒤
// 필터」는 이벤트 양이 많을 때 이 작업의 더 이른 이벤트를 버린다.
func (d *DB) ListC2EventsForTask(taskID int64, limit int) ([]C2Event, error) {
	if limit <= 0 || limit > 1000 {
		limit = 200
	}
	rows, err := d.Query(`SELECT e.id,e.listener_id,e.session_id,e.level,e.category,e.message,e.created_at
FROM c2_events e JOIN c2_listeners l ON l.id=e.listener_id
WHERE l.task_id=$1 ORDER BY e.id DESC LIMIT $2`, taskID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []C2Event{}
	for rows.Next() {
		var e C2Event
		if err := rows.Scan(&e.ID, &e.ListenerID, &e.SessionID, &e.Level, &e.Category, &e.Message, &e.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

// ApproveC2TaskRefs는 ApproveC2Task와 의미가 같으며, 단지 승인 이벤트를 쓰기 위해 세션/리스너를 추가로 반환합니다.
func (d *DB) ApproveC2TaskRefs(id int64) (sessionID, listenerID int64, err error) {
	err = d.QueryRow(`UPDATE c2_tasks t SET approval_status='approved'
FROM c2_sessions s
WHERE t.id=$1 AND t.status='pending' AND s.id=t.session_id
RETURNING t.session_id, s.listener_id`, id).Scan(&sessionID, &listenerID)
	return sessionID, listenerID, err
}
