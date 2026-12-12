package db

import (
	"database/sql"
	"errors"
	"time"
)

// OAST(Out-of-band Application Security Testing) 대역 외 콜백 탐지의 영속화.
//
// failsafe-artex/oast에서 이식(HTTP-only 단계): token은 작업별로 발행되어 payload에 주입됩니다,
// 알려진 token을 포함한 모든 콜백은 oast_interactions에 추가됩니다; token과 interaction
// 실행 중에는 절대 업데이트/삭제하지 않으며, 증거 체인은 append-only이고, 보존은 운영자가 책임집니다.
//
// 테이블 구조는 db/schema.sql의 OAST 섹션과 일치해야 합니다(두 곳을 동기화 유지). EnsureOASTTables
// 리스너 시작 시 동일한 DDL을 실행하며, 기능은 자체 포함적이고 멱등적이며 schema가 이미 적용되었는지에 의존하지 않음.

const oastSchema = `
CREATE TABLE IF NOT EXISTS oast_tokens (
    token       TEXT PRIMARY KEY,
    task_id     BIGINT NOT NULL DEFAULT 0,
    label       TEXT NOT NULL DEFAULT '',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_oast_tokens_task ON oast_tokens(task_id);

CREATE TABLE IF NOT EXISTS oast_interactions (
    id          BIGSERIAL PRIMARY KEY,
    token       TEXT NOT NULL,
    task_id     BIGINT NOT NULL DEFAULT 0,
    proto       TEXT NOT NULL DEFAULT 'http',
    method      TEXT NOT NULL DEFAULT '',
    host        TEXT NOT NULL DEFAULT '',
    path        TEXT NOT NULL DEFAULT '',
    peer        TEXT NOT NULL DEFAULT '',
    user_agent  TEXT NOT NULL DEFAULT '',
    body        TEXT NOT NULL DEFAULT '',
    received_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    finding_id  BIGINT NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_token ON oast_interactions(token, id);
CREATE INDEX IF NOT EXISTS idx_oast_interactions_task ON oast_interactions(task_id, id);
`

// OASTToken은 이미 발행된 콜백 token입니다.
type OASTToken struct {
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Label     string    `json:"label"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
}

// OASTInteraction은 리스너가 받은 한 번의 대역 외 콜백입니다. Body는 텍스트로 저장되며, 잘린 미리보기일 수 있습니다
// (쓰기 전에 port_oast 계층에서 상한까지 잘렸습니다). FindingID는 적중 후 자동 생성되는 발견 초안 id입니다
// (0 = 연동 안 됨).
type OASTInteraction struct {
	ID        int64     `json:"id"`
	Token     string    `json:"token"`
	TaskID    int64     `json:"task_id"`
	Proto     string    `json:"proto"`
	Method    string    `json:"method"`
	Host      string    `json:"host"`
	Path      string    `json:"path"`
	Peer      string    `json:"peer"`
	UserAgent string    `json:"user_agent"`
	Body      string    `json:"body"`
	Received  time.Time `json:"received_at"`
	FindingID int64     `json:"finding_id,omitempty"`
}

// EnsureOASTTables는 OAST 테이블을 생성합니다(없는 경우). OAST는 기본적으로 꺼져 있고, 이 메서드는 운영자가
// 리스너 활성화 시 port_oast.Open에서 호출됩니다.
func (d *DB) EnsureOASTTables() error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := coordinateWithSchemaMigration(tx); err != nil {
		return err
	}
	if _, err := tx.Exec(oastSchema); err != nil {
		return err
	}
	return tx.Commit()
}

// InsertOASTToken은 방금 발급된 token 하나를 기록합니다. token은 무작위이며 기본 키이므로 충돌하면 삽입이 실패합니다
// 다른 사람의 token을 덮어쓰지 않음(호출 측은 재시도로 대비).
func (d *DB) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	_, err := d.Exec(`
INSERT INTO oast_tokens(token, task_id, label, expires_at)
VALUES($1,$2,$3,$4)`, token, taskID, label, expiresAt)
	return err
}

// LookupOASTToken은 token 행을 반환합니다. token을 모르면 ok=false입니다. 만료 여부는 호출자가 결정합니다
// (만료된 token 행은 감사 추적용으로 보존합니다).
func (d *DB) LookupOASTToken(token string) (OASTToken, bool, error) {
	var t OASTToken
	err := d.QueryRow(`
SELECT token, task_id, label, created_at, expires_at
FROM oast_tokens WHERE token=$1`, token).
		Scan(&t.Token, &t.TaskID, &t.Label, &t.CreatedAt, &t.ExpiresAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return OASTToken{}, false, nil
		}
		return OASTToken{}, false, err
	}
	return t, true, nil
}

// InsertOASTInteraction은 콜백을 한 번 추가하고 그 id를 반환합니다. received_at은 열 기본값 now()를 사용합니다.
func (d *DB) InsertOASTInteraction(in OASTInteraction) (int64, error) {
	var id int64
	err := d.QueryRow(`
INSERT INTO oast_interactions(token, task_id, proto, method, host, path, peer, user_agent, body)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)
RETURNING id`,
		in.Token, in.TaskID, in.Proto, in.Method, in.Host, in.Path, in.Peer, in.UserAgent, in.Body).Scan(&id)
	return id, err
}

// ListOASTInteractions는 특정 token의 콜백을 id 오름차순으로, afterID보다 엄격히 큰 값만 반환합니다.
// limit은 1..100으로 자릅니다.
func (d *DB) ListOASTInteractions(token string, afterID int64, limit int) ([]OASTInteraction, error) {
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := d.Query(`
SELECT id, token, task_id, proto, method, host, path, peer, user_agent, body, received_at, finding_id
FROM oast_interactions
WHERE token=$1 AND id>$2
ORDER BY id
LIMIT $3`, token, afterID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []OASTInteraction{}
	for rows.Next() {
		var in OASTInteraction
		if err := rows.Scan(&in.ID, &in.Token, &in.TaskID, &in.Proto, &in.Method, &in.Host,
			&in.Path, &in.Peer, &in.UserAgent, &in.Body, &in.Received, &in.FindingID); err != nil {
			return nil, err
		}
		out = append(out, in)
	}
	return out, rows.Err()
}

// MarkOASTInteractionFinding은 한 번의 콜백을 그 콜백이 적중한 finding 초안에 연결(콜백→finding 연동).
func (d *DB) MarkOASTInteractionFinding(id, findingID int64) error {
	_, err := d.Exec(`UPDATE oast_interactions SET finding_id=$2 WHERE id=$1`, id, findingID)
	return err
}

// OASTFirstFindingID는 특정 token에 이미 연동된 발견 초안 id를 반환합니다(동일 token에는 초안을 하나만 생성하고,
// 후속 콜백은 동일한 항목에 연결됨); 아직 연동이 없으면 0을 반환합니다.
func (d *DB) OASTFirstFindingID(token string) (int64, error) {
	var id int64
	err := d.QueryRow(`
SELECT finding_id FROM oast_interactions
WHERE token=$1 AND finding_id>0
ORDER BY id LIMIT 1`, token).Scan(&id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return 0, nil
		}
		return 0, err
	}
	return id, nil
}
