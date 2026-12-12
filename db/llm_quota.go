package db

import (
	"database/sql"
	"encoding/json"
	"time"
)

// LLMQuotaConfig는 특정 LLM 구성의 할당량 조회 설정과 최근 결과입니다.
//
// llm_profiles에 컬럼을 추가하지 않고 별도 테이블로 분리: llm_profiles의 읽기/쓰기/스캔이 세 군데 컬럼 목록에 있고,
// 컬럼을 추가할 때는 SaveProfile의 두 UPDATE도 함께 수정해야 합니다; 할당량은 순수 표시 데이터라 수명 주기도 다릅니다.
// (실패 시 이전 스냅샷을 보존해야 하며, 개별적으로 비울 수 있음). 토큰 자체는 이 테이블에 들어가지 않고 vault에 있는
// credential_id와 마스킹된 hint.
type LLMQuotaConfig struct {
	ProfileID       int64           `json:"profile_id"`
	Template        string          `json:"template"` // 비어 있음=profile에 따라 자동 식별
	Enabled         bool            `json:"enabled"`
	IntervalMinutes int             `json:"interval_minutes"` // 0=수동 새로고침만
	AccountID       string          `json:"account_id"`       // Codex / NewAPI가 필요합니다
	CredentialID    int64           `json:"-"`                // vault 항목, 절대 외부 전송 안 함
	CredentialHint  string          `json:"credential_hint"`
	Status          string          `json:"status"` // ok|error|no_plan|disabled
	Error           string          `json:"error"`
	Snapshot        json.RawMessage `json:"snapshot,omitempty"`
	FetchedAt       *time.Time      `json:"fetched_at,omitempty"`
	UpdatedAt       time.Time       `json:"updated_at"`
}

// EnsureLLMQuotaTable은 프로필별 할당량 테이블을 생성합니다. llm_usage와 마찬가지로 ...에 의해
// 상수로 테이블 생성(schema.sql에는 없음), 기존 DB는 IF NOT EXISTS로 멱등 보완.
func (d *DB) EnsureLLMQuotaTable() error {
	_, err := d.Exec(`
CREATE TABLE IF NOT EXISTS llm_profile_quotas (
    profile_id       BIGINT PRIMARY KEY REFERENCES llm_profiles(id) ON DELETE CASCADE,
    template         TEXT NOT NULL DEFAULT '',
    enabled          BOOLEAN NOT NULL DEFAULT false,
    interval_minutes INTEGER NOT NULL DEFAULT 30,
    account_id       TEXT NOT NULL DEFAULT '',
    credential_id    BIGINT NOT NULL DEFAULT 0,
    credential_hint  TEXT NOT NULL DEFAULT '',
    status           TEXT NOT NULL DEFAULT '',
    error            TEXT NOT NULL DEFAULT '',
    snapshot         JSONB,
    fetched_at       TIMESTAMPTZ,
    updated_at       TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_llm_quota_enabled ON llm_profile_quotas(enabled) WHERE enabled`)
	return err
}

const llmQuotaCols = `profile_id,COALESCE(template,''),enabled,COALESCE(interval_minutes,30),
COALESCE(account_id,''),COALESCE(credential_id,0),COALESCE(credential_hint,''),
COALESCE(status,''),COALESCE(error,''),snapshot,fetched_at,COALESCE(updated_at,now())`

func scanLLMQuota(sc interface{ Scan(...any) error }, c *LLMQuotaConfig) error {
	var snap []byte
	var fetched sql.NullTime
	if err := sc.Scan(&c.ProfileID, &c.Template, &c.Enabled, &c.IntervalMinutes,
		&c.AccountID, &c.CredentialID, &c.CredentialHint,
		&c.Status, &c.Error, &snap, &fetched, &c.UpdatedAt); err != nil {
		return err
	}
	if len(snap) > 0 {
		c.Snapshot = json.RawMessage(snap)
	}
	if fetched.Valid {
		t := fetched.Time
		c.FetchedAt = &t
	}
	return nil
}

// GetLLMQuotaConfig returns the row for one profile, or nil when it has none.
func (d *DB) GetLLMQuotaConfig(profileID int64) (*LLMQuotaConfig, error) {
	var c LLMQuotaConfig
	err := scanLLMQuota(d.QueryRow(`SELECT `+llmQuotaCols+` FROM llm_profile_quotas WHERE profile_id=$1`, profileID), &c)
	if err == sql.ErrNoRows {
		return nil, nil
	}
	return &c, err
}

// ListLLMQuotaConfigs returns every configured quota row (including disabled).
func (d *DB) ListLLMQuotaConfigs() ([]*LLMQuotaConfig, error) {
	rows, err := d.Query(`SELECT ` + llmQuotaCols + ` FROM llm_profile_quotas ORDER BY profile_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*LLMQuotaConfig{}
	for rows.Next() {
		var c LLMQuotaConfig
		if err := scanLLMQuota(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// SaveLLMQuotaConfig upserts the settings half; it deliberately does NOT touch
// status/error/snapshot/fetched_at — saving the form must not discard the last
// successful reading (the card would flash to empty until the next refresh).
func (d *DB) SaveLLMQuotaConfig(c *LLMQuotaConfig) error {
	_, err := d.Exec(`
INSERT INTO llm_profile_quotas(profile_id,template,enabled,interval_minutes,account_id,credential_id,credential_hint,updated_at)
VALUES($1,$2,$3,$4,$5,$6,$7,now())
ON CONFLICT (profile_id) DO UPDATE SET
  template=EXCLUDED.template, enabled=EXCLUDED.enabled,
  interval_minutes=EXCLUDED.interval_minutes, account_id=EXCLUDED.account_id,
  credential_id=EXCLUDED.credential_id, credential_hint=EXCLUDED.credential_hint,
  updated_at=now()`,
		c.ProfileID, c.Template, c.Enabled, c.IntervalMinutes, c.AccountID, c.CredentialID, c.CredentialHint)
	return err
}

// SetLLMQuotaResult writes one fetch outcome. snapshot=nil clears it (used when
// the template changed and the old provider's numbers would be misleading).
func (d *DB) SetLLMQuotaResult(profileID int64, status, errText string, snapshot json.RawMessage) error {
	var snap any
	if len(snapshot) > 0 {
		snap = string(snapshot)
	}
	_, err := d.Exec(`UPDATE llm_profile_quotas SET status=$2,error=$3,snapshot=$4,fetched_at=now(),updated_at=now()
WHERE profile_id=$1`, profileID, status, errText, snap)
	return err
}

// ClearLLMQuotaResult는 이전 결과를 비우고 fetched_at을 재설정하여 다음 정기 작업이 즉시 다시 조회하게 합니다
// (템플릿 변경 후 이전 숫자는 오해를 유발하며, '방금 비움'이 '방금 조회함'으로 처리되게 해서는 안 됨).
func (d *DB) ClearLLMQuotaResult(profileID int64) error {
	_, err := d.Exec(`UPDATE llm_profile_quotas SET status='',error='',snapshot=NULL,fetched_at=NULL,updated_at=now()
WHERE profile_id=$1`, profileID)
	return err
}

// DueLLMQuotas returns enabled rows whose last fetch is older than their own
// interval (or older than the global fallback when interval_minutes=0 is not
// used). interval_minutes=0 means manual-only and is never due.
func (d *DB) DueLLMQuotas(now time.Time) ([]*LLMQuotaConfig, error) {
	rows, err := d.Query(`SELECT ` + llmQuotaCols + ` FROM llm_profile_quotas
WHERE enabled AND interval_minutes > 0
  AND (fetched_at IS NULL OR fetched_at < now() - make_interval(mins => interval_minutes))
ORDER BY profile_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*LLMQuotaConfig{}
	for rows.Next() {
		var c LLMQuotaConfig
		if err := scanLLMQuota(rows, &c); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}
