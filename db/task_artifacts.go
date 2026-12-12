package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"
)

// ErrArtifactQuotaExceeded는 작업 첨부 파일의 개수/바이트 할당량이 가득 찼음을 나타냅니다.
// 서비스 계층은 이것으로 “쿼터 거부”와 다른 등록 오류를 구분(scan이 만나면 즉시 중단해야 함).
var ErrArtifactQuotaExceeded = errors.New("artifact quota exceeded")

// TaskArtifact는 작업 수준 증거 첨부 파일(v0.5.0)입니다: worker가 수집한 데이터 샘플, 스크린샷,
// 로그 등을 작업 디렉터리에 기록하고 등록하며, 보고서와 함께 증거 패키지로 내보냅니다. 기본적으로 "증명적 샘플"만 저장
// (민감 데이터 앞 N건), 전체 데이터는 태스크 작업 디렉터리에 남고 보고서와 함께 배포되지 않습니다(컴플라이언스).
type TaskArtifact struct {
	ID     int64  `json:"id"`
	TaskID string `json:"task_id"`
	// FindingID 선택 사항: 이 이미지/이 샘플이 어떤 취약점을 증명하는지(worker가 취약점 보고 후 등록할 때 포함).
	// 0 = 작업 수준 자료(예: 대상 홈페이지 스크린샷)로, 단일 취약점 상세 페이지에는 넣지 않는다.
	FindingID int64  `json:"finding_id,omitempty"`
	Name      string `json:"name"` // 표시 이름(확장자 포함)
	Kind      string `json:"kind"` // image|data|log|html|other
	Mime      string `json:"mime,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256,omitempty"`
	SourceURL string `json:"source_url,omitempty"`
	Note      string `json:"note,omitempty"` // 보고서 그림 캡션/첨부 설명
	// 문서 미리보기(v0.4.21): Office/PDF를 샘플링해 이미지로 렌더링하며, sidecar는 디스크에 저장되고 첨부 한도에 포함되지 않습니다.
	// state: ""(문서 아님/미처리) | pending | ready | failed | skipped
	PreviewState string    `json:"preview_state,omitempty"`
	PreviewPages int       `json:"preview_pages,omitempty"`
	PreviewError string    `json:"preview_error,omitempty"`
	Storage      string    `json:"-"` // data 디렉터리 내 상대 경로(외부 비공개)
	CreatedAt    time.Time `json:"created_at"`
}

// EnsureTaskArtifactsTable 멱등 테이블 생성(서비스 시작 시 호출).
func (d *DB) EnsureTaskArtifactsTable() error {
	_, err := d.Exec(`
CREATE TABLE IF NOT EXISTS task_artifacts (
    id          BIGSERIAL PRIMARY KEY,
    task_id     TEXT NOT NULL,
    name        TEXT NOT NULL,
    kind        TEXT NOT NULL DEFAULT 'other',
    mime        TEXT,
    size_bytes  BIGINT NOT NULL DEFAULT 0,
    sha256      TEXT,
    source_url  TEXT,
    note        TEXT,
    storage_path TEXT NOT NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS idx_task_artifacts_task ON task_artifacts(task_id);
ALTER TABLE task_artifacts ADD COLUMN IF NOT EXISTS finding_id BIGINT;
CREATE INDEX IF NOT EXISTS idx_task_artifacts_finding ON task_artifacts(finding_id);
ALTER TABLE task_artifacts ADD COLUMN IF NOT EXISTS preview_state TEXT;
ALTER TABLE task_artifacts ADD COLUMN IF NOT EXISTS preview_pages INT NOT NULL DEFAULT 0;
ALTER TABLE task_artifacts ADD COLUMN IF NOT EXISTS preview_error TEXT;
ALTER TABLE task_artifacts ADD COLUMN IF NOT EXISTS previewed_at TIMESTAMPTZ;
`)
	return err
}

// InsertTaskArtifact는 첨부 파일 하나를 등록합니다(파일은 이미 host에 의해 디스크에 기록됨).
func (d *DB) InsertTaskArtifact(ctx context.Context, a *TaskArtifact) error {
	return d.QueryRowContext(ctx, `
INSERT INTO task_artifacts(task_id,finding_id,name,kind,mime,size_bytes,sha256,source_url,note,storage_path,preview_state)
VALUES ($1,NULLIF($2,0),$3,$4,NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),$10,NULLIF($11,''))
RETURNING id, created_at`,
		a.TaskID, a.FindingID, a.Name, a.Kind, a.Mime, a.SizeBytes, a.SHA256, a.SourceURL, a.Note, a.Storage, a.PreviewState).
		Scan(&a.ID, &a.CreatedAt)
}

// FindTaskArtifactBySHA는 작업 내 동일 내용 첨부를 찾는다(sha256 + size 이중 조건, 피하기 위해
// 해시 충돌/같은 이름·다른 내용 오판). 매칭되는 항목이 없으면 (nil,nil)을 반환합니다.
func (d *DB) FindTaskArtifactBySHA(ctx context.Context, taskID, sha string, size int64) (*TaskArtifact, error) {
	if strings.TrimSpace(sha) == "" {
		return nil, nil
	}
	var a TaskArtifact
	err := d.QueryRowContext(ctx, `
SELECT id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
       COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at
FROM task_artifacts
WHERE task_id=$1 AND sha256=$2 AND size_bytes=$3
ORDER BY id LIMIT 1`, taskID, sha, size).
		Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// InsertTaskArtifactWithinQuota는 작업 수준 advisory lock 내에서 「중복 제거 → 할당량 확인 →
// 삽입」. 원 구현은 먼저 COUNT 후 INSERT하며, 여러 worker가 동시에 save_evidence할 때 동시에 통과할 수 있음
// 상한을 확인하고 넘어섭니다; count+insert를 같은 트랜잭션에 넣고 작업 키로 직렬화합니다.
//
// existing=true를 반환하면 동일 내용의 첨부가 이미 존재함을 의미하며, 호출자는 방금 작성한 사본을 삭제하고 재사용해야 합니다
// 기존 기록(멱등).
func (d *DB) InsertTaskArtifactWithinQuota(ctx context.Context, a *TaskArtifact, maxCount int, maxBytes int64) (*TaskArtifact, bool, error) {
	if a == nil {
		return nil, false, errors.New("artifact is nil")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	// 작업 수준 트랜잭션 잠금: 서로 다른 작업은 서로 차단하지 않음; 동일 작업은 count + insert를 직렬화합니다.
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, a.TaskID); err != nil {
		return nil, false, err
	}

	if strings.TrimSpace(a.SHA256) != "" {
		var existing TaskArtifact
		err := tx.QueryRowContext(ctx, `
SELECT id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
       COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at
FROM task_artifacts
WHERE task_id=$1 AND sha256=$2 AND size_bytes=$3
ORDER BY id LIMIT 1`, a.TaskID, a.SHA256, a.SizeBytes).
			Scan(&existing.ID, &existing.TaskID, &existing.FindingID, &existing.Name, &existing.Kind, &existing.Mime, &existing.SizeBytes,
				&existing.SHA256, &existing.SourceURL, &existing.Note, &existing.PreviewState, &existing.PreviewPages, &existing.PreviewError, &existing.Storage, &existing.CreatedAt)
		if err == nil {
			return &existing, true, nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return nil, false, err
		}
	}

	var count int
	var bytes int64
	if err := tx.QueryRowContext(ctx, `SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM task_artifacts WHERE task_id=$1`, a.TaskID).
		Scan(&count, &bytes); err != nil {
		// Fail-closed: 할당량 검사에서 데이터를 읽지 못할 때 '초과하지 않음'으로 간주해 계속 쓰면 안 됩니다.
		return nil, false, fmt.Errorf("첨부 파일 할당량 읽기 실패: %w", err)
	}
	if maxCount > 0 && count >= maxCount {
		return nil, false, fmt.Errorf("%w: 이 작업의 첨부 파일이 최대치(%d/%d개)에 도달했습니다. 운영자는 불필요한 첨부 파일을 삭제하거나 시스템 설정에서 artifact_max_count를 높이십시오. list_artifacts에서 현재 할당량을 확인할 수 있습니다.",
			ErrArtifactQuotaExceeded, count, maxCount)
	}
	if maxBytes > 0 && bytes+a.SizeBytes > maxBytes {
		return nil, false, fmt.Errorf("%w: 이 작업의 첨부 파일 총량이 상한(%d/%d MB)을 초과합니다. 운영자는 오래된 첨부 파일을 삭제하거나 시스템 설정에서 artifact_max_bytes를 높이세요.",
			ErrArtifactQuotaExceeded, (bytes+a.SizeBytes)/(1<<20), maxBytes/(1<<20))
	}

	if err := tx.QueryRowContext(ctx, `
INSERT INTO task_artifacts(task_id,finding_id,name,kind,mime,size_bytes,sha256,source_url,note,storage_path,preview_state)
VALUES ($1,NULLIF($2,0),$3,$4,NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),$10,NULLIF($11,''))
RETURNING id, created_at`,
		a.TaskID, a.FindingID, a.Name, a.Kind, a.Mime, a.SizeBytes, a.SHA256, a.SourceURL, a.Note, a.Storage, a.PreviewState).
		Scan(&a.ID, &a.CreatedAt); err != nil {
		return nil, false, err
	}
	if err := tx.Commit(); err != nil {
		return nil, false, err
	}
	return a, false, nil
}

// ListTaskArtifacts는 시간순으로 작업 첨부 파일을 나열합니다.
func (d *DB) ListTaskArtifacts(taskID string) ([]TaskArtifact, error) {
	rows, err := d.Query(`
SELECT id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
       COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at
FROM task_artifacts WHERE task_id=$1 ORDER BY id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskArtifact
	for rows.Next() {
		var a TaskArtifact
		if err := rows.Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// GetTaskArtifact는 단일 첨부 파일 메타데이터를 가져옵니다(내보내기/보고서 이미지 삽입용).
func (d *DB) GetTaskArtifact(id int64) (*TaskArtifact, error) {
	var a TaskArtifact
	err := d.QueryRow(`
SELECT id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
       COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at
FROM task_artifacts WHERE id=$1`, id).
		Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// 증거 첨부 파일 기본 한도(v0.4.90부터 #45/#50: 시스템 설정에서 settings 키로 재정의 가능,
// server와 pojun-maint가 동일한 출처를 공유해 두 곳의 상수 드리프트를 방지한다).
const (
	ArtifactMaxFileBytesDefault = int64(20 << 20)  // 단일 파일 20MB
	ArtifactMaxTaskCountDefault = 300              // 작업당 건수
	ArtifactMaxTaskBytesDefault = int64(500 << 20) // 작업당 총 바이트

	SettingArtifactMaxCount = "artifact_max_count"
	SettingArtifactMaxBytes = "artifact_max_bytes"
)

// ArtifactQuota는 적용 중인 작업 수준 첨부 할당량을 읽습니다: settings에 유효한 양수 값이 있으면 기본값을 덮어씁니다.
func (d *DB) ArtifactQuota() (maxCount int, maxBytes int64) {
	maxCount, maxBytes = ArtifactMaxTaskCountDefault, ArtifactMaxTaskBytesDefault
	if d == nil {
		return
	}
	if v, ok, _ := d.GetSetting(SettingArtifactMaxCount); ok {
		if num, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && num > 0 {
			maxCount = num
		}
	}
	if v, ok, _ := d.GetSetting(SettingArtifactMaxBytes); ok {
		if num, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil && num > 0 {
			maxBytes = num
		}
	}
	return
}

// DeleteTaskArtifact는 첨부 레코드 하나를 삭제하고 저장 경로와 크기를 반환합니다(호출자가 파일 삭제를 담당, #50).
// task_id를 반드시 한정해 교차 작업 id의 실수 삭제를 방지합니다.
func (d *DB) DeleteTaskArtifact(taskID string, id int64) (storagePath string, sizeBytes int64, err error) {
	err = d.QueryRow(`DELETE FROM task_artifacts WHERE id=$1 AND task_id=$2 RETURNING storage_path, size_bytes`,
		id, taskID).Scan(&storagePath, &sizeBytes)
	return
}

// CountTaskArtifacts는 작업 첨부 파일 수와 총 바이트 수를 반환합니다(한도 검사용).
func (d *DB) CountTaskArtifacts(taskID string) (count int, bytes int64, err error) {
	err = d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM task_artifacts WHERE task_id=$1`, taskID).
		Scan(&count, &bytes)
	return
}

// UpdateTaskArtifactFinding 첨부 소유권 수정(v0.4.20): findingID=0은 작업 수준을 의미합니다.
// 업데이트된 전체 메타데이터를 반환하며, PATCH 인터페이스와 중복 제거 재바인딩에서 재사용됩니다.
func (d *DB) UpdateTaskArtifactFinding(id int64, findingID int64) (*TaskArtifact, error) {
	var a TaskArtifact
	err := d.QueryRow(`
UPDATE task_artifacts SET finding_id=NULLIF($2,0) WHERE id=$1
RETURNING id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
          COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at`, id, findingID).
		Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// UpdateTaskArtifactBinding은 소유권 바인딩을 보완하고 빈 필드를 채웁니다(v0.4.20 중복 제거 경로용):
// 기존 값이 비어 있을 때만 note/source_url을 기록하여 최초 등록 시의 설명을 덮어쓰지 않도록 한다.
func (d *DB) UpdateTaskArtifactBinding(id int64, findingID int64, note, sourceURL string) (*TaskArtifact, error) {
	var a TaskArtifact
	err := d.QueryRow(`
UPDATE task_artifacts SET finding_id=NULLIF($2,0),
       note=COALESCE(NULLIF(note,''),NULLIF($3,'')),
       source_url=COALESCE(NULLIF(source_url,''),NULLIF($4,''))
WHERE id=$1
RETURNING id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
          COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at`, id, findingID, note, sourceURL).
		Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &a, nil
}

// ListPendingPreviewArtifacts는 모든 pending 문서 미리보기를 반환합니다(서비스 시작 시 큐 복구용).
func (d *DB) ListPendingPreviewArtifacts() ([]TaskArtifact, error) {
	rows, err := d.Query(`
SELECT id,task_id,COALESCE(finding_id,0),name,kind,COALESCE(mime,''),size_bytes,COALESCE(sha256,''),
       COALESCE(source_url,''),COALESCE(note,''),COALESCE(preview_state,''),COALESCE(preview_pages,0),COALESCE(preview_error,''),storage_path,created_at
FROM task_artifacts WHERE preview_state='pending' ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []TaskArtifact
	for rows.Next() {
		var a TaskArtifact
		if err := rows.Scan(&a.ID, &a.TaskID, &a.FindingID, &a.Name, &a.Kind, &a.Mime, &a.SizeBytes,
			&a.SHA256, &a.SourceURL, &a.Note, &a.PreviewState, &a.PreviewPages, &a.PreviewError, &a.Storage, &a.CreatedAt); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// SetTaskArtifactPreview는 문서 미리보기 상태를 업데이트합니다(v0.4.21).
func (d *DB) SetTaskArtifactPreview(id int64, state string, pages int, errMsg string) error {
	_, err := d.Exec(`
UPDATE task_artifacts
SET preview_state=$2, preview_pages=$3, preview_error=NULLIF($4,''), previewed_at=now()
WHERE id=$1`, id, state, pages, errMsg)
	return err
}

// ListArtifactTaskIDs는 증거 첨부가 있는 작업 ID를 반환합니다(오프라인 미리보기 보충용).
func (d *DB) ListArtifactTaskIDs() ([]string, error) {
	rows, err := d.Query(`SELECT DISTINCT task_id FROM task_artifacts ORDER BY task_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		out = append(out, id)
	}
	return out, rows.Err()
}

// RetroBindIntentEvidence는 지정된 의도 실행 디렉터리 아래의 모든 미귀속 증거를 한 번에 취약점에 바인딩합니다.
// 트리거 시점: report_finding 저장 후——worker가 의도 실행 중 증거를 먼저 저장하고 취약점을 나중에 보고,
// 이때 해당 의도 아래 저장되었지만 finding_id가 비어 있는 모든 증거는 이 취약점에 속한다.
// 실제 바인딩된 수를 반환합니다. 호출자(report_finding)는 추가 확인이 필요 없습니다 — 동일 의도 디렉터리는
// 자연스러운 provenance 경계라서 다른 의도의 증거를 잘못 묶지 않는다.
func (d *DB) RetroBindIntentEvidence(taskID string, intentID int64, findingID int64) (int, error) {
	pattern := "%/i" + strconv.FormatInt(intentID, 10) + "/%"
	res, err := d.Exec(`
UPDATE task_artifacts
SET finding_id=$3
WHERE task_id=$1 AND finding_id IS NULL AND storage_path LIKE $2`,
		taskID, pattern, findingID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}
