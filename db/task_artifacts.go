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

// ErrArtifactQuotaExceeded 表示任务附件的件数/字节配额已满。
// 服务层用它区分“配额拒绝”和其他登记错误（scan 遇到它应立即停止）。
var ErrArtifactQuotaExceeded = errors.New("artifact quota exceeded")

// TaskArtifact 是任务级证据附件（v0.5.0）：worker 扒到的数据样本、截图、
// 日志等，落盘到任务目录并登记，随报告导出成证据包。默认只存"证明性样本"
// （敏感数据前 N 条），全量数据留在任务工作目录，不随报告分发（合规）。
type TaskArtifact struct {
	ID     int64  `json:"id"`
	TaskID string `json:"task_id"`
	// FindingID 可选：这张图/这个样本证明哪个漏洞（worker 报完漏洞后登记时带上）。
	// 0 = 任务级材料（如目标首页截图），不进单个漏洞的详情页。
	FindingID int64  `json:"finding_id,omitempty"`
	Name      string `json:"name"` // 展示名（含扩展名）
	Kind      string `json:"kind"` // image|data|log|html|other
	Mime      string `json:"mime,omitempty"`
	SizeBytes int64  `json:"size_bytes"`
	SHA256    string `json:"sha256,omitempty"`
	SourceURL string `json:"source_url,omitempty"`
	Note      string `json:"note,omitempty"` // 报告图注/附件说明
	// 文档预览（v0.4.21）：Office/PDF 取样渲染成图片，sidecar 落盘不进附件限额。
	// state: ""（非文档/未处理）| pending | ready | failed | skipped
	PreviewState string    `json:"preview_state,omitempty"`
	PreviewPages int       `json:"preview_pages,omitempty"`
	PreviewError string    `json:"preview_error,omitempty"`
	Storage      string    `json:"-"` // data 目录下的相对路径（不对外）
	CreatedAt    time.Time `json:"created_at"`
}

// EnsureTaskArtifactsTable 幂等建表（服务启动时调用）。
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

// InsertTaskArtifact 登记一个附件（文件已由 host 落盘）。
func (d *DB) InsertTaskArtifact(ctx context.Context, a *TaskArtifact) error {
	return d.QueryRowContext(ctx, `
INSERT INTO task_artifacts(task_id,finding_id,name,kind,mime,size_bytes,sha256,source_url,note,storage_path,preview_state)
VALUES ($1,NULLIF($2,0),$3,$4,NULLIF($5,''),$6,NULLIF($7,''),NULLIF($8,''),NULLIF($9,''),$10,NULLIF($11,''))
RETURNING id, created_at`,
		a.TaskID, a.FindingID, a.Name, a.Kind, a.Mime, a.SizeBytes, a.SHA256, a.SourceURL, a.Note, a.Storage, a.PreviewState).
		Scan(&a.ID, &a.CreatedAt)
}

// FindTaskArtifactBySHA 查找任务内同内容附件（sha256 + size 双条件，避免
// 哈希碰撞/同名不同内容误判）。没有命中返回 (nil,nil)。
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

// InsertTaskArtifactWithinQuota 在任务级 advisory lock 内完成「去重 → 配额检查 →
// 插入」。原实现先 COUNT 再 INSERT，多个 worker 并发 save_evidence 时可同时通过
// 检查并突破上限；这把 count+insert 放进同一事务，并用任务键串行化。
//
// 返回 existing=true 表示同内容附件已存在，调用方应删除自己刚写出的副本并复用
// 已有记录（幂等）。
func (d *DB) InsertTaskArtifactWithinQuota(ctx context.Context, a *TaskArtifact, maxCount int, maxBytes int64) (*TaskArtifact, bool, error) {
	if a == nil {
		return nil, false, errors.New("artifact is nil")
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, false, err
	}
	defer func() { _ = tx.Rollback() }()

	// 任务级事务锁：不同任务互不阻塞；同一任务串行化 count + insert。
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
		// Fail-closed：配额检查读不到数据时不能当作“未超限”继续写入。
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

// ListTaskArtifacts 按时间列出任务附件。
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

// GetTaskArtifact 取单个附件元数据（导出/报告嵌图用）。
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

// 证据附件默认限额（v0.4.90 起 #45/#50：可在系统设置用 settings 键覆盖，
// server 与 pojun-maint 共用同一来源，避免两处常量漂移）。
const (
	ArtifactMaxFileBytesDefault = int64(20 << 20)  // 单文件 20MB
	ArtifactMaxTaskCountDefault = 300              // 每任务件数
	ArtifactMaxTaskBytesDefault = int64(500 << 20) // 每任务总字节

	SettingArtifactMaxCount = "artifact_max_count"
	SettingArtifactMaxBytes = "artifact_max_bytes"
)

// ArtifactQuota 读取生效中的任务级附件限额：settings 有合法正值则覆盖默认。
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

// DeleteTaskArtifact 删除一条附件记录并返回落盘路径与大小（调用方负责删文件，#50）。
// 必须限定 task_id，防止跨任务 id 误删。
func (d *DB) DeleteTaskArtifact(taskID string, id int64) (storagePath string, sizeBytes int64, err error) {
	err = d.QueryRow(`DELETE FROM task_artifacts WHERE id=$1 AND task_id=$2 RETURNING storage_path, size_bytes`,
		id, taskID).Scan(&storagePath, &sizeBytes)
	return
}

// CountTaskArtifacts 返回任务附件数量与总字节数（限额检查用）。
func (d *DB) CountTaskArtifacts(taskID string) (count int, bytes int64, err error) {
	err = d.QueryRow(`SELECT COUNT(*), COALESCE(SUM(size_bytes),0) FROM task_artifacts WHERE task_id=$1`, taskID).
		Scan(&count, &bytes)
	return
}

// UpdateTaskArtifactFinding 修改附件归属（v0.4.20）：findingID=0 表示任务级。
// 返回更新后的完整元数据，供 PATCH 接口与去重补绑复用。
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

// UpdateTaskArtifactBinding 补绑归属并补空字段（v0.4.20 去重路径用）：
// 只有旧值为空时才写入 note/source_url，避免覆盖首次登记时的说明。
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

// ListPendingPreviewArtifacts 返回所有 pending 的文档预览（服务启动恢复队列用）。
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

// SetTaskArtifactPreview 更新文档预览状态（v0.4.21）。
func (d *DB) SetTaskArtifactPreview(id int64, state string, pages int, errMsg string) error {
	_, err := d.Exec(`
UPDATE task_artifacts
SET preview_state=$2, preview_pages=$3, preview_error=NULLIF($4,''), previewed_at=now()
WHERE id=$1`, id, state, pages, errMsg)
	return err
}

// ListArtifactTaskIDs 返回有证据附件的任务 ID（离线补预览用）。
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

// RetroBindIntentEvidence 把指定意图运行目录下的全部未归属证据一次性绑定到漏洞。
// 触发时机：report_finding 落库后——worker 在意图执行中先存证据、后报漏洞，
// 此时所有该意图下已保存但 finding_id 为空的证据都属于这个漏洞。
// 返回实际绑定的数量。调用方（report_finding）不需要额外确认——同意图目录是
// 天然的 provenance 边界，不会误绑其他意图的证据。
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
