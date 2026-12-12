package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/payload"
)

// Payload Lab：模板/编码/哈希/自检。只生成文件，不执行、不自动投递；
// 操作者自行在隔离环境验证。产物落在 <data>/payloads/<YYYYMMDD>/<sha>.<ext>。
//
// 自检闸门：Scan 不干净（high 级发现：平台标识/私钥）时拒绝落盘——
// 生成物与明文都会被扫（防 base64/hex 藏内容）。

func (s *Server) buildPayload(ctx context.Context, taskID int64, in payload.BuildInput, actor string) (*payload.BuildResult, *db.PayloadBuild, error) {
	res, err := payload.Build(in)
	if err != nil {
		return nil, nil, err
	}
	if !res.Scan.Clean {
		return nil, nil, errors.New("자체 검사 실패: 생성물에 플랫폼 식별자, 개인 키 등 금지 내용이 포함되어 저장이 거부되었습니다")
	}
	day := time.Now().Format("20060102")
	dir := filepath.Join(s.dataDir, "payloads", day)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, nil, err
	}
	name := res.SHA256 + res.Ext
	full := filepath.Join(dir, name)
	if err := os.WriteFile(full, []byte(res.Source), 0o600); err != nil {
		return nil, nil, err
	}
	encoders, _ := json.Marshal(res.Encoders)
	params, _ := json.Marshal(res.Params)
	row := &db.PayloadBuild{TaskID: taskID, Template: res.Template, Language: res.Language,
		Encoders: encoders, Params: params, SHA256: res.SHA256, Size: res.Size,
		Path: filepath.ToSlash(filepath.Join("payloads", day, name)), CreatedBy: actor}
	if err := s.m.pg.CreatePayloadBuild(row); err != nil {
		return nil, nil, err
	}
	return res, row, nil
}

func (s *Server) payloadLabTemplates(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"templates": payload.Templates()})
}

func (s *Server) payloadLabBuild(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TaskID   int64             `json:"task_id"`
		Template string            `json:"template"`
		Params   map[string]string `json:"params"`
		Encoders []string          `json:"encoders"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if strings.TrimSpace(req.Template) == "" {
		writeErr(w, 400, "template 필수")
		return
	}
	if req.TaskID > 0 {
		var exists bool
		if err := s.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, req.TaskID).Scan(&exists); err != nil || !exists {
			writeErr(w, 400, "작업이 존재하지 않거나 삭제되었습니다")
			return
		}
	}
	res, row, err := s.buildPayload(r.Context(), req.TaskID, payload.BuildInput{
		Template: req.Template, Params: req.Params, Encoders: req.Encoders,
	}, "admin")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"build": row, "result": res})
}

func (s *Server) payloadLabBuilds(w http.ResponseWriter, r *http.Request) {
	taskID, _ := strconv.ParseInt(r.URL.Query().Get("task_id"), 10, 64)
	rows, err := s.m.pg.ListPayloadBuilds(taskID, 100)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"builds": rows})
}

func (s *Server) payloadLabDownload(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	b, err := s.m.pg.GetPayloadBuild(id)
	if err != nil || b == nil {
		writeErr(w, http.StatusNotFound, "빌드 기록이 없습니다")
		return
	}
	// Path 是平台写入的相对路径；复核仍在 data/payloads 下，防穿越。
	clean := filepath.Clean(filepath.FromSlash(b.Path))
	full := filepath.Join(s.dataDir, clean)
	rel, err := filepath.Rel(filepath.Join(s.dataDir, "payloads"), full)
	if err != nil || strings.HasPrefix(rel, "..") || filepath.IsAbs(rel) {
		writeErr(w, http.StatusBadRequest, "빌드 경로가 유효하지 않습니다")
		return
	}
	data, err := os.ReadFile(full)
	if err != nil {
		writeErr(w, http.StatusNotFound, "산출물 파일이 존재하지 않습니다(이미 정리되었을 수 있음)")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", `attachment; filename="`+filepath.Base(full)+`"`)
	_, _ = w.Write(data)
}

func (s *Server) payloadLabScan(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Source string `json:"source"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	writeJSON(w, 200, payload.Scan(req.Source))
}

// Agent-facing implementation (agent.PayloadLabStore).
func (s *Server) PayloadBuild(ctx context.Context, taskID int64, in payload.BuildInput) (map[string]any, error) {
	res, row, err := s.buildPayload(ctx, taskID, in, "agent")
	if err != nil {
		return nil, err
	}
	return map[string]any{"build": row, "result": res}, nil
}

func (s *Server) PayloadBuilds(ctx context.Context, taskID int64) ([]db.PayloadBuild, error) {
	return s.m.pg.ListPayloadBuilds(taskID, 200)
}
