package server

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"image"
	"image/color"
	_ "image/gif"
	"image/jpeg"
	_ "image/png"
	"io"
	"log"
	"math"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/docpreview"
)

// 증거 첨부 한도(v0.5.0). 기본 "샘플 정책": worker는 증명용 샘플만 저장하고, 전체
// 데이터는 태스크 작업 디렉터리에 남고 보고서와 함께 배포되지 않습니다. 한도는 전체 PII/대용량 파일을 실수로 저장하는 것을 방지합니다.
const (
	maxArtifactFileBytes = 20 << 20  // 단일 파일 20MB
	maxTaskArtifactCount = 300       // 작업당 최대 300개(실전 작업 증거량은 흔히 100을 초과)
	maxTaskArtifactBytes = 500 << 20 // 작업당 총량 500MB
)

// artifactKindByExt는 확장자로 첨부 파일 유형을 추론합니다(보고서에서 구역별 표시용).
func artifactKindByExt(name string) (kind, mime string) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png":
		return "image", "image/png"
	case ".jpg", ".jpeg":
		return "image", "image/jpeg"
	case ".gif":
		return "image", "image/gif"
	case ".webp":
		return "image", "image/webp"
	case ".json":
		return "data", "application/json"
	case ".csv":
		return "spreadsheet", "text/csv"
	case ".txt", ".log":
		return "log", "text/plain"
	case ".html", ".htm":
		return "html", "text/html"
	case ".xml":
		return "data", "application/xml"
	case ".pdf":
		return "pdf", "application/pdf"
	case ".doc":
		return "document", "application/msword"
	case ".docx":
		return "document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
	case ".odt":
		return "document", "application/vnd.oasis.opendocument.text"
	case ".rtf":
		return "document", "application/rtf"
	case ".xls":
		return "spreadsheet", "application/vnd.ms-excel"
	case ".xlsx":
		return "spreadsheet", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
	case ".ods":
		return "spreadsheet", "application/vnd.oasis.opendocument.spreadsheet"
	case ".ppt":
		return "presentation", "application/vnd.ms-powerpoint"
	case ".pptx":
		return "presentation", "application/vnd.openxmlformats-officedocument.presentationml.presentation"
	case ".odp":
		return "presentation", "application/vnd.oasis.opendocument.presentation"
	}
	return "other", "application/octet-stream"
}

// sanitizeArtifactName은 경로 구분자와 제어 문자를 제거하고 길이를 제한합니다.
func sanitizeArtifactName(name string) string {
	name = strings.ReplaceAll(name, "\\", "_")
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.Map(func(r rune) rune {
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, name)
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == ".." {
		name = "artifact"
	}
	if len([]rune(name)) > 120 {
		name = string([]rune(name)[:120])
	}
	return name
}

// taskArtifactsDir는 태스크의 첨부 파일 디렉터리(data/tasks/<taskID>/artifacts)입니다.
func (s *Server) taskArtifactsDir(taskID string) string {
	return filepath.Join(s.m.dir, "tasks", taskID, "artifacts")
}

// resolveArtifactPath는 증거 파일 경로를 해석합니다: runDir 기준이며 ..를 사용해 작업 루트로 돌아갈 수 있습니다.
// (예: worker가 tasks/<id>/i<N>/에 tasks/<id>/miniapp/<appid>/source/...를 등록),
// 하지만 최종적으로는 여전히 taskRoot 안에 있어야 함. 양쪽 모두 symlink를 해석한 뒤 비교해 링크로 작업 디렉터리를 벗어나지 않도록 함.
func resolveArtifactPath(taskRoot, runDir, relPath string) (string, error) {
	if strings.TrimSpace(relPath) == "" {
		return "", fmt.Errorf("path는 비어 있을 수 없습니다")
	}
	if strings.TrimSpace(runDir) == "" {
		return "", fmt.Errorf("runDir은 비어 있을 수 없습니다")
	}
	clean := filepath.Clean(relPath)
	if filepath.IsAbs(clean) {
		return "", fmt.Errorf("path는 상대 경로여야 합니다(runDir 또는 작업 루트 기준)")
	}
	abs := filepath.Join(runDir, clean)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		abs = resolved
	}
	root := taskRoot
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	rel, err := filepath.Rel(root, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("path가 작업 디렉터리 범위를 벗어남")
	}
	return abs, nil
}

// RecordArtifact는 태스크 작업 디렉터리의 파일 하나를 증거 첨부 파일로 등록합니다: 경로 경계를 검증하고
// 할당량 → sha256 계산(동일 작업 동일 내용 중복 제거) → 작업 첨부 폴더로 복사 → DB에 저장.
// relPath는 runDir(worker의 작업 디렉터리) 기준이며, 반드시 tasks/<taskID>/ 안에 있어야 합니다.
func (s *Server) RecordArtifact(taskID, findingID int64, runDir, relPath, name, kind, sourceURL, note string) (*db.TaskArtifact, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("PG 사용 불가")
	}
	taskKey := strconv.FormatInt(taskID, 10)
	taskRoot := filepath.Join(s.m.dir, "tasks", taskKey)
	abs, err := resolveArtifactPath(taskRoot, runDir, relPath)
	if err != nil {
		return nil, err
	}
	info, err := os.Stat(abs)
	if err != nil {
		return nil, fmt.Errorf("파일이 존재하지 않거나 읽을 수 없습니다: %w", err)
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("일반 파일만 지원")
	}
	if info.Size() <= 0 {
		return nil, fmt.Errorf("파일이 비어 있음")
	}
	if info.Size() > maxArtifactFileBytes {
		return nil, fmt.Errorf("파일이 단일 첨부 파일 상한(20MB)을 초과합니다: %d바이트", info.Size())
	}
	// 할당량과 중복 제거는 같은 트랜잭션 안에 있어야 합니다(db.InsertTaskArtifactWithinQuota 참고);
	// 여기서는 파일 수준 검증만 수행하여 COUNT와 INSERT 사이의 동시성 창을 피합니다.
	return s.recordArtifactAbs(abs, taskKey, findingID, name, kind, sourceURL, note, info.Size())
}

// listTaskArtifacts 작업 첨부 파일 목록(저장 경로 제외).
func (s *Server) listTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 사용 불가")
		return
	}
	list, err := pg.ListTaskArtifacts(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if list == nil {
		list = []db.TaskArtifact{}
	}
	// #50: 할당량이 목록과 함께 반환되어 프런트엔드와 list_artifacts 도구 모두 남은 공간을 볼 수 있습니다.
	count, bytes, _ := pg.CountTaskArtifacts(taskID)
	maxCount, maxBytes := pg.ArtifactQuota()
	writeJSON(w, 200, map[string]any{
		"artifacts": list,
		"quota": map[string]any{
			"count": count, "bytes": bytes,
			"max_count": maxCount, "max_bytes": maxBytes,
		},
	})
}

// deleteTaskArtifact는 작업 첨부 하나를 삭제합니다(#50: 이전 오류는 '삭제하세요'라고 했으나 삭제 기능이 없었음).
// 먼저 DB 행(task_id 한정)을 삭제한 뒤 파일을 삭제합니다; 파일 삭제 실패는 로그만 기록——쿼터는 이미 해제되었으며 롤백하지 않습니다.
func (s *Server) deleteTaskArtifact(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "잘못된 첨부 ID")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 사용 불가")
		return
	}
	path, size, err := pg.DeleteTaskArtifact(taskID, aid)
	if err != nil {
		writeErr(w, 404, "첨부 파일이 없거나 해당 작업에 속하지 않습니다")
		return
	}
	s.removeTaskArtifactFiles(taskID, aid, path)
	writeJSON(w, 200, map[string]any{"ok": true, "freed_bytes": size})
}

// removeTaskArtifactFiles는 첨부 기본 파일, 썸네일 캐시 및 문서 미리보기 디렉터리를 삭제합니다.
// storage_path는 data 디렉터리 기준 상대 경로입니다; 기존 구현은 상대 경로로 바로 os.Remove를 호출했고,
// 컨테이너 cwd=/app, data=/app/data에서는 파일을 절대 삭제할 수 없습니다. 삭제 실패 시 로그만 기록합니다:
// DB 행은 삭제되고 쿼터는 해제되었으니, sidecar 정리 실패 때문에 API를 500으로 만들면 안 됩니다.
func (s *Server) removeTaskArtifactFiles(taskID string, aid int64, storage string) {
	if s == nil || s.m == nil {
		return
	}
	base := filepath.Join(s.m.dir, filepath.FromSlash(storage))
	root := filepath.Clean(s.m.dir)
	clean := filepath.Clean(base)
	if root != "" && !strings.HasPrefix(clean, root+string(os.PathSeparator)) {
		log.Printf("[artifacts] data 디렉터리 밖 파일 삭제 거부(DB는 이미 삭제됨) storage=%s", storage)
		return
	}
	for _, path := range []string{clean, clean + ".thumb.jpg"} {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			log.Printf("[artifacts] 첨부 파일 삭제 실패(DB는 이미 삭제됨) path=%s: %v", path, err)
		}
	}
	if err := os.RemoveAll(s.previewDir(taskID, aid)); err != nil {
		log.Printf("[artifacts] 첨부 미리보기 디렉터리 삭제 실패(DB 삭제됨) task=%s id=%d: %v", taskID, aid, err)
	}
}

// patchTaskArtifact는 첨부 파일 소유권을 수정합니다(v0.4.20). body {finding_id}:
// 0 = 작업 수준으로 되돌림; 0이 아니면 반드시 이 작업의 취약점이어야 합니다.
func (s *Server) patchTaskArtifact(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "bad artifact id")
		return
	}
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 사용 불가")
		return
	}
	a, err := pg.GetTaskArtifact(aid)
	if err != nil || a == nil || a.TaskID != taskID {
		writeErr(w, 404, "artifact not found")
		return
	}
	var req struct {
		FindingID int64 `json:"finding_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json")
		return
	}
	if req.FindingID < 0 {
		writeErr(w, 400, "finding_id는 음수일 수 없습니다")
		return
	}
	if req.FindingID > 0 {
		f, err := pg.GetFinding(req.FindingID)
		if err != nil || f == nil || f.TaskID == nil || strconv.FormatInt(*f.TaskID, 10) != taskID {
			writeErr(w, 400, "finding이 해당 작업에 속하지 않습니다")
			return
		}
	}
	updated, err := pg.UpdateTaskArtifactFinding(aid, req.FindingID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"artifact": updated})
}

// serveTaskArtifact는 단일 첨부 파일을 제공합니다:
//   - 이미지는 기본적으로 inline(프런트엔드 <img>에서 바로 미리보기 가능), ?download=1은 강제 다운로드;
//   - ?thumb=1은 긴 변 480인 JPEG 썸네일을 반환합니다(디스크 캐시 .thumb.jpg) — 목록 페이지
//     썸네일을 사용해 수십 장의 3MB 원본 이미지를 한 번에 불러와 일부 로드 실패하는 것을 방지;
//   - 이미지가 아니면 모두 attachment로 다운로드합니다.
func (s *Server) serveTaskArtifact(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 사용 불가")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid artifact id")
		return
	}
	a, err := pg.GetTaskArtifact(id)
	if err != nil || a == nil || a.TaskID != r.PathValue("id") {
		writeErr(w, 404, "artifact not found")
		return
	}
	abs := filepath.Join(s.m.dir, a.Storage)
	if _, err := os.Stat(abs); err != nil {
		writeErr(w, 404, "attachment file missing")
		return
	}
	// MIME은 비어 있을 수 있음(기존 등록/스캔 보완 등록), 이때는 kind로 판단—그렇지 않으면 이미지가
	// 일반 파일로 attachment를 통해 처리하면 브라우저가 바로 오류를 냅니다（v0.4.16에서 수정）。
	isImage := a.Kind == "image" || strings.HasPrefix(strings.ToLower(a.Mime), "image/")
	q := r.URL.Query()
	switch {
	case isImage && q.Get("thumb") != "":
		thumb := abs + ".thumb.jpg"
		if _, err := os.Stat(thumb); err != nil {
			if err := writeThumbnail(abs, thumb, 480); err != nil {
				// 썸네일 생성에 실패하면 원본 이미지로 대체되어 최소한 표시는 됩니다.
				w.Header().Set("Content-Type", a.Mime)
				w.Header().Set("Cache-Control", "private, max-age=300")
				http.ServeFile(w, r, abs)
				return
			}
		}
		w.Header().Set("Content-Type", "image/jpeg")
		w.Header().Set("Cache-Control", "private, max-age=3600")
		http.ServeFile(w, r, thumb)
	case isImage && q.Get("download") == "":
		w.Header().Set("Content-Type", a.Mime)
		w.Header().Set("Content-Disposition", "inline")
		w.Header().Set("Cache-Control", "private, max-age=600")
		http.ServeFile(w, r, abs)
	default:
		w.Header().Set("Content-Type", a.Mime)
		w.Header().Set("Content-Disposition", attachmentDisposition(sanitizeArtifactName(a.Name)))
		http.ServeFile(w, r, abs)
	}
}

// writeThumbnail은 JPEG 썸네일(긴 변 maxEdge)을 생성하고 디스크 캐시에 씁니다.
// ImageMagick을 우선 호출합니다(4K 대형 이미지 밀리초 단위; Go의 픽셀 단위 확대/축소는 요청 타임아웃이 될 정도로 느림——
// 실측 3072x4096 이미지 한 장당 1–2s, 프런트엔드에서 6–12장 동시 로딩 시 대량 실패, v0.4.16에서 수정).
// ImageMagick을 사용할 수 없거나 실패하면 순수 Go 구현으로 폴백합니다.
func writeThumbnail(src, dst string, maxEdge int) error {
	if bin := findImageMagick(); bin != "" {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bin, src,
			"-auto-orient",
			"-resize", fmt.Sprintf("%dx%d>", maxEdge, maxEdge),
			"-quality", "82",
			dst)
		if err := cmd.Run(); err == nil {
			if st, err := os.Stat(dst); err == nil && st.Size() > 0 {
				return nil
			}
		}
		_ = os.Remove(dst)
	}
	return writeThumbnailGo(src, dst, maxEdge)
}

// findImageMagick은 사용 가능한 ImageMagick 명령 경로를 반환합니다(빈 값 = 사용 불가).
// -version 출력을 반드시 확인해야 합니다: Windows 기본 제공 convert.exe는 디스크 변환 도구이며,
// 이름은 같지만 절대 ImageMagick이 아닙니다(오용하면 디스크가 손상될 위험이 있습니다).
func findImageMagick() string {
	for _, name := range []string{"magick", "convert"} {
		p, err := exec.LookPath(name)
		if err != nil {
			continue
		}
		out, err := exec.Command(p, "-version").Output()
		if err != nil || !strings.Contains(string(out), "ImageMagick") {
			continue
		}
		return p
	}
	return ""
}

// writeThumbnailGo는 순수 Go 폴백 구현(양선형 스케일링)입니다.
func writeThumbnailGo(src, dst string, maxEdge int) error {
	f, err := os.Open(src)
	if err != nil {
		return err
	}
	img, _, err := image.Decode(f)
	f.Close()
	if err != nil {
		return err
	}
	b := img.Bounds()
	sw, sh := b.Dx(), b.Dy()
	if sw <= 0 || sh <= 0 {
		return fmt.Errorf("empty image")
	}
	scale := math.Min(float64(maxEdge)/float64(sw), float64(maxEdge)/float64(sh))
	if scale >= 1 {
		scale = 1
	}
	tw, th := int(float64(sw)*scale), int(float64(sh)*scale)
	if tw < 1 {
		tw = 1
	}
	if th < 1 {
		th = 1
	}
	out := image.NewRGBA(image.Rect(0, 0, tw, th))
	for y := 0; y < th; y++ {
		sy := (float64(y)+0.5)*float64(sh)/float64(th) - 0.5
		y0 := int(math.Floor(sy))
		fy := sy - float64(y0)
		if y0 < 0 {
			y0 = 0
			fy = 0
		}
		y1 := y0 + 1
		if y1 >= sh {
			y1 = sh - 1
		}
		for x := 0; x < tw; x++ {
			sx := (float64(x)+0.5)*float64(sw)/float64(tw) - 0.5
			x0 := int(math.Floor(sx))
			fx := sx - float64(x0)
			if x0 < 0 {
				x0 = 0
				fx = 0
			}
			x1 := x0 + 1
			if x1 >= sw {
				x1 = sw - 1
			}
			r0, g0, b0, _ := img.At(b.Min.X+x0, b.Min.Y+y0).RGBA()
			r1, g1, b1, _ := img.At(b.Min.X+x1, b.Min.Y+y0).RGBA()
			r2, g2, b2, _ := img.At(b.Min.X+x0, b.Min.Y+y1).RGBA()
			r3, g3, b3, _ := img.At(b.Min.X+x1, b.Min.Y+y1).RGBA()
			topR := float64(r0)*(1-fx) + float64(r1)*fx
			topG := float64(g0)*(1-fx) + float64(g1)*fx
			topB := float64(b0)*(1-fx) + float64(b1)*fx
			botR := float64(r2)*(1-fx) + float64(r3)*fx
			botG := float64(g2)*(1-fx) + float64(g3)*fx
			botB := float64(b2)*(1-fx) + float64(b3)*fx
			out.SetRGBA(x, y, color.RGBA{
				R: uint8((topR*(1-fy) + botR*fy) / 257),
				G: uint8((topG*(1-fy) + botG*fy) / 257),
				B: uint8((topB*(1-fy) + botB*fy) / 257),
				A: 255,
			})
		}
	}
	var buf bytes.Buffer
	if err := jpeg.Encode(&buf, out, &jpeg.Options{Quality: 80}); err != nil {
		return err
	}
	return os.WriteFile(dst, buf.Bytes(), 0o644)
}

// exportTaskArtifacts는 작업의 모든 첨부 파일을 zip으로 묶습니다: artifacts/<name> + manifest.json.
// manifest는 출처 URL, 수집 시간, sha256 및 설명을 기록합니다—SRC 증거 제출에는 이 항목들이 필요합니다.
func (s *Server) exportTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	pg := s.m.PG()
	if pg == nil {
		writeErr(w, 500, "PG 사용 불가")
		return
	}
	list, err := pg.ListTaskArtifacts(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if len(list) == 0 {
		writeErr(w, 404, "이 작업에는 증거 첨부 파일이 없습니다")
		return
	}
	w.Header().Set("Content-Type", "application/zip")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="task-%s-artifacts.zip"`, taskID))
	zw := zip.NewWriter(w)
	defer zw.Close()
	manifest := make([]map[string]any, 0, len(list))
	seen := map[string]int{}
	for _, a := range list {
		abs := filepath.Join(s.m.dir, a.Storage)
		data, err := os.ReadFile(abs)
		if err != nil {
			continue // 파일이 유실된 등록은 건너뛰고, manifest에는 있는 그대로 누락됩니다.
		}
		name := a.Name
		if n := seen[name]; n > 0 {
			ext := filepath.Ext(name)
			name = strings.TrimSuffix(name, ext) + fmt.Sprintf("-%d", n+1) + ext
		}
		seen[a.Name]++
		fw, err := zw.Create("artifacts/" + name)
		if err != nil {
			continue
		}
		_, _ = fw.Write(data)
		manifest = append(manifest, map[string]any{
			"id": a.ID, "finding_id": a.FindingID, "file": "artifacts/" + name, "name": a.Name, "kind": a.Kind,
			"mime": a.Mime, "size_bytes": a.SizeBytes, "sha256": a.SHA256,
			"source_url": a.SourceURL, "note": a.Note,
			"created_at": a.CreatedAt.Format(time.RFC3339),
		})
	}
	mf, _ := json.MarshalIndent(map[string]any{
		"task_id":     taskID,
		"exported_at": time.Now().UTC().Format(time.RFC3339),
		"policy":      "증거 정책(v0.4.34): 1차 제출은 공식으로 하고, 첨부는 일괄 평문 원본으로 보존하며 마스킹/비식별화하지 않음; 대용량 데이터셋은 전체 저장 가능(최대 300건/500MB), 초과 시 핵심 샘플과 목록 우선 보존.",
		"artifacts":   manifest,
	}, "", "  ")
	if fw, err := zw.Create("manifest.json"); err == nil {
		_, _ = fw.Write(mf)
	}
}

// artifactImageData는 이미지 첨부 파일 하나를 읽습니다(보고서 docx 삽입 이미지용).
func (s *Server) artifactImageData(a *db.TaskArtifact) ([]byte, bool) {
	if a == nil || a.Kind != "image" {
		return nil, false
	}
	data, err := os.ReadFile(filepath.Join(s.m.dir, a.Storage))
	if err != nil {
		return nil, false
	}
	return data, true
}

// artifactListJSON은 보고서 생성 시 첨부 목록을 "첨부" 섹션에 기록하기 위해 사용됩니다.
func artifactListJSON(list []db.TaskArtifact) []map[string]any {
	out := make([]map[string]any, 0, len(list))
	for _, a := range list {
		out = append(out, map[string]any{
			"id": a.ID, "finding_id": a.FindingID, "name": a.Name, "kind": a.Kind, "size_bytes": a.SizeBytes,
			"note": a.Note, "source_url": a.SourceURL,
		})
	}
	return out
}

// recordArtifactAbs는 절대 경로로 첨부 파일을 등록합니다(호출자가 경로 경계 검증을 완료함).
func (s *Server) recordArtifactAbs(abs, taskKey string, findingID int64, name, kind, sourceURL, note string, size int64) (*db.TaskArtifact, error) {
	pg := s.m.PG()
	if pg == nil {
		return nil, fmt.Errorf("PG 사용 불가")
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		return nil, fmt.Errorf("파일 읽기 실패: %w", err)
	}
	sum := sha256.Sum256(data)
	sha := hex.EncodeToString(sum[:])
	size = int64(len(data))

	// 중복 제거를 할당량 검사 앞으로 이동: 동일 파일 재등록 시 ‘한도 도달’을 보고하지 않고 기존 레코드를 반환해야 합니다.
	// v0.4.20: 스크린샷은 흔히 report_finding 이전에 발생해(finding_id를 얻을 수 없음), 나중에 추가 등록한다
	// 같은 파일일 때 중복 제거 때문에 소속을 잃으면 안 됨—기존 레코드가 아직 작업 수준이면 다시 바인딩; 이미 다른
	// 취약점 비선점(A 취약점의 증거를 B로 옮기지 않도록).
	reuse := func(existing *db.TaskArtifact) *db.TaskArtifact {
		if findingID > 0 && existing.FindingID == 0 {
			if updated, uerr := pg.UpdateTaskArtifactBinding(existing.ID, findingID, note, sourceURL); uerr == nil {
				existing = updated
			}
		}
		s.enqueueArtifactPreview(existing, false)
		return existing
	}
	existing, err := pg.FindTaskArtifactBySHA(context.Background(), taskKey, sha, size)
	if err != nil {
		return nil, fmt.Errorf("첨부 파일 중복 제거 확인 실패: %w", err)
	}
	if existing != nil {
		return reuse(existing), nil
	}

	if strings.TrimSpace(name) == "" {
		name = filepath.Base(abs)
	}
	name = sanitizeArtifactName(name)
	autoKind, autoMime := artifactKindByExt(name)
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" || kind == "auto" {
		kind = autoKind
	}
	dir := s.taskArtifactsDir(taskKey)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("첨부 파일 디렉터리 생성 실패: %w", err)
	}
	storage := filepath.Join("tasks", taskKey, "artifacts",
		fmt.Sprintf("%d-%s", time.Now().UnixNano(), name))
	dst := filepath.Join(s.m.dir, storage)
	if err := os.WriteFile(dst, data, 0o600); err != nil {
		return nil, fmt.Errorf("첨부 파일 쓰기 실패: %w", err)
	}
	a := &db.TaskArtifact{
		TaskID: taskKey, FindingID: findingID, Name: name, Kind: kind, Mime: autoMime,
		SizeBytes: size, SHA256: sha, SourceURL: sourceURL,
		Note: note, Storage: storage,
	}
	if docpreview.Supports(name) {
		a.PreviewState = "pending" // 프런트엔드는 즉시 “생성 중”을 표시하고, worker가 붙으면 덮어씁니다.
	}
	maxCount, maxBytes := pg.ArtifactQuota()
	saved, duplicate, err := pg.InsertTaskArtifactWithinQuota(context.Background(), a, maxCount, maxBytes)
	if err != nil {
		_ = os.Remove(dst)
		return nil, fmt.Errorf("첨부 등록 실패: %w", err)
	}
	if duplicate {
		// 동시에 같은 파일을 등록: 자신의 복사본이 DB에 저장되지 않았으면 삭제하고 기존 레코드를 재사용합니다.
		_ = os.Remove(dst)
		return reuse(saved), nil
	}
	// Office/PDF 첨부 파일의 샘플 미리보기를 비동기로 생성하며(v0.4.21), save_evidence를 차단하지 않습니다.
	s.enqueueArtifactPreview(saved, false)
	return saved, nil
}

// scanTaskArtifactDir는 작업 디렉터리 내 기존 이미지를 스캔해 등록을 보완합니다(v0.4.10).
// 시나리오: 기존 작업이 첨부 기능 출시 전에 사진을 작업 디렉터리에 이미 가져왔으므로 즉시 나타나도록 해야 합니다
// 프런트엔드와 보고서에. 최대 60장으로 제한하고, 기존 항목은 건너뛰며(sha256 중복 제거), artifacts 자체도 건너뜁니다.
func (s *Server) scanTaskArtifactDir(taskID string) (added, skipped, truncated int, err error) {
	pg := s.m.PG()
	if pg == nil {
		return 0, 0, 0, fmt.Errorf("PG 사용 불가")
	}
	root := filepath.Join(s.m.dir, "tasks", taskID)
	artifactsDir := s.taskArtifactsDir(taskID)
	existing := map[string]bool{}
	if list, e := pg.ListTaskArtifacts(taskID); e == nil {
		for _, a := range list {
			existing[a.SHA256] = true
		}
	}
	const limit = 60
	walkErr := filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if path == artifactsDir {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".png", ".jpg", ".jpeg", ".gif", ".webp",
			".pdf", ".doc", ".docx", ".odt", ".rtf",
			".xls", ".xlsx", ".ods", ".csv",
			".ppt", ".pptx", ".odp":
		default:
			return nil
		}
		if added >= limit {
			truncated++
			return nil
		}
		info, e := d.Info()
		if e != nil || info.Size() <= 0 || info.Size() > maxArtifactFileBytes {
			return nil
		}
		// sha256 사전 검사(대용량 파일을 읽은 뒤에야 중복을 발견하는 일을 방지)
		f, e := os.Open(path)
		if e != nil {
			return nil
		}
		h := sha256.New()
		if _, e = io.Copy(h, f); e != nil {
			f.Close()
			return nil
		}
		f.Close()
		sum := hex.EncodeToString(h.Sum(nil))
		if existing[sum] {
			skipped++
			return nil
		}
		// 파일명 URL 디코딩(과거 사진에서 흔한 %E7%AD%BE 형식)으로 이미지 설명을 읽을 수 있게 합니다.
		base := filepath.Base(path)
		if decoded, e := url.QueryUnescape(base); e == nil && decoded != "" {
			base = decoded
		}
		rel, _ := filepath.Rel(root, path)
		_, e = s.recordArtifactAbs(path, taskID, 0, base, "auto", "", "작업 디렉터리의 이전 파일:"+rel, info.Size())
		if e != nil {
			// 할당량이 한도에 도달하면 추가 등록을 중지하고 이 오류를 인터페이스로 전달합니다. 다른 단일 파일 오류는 계속 스캔합니다.
			if errors.Is(e, db.ErrArtifactQuotaExceeded) {
				return e
			}
			return nil
		}
		existing[sum] = true
		added++
		return nil
	})
	return added, skipped, truncated, walkErr
}

// scanTaskArtifacts는 태스크 작업 디렉터리의 과거 이미지를 스캔해 추가 등록합니다(v0.4.10).
// POST /api/tasks/{id}/artifacts/scan
func (s *Server) scanTaskArtifacts(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	added, skipped, truncated, err := s.scanTaskArtifactDir(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"added": added, "skipped": skipped, "truncated": truncated,
		"note": "작업 디렉터리의 이미지와 문서(Word/Excel/PPT/PDF)를 증거 첨부로 추가 등록했습니다(1회 최대 60개). 임시 파일까지 포함되지 않도록 작업 종료 후 실행하는 것을 권장합니다.",
	})
}
