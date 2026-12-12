package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/docpreview"
)

// 文档预览（v0.4.21）：Word/Excel/PPT/PDF 取样渲染成图片，供任务证据卡与
// 报告使用。预览是 sidecar 文件（artifacts/previews/<id>/page-N.jpg），
// 不重复入库、不计入 100 个附件限额；单独按任务 100MB 上限保护。
const (
	maxPreviewPages      = docpreview.DefaultPages
	maxTaskPreviewBytes  = 100 << 20
	previewQueueCapacity = 64
)

// ensurePreviewWorker 懒启动单 worker。LibreOffice 转换并发会抢 profile 锁，
// 所以整个进程只跑一个转换（队列串行），慢但稳定。worker 由 Shutdown 停掉并
// 等待退出——它会把预览图写进数据目录，不能在目录删除后还活着。
func (s *Server) ensurePreviewWorker() {
	// previewMu serializes the lazy start with stopPreviewWorker: either the
	// worker exists before the stop closes previewStop, or the stop is observed
	// here and no worker is created.
	s.previewMu.Lock()
	defer s.previewMu.Unlock()
	s.previewOnce.Do(func() {
		if s.previewStopped.Load() {
			return
		}
		s.previewQ = make(chan int64, previewQueueCapacity)
		s.previewStop = make(chan struct{})
		s.previewWG.Add(1)
		go func() {
			defer s.previewWG.Done()
			for {
				select {
				case <-s.previewStop:
					return
				case id := <-s.previewQ:
					s.generateArtifactPreview(id)
				}
			}
		}()
	})
}

// stopPreviewWorker closes the queue and waits for the conversion worker to
// exit. Shutdown calls it after cancelling the server context.
func (s *Server) stopPreviewWorker() {
	s.previewMu.Lock()
	s.previewStopped.Store(true)
	if s.previewStop != nil {
		close(s.previewStop) // stopOnce in Shutdown guards a single close
	}
	s.previewMu.Unlock()
	s.previewWG.Wait()
}

// enqueueArtifactPreview 把文档附件排进预览队列。force=true 用于手动重试，
// 会覆盖已 ready 的预览；默认跳过已 ready/pending 的记录。
func (s *Server) enqueueArtifactPreview(a *db.TaskArtifact, force bool) {
	if a == nil || a.ID <= 0 || !docpreview.Supports(a.Name) {
		return
	}
	// 只跳过已就绪的；pending 必须继续投递——新附件在 Insert 前就标了 pending，
	// 若这里把 pending 当“已排队”就会永远卡住（v0.4.22 实测）。真正的重复投递
	// 由下面的 previewIDs 在途表挡住。
	if !force && a.PreviewState == "ready" {
		return
	}
	pg := s.m.PG()
	if pg == nil {
		return
	}
	s.ensurePreviewWorker()
	s.previewMu.Lock()
	if s.previewIDs == nil {
		s.previewIDs = make(map[int64]bool)
	}
	if s.previewIDs[a.ID] {
		s.previewMu.Unlock()
		return
	}
	s.previewIDs[a.ID] = true
	s.previewMu.Unlock()
	_ = pg.SetTaskArtifactPreview(a.ID, "pending", 0, "")
	go func() {
		defer func() {
			s.previewMu.Lock()
			delete(s.previewIDs, a.ID)
			s.previewMu.Unlock()
		}()
		select {
		case s.previewQ <- a.ID:
		case <-s.previewStop:
		case <-time.After(5 * time.Second):
			_ = pg.SetTaskArtifactPreview(a.ID, "failed", 0, "미리보기 큐가 사용 중입니다. 나중에 수동으로 다시 시도하세요.")
		}
	}()
}

// recoverPendingPreviews 服务启动时把上次进程退出前没做完的预览重新排队
// （v0.4.23）。否则 pending 记录会一直停在“生成中”。
func (s *Server) recoverPendingPreviews() {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	list, err := pg.ListPendingPreviewArtifacts()
	if err != nil || len(list) == 0 {
		return
	}
	log.Printf("[artifact-preview] 미완료 미리보기 %d개를 복원했습니다", len(list))
	for i := range list {
		s.enqueueArtifactPreview(&list[i], false)
	}
}

// generateArtifactPreview 执行实际转换（worker 串行调用）。
func (s *Server) generateArtifactPreview(id int64) {
	pg := s.m.PG()
	if pg == nil {
		return
	}
	a, err := pg.GetTaskArtifact(id)
	if err != nil || a == nil {
		return
	}
	if !docpreview.Supports(a.Name) {
		_ = pg.SetTaskArtifactPreview(id, "skipped", 0, "문서 유형이 아니므로 미리보기 불필요")
		return
	}
	if s.taskPreviewBytes(a.TaskID) > maxTaskPreviewBytes {
		_ = pg.SetTaskArtifactPreview(id, "skipped", 0, "이 작업의 미리보기 이미지 총량이 상한(100MB)에 도달했습니다. 정리 후 다시 시도하세요")
		return
	}
	src := filepath.Join(s.m.dir, a.Storage)
	outDir := s.previewDir(a.TaskID, id)
	pages, err := docpreview.Generate(context.Background(), src, outDir, maxPreviewPages)
	if err != nil {
		state, msg := "failed", err.Error()
		if errors.Is(err, docpreview.ErrSofficeMissing) || errors.Is(err, docpreview.ErrPdftoppmMissing) {
			state = "skipped"
			msg += "; 원클릭 설치 또는 「호스트 환경」 페이지에서 libreoffice + poppler-utils를 설치하세요"
		}
		_ = pg.SetTaskArtifactPreview(id, state, 0, msg)
		log.Printf("[artifact-preview] #%d %s: %v", id, a.Name, err)
		return
	}
	_ = pg.SetTaskArtifactPreview(id, "ready", pages, "")
}

func (s *Server) previewDir(taskID string, artifactID int64) string {
	return filepath.Join(s.taskArtifactsDir(taskID), "previews", strconv.FormatInt(artifactID, 10))
}

// taskPreviewBytes 统计该任务已生成的预览图总量（避免无上限占盘）。
func (s *Server) taskPreviewBytes(taskID string) int64 {
	root := filepath.Join(s.taskArtifactsDir(taskID), "previews")
	var total int64
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, err error) error {
		if err != nil || d == nil || d.IsDir() {
			return nil
		}
		if info, err := d.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
		return nil
	})
	return total
}

// serveArtifactPreview 提供预览页（page-1.jpg…）：图片内联，可缓存。
func (s *Server) serveArtifactPreview(w http.ResponseWriter, r *http.Request) {
	taskID := r.PathValue("id")
	aid, err := strconv.ParseInt(r.PathValue("aid"), 10, 64)
	if err != nil || aid <= 0 {
		writeErr(w, 400, "bad artifact id")
		return
	}
	page, err := strconv.Atoi(r.PathValue("page"))
	if err != nil || page <= 0 {
		writeErr(w, 400, "bad page")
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
	if a.PreviewState != "ready" || page > a.PreviewPages {
		writeErr(w, 404, "preview not ready")
		return
	}
	file := filepath.Join(s.previewDir(taskID, aid), fmt.Sprintf("page-%d.jpg", page))
	if st, err := os.Stat(file); err != nil || !st.Mode().IsRegular() {
		writeErr(w, 404, "preview file missing")
		return
	}
	w.Header().Set("Content-Type", "image/jpeg")
	w.Header().Set("Content-Disposition", "inline")
	w.Header().Set("Cache-Control", "private, max-age=3600")
	http.ServeFile(w, r, file)
}

// regenerateArtifactPreview 手动重试（或首次生成）文档预览。
func (s *Server) regenerateArtifactPreview(w http.ResponseWriter, r *http.Request) {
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
	if !docpreview.Supports(a.Name) {
		writeErr(w, 400, "이 첨부 파일은 문서 형식이 아니므로 미리보기를 생성할 필요가 없습니다")
		return
	}
	s.enqueueArtifactPreview(a, true)
	writeJSON(w, 202, map[string]any{"state": "pending", "artifact_id": aid})
}
