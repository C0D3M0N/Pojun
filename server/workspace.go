package server

import (
	"bytes"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode/utf8"
)

// Workspace file manager — browse / view / edit / download / upload / delete the
// shared work dir (s.m.dir), where all agents write their artifacts. Every path is
// confined to the work dir root (traversal via ".." is neutralised). All routes sit
// behind requireAuth (see Handler()).

const (
	maxWorkspaceRead   = 2 << 20   // 2 MiB: files bigger than this aren't inlined for view/edit (download instead)
	maxWorkspaceUpload = 512 << 20 // 512 MiB per upload request
)

// workspaceProtectedDirs 是工作空间里**不可删除**的系统内部目录。
//
// 工作空间根目录就是 s.m.dir（data 目录），系统把运行时数据直接放在它下面。
// 文件管理器的路径约束只保证「不越出根目录」，但根目录里的这些子目录是
// 系统自己在用的：删掉之后要么不可再生，要么要花很久重建。
//
//	traffic          —— 流量采集库（实测 3.3G / 34 万条）。删了历史请求
//	                    响应全丢，漏洞报告里的 HTTP 证据链随之断掉。
//	evidence         —— 漏洞绑定的流量正文（按 sha256 存 blob）。删了
//	                    findings 里的绑定全部变成空指针。
//	nuclei-templates —— 漏洞模板库（实测 934M / 14077 个模板）。删了要
//	                    重新 git clone 一遍。
//
// 任务数据（tasks / sessions / transcripts）**不在**这份名单里：它们属于
// 某个任务，要清就通过 DELETE /api/tasks/{id} 走正规路径，而不是在工作
// 空间里顺手删一棵目录树。
//
// 只拦删除，不禁读写——agent 仍要能往这些目录里写东西。
var workspaceProtectedDirs = []string{"traffic", "evidence", "nuclei-templates"}

// workspaceSecretNames 是平台自己的密钥/凭据文件：工作区**删除**必须拦截。
// jwt.key 能自签登录 token，vault.key 是凭据保险库主密钥——通过文件管理器
// 删掉它们等于破坏认证与加密根基（旧版本/手工放置在 data 根下时兜底）。
var workspaceSecretNames = map[string]bool{
	"vault.key": true, "jwt.key": true,
}

// wsProtected reports whether an absolute path is one of the protected system
// directories (the directory itself, or anything under it).
//
// 判定必须基于**解析符号链接后的真实路径**：工作区里的 alias -> traffic
// 词法上只是 data/alias，但实际写入会落进 traffic。只按词法前缀判断等于
// 给符号链接留了一条写穿保护目录的路。
func (s *Server) wsProtected(abs string) bool {
	baseReal := filepath.Clean(s.m.dir)
	if resolved, err := filepath.EvalSymlinks(baseReal); err == nil {
		baseReal = filepath.Clean(resolved)
	}
	real, ok := evalExistingPath(abs)
	if !ok {
		// 无法解析（权限/异常路径）时保守拒绝，宁可挡住正常写入也不放行
		// 一个无法证明安全的目标。
		return true
	}
	for _, name := range workspaceProtectedDirs {
		if pathWithin(filepath.Join(baseReal, name), real) {
			return true
		}
	}
	return false
}

// wsSecret reports whether the path is a platform secret file (by basename after
// symlink resolution, or anything under data/tls — key.pem/ca.key let an attacker
// impersonate site certificates and reuse the ACME account key).
func (s *Server) wsSecret(abs string) bool {
	real, ok := evalExistingPath(abs)
	if !ok {
		return false // 不存在/不可解析的目标交给上层按 404 处理
	}
	if workspaceSecretNames[strings.ToLower(filepath.Base(real))] {
		return true
	}
	// data/tls 下的 key.pem / ca.key 也是平台凭据：删走即可冒充站点证书、
	// 复用 ACME 账号私钥，所以整棵目录按密钥处理（不只是按文件名）。
	baseReal := filepath.Clean(s.m.dir)
	if resolved, err := filepath.EvalSymlinks(baseReal); err == nil {
		baseReal = filepath.Clean(resolved)
	}
	return pathWithin(filepath.Join(baseReal, "tls"), real)
}

// evalExistingPath resolves abs to its real path. The target itself may not
// exist yet (write/mkdir/upload): resolve the nearest existing ancestor and
// re-append the remaining suffix, so a symlinked parent still resolves to the
// directory the OS will actually write into.
func evalExistingPath(abs string) (string, bool) {
	abs = filepath.Clean(abs)
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		return filepath.Clean(resolved), true
	} else if !os.IsNotExist(err) {
		return "", false
	}
	parent := filepath.Dir(abs)
	for {
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			rel, err := filepath.Rel(parent, abs)
			if err != nil {
				return "", false
			}
			return filepath.Clean(filepath.Join(resolved, rel)), true
		} else if !os.IsNotExist(err) {
			return "", false
		}
		next := filepath.Dir(parent)
		if next == parent {
			return "", false
		}
		parent = next
	}
}

// wsResolve maps a user-supplied relative path to an absolute path INSIDE the work
// dir. It returns ok=false if the path would escape the root. filepath.Clean on a
// rooted copy collapses any ".." so nothing can climb above the root.
func (s *Server) wsResolve(rel string) (string, bool) {
	base := filepath.Clean(s.m.dir)
	rel = strings.TrimPrefix(strings.TrimSpace(rel), "/")
	clean := filepath.Clean("/" + rel) // e.g. "/a/../../etc" → "/etc" (still rooted at "/")
	abs := filepath.Clean(filepath.Join(base, clean))
	if abs != base && !strings.HasPrefix(abs, base+string(os.PathSeparator)) {
		return "", false
	}
	// 符号链接需要第二道校验：Clean+HasPrefix 是词法判断，工作区内的链接
	// 仍可能指向 /etc 或 JWT key。已存在的目标解析真实路径；新目标则解析
	// 最近的存在父目录后再接受。这是 check-then-use 防护，非 openat 竞态修复。
	baseReal := base
	if resolved, err := filepath.EvalSymlinks(base); err == nil {
		baseReal = filepath.Clean(resolved)
	}
	if resolved, err := filepath.EvalSymlinks(abs); err == nil {
		if !pathWithin(baseReal, resolved) {
			return "", false
		}
		return abs, true
	} else if !os.IsNotExist(err) {
		return "", false
	}
	// 目标尚不存在：校验最近存在的父目录，剩余后缀在已验证的真实父目录之下创建。
	parent := filepath.Dir(abs)
	for {
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			return abs, pathWithin(baseReal, resolved)
		} else if !os.IsNotExist(err) {
			return "", false
		}
		next := filepath.Dir(parent)
		if next == parent {
			return "", false
		}
		parent = next
	}
}

func pathWithin(base, target string) bool {
	base = filepath.Clean(base)
	target = filepath.Clean(target)
	return target == base || strings.HasPrefix(target, base+string(os.PathSeparator))
}

// wsRel renders an absolute path back as a workspace-relative path (forward slashes).
func (s *Server) wsRel(abs string) string {
	base := filepath.Clean(s.m.dir)
	rel, err := filepath.Rel(base, abs)
	if err != nil || rel == "." {
		return ""
	}
	return filepath.ToSlash(rel)
}

type wsEntry struct {
	Name  string `json:"name"`
	Path  string `json:"path"`
	Dir   bool   `json:"dir"`
	Size  int64  `json:"size"`
	MTime int64  `json:"mtime"` // unix millis
}

// GET /api/workspace/list?path=<rel>
func (s *Server) wsList(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "경로가 존재하지 않습니다")
		return
	}
	if !fi.IsDir() {
		writeErr(w, 400, "디렉터리가 아님")
		return
	}
	ents, err := os.ReadDir(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := make([]wsEntry, 0, len(ents))
	for _, e := range ents {
		info, err := e.Info()
		if err != nil {
			continue
		}
		out = append(out, wsEntry{
			Name:  e.Name(),
			Path:  s.wsRel(filepath.Join(abs, e.Name())),
			Dir:   e.IsDir(),
			Size:  info.Size(),
			MTime: info.ModTime().UnixMilli(),
		})
	}
	// 目录在前，各自按名称排序。
	sort.Slice(out, func(i, j int) bool {
		if out[i].Dir != out[j].Dir {
			return out[i].Dir
		}
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "entries": out})
}

// GET /api/workspace/read?path=<rel> — inline text for view/edit. Binary or oversize
// files return {binary:true}/{too_large:true} with no content (use download instead).
func (s *Server) wsRead(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil {
		writeErr(w, 404, "파일이 존재하지 않습니다")
		return
	}
	if fi.IsDir() {
		writeErr(w, 400, "디렉터리이므로 파일로 읽을 수 없습니다")
		return
	}
	if fi.Size() > maxWorkspaceRead {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "too_large": true, "binary": true})
		return
	}
	data, err := os.ReadFile(abs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if bytes.IndexByte(data, 0) >= 0 || !utf8.Valid(data) {
		writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": true})
		return
	}
	writeJSON(w, 200, map[string]any{"path": s.wsRel(abs), "size": fi.Size(), "binary": false, "content": string(data)})
}

// POST /api/workspace/write  {path, content} — create/overwrite a text file.
func (s *Server) wsWrite(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	// 覆盖系统数据目录里的文件同样会破坏数据（traffic 索引、证据 blob）。
	if s.wsProtected(abs) {
		writeErr(w, 403, "시스템 데이터 디렉터리에 쓸 수 없음 ("+strings.Join(workspaceProtectedDirs, " / ")+"）")
		return
	}
	if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
		writeErr(w, 400, "대상이 디렉터리입니다")
		return
	}
	if err := os.MkdirAll(filepath.Dir(abs), 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := os.WriteFile(abs, []byte(req.Content), 0o644); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// POST /api/workspace/mkdir  {path}
func (s *Server) wsMkdir(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	abs, ok := s.wsResolve(req.Path)
	if !ok || abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	if s.wsProtected(abs) {
		writeErr(w, 403, "시스템 데이터 디렉터리에 쓸 수 없음 ("+strings.Join(workspaceProtectedDirs, " / ")+"）")
		return
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "path": s.wsRel(abs)})
}

// DELETE /api/workspace/delete?path=<rel> — removes a file or a directory tree
// (confined to the work dir; the root itself can't be deleted).
func (s *Server) wsDelete(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	if abs == filepath.Clean(s.m.dir) {
		writeErr(w, 400, "작업 공간 루트 디렉터리는 삭제할 수 없습니다")
		return
	}
	if s.wsProtected(abs) {
		writeErr(w, 403, "시스템 데이터 디렉터리는 삭제할 수 없습니다 ("+strings.Join(workspaceProtectedDirs, " / ")+"）")
		return
	}
	if s.wsSecret(abs) {
		writeErr(w, 403, "플랫폼 키 파일은 삭제할 수 없습니다")
		return
	}
	if _, err := os.Stat(abs); err != nil {
		writeErr(w, 404, "경로가 존재하지 않습니다")
		return
	}
	if err := os.RemoveAll(abs); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// GET /api/workspace/download?path=<rel> — stream a file as an attachment.
func (s *Server) wsDownload(w http.ResponseWriter, r *http.Request) {
	abs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	fi, err := os.Stat(abs)
	if err != nil || fi.IsDir() {
		writeErr(w, 404, "파일이 존재하지 않습니다")
		return
	}
	name := filepath.Base(abs)
	// RFC 5987 filename* keeps non-ASCII names intact; plain filename is the fallback.
	w.Header().Set("Content-Disposition", "attachment; filename=\""+sanitizeFilename(name)+"\"; filename*=UTF-8''"+url.PathEscape(name))
	http.ServeFile(w, r, abs)
}

// POST /api/workspace/upload?path=<dir> — multipart form field "file" (one or more).
func (s *Server) wsUpload(w http.ResponseWriter, r *http.Request) {
	dirAbs, ok := s.wsResolve(r.URL.Query().Get("path"))
	if !ok {
		writeErr(w, 400, "잘못된 경로")
		return
	}
	if s.wsProtected(dirAbs) {
		writeErr(w, 403, "시스템 데이터 디렉터리에 쓸 수 없음 ("+strings.Join(workspaceProtectedDirs, " / ")+"）")
		return
	}
	if fi, err := os.Stat(dirAbs); err != nil || !fi.IsDir() {
		writeErr(w, 400, "대상 디렉터리가 존재하지 않습니다")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxWorkspaceUpload)
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeErr(w, 400, "업로드 파싱 실패 또는 크기 제한 초과:"+err.Error())
		return
	}
	files := r.MultipartForm.File["file"]
	if len(files) == 0 {
		writeErr(w, 400, "업로드 파일 누락(폼 필드 file)")
		return
	}
	saved := 0
	for _, hdr := range files {
		name := filepath.Base(hdr.Filename) // strip any path component
		if name == "" || name == "." || name == ".." {
			continue
		}
		destAbs, okd := s.wsResolve(filepath.Join(s.wsRel(dirAbs), name))
		if !okd {
			continue
		}
		// 目录本身可能安全，但同名文件可能是指向保护目录的符号链接；每个
		// 最终目标都要按真实路径再检查一次。
		if s.wsProtected(destAbs) {
			writeErr(w, 403, "시스템 데이터 디렉터리에 쓸 수 없음 ("+strings.Join(workspaceProtectedDirs, " / ")+"）")
			return
		}
		if err := saveUpload(hdr, destAbs); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		saved++
	}
	writeJSON(w, 200, map[string]any{"uploaded": saved})
}

func saveUpload(hdr *multipart.FileHeader, dest string) error {
	src, err := hdr.Open()
	if err != nil {
		return err
	}
	defer src.Close()
	out, err := os.Create(dest)
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, src)
	return err
}

// sanitizeFilename strips characters unsafe for a Content-Disposition filename token.
func sanitizeFilename(name string) string {
	name = strings.ReplaceAll(name, "\"", "")
	name = strings.ReplaceAll(name, "\\", "")
	name = strings.ReplaceAll(name, "\n", "")
	name = strings.ReplaceAll(name, "\r", "")
	return name
}
