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

// workspaceProtectedDirs는 워크스페이스에서 **삭제할 수 없는** 시스템 내부 디렉터리입니다.
//
// 작업 공간 루트 디렉터리는 곧 s.m.dir(data 디렉터리)이며, 시스템은 런타임 데이터를 그 바로 아래에 둔다.
// 파일 관리자의 경로 제약은 「루트 디렉터리를 벗어나지 않음」만 보장하지만, 루트 디렉터리 내의 이러한 하위 디렉터리는
// 시스템 자체가 사용 중: 삭제하면 재생성할 수 없거나 재구축에 오래 걸립니다.
//
//	traffic          —— 트래픽 수집 라이브러리(실측 3.3G / 34만 건). 과거 요청 삭제됨
//	                    응답이 모두 유실되면 취약점 보고서의 HTTP 증거 체인도 끊어진다.
//	evidence         —— 취약점에 연결된 트래픽 본문(sha256별 blob 저장). 삭제됨
//	                    findings의 바인딩이 모두 null 포인터가 됩니다.
//	nuclei-templates —— 취약점 템플릿 라이브러리(실측 934M / 14077개 템플릿). 삭제하면
//	                    git clone을 다시 한 번 수행.
//
// 작업 데이터(tasks / sessions / transcripts)는 **이 목록에 없습니다**: 이들은 ...에 속합니다
// 특정 작업을 정리하려면 작업 중이 아니라 DELETE /api/tasks/{id}를 통해 정규 경로로 가야 한다
// 공간에서 디렉터리 트리 하나를 함께 삭제합니다.
//
// 삭제만 막고 읽기/쓰기는 금지하지 않습니다 — agent는 여전히 이 디렉터리에 쓸 수 있어야 합니다.
var workspaceProtectedDirs = []string{"traffic", "evidence", "nuclei-templates"}

// workspaceSecretNames는 플랫폼 자체의 키/자격 증명 파일입니다: 워크스페이스 **삭제**는 반드시 차단해야 합니다.
// jwt.key로 로그인 token을 자체 서명할 수 있으며, vault.key는 크리덴셜 보관소의 마스터 키입니다——파일 관리자를 통해
// 이를 삭제하면 인증 및 암호화 기반이 손상됩니다(구버전/수동으로 data 루트에 배치한 경우 폴백).
var workspaceSecretNames = map[string]bool{
	"vault.key": true, "jwt.key": true,
}

// wsProtected reports whether an absolute path is one of the protected system
// directories (the directory itself, or anything under it).
//
// 판정은 **심볼릭 링크를 해석한 실제 경로**를 기준으로 해야 합니다: 작업 공간의 alias -> traffic
// 어휘상으로는 data/alias일 뿐이지만 실제 쓰기는 traffic에 들어갑니다. 어휘 접두사만으로 판단하는 것은
// 심볼릭 링크에 보호 디렉터리를 관통해 쓰는 경로를 남겼습니다.
func (s *Server) wsProtected(abs string) bool {
	baseReal := filepath.Clean(s.m.dir)
	if resolved, err := filepath.EvalSymlinks(baseReal); err == nil {
		baseReal = filepath.Clean(resolved)
	}
	real, ok := evalExistingPath(abs)
	if !ok {
		// 해석할 수 없을 때(권한/예외 경로)는 보수적으로 거부하여, 정상 쓰기를 막더라도 통과시키지 않습니다.
		// 안전을 입증할 수 없는 대상.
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
		return false // 존재하지 않거나 해석할 수 없는 대상은 상위 계층에서 404로 처리하도록 넘깁니다.
	}
	if workspaceSecretNames[strings.ToLower(filepath.Base(real))] {
		return true
	}
	// data/tls 아래의 key.pem / ca.key도 플랫폼 자격 증명이다. 삭제해 가면 사이트 인증서를 사칭할 수 있고,
	// ACME 계정 개인 키를 재사용하므로 전체 디렉터리를 키로 처리합니다(파일 이름만이 아니라).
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
	// 심볼릭 링크는 두 번째 검증이 필요: Clean+HasPrefix는 어휘적 판단, 워크스페이스 내 링크
	// 여전히 /etc 또는 JWT key를 가리킬 수 있습니다. 기존 대상은 실제 경로를 해석하고; 새 대상은 해석합니다
	// 가장 가까운 기존 상위 디렉터리를 확인한 후 수용합니다. 이는 check-then-use 보호이며 openat 경쟁 조건 수정은 아닙니다.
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
	// 대상이 아직 존재하지 않음: 가장 가까이 존재하는 상위 디렉터리를 검증하고, 나머지 접미사는 검증된 실제 상위 디렉터리 아래에 생성합니다.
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
	// 디렉터리가 먼저, 각각 이름순으로 정렬됩니다.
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
	// 시스템 데이터 디렉터리의 파일을 덮어쓰는 것도 데이터를 손상시킨다(traffic 인덱스, 증거 blob).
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
		// 디렉터리 자체는 안전할 수 있지만 같은 이름의 파일이 보호 디렉터리를 가리키는 심볼릭 링크일 수 있습니다; 각
		// 최종 대상은 모두 실제 경로로 다시 한 번 확인해야 합니다.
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
