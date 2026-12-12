package server

// WebShell 등록 및 수동 실행(S2는 내부 버전 v0.7.5 + v0.10 원장의 두 차례 수정에서 백포트됨).
//
// 경계: 관리자만 페이지에서 수동 등록/실행; 반드시 "승인됨"을 명시적으로 체크하고 작업을 바인딩해야 함;
// 요청 템플릿은 암호화해 자격 증명 보관소에 저장하고, 실행할 때마다 감사 기록을 남깁니다.
// 내부 버전과의 차이: agent 자동 저장(SaveWebshell)과 agent 실행(ExecWebshell)
// 내부 버전 agent 도구 표면에 의존하며, 이번 배포 범위에는 포함되지 않습니다; TargetEgress의 출구 선택을 일괄 사용합니다
// Manager.ProxyAddr()로 단순화합니다(녹화 프록시 → 풀 → 전역 → 직접 연결, 동일 우선순위).

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/vault"
)

type webshellRow struct {
	ID            int64  `json:"id"`
	TaskID        int64  `json:"task_id"`
	AssetID       int64  `json:"asset_id,omitempty"`
	Name          string `json:"name"`
	URL           string `json:"url"`
	Method        string `json:"method"`
	Encoding      string `json:"encoding"`
	Kind          string `json:"kind"`
	Host          string `json:"host"`
	OS            string `json:"os"`
	Privilege     string `json:"privilege"`
	Path          string `json:"path"`
	Note          string `json:"note"`
	FindingID     int64  `json:"finding_id,omitempty"`
	Source        string `json:"source"`
	Authorized    bool   `json:"authorized"`
	CreatedAt     string `json:"created_at,omitempty"`
	UpdatedAt     string `json:"updated_at,omitempty"`
	LastUsedAt    string `json:"last_used_at,omitempty"`
	LastCheckedAt string `json:"last_checked_at,omitempty"`
	LastError     string `json:"last_error,omitempty"`
	LastStatus    int    `json:"last_status,omitempty"`
	credID        int64  // vault reference; never serialized
}

const webshellCols = `id,task_id,asset_id,name,url,method,encoding,authorized,created_at,updated_at,last_used_at,COALESCE(last_status,0),
COALESCE(kind,''),COALESCE(host,''),COALESCE(os,''),COALESCE(privilege,''),COALESCE(path,''),COALESCE(note,''),
COALESCE(finding_id,0),COALESCE(source,''),credential_id,last_checked_at,COALESCE(last_error,'')`

func scanWebshellRow(row interface{ Scan(...any) error }) (webshellRow, error) {
	var x webshellRow
	var created time.Time
	var updated, used, checked *time.Time
	err := row.Scan(&x.ID, &x.TaskID, &x.AssetID, &x.Name, &x.URL, &x.Method, &x.Encoding,
		&x.Authorized, &created, &updated, &used, &x.LastStatus,
		&x.Kind, &x.Host, &x.OS, &x.Privilege, &x.Path, &x.Note, &x.FindingID, &x.Source, &x.credID,
		&checked, &x.LastError)
	if err != nil {
		return x, err
	}
	x.CreatedAt = created.Format(time.RFC3339)
	if updated != nil {
		x.UpdatedAt = updated.Format(time.RFC3339)
	}
	if used != nil {
		x.LastUsedAt = used.Format(time.RFC3339)
	}
	if checked != nil {
		x.LastCheckedAt = checked.Format(time.RFC3339)
	}
	return x, nil
}

func (s *Server) listWebshells(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	var conds []string
	var args []any
	if v := strings.TrimSpace(q.Get("q")); v != "" {
		args = append(args, "%"+v+"%")
		conds = append(conds, fmt.Sprintf("(name ILIKE $%d OR url ILIKE $%d OR host ILIKE $%d OR note ILIKE $%d OR path ILIKE $%d)",
			len(args), len(args), len(args), len(args), len(args)))
	}
	if v := strings.TrimSpace(q.Get("task_id")); v != "" {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil && id > 0 {
			args = append(args, id)
			conds = append(conds, fmt.Sprintf("task_id=$%d", len(args)))
		}
	}
	switch strings.TrimSpace(q.Get("status")) {
	case "alive":
		// 활성 확인 표시 검증이 실패하면 last_error가 비어 있지 않으므로, HTTP가 200이어도 활성으로 간주할 수 없습니다.
		conds = append(conds, "last_status BETWEEN 200 AND 399 AND COALESCE(last_error,'')=''")
	case "dead":
		conds = append(conds, "(last_status IS NULL OR last_status < 200 OR last_status >= 400 OR COALESCE(last_error,'')<>'')")
	case "unchecked":
		conds = append(conds, "last_checked_at IS NULL")
	}
	where := ""
	if len(conds) > 0 {
		where = " WHERE " + strings.Join(conds, " AND ")
	}
	rows, err := s.m.pg.Query(`SELECT `+webshellCols+` FROM webshells`+where+` ORDER BY id DESC LIMIT 500`, args...)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	defer rows.Close()
	out := []webshellRow{}
	groups := map[int64]int{}
	alive, dead, unchecked := 0, 0, 0
	for rows.Next() {
		x, err := scanWebshellRow(rows)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
		out = append(out, x)
		groups[x.TaskID]++
		switch {
		case x.LastCheckedAt == "":
			unchecked++
		case x.LastStatus >= 200 && x.LastStatus < 400 && x.LastError == "":
			alive++
		default:
			dead++
		}
	}
	writeJSON(w, 200, map[string]any{
		"webshells": out,
		"stats":     map[string]any{"alive": alive, "dead": dead, "unchecked": unchecked, "by_task": groups},
	})
}

func (s *Server) createWebshell(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, 503, "자격 증명 보관소가 초기화되지 않았습니다")
		return
	}
	var req struct {
		TaskID       int64  `json:"task_id"`
		AssetID      int64  `json:"asset_id"`
		Name         string `json:"name"`
		URL          string `json:"url"`
		Method       string `json:"method"`
		BodyTemplate string `json:"body_template"`
		Encoding     string `json:"encoding"`
		Kind         string `json:"kind"`
		Host         string `json:"host"`
		OS           string `json:"os"`
		Privilege    string `json:"privilege"`
		Path         string `json:"path"`
		Note         string `json:"note"`
		FindingID    int64  `json:"finding_id"`
		Authorized   bool   `json:"authorized"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if !req.Authorized {
		writeErr(w, 400, "해당 호스트가 서면 승인 범위 내에 있음을 확인해야 합니다(\"승인됨\" 체크)")
		return
	}
	if req.TaskID <= 0 {
		writeErr(w, 400, "작업 id에 반드시 바인딩해야 함(감사 및 범위 확인용)")
		return
	}
	var taskExists bool
	if err := s.m.pg.QueryRow(`SELECT EXISTS(SELECT 1 FROM tasks WHERE id=$1 AND deleted_at IS NULL)`, req.TaskID).Scan(&taskExists); err != nil {
		writeErr(w, 500, "검증 작업 실패: "+err.Error())
		return
	}
	if !taskExists {
		writeErr(w, 400, "바인딩된 작업이 존재하지 않거나 삭제되었습니다")
		return
	}
	if !strings.HasPrefix(req.URL, "http://") && !strings.HasPrefix(req.URL, "https://") {
		writeErr(w, 400, "url은 http(s) 절대 주소여야 합니다")
		return
	}
	tpl := strings.TrimSpace(req.BodyTemplate)
	method := strings.ToUpper(strings.TrimSpace(req.Method))
	if method == "" {
		method = "POST"
	}
	if method != "POST" && method != "GET" {
		writeErr(w, 400, "method는 POST/GET만 지원합니다")
		return
	}
	enc := strings.ToLower(strings.TrimSpace(req.Encoding))
	if enc != "base64" {
		enc = "raw"
	}
	if err := validateWebshellTemplate(req.URL, tpl, enc); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	meta, _ := json.Marshal(map[string]any{"purpose": "webshell", "url": req.URL})
	// 빈 템플릿은 보관소에 쓰지 않음(credential_id=0): vault는 빈 secret을 거부하며, GET형 shell의
	// 플레이스홀더는 url에만 나타납니다.
	credID := int64(0)
	if tpl != "" {
		cid, err := s.vault.Save(r.Context(), vault.SaveInput{
			TaskID: req.TaskID, AssetID: req.AssetID, Kind: "key", Username: "webshell",
			Secret: tpl, Meta: meta,
		}, "admin")
		if err != nil {
			writeErr(w, 500, "요청 템플릿 저장 실패: "+err.Error())
			return
		}
		credID = cid
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = req.URL
	}
	host := strings.TrimSpace(req.Host)
	if host == "" {
		if u, err := url.Parse(req.URL); err == nil {
			host = u.Hostname()
		}
	}
	var id int64
	err := s.m.pg.QueryRow(`INSERT INTO webshells(task_id,asset_id,name,url,method,credential_id,body_template,encoding,authorized,
kind,host,os,privilege,path,note,finding_id,source,updated_at)
VALUES($1,$2,$3,$4,$5,$6,'',$7,true,$8,$9,$10,$11,$12,$13,$14,'manual',now()) RETURNING id`,
		req.TaskID, req.AssetID, name, req.URL, method, credID, enc,
		strings.TrimSpace(req.Kind), host, strings.TrimSpace(req.OS), strings.TrimSpace(req.Privilege),
		strings.TrimSpace(req.Path), strings.TrimSpace(req.Note), req.FindingID).Scan(&id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, 200, map[string]any{"id": id})
}

// validateWebshellTemplate은 플레이스홀더가 URL에만 나타나도록 허용(GET shell / 쿼리 파라미터형),
// body가 비어 있어도 허용하지만, 최소 한 곳에는 플레이스홀더가 있어야 하며 인코딩과 일치해야 합니다.
func validateWebshellTemplate(rawURL, tpl, enc string) error {
	hasCmd := strings.Contains(rawURL, "{cmd}") || strings.Contains(tpl, "{cmd}")
	hasB64 := strings.Contains(rawURL, "{b64}") || strings.Contains(tpl, "{b64}")
	if !hasCmd && !hasB64 {
		return errors.New("url 또는 body_template에는 {cmd} 또는 {b64} 자리표시자가 포함되어야 합니다")
	}
	if enc == "base64" && !hasB64 {
		return errors.New("base64 인코딩된 템플릿에는 {b64} 자리 표시자가 포함되어야 합니다")
	}
	if enc == "raw" && !hasCmd {
		return errors.New("raw 인코딩된 템플릿에는 {cmd} 플레이스홀더가 있어야 합니다")
	}
	return nil
}

func (s *Server) deleteWebshell(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var credID int64
	_ = s.m.pg.QueryRow(`SELECT credential_id FROM webshells WHERE id=$1`, id).Scan(&credID)
	res, err := s.m.pg.Exec(`DELETE FROM webshells WHERE id=$1`, id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if n, _ := res.RowsAffected(); n == 0 {
		writeErr(w, 404, "레코드가 존재하지 않음")
		return
	}
	if credID > 0 && s.vault != nil {
		_ = s.vault.Delete(r.Context(), credID, "admin")
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) webshellByID(id int64) (*webshellRow, int64, error) {
	x, err := scanWebshellRow(s.m.pg.QueryRow(`SELECT `+webshellCols+` FROM webshells WHERE id=$1`, id))
	if err != nil {
		return nil, 0, err
	}
	return &x, x.credID, nil
}

func (s *Server) execWebshell(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	var req struct {
		Command string `json:"command"`
	}
	if err := decode(r, &req); err != nil || strings.TrimSpace(req.Command) == "" {
		writeErr(w, 400, "command는 필수입니다")
		return
	}
	x, credID, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, 404, "레코드가 존재하지 않음")
		return
	}
	if !x.Authorized {
		writeErr(w, 403, "해당 레코드는 승인됨으로 표시되지 않음")
		return
	}
	status, body, err := s.execWebshellCommand(r.Context(), x, credID, req.Command, "admin")
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"status": status,
		"body":   body,
		"note":   "실행 및 감사 기록이 완료되었습니다. 명령과 출력은 보고서에 붙여넣지 말고, 보고서에서는 「WebShell#id」로 지칭하십시오.",
	})
}

// webshellHTTPClient builds the outbound client for shell traffic. Manager를 거치는
// 통합 출구(녹화 프록시 → 풀 → 전역 → 직접 연결), 상호작용은 증거로 트래픽 라이브러리에 저장.
// 자체 서명 인증서/IP만 있고 SAN이 없는 인증서가 흔한 대상에서는 엄격 검증 때문에 모든 명령 실행이 곧바로 실패합니다.
// (x509: doesn't contain any IP SANs); 대상은 이미 확보했으며, 인증서 체인은 이 경로의 신뢰 경계가 아닙니다.
func (s *Server) webshellHTTPClient(timeout time.Duration) *http.Client {
	tr := proxyTransport(s.m.ProxyAddr(), s.m.ProxyCACert())
	if tr == nil {
		tr = &http.Transport{}
	}
	if tr.TLSClientConfig == nil {
		tr.TLSClientConfig = &tls.Config{}
	}
	tr.TLSClientConfig.InsecureSkipVerify = true
	return &http.Client{Transport: tr, Timeout: timeout}
}

// execWebshellCommand는 페이지 수동 실행과 상태 확인이 공유하는 전송/감사 경로입니다.
func (s *Server) execWebshellCommand(ctx context.Context, x *webshellRow, credID int64, command, actor string) (int, string, error) {
	if s.vault == nil {
		return 0, "", errors.New("자격 증명 보관소가 초기화되지 않았습니다")
	}
	tpl := ""
	if credID > 0 {
		it, err := s.vault.Get(ctx, credID, -1)
		if err != nil || it == nil {
			return 0, "", errors.New("요청 템플릿을 읽지 못했습니다")
		}
		tpl = it.Secret
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(command))
	var body string
	// 플레이스홀더는 body와 URL(GET shell / 쿼리 매개변수형 shell)을 동시에 지원합니다; 템플릿이 비어 있으면 ...에 따라
	// 빈 body 처리(url에만 플레이스홀더가 있는 GET 유형).
	if x.Encoding == "base64" {
		body = strings.ReplaceAll(tpl, "{b64}", b64)
	} else {
		body = strings.ReplaceAll(tpl, "{cmd}", command)
	}
	targetURL := x.URL
	if x.Encoding == "base64" {
		targetURL = strings.ReplaceAll(targetURL, "{b64}", url.QueryEscape(b64))
	} else {
		targetURL = strings.ReplaceAll(targetURL, "{cmd}", url.QueryEscape(command))
	}
	cctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	hr, err := http.NewRequestWithContext(cctx, x.Method, targetURL, strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	hr.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	client := s.webshellHTTPClient(30 * time.Second)
	resp, err := client.Do(hr)
	if err != nil {
		return 0, "", fmt.Errorf("요청 실패: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if _, err := s.m.pg.Exec(`UPDATE webshells SET last_used_at=now(), last_status=$1 WHERE id=$2`, resp.StatusCode, x.ID); err != nil {
		log.Printf("[webshell] #%d 최근 상태 업데이트 실패: %v", x.ID, err)
	}
	if _, err := s.m.pg.Exec(`INSERT INTO webshell_audit(webshell_id,task_id,actor,command,status) VALUES($1,$2,$3,$4,$5)`,
		x.ID, x.TaskID, actor, command, resp.StatusCode); err != nil {
		// 명령은 이미 발송되어 롤백할 수 없다. 하지만 감사는 이 경로의 필수 요구 사항이므로 운영자에게 반드시 알려야 한다.
		log.Printf("[webshell] #%d 감사 쓰기 실패: %v", x.ID, err)
		return 0, "", errors.New("명령은 실행되었지만 감사 기록 쓰기에 실패했습니다. 즉시 데이터베이스를 확인하고 수동으로 보완 기록하세요")
	}
	return resp.StatusCode, string(data), nil
}

func (s *Server) webshellAudit(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	rows, err := s.m.pg.Query(`SELECT id,webshell_id,task_id,actor,command,status,at FROM webshell_audit
WHERE webshell_id=$1 ORDER BY id DESC LIMIT 200`, id)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	defer rows.Close()
	out := []map[string]any{}
	for rows.Next() {
		var aid, wid, tid int64
		var actor, command string
		var status int
		var at time.Time
		if err := rows.Scan(&aid, &wid, &tid, &actor, &command, &status, &at); err != nil {
			continue
		}
		out = append(out, map[string]any{"id": aid, "webshell_id": wid, "task_id": tid, "actor": actor,
			"command": command, "status": status, "at": at.Format(time.RFC3339)})
	}
	writeJSON(w, 200, map[string]any{"audit": out})
}
