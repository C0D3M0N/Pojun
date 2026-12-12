package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/vault"
)

// webshell 대장(S2, 내부 버전 v0.10에서 하향 + 두 개의 fix(webshell) 수정): 활성 확인 / 편집 /
// 자산 연관. 모든 변경은 기존 규칙을 유지: 단일 작업에 바인딩, 반드시 이미 승인됨, 템플릿은 보관소에 암호화되어야 함,
// 실행할 때마다 webshell_audit에 기록합니다. 생존 확인 기준: HTTP 2xx/3xx이고 응답에 무작위 생존 확인 표식이 있어야 생존으로 간주합니다
// (200이 404 페이지로 떨어지거나 출력이 재작성되어 더는 가짜 생존이 아님); WebShell 세션(postex 대화)에 의존
// 내부판 전문가 체계이며 이번 하향 범위에는 포함되지 않습니다.

// updateWebshell handles PUT /api/webshells/{id}. Task binding is immutable; the
// request template is re-encrypted into a fresh vault item and the old one is
// deleted, so a failed save never leaves a half-updated record.
func (s *Server) updateWebshell(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, http.StatusServiceUnavailable, "자격 증명 보관소가 초기화되지 않았습니다")
		return
	}
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, oldCred, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "레코드가 존재하지 않음")
		return
	}
	if !x.Authorized {
		writeErr(w, http.StatusForbidden, "해당 레코드는 승인됨으로 표시되지 않아 수정할 수 없습니다")
		return
	}
	var req struct {
		Name         *string `json:"name"`
		URL          *string `json:"url"`
		Method       *string `json:"method"`
		BodyTemplate *string `json:"body_template"`
		Encoding     *string `json:"encoding"`
		Kind         *string `json:"kind"`
		Host         *string `json:"host"`
		OS           *string `json:"os"`
		Privilege    *string `json:"privilege"`
		Path         *string `json:"path"`
		Note         *string `json:"note"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 형식 오류")
		return
	}
	name, targetURL, method, enc := x.Name, x.URL, x.Method, x.Encoding
	kind, host, osName, priv, path, note := x.Kind, x.Host, x.OS, x.Privilege, x.Path, x.Note
	if req.Name != nil {
		name = strings.TrimSpace(*req.Name)
	}
	if req.URL != nil {
		targetURL = strings.TrimSpace(*req.URL)
		if !strings.HasPrefix(targetURL, "http://") && !strings.HasPrefix(targetURL, "https://") {
			writeErr(w, http.StatusBadRequest, "url은 http(s) 절대 주소여야 합니다")
			return
		}
	}
	if req.Method != nil {
		method = strings.ToUpper(strings.TrimSpace(*req.Method))
	}
	if method != "POST" && method != "GET" {
		writeErr(w, http.StatusBadRequest, "method는 POST/GET만 지원합니다")
		return
	}
	if req.Encoding != nil {
		enc = strings.ToLower(strings.TrimSpace(*req.Encoding))
	}
	if enc != "base64" {
		enc = "raw"
	}
	if req.Kind != nil {
		kind = strings.TrimSpace(*req.Kind)
	}
	if req.Host != nil {
		host = strings.TrimSpace(*req.Host)
	}
	if req.OS != nil {
		osName = strings.TrimSpace(*req.OS)
	}
	if req.Privilege != nil {
		priv = strings.TrimSpace(*req.Privilege)
	}
	if req.Path != nil {
		path = strings.TrimSpace(*req.Path)
	}
	if req.Note != nil {
		note = strings.TrimSpace(*req.Note)
	}
	if host == "" {
		if u, err := url.Parse(targetURL); err == nil {
			host = u.Hostname()
		}
	}

	// 인코딩 전환 시 새 템플릿을 함께 제공해야 합니다(서버에 이전 템플릿이 저장된 경우에만): 이전 템플릿의 자리표시자
	// ({cmd}/{b64})가 새 인코딩과 일치하지 않으면, 실행은 명령을 조용히 그대로 보낸다.
	// 요청 본문이 없는 GET shell(cred=0)은 URL 자리표시자로 결정되며, 아래 검증에서 이미 다룹니다.
	if req.BodyTemplate == nil && enc != x.Encoding && oldCred > 0 {
		writeErr(w, http.StatusBadRequest, "인코딩을 전환하려면 새 요청 본문 템플릿을 함께 제공해야 합니다")
		return
	}
	// URL만 변경하고 요청 본문이 없는 shell(cred=0): 새 URL에는 여전히 플레이스홀더가 있어야 하며, 그렇지 않으면 실행 시
	// 명령을 둘 곳이 없습니다(이전 구현은 새로 제출된 템플릿만 검증).
	if req.BodyTemplate == nil && oldCred == 0 {
		if err := validateWebshellTemplate(targetURL, "", enc); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}
	newCred := oldCred
	if req.BodyTemplate != nil {
		tpl := strings.TrimSpace(*req.BodyTemplate)
		if err := validateWebshellTemplate(targetURL, tpl, enc); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		if tpl == "" {
			// GET shell은 요청 본문이 없어도 됩니다: 템플릿을 비우면 기존 vault 항목이 제거됩니다.
			newCred = 0
		} else {
			meta, _ := json.Marshal(map[string]any{"purpose": "webshell", "url": targetURL})
			cid, err := s.vault.Save(r.Context(), vault.SaveInput{
				TaskID: x.TaskID, AssetID: x.AssetID, Kind: "key", Username: "webshell", Secret: tpl, Meta: meta,
			}, "admin")
			if err != nil {
				writeErr(w, http.StatusInternalServerError, "요청 템플릿 저장 실패: "+err.Error())
				return
			}
			newCred = cid
		}
	}
	_, err = s.m.pg.Exec(`UPDATE webshells SET name=$2,url=$3,method=$4,encoding=$5,kind=$6,host=$7,os=$8,
privilege=$9,path=$10,note=$11,credential_id=$12,updated_at=now(),last_error='' WHERE id=$1`,
		id, name, targetURL, method, enc, kind, host, osName, priv, path, note, newCred)
	if err != nil {
		if newCred != oldCred {
			_ = s.vault.Delete(r.Context(), newCred, "admin")
		}
		writeInternalError(w, "api", err)
		return
	}
	if newCred != oldCred && oldCred > 0 {
		_ = s.vault.Delete(r.Context(), oldCred, "admin")
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func probeCommandToken() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "pojun_probe_" + hex.EncodeToString(b)
}

// probeOne runs a unique echo through the shell and records the outcome. HTTP 2xx
// + echoed token = alive; anything else is dead with the reason kept for the UI.
func (s *Server) probeOne(ctx context.Context, x *webshellRow, credID int64) (map[string]any, error) {
	token := probeCommandToken()
	cmd := "echo " + token
	status, body, err := s.execWebshellCommand(ctx, x, credID, cmd, "probe")
	alive := err == nil && status >= 200 && status < 400 && strings.Contains(body, token)
	errText := ""
	if err != nil {
		errText = err.Error()
	} else if !alive {
		errText = fmt.Sprintf("HTTP %d, 응답에서 활성 표시를 찾지 못함", status)
	}
	if _, uerr := s.m.pg.Exec(`UPDATE webshells SET last_checked_at=now(), last_error=$2, last_status=$3 WHERE id=$1`,
		x.ID, errText, status); uerr != nil {
		return nil, uerr
	}
	return map[string]any{
		"id": x.ID, "alive": alive, "status": status, "error": errText,
		"checked_at": time.Now().Format(time.RFC3339),
	}, nil
}

func (s *Server) probeWebshell(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, credID, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "레코드가 존재하지 않음")
		return
	}
	if !x.Authorized {
		writeErr(w, http.StatusForbidden, "해당 레코드는 승인됨으로 표시되지 않음")
		return
	}
	out, err := s.probeOne(r.Context(), x, credID)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// probeAllWebshells probes every authorized shell with bounded concurrency (4).
// One slow/dead target cannot block the rest; each result is returned independently.
func (s *Server) probeAllWebshells(w http.ResponseWriter, r *http.Request) {
	rows, err := s.m.pg.Query(`SELECT ` + webshellCols + ` FROM webshells WHERE authorized ORDER BY id DESC LIMIT 200`)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	var list []*webshellRow
	var creds []int64
	for rows.Next() {
		x, err := scanWebshellRow(rows)
		if err != nil {
			rows.Close()
			writeInternalError(w, "api", err)
			return
		}
		cp := x
		list = append(list, &cp)
		creds = append(creds, x.credID)
	}
	rows.Close()

	sem := make(chan struct{}, 4)
	var wg sync.WaitGroup
	results := make([]map[string]any, len(list))
	for i := range list {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
			defer cancel()
			res, err := s.probeOne(ctx, list[i], creds[i])
			if err != nil {
				res = map[string]any{"id": list[i].ID, "alive": false, "error": err.Error()}
			}
			results[i] = res
		}(i)
	}
	wg.Wait()
	writeJSON(w, http.StatusOK, map[string]any{"items": results})
}

// registerWebshellAsset links an EXISTING task asset to the shell. It never
// invents assets: the id must already belong to the shell's task.
func (s *Server) registerWebshellAsset(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	x, _, err := s.webshellByID(id)
	if err != nil {
		writeErr(w, http.StatusNotFound, "레코드가 존재하지 않음")
		return
	}
	var req struct {
		AssetID int64 `json:"asset_id"`
	}
	if err := decode(r, &req); err != nil || req.AssetID <= 0 {
		writeErr(w, http.StatusBadRequest, "asset_id 필수")
		return
	}
	assets := s.m.Assets()
	if assets == nil {
		writeErr(w, http.StatusServiceUnavailable, "자산 라이브러리 준비 안 됨")
		return
	}
	got, err := assets.GetByIDs([]int64{req.AssetID})
	if err != nil || len(got) == 0 {
		writeErr(w, http.StatusNotFound, "자산이 존재하지 않습니다")
		return
	}
	belongs := false
	for _, tid := range got[0].TaskIDs {
		if tid == x.TaskID {
			belongs = true
			break
		}
	}
	if !belongs {
		writeErr(w, http.StatusConflict, "이 자산은 WebShell에 바인딩된 작업에 속하지 않음")
		return
	}
	if _, err := s.m.pg.Exec(`UPDATE webshells SET asset_id=$2, updated_at=now() WHERE id=$1`, x.ID, req.AssetID); err != nil {
		writeInternalError(w, "api", err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "asset_id": req.AssetID})
}
