package server

// SSH 점프 호스트 API(v0.7.1): 점프 호스트 등록, 로컬 SOCKS5 시작, 프록시 풀 출구로 설정.
// 비밀번호/개인 키는 자격 증명 보관소에만 저장되고, 인터페이스는 credential_id만 반환합니다.

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/egress"
	"github.com/chu0119/pojun/traffic"
	"github.com/chu0119/pojun/vault"
)

const settingSSHProviders = "egress_ssh_providers"

type sshProviderRow struct {
	ID           int64  `json:"id"`
	Name         string `json:"name"`
	Host         string `json:"host"`
	Port         int    `json:"port"`
	User         string `json:"user"`
	CredentialID int64  `json:"credential_id,omitempty"`
	CreatedAt    string `json:"created_at,omitempty"`
	Status       string `json:"status,omitempty"`
	SocksAddr    string `json:"socks_addr,omitempty"`
	StartedAt    string `json:"started_at,omitempty"`
}

func (s *Server) loadSSHProviders() []sshProviderRow {
	var rows []sshProviderRow
	if s.m == nil || s.m.pg == nil {
		return rows
	}
	raw, ok, _ := s.m.pg.GetSetting(settingSSHProviders)
	if ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &rows)
	}
	return rows
}

func (s *Server) saveSSHProviders(rows []sshProviderRow) error {
	b, _ := json.Marshal(rows)
	return s.m.pg.SetSetting(settingSSHProviders, string(b))
}

func (s *Server) listSSHProviders(w http.ResponseWriter, r *http.Request) {
	rows := s.loadSSHProviders()
	if s.egress != nil {
		for i := range rows {
			if addr, since, ok := s.egress.Status(rows[i].ID); ok {
				rows[i].Status = "running"
				rows[i].SocksAddr = addr
				rows[i].StartedAt = since.Format(time.RFC3339)
			}
		}
	}
	writeJSON(w, 200, map[string]any{"providers": rows})
}

func (s *Server) createSSHProvider(w http.ResponseWriter, r *http.Request) {
	if s.vault == nil {
		writeErr(w, 503, "자격 증명 보관소가 초기화되지 않았습니다")
		return
	}
	var req struct {
		Name         string `json:"name"`
		Host         string `json:"host"`
		Port         int    `json:"port"`
		User         string `json:"user"`
		AuthKind     string `json:"auth_kind"` // key|password
		Secret       string `json:"secret"`    // 개인 키 또는 비밀번호; 비어 있으면 credential_id 사용
		CredentialID int64  `json:"credential_id"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if strings.TrimSpace(req.Host) == "" || req.Port <= 0 || strings.TrimSpace(req.User) == "" {
		writeErr(w, 400, "host/port/user 필수")
		return
	}
	credID := req.CredentialID
	if strings.TrimSpace(req.Secret) != "" {
		kind := "key"
		if strings.EqualFold(req.AuthKind, "password") {
			kind = "password"
		}
		meta, _ := json.Marshal(map[string]any{"purpose": "ssh_jump", "host": req.Host})
		id, err := s.vault.Save(r.Context(), vault.SaveInput{
			TaskID: 0, Kind: kind, Username: req.User, Secret: req.Secret, Meta: meta,
		}, "admin")
		if err != nil {
			writeErr(w, 500, "점프 호스트 자격 증명 저장 실패: "+err.Error())
			return
		}
		credID = id
	}
	if credID <= 0 {
		writeErr(w, 400, "secret 또는 credential_id 필요")
		return
	}
	rows := s.loadSSHProviders()
	var maxID int64
	for _, x := range rows {
		if x.ID > maxID {
			maxID = x.ID
		}
	}
	row := sshProviderRow{
		ID: maxID + 1, Name: strings.TrimSpace(req.Name), Host: strings.TrimSpace(req.Host),
		Port: req.Port, User: strings.TrimSpace(req.User), CredentialID: credID,
		CreatedAt: time.Now().Format(time.RFC3339),
	}
	if row.Name == "" {
		row.Name = row.Host
	}
	rows = append(rows, row)
	if err := s.saveSSHProviders(rows); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"provider": row})
}

func (s *Server) deleteSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 {
		writeErr(w, 400, "id가 유효하지 않습니다")
		return
	}
	var removed sshProviderRow
	socksAddr := ""
	if s.egress != nil {
		if addr, _, ok := s.egress.Status(id); ok {
			socksAddr = addr
		}
		s.egress.Stop(id)
	}
	rows := s.loadSSHProviders()
	out := rows[:0]
	found := false
	for _, x := range rows {
		if x.ID == id {
			found = true
			removed = x
			continue
		}
		out = append(out, x)
	}
	if !found {
		writeErr(w, 404, "점프 호스트가 없습니다")
		return
	}
	if err := s.saveSSHProviders(out); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 암호화 자격 증명과 프록시 풀의 죽은 socks 항목을 제거하여 고아 항목과 재시작 후 부활을 방지합니다(v0.7.6).
	if removed.CredentialID > 0 && s.vault != nil {
		_ = s.vault.Delete(r.Context(), removed.CredentialID, "admin")
	}
	if socksAddr != "" {
		st := s.loadProxyPool()
		kept := st.Entries[:0]
		for _, e := range st.Entries {
			if e.URL != socksAddr {
				kept = append(kept, e)
			}
		}
		st.Entries = kept
		if err := s.saveProxyPool(*st); err == nil {
			_ = s.applyProxyPool(*st)
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

func (s *Server) sshProviderAuth(ctx context.Context, credID int64) (egress.Auth, error) {
	it, err := s.vault.Get(ctx, credID, -1)
	if err != nil {
		return egress.Auth{}, err
	}
	if it == nil {
		return egress.Auth{}, errProviderCredMissing
	}
	if it.Kind == "password" {
		return egress.Auth{Password: it.Secret}, nil
	}
	return egress.Auth{PrivateKey: it.Secret}, nil
}

var errProviderCredMissing = errors.New("점프 호스트 자격 증명이 존재하지 않습니다(삭제되었을 수 있음).")

func (s *Server) startSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id가 유효하지 않거나 SSH 점프 호스트가 초기화되지 않았습니다")
		return
	}
	var row *sshProviderRow
	rows := s.loadSSHProviders()
	for i := range rows {
		if rows[i].ID == id {
			row = &rows[i]
			break
		}
	}
	if row == nil {
		writeErr(w, 404, "점프 호스트가 없습니다")
		return
	}
	auth, err := s.sshProviderAuth(r.Context(), row.CredentialID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	addr, err := s.egress.Start(r.Context(), egress.Provider{
		ID: row.ID, Name: row.Name, Host: row.Host, Port: row.Port, User: row.User,
	}, auth)
	if err != nil {
		writeErr(w, 500, "점프보드 시작 실패: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": addr})
}

func (s *Server) stopSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id가 유효하지 않습니다")
		return
	}
	stopped := s.egress.Stop(id)
	writeJSON(w, 200, map[string]any{"stopped": stopped})
}

// useSSHProvider는 배스천 호스트의 로컬 SOCKS5를 프록시 풀에 추가하고 socks5 업스트림을 명시적으로 허용합니다.
func (s *Server) useSSHProvider(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if id <= 0 || s.egress == nil {
		writeErr(w, 400, "id가 유효하지 않습니다")
		return
	}
	addr, _, ok := s.egress.Status(id)
	if !ok {
		writeErr(w, 400, "점프 호스트가 아직 시작되지 않았습니다")
		return
	}
	st := s.loadProxyPool()
	exists := false
	for _, e := range st.Entries {
		if e.URL == addr {
			exists = true
			break
		}
	}
	if !exists {
		st.Entries = append(st.Entries, traffic.PoolEntry{URL: addr, Name: "ssh-jump", Enabled: true, Weight: 1})
	}
	if err := s.m.pg.SetSetting(settingProxyAllowSocks5, "true"); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := s.saveProxyPool(*st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// DB에만 저장하고 핫 적용하지 않으면 인터페이스는 ok를 반환하지만 실행 중인 traffic/agent는 여전히 이전 출구를 사용한다;
	// 여기서 새 풀을 즉시 MITM 프록시에 푸시합니다(v0.7.6).
	if err := s.applyProxyPool(*st); err != nil {
		writeErr(w, 500, "저장되었지만 핫 적용에 실패했습니다: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "socks_addr": addr})
}
