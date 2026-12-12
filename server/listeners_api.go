// 콜백 수신기 REST API: 세션 목록/시작/중지/조회. 권한 범위는 모든 업무 API와 동일
// (JWT); 시작/중지의 agent 측 승인은 차단 규칙 「[내장] 시작/중지 콜백 수신기」(ask)가 담당합니다.
package server

import (
	"encoding/json"
	"net/http"
	"strings"

	"github.com/chu0119/pojun/listener"
)

type listenerView struct {
	Name      string             `json:"name"`
	Port      int                `json:"port"`
	StartedAt string             `json:"started_at"`
	Sessions  []listener.Session `json:"sessions"`
}

// GET /api/listeners — 실행 중인 모든 리스너(각 세션 스냅샷 포함).
func (s *Server) listenerList(w http.ResponseWriter, r *http.Request) {
	if s.listeners == nil {
		writeJSON(w, 200, map[string]any{"listeners": []listenerView{}})
		return
	}
	out := []listenerView{}
	for _, l := range s.listeners.List() {
		out = append(out, listenerView{
			Name:      l.Name,
			Port:      l.Port,
			StartedAt: l.StartedAt.UTC().Format("2006-01-02T15:04:05Z"),
			Sessions:  l.Snapshot(),
		})
	}
	writeJSON(w, 200, map[string]any{"listeners": out})
}

// POST /api/listeners — {"name","port"}로 시작.
func (s *Server) listenerStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Name string `json:"name"`
		Port int    `json:"port"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if s.listeners == nil {
		writeErr(w, 503, "콜백 수신기가 초기화되지 않았습니다")
		return
	}
	l, err := s.listeners.Start(strings.TrimSpace(req.Name), req.Port)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// ssh 중계 모드: 이 리스너를 위해 SSH 역방향 터널 하나를 호스팅합니다(실패 시 리스너를 롤백하지 않음——
	// 로컬 포트는 이미 수신 중이고, 터널은 추후 수정 가능; 오류는 응답과 함께 반환됩니다).
	cb := s.ResolveConnectBack(l.Port)
	if s.c2RelayConfig().Mode == "ssh" {
		if terr := s.startRelayTunnel(l.Name, l.Port); terr != nil {
			cb.Via = "릴레이 터널 생성 실패: " + terr.Error()
		}
	}
	writeJSON(w, 200, map[string]any{
		"name": l.Name, "port": l.Port, "started_at": l.StartedAt.UTC().Format("2006-01-02T15:04:05Z"),
		"connect_back": cb,
	})
}

// GET /api/listeners/{name} — 세션 스냅샷.
func (s *Server) listenerSessions(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	sessions, ok := s.listeners.Get(name)
	if !ok {
		writeErr(w, 404, "리스너가 존재하지 않습니다: "+name)
		return
	}
	writeJSON(w, 200, map[string]any{"name": name, "sessions": sessions})
}

// POST /api/listeners/{name}/stop — 중지하고 최종 스냅샷을 반환합니다.
func (s *Server) listenerStop(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	sessions, err := s.listeners.Stop(name)
	stopRelayTunnel(name) // ssh 중계 터널은 리스너와 함께 제거된다(터널이 없으면 아무 작업도 하지 않는다)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"stopped": name, "sessions": sessions})
}
