package server

// 프록시 풀 → mihomo 커널 API: 상태, 설치, 시작, 중지.
//
// 프런트엔드는 /api/proxypool/subscription/fetch에서 Clash YAML을 받은 뒤 YAML을 바로
// POST /api/proxypool/mihomo/start; 서버는 mihomo를 시작하고 mixed-port를 ...로 사용
// 일반 HTTP 업스트림을 프록시 풀에 추가합니다. 중지 시 이 커널에 해당하는 항목만 제거하고 사용자 수동 항목은 건드리지 않습니다.

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/chu0119/pojun/mihomo"
	"github.com/chu0119/pojun/traffic"
)

const settingProxyMihomoPath = "proxypool_mihomo_path"

// settingMihomoMirrors는 설치 가속 미러 접두사 목록입니다(쉼표/줄바꿈 구분, {url} 자리표시자 선택 사항).
// 기본적으로 mihomo.DefaultMirrors를 사용한다; 미러 다운로드는 GitHub API의 digest와 일치해야 한다.
const settingMihomoMirrors = "proxypool_mihomo_mirrors"

func (s *Server) proxyPoolMihomoStatus(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	configured := settingOr(s.m.pg, settingProxyMihomoPath, "")
	if configured != "" {
		if info, err := os.Stat(configured); err == nil && info.Mode().IsRegular() {
			st.Installed = true
			st.Binary = configured
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"path":   configured,
	})
}

// proxyPoolMihomoConfig는 마지막으로 성공적으로 시작된 구성을 구독 폴백으로 반환합니다: 공항 구독 소스
// 일시적으로 접근 불가할 때 노드 관리 페이지는 마지막으로 적용된 출구 정책을 기반으로 계속 조정할 수 있다.
// 응답은 인증된 라우트로만 전달되며, subscription/fetch의 clash_yaml와 동일 레벨입니다.
func (s *Server) proxyPoolMihomoConfig(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	if strings.TrimSpace(st.ConfigPath) == "" {
		writeErr(w, 404, "사용 가능한 mihomo 구성이 없습니다")
		return
	}
	raw, err := os.ReadFile(st.ConfigPath)
	if err != nil {
		writeErr(w, 404, "현재 mihomo 구성 읽기 실패: "+err.Error())
		return
	}
	res := parseSubscriptionText(string(raw))
	if res.Format != "clash" {
		writeErr(w, 409, "현재 mihomo 설정이 Clash 형식이 아닙니다")
		return
	}
	res.Note = "마지막으로 성공적으로 시작된 mihomo 구성에서 가져옴(구독 소스를 사용할 수 없을 때의 폴백); 재시작 시 규칙은 여전히 MATCH로 수렴됩니다"
	writeJSON(w, 200, res)
}

func (s *Server) proxyPoolMihomoInstall(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		Proxy  string `json:"proxy"`
		URL    string `json:"url"`    // 선택 사항: 사용자 지정 설치 패키지 URL(내부망 미러/파일 서비스)
		SHA256 string `json:"sha256"` // 선택: 사용자 지정 소스의 강력한 검증
		Path   string `json:"path"`   // 선택 사항: 서버 로컬 설치 패키지 경로(오프라인 설치)
		Source string `json:"source"` // 예약 필드(기본값은 이미 공식+미러 체인)
	}
	_ = decode(r, &req)
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = settingOr(s.m.pg, settingGlobalProxy, "")
	}
	var res mihomo.InstallResult
	var err error
	// 설치는 수십 분 지속될 수 있습니다(느린 링크 이어받기): 요청 ctx에 묶지 말 것, 페이지 새로고침/프록시 타임아웃
	// 다운로드를 중단해서는 안 됩니다. 타임아웃은 mihomo 패키지 내부의 전체 예산으로 제어됩니다.
	installCtx, cancelInstall := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
	defer cancelInstall()
	switch {
	case strings.TrimSpace(req.Path) != "":
		// 오프라인: 운영자가 설치 패키지를 서버에 복사한 뒤 로컬 파일에서 설치합니다(외부 네트워크 불필요).
		res, err = s.m.mihomo.InstallFromFile(req.Path)
	case strings.TrimSpace(req.URL) != "":
		// 미러: 임의의 http(s) 주소(.gz/.zip/순수 바이너리), sha256 강력 검증을 포함할 수 있습니다.
		res, err = s.m.mihomo.InstallFromURL(installCtx, req.URL, req.SHA256, proxy)
	default:
		// 공식 GitHub + 가속 미러(미러 다운로드는 GitHub API가 제공한 SHA-256과 일치해야 합니다).
		mirrors := mihomo.ParseMirrors(settingOr(s.m.pg, settingMihomoMirrors, strings.Join(mihomo.DefaultMirrors, ",")))
		res, err = s.m.mihomo.Install(installCtx, proxy, mirrors)
	}
	if err != nil {
		writeErr(w, 502, "mihomo 설치 실패: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "install": res})
}

func (s *Server) proxyPoolMihomoStart(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		YAML     string   `json:"yaml"`
		URL      string   `json:"url"`
		Port     int      `json:"port"`
		Binary   string   `json:"binary"`
		Outbound string   `json:"outbound"` // 선택: MATCH 대상 아웃바운드 그룹/노드(구독 내 그룹명)
		Mode     string   `json:"mode"`     // 선택 사항: group/node/load-balance/url-test/fallback
		Nodes    []string `json:"nodes"`    // 선택 사항: 폴링/속도 측정/장애 조치용 노드 이름
		Use      *bool    `json:"use"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	yamlText := strings.TrimSpace(req.YAML)
	if yamlText == "" && strings.TrimSpace(req.URL) != "" {
		body, _, err := fetchSubscriptionBody(r.Context(), req.URL)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		yamlText = string(body)
	}
	if yamlText == "" {
		writeErr(w, 400, "yaml 또는 url을 하나 이상 제공해야 합니다")
		return
	}
	binary := strings.TrimSpace(req.Binary)
	if binary == "" {
		binary = settingOr(s.m.pg, settingProxyMihomoPath, "")
	}
	st, err := s.m.mihomo.Start(r.Context(), yamlText, binary, req.Port, mihomo.StartOptions{
		Preferred: req.Outbound,
		Mode:      req.Mode,
		Nodes:     req.Nodes,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	use := true
	if req.Use != nil {
		use = *req.Use
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	if s.proxyLoopsToRecorder(proxyURL) {
		writeErr(w, http.StatusConflict, "mihomo 포트가 레코딩 프록시와 같아 연결을 거부합니다(루프 발생). mixed-port를 다른 값으로 변경한 뒤 다시 시도하세요")
		return
	}
	added := false
	if use && st.Port > 0 {
		ps := s.loadProxyPool()
		if ps.Entries == nil {
			ps.Entries = []traffic.PoolEntry{}
		}
		found := false
		for i := range ps.Entries {
			if ps.Entries[i].Name == "mihomo-local" || ps.Entries[i].URL == proxyURL {
				ps.Entries[i].URL = proxyURL
				ps.Entries[i].Name = "mihomo-local"
				ps.Entries[i].Enabled = true
				found = true
				added = true
				break
			}
		}
		if !found {
			ps.Entries = append(ps.Entries, traffic.PoolEntry{URL: proxyURL, Name: "mihomo-local", Enabled: true, Weight: 1})
			added = true
		}
		// 「연결」의 의미 = 프록시 풀 활성화: 그렇지 않으면 항목은 추가됐지만 마스터 스위치가 꺼져 있어 트래픽은 계속
		// 전역 프록시/직접 연결 상황에서 사용자는 시작 실패로 오인한다(실사용 피드백). 엄격한 이그레스에서 프록시가 죽으면
		// 실제 IP를 누락하는 대신 실패하며, '프록시가 구성되면 직접 연결로 폴백하지 않음' 규약에 부합합니다.
		ps.Enabled = true
		if err := s.applyProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 시작되었으나 프록시 풀에 쓰지 못했습니다: "+err.Error())
			return
		}
		if err := s.saveProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 시작되었지만 프록시 풀 저장에 실패했습니다: "+err.Error())
			return
		}
		if s.m.traffic != nil {
			s.m.traffic.ProxyPoolClearBreak(proxyURL)
			s.m.persistProxyBreaks()
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"proxy":  proxyURL,
		"added":  added,
		"note":   "mihomo가 시작되었습니다. 출구 탐지가 실패하면 구독 노드/규칙이 사용 가능한지 확인하세요",
	})
}

// proxyPoolMihomoDelays는 구독 노드에 실제 지연 테스트를 수행(mihomo external-controller 경유
// 의 /proxies/{name}/delay). 커널이 시작되어 있어야 하며, names가 비어 있으면 모든 실제 노드를 테스트합니다.
func (s *Server) proxyPoolMihomoDelays(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		Names      []string `json:"names"`
		Target     string   `json:"target"`
		TimeoutSec int      `json:"timeout_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if len(req.Names) > mihomo.MaxDelayNodes {
		writeErr(w, 400, fmt.Sprintf("한 번에 최대 %d개 노드 속도 측정(현재 %d), 범위를 좁혀 주세요", mihomo.MaxDelayNodes, len(req.Names)))
		return
	}
	timeout := mihomo.NormalizeDelayTimeout(time.Duration(req.TimeoutSec) * time.Second)
	// 예산은 「노드 수/동시성 × 단일 노드 타임아웃」으로 계산: 고정 90s는 대형 구독(200+ 노드)을
	// 중간에 ctx로 중단되면 나머지 미처리 노드가 모두 가짜 타임아웃으로 기록됩니다.
	budget := 10 * time.Minute
	if n := len(req.Names); n > 0 {
		rounds := (n + mihomo.DelayConcurrency - 1) / mihomo.DelayConcurrency
		// 각 노드의 실제 상한은 timeout+3s(delayOne의 client.Timeout)이며, 그것에 따라 예산을 계산하고,
		// 그렇지 않으면 전체 타임아웃되는 대형 구독이 마지막 라운드에서 ctx에 의해 가짜 타임아웃으로 잘립니다.
		budget = time.Duration(rounds)*(timeout+3*time.Second) + 30*time.Second
		if budget > 10*time.Minute {
			budget = 10 * time.Minute
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	results, err := s.m.mihomo.Delay(ctx, req.Names, req.Target, timeout)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"target":  req.Target,
		"results": results,
	})
}

func (s *Server) proxyPoolMihomoStop(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	if err := s.m.mihomo.Stop(); err != nil {
		writeErr(w, 500, "mihomo 중지 실패: "+err.Error())
		return
	}
	removed := 0
	ps := s.loadProxyPool()
	proxyURL := ""
	if st.Port > 0 {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	}
	kept := ps.Entries[:0]
	for _, e := range ps.Entries {
		// v0.8: mihomo 프로세스가 이미 스스로 종료되었을 수 있으며, Status().Port는 0이 됩니다;
		// 이때도 이름으로 mihomo-local 풀의 잔여 항목을 정리해야 합니다.
		if e.Name == "mihomo-local" || (proxyURL != "" && e.URL == proxyURL) {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	if removed > 0 {
		ps.Entries = kept
		if err := s.applyProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 중지되었지만 프록시 풀 핫 업데이트 실패: "+err.Error())
			return
		}
		if err := s.saveProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 중지되었지만 프록시 풀 저장 실패: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "removed": removed})
}
