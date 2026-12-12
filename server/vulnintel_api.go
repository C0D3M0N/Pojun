// 취약점 정보 API: 상태 및 설정, 수동 동기화, 연결성 진단.
//
// 상태 페이지는 원래 순수 읽기 전용이었음: 항목 수와 '정상/오류 있음' 두 badge만 볼 수 있었고, 실패 원인은 숨어 있었음
// badge의 title에는 설정 진입점이 전혀 없고 수동 재시도도 할 수 없습니다. 여기서는 이를 「설정 가능, 테스트 가능,
// 수정 가능」 — 설정은 settings에서 읽고 쓰며, 동기화와 템플릿 업데이트는 같은 pass를 공유합니다(상호 배타), 연결성
// 진단은 현재 프록시를 기준으로 소스별로 직접 탐색하고 실행 가능한 수정 제안을 반환합니다.
package server

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	pgdb "github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/traffic"
	"github.com/chu0119/pojun/vulnintel"
)

// 정보 구성(외부 마스킹: key/token은 set 불리언과 끝자리만 반환).
type vulnintelConfigDTO struct {
	Enabled     bool   `json:"enabled"`
	NvdAPIKey   string `json:"nvd_api_key"` // 쓰기용; 읽을 때는 마스킹
	NvdKeySet   bool   `json:"nvd_key_set"`
	GitHubToken string `json:"github_token"` // 쓰기용; 읽을 때는 마스킹
	GitHubSet   bool   `json:"github_token_set"`
	Proxy       string `json:"proxy"`
	PocEnabled  bool   `json:"poc_enabled"`
	// EPSSEnabled는 FIRST EPSS 일일 점수 동기화를 제어한다(기본값 꺼짐).
	EPSSEnabled    bool   `json:"epss_enabled"`
	BackfillDays   int    `json:"backfill_days"`
	MaxRuntimeMin  int    `json:"max_runtime_minutes"`
	MaintenanceURL string `json:"maintenance_proxy"` // 읽기 전용 에코: '유지보수 프록시 따르기' 경로의 폴백 값
}

func (s *Server) vulnintelConfigForWrite() vulnintelConfigDTO {
	pg := s.m.pg
	return vulnintelConfigDTO{
		Enabled:        pg.GetBool(settingVulnIntelOn, true),
		NvdAPIKey:      strings.TrimSpace(settingString(pg, settingNvdApiKey)),
		GitHubToken:    strings.TrimSpace(settingString(pg, settingVulnIntelGitHubToken)),
		Proxy:          strings.TrimSpace(settingString(pg, settingVulnIntelProxy)),
		PocEnabled:     pg.GetBool(settingVulnIntelPocEnabled, false),
		EPSSEnabled:    pg.GetBool(settingVulnIntelEPSSEnabled, false),
		BackfillDays:   intSetting(pg, settingVulnIntelBackfillDays, 0),
		MaxRuntimeMin:  intSetting(pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin),
		MaintenanceURL: s.m.maintenanceProxy(),
	}
}

// vulnintelStatus는 상태를 읽습니다. store의 sources/counts를 그대로 반환하는 것 외에 추가로 보충:
// 마스킹 구성, 소스별 오류에 대한 쉬운 말 제안, 실행 중 상태, nuclei 템플릿 트리 현황.
func (s *Server) vulnintelStatus(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	m := s.m
	if m == nil || m.vulnintel == nil {
		writeErr(w, 503, "취약점 정보 라이브러리가 초기화되지 않았습니다")
		return
	}
	st := m.vulnintel.StatusSnapshot(r.Context())
	st["enabled"] = pg.GetBool(settingVulnIntelOn, true)
	st["nuclei_templates_dir"] = m.nucleiDir

	// 각 소스에 오류 진단을 보강하고, last_error 전문을 그대로 유지합니다(프런트엔드에서 펼칠 수 있음).
	if raw, ok := st["sources"].([]vulnintel.SyncState); ok {
		rows := make([]map[string]any, 0, len(raw))
		for _, src := range raw {
			rows = append(rows, map[string]any{
				"source":       src.Source,
				"last_sync_at": src.LastSyncAt,
				"cursor":       src.Cursor,
				"total_synced": src.TotalSynced,
				"last_error":   src.LastError,
				"enabled":      src.Enabled,
				"error_hint":   vulnIntelErrorHint(src.LastError),
				"ok":           src.LastError == "" && src.LastSyncAt != nil,
			})
		}
		st["sources"] = rows
	}

	cfg := s.vulnintelConfigForWrite()
	// 읽기 경로는 마스크만 반환하고 평문은 절대 응답 본문에 들어가지 않음.
	cfg.NvdAPIKey = maskSecret(cfg.NvdAPIKey)
	cfg.GitHubToken = maskSecret(cfg.GitHubToken)
	cfg.NvdKeySet = settingString(pg, settingNvdApiKey) != ""
	cfg.GitHubSet = settingString(pg, settingVulnIntelGitHubToken) != ""
	st["config"] = cfg
	running, startedAt := m.VulnIntelSyncState()
	st["sync_running"] = running
	st["sync_started_at"] = startedAt
	st["sync_phase"] = m.SyncPhase()
	st["next_tick_hint"] = "정기 동기화는 6시간마다 한 라운드(시작 후 약 90초에 첫 라운드 실행)"
	st["nuclei"] = nucleiTemplatesStatus(m.nucleiDir)
	writeJSON(w, 200, st)
}

// maskSecret는 자격 증명을 가림: 빈 문자열은 그대로 반환(UI에 "미구성" 표시), 값이 있으면 길이와 끝부분만 남김.
func maskSecret(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	if len(v) <= 4 {
		return "****"
	}
	return "••••••••" + v[len(v)-4:]
}

// nucleiTemplateStats reports the local template tree at a glance: 클론되었는지 여부,
// yaml 템플릿 수, 최근 git 업데이트 시간. 사용자가 "템플릿 사용 불가"라고 판단할 때 그것이 아직 가져오지 못한 것인지 아니면
// 가져왔지만 만료됨.
type nucleiTemplatesDTO struct {
	Dir       string `json:"dir"`
	Exists    bool   `json:"exists"`
	IsGit     bool   `json:"is_git"`
	Templates int    `json:"templates"`
	UpdatedAt string `json:"updated_at,omitempty"`
	Hint      string `json:"hint"`
}

func nucleiTemplatesStatus(dir string) nucleiTemplatesDTO {
	out := nucleiTemplatesDTO{Dir: dir}
	if dir == "" {
		out.Hint = "템플릿 디렉터리가 구성되지 않았습니다"
		return out
	}
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		out.Hint = "템플릿 트리가 아직 클론되지 않았습니다: 위의 「지금 동기화」를 눌러 가져오세요(실패 시 동기화 로그의 프록시 문제를 확인하세요)"
		return out
	}
	out.Exists = true
	_, err = os.Stat(filepath.Join(dir, ".git"))
	out.IsGit = err == nil
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && strings.HasSuffix(strings.ToLower(d.Name()), ".yaml") {
			out.Templates++
		}
		return nil
	})
	if out.IsGit {
		if fi, err := os.Stat(filepath.Join(dir, ".git", "FETCH_HEAD")); err == nil {
			out.UpdatedAt = fi.ModTime().Format(time.RFC3339)
		} else if fi, err := os.Stat(filepath.Join(dir, ".git", "index")); err == nil {
			out.UpdatedAt = fi.ModTime().Format(time.RFC3339)
		}
	}
	if out.Templates == 0 {
		out.Hint = "디렉터리는 존재하지만 yaml 템플릿이 없습니다 — 클론이 완료되지 않았거나 중단되었습니다. 해당 디렉터리를 삭제한 후 「즉시 동기화」를 눌러 다시 시도하세요"
	} else {
		out.Hint = fmt.Sprintf("준비됨: 템플릿 %d개", out.Templates)
	}
	return out
}

// vulnintelSaveConfig는 설정을 저장합니다. key/token에 빈 문자열을 전달하면 "변경 없음"을 의미하고, "-"를 전달하면 지웁니다.
func (s *Server) vulnintelSaveConfig(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Enabled       *bool   `json:"enabled"`
		NvdAPIKey     *string `json:"nvd_api_key"`
		GitHubToken   *string `json:"github_token"`
		Proxy         *string `json:"proxy"`
		PocEnabled    *bool   `json:"poc_enabled"`
		EPSSEnabled   *bool   `json:"epss_enabled"`
		BackfillDays  *int    `json:"backfill_days"`
		MaxRuntimeMin *int    `json:"max_runtime_minutes"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Enabled != nil {
		if err := pg.SetBool(settingVulnIntelOn, *req.Enabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 자격 증명: 필드 생략 = 변경 안 함; "-" 전달 = 삭제; 그 외 = 덮어쓰기.
	setSecret := func(key string, val *string) error {
		if val == nil {
			return nil
		}
		v := strings.TrimSpace(*val)
		if v == "-" {
			return pg.SetSetting(key, "")
		}
		if v == "" {
			return nil // 비워 두기 = 현재 값 유지, 프런트엔드에서 입력란을 비우는 것만으로 자격 증명을 잃지 않도록 함
		}
		return pg.SetSetting(key, v)
	}
	if err := setSecret(settingNvdApiKey, req.NvdAPIKey); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if err := setSecret(settingVulnIntelGitHubToken, req.GitHubToken); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if req.Proxy != nil {
		p := strings.TrimSpace(*req.Proxy)
		if p != "" {
			if _, err := traffic.ValidateProxyURL(p); err != nil {
				writeErr(w, 400, err.Error())
				return
			}
		}
		if err := pg.SetSetting(settingVulnIntelProxy, p); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PocEnabled != nil {
		if err := pg.SetBool(settingVulnIntelPocEnabled, *req.PocEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EPSSEnabled != nil {
		if err := pg.SetBool(settingVulnIntelEPSSEnabled, *req.EPSSEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.BackfillDays != nil {
		d := *req.BackfillDays
		if d < 0 {
			d = 0
		}
		if err := pg.SetSetting(settingVulnIntelBackfillDays, fmt.Sprintf("%d", d)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.MaxRuntimeMin != nil {
		mn := *req.MaxRuntimeMin
		if mn < 5 {
			mn = 5
		}
		if err := pg.SetSetting(settingVulnIntelMaxRuntimeMin, fmt.Sprintf("%d", mn)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// vulnintelSyncNow가 수동으로 동기화 한 라운드를 트리거합니다(자산 연동 및 템플릿 트리 포함).
func (s *Server) vulnintelSyncNow(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.SyncVulnIntelNow() {
		writeErr(w, 409, "이미 동기화가 진행 중입니다('중단'을 누른 후 다시 시작할 수 있음)")
		return
	}
	writeJSON(w, 200, map[string]any{"accepted": true})
}

// vulnintelSyncCancel은 현재 동기화 라운드를 중단합니다(v0.3.96: 이전에는 한 라운드가 최대 45분이며 중단할 수 없었음,
// 막혔을 때 사용자는 그저 기다릴 수밖에 없습니다). 협력적 취소: ctx는 NVD/GHSA 요청과 nuclei git 하위 프로세스에 관통합니다.
func (s *Server) vulnintelSyncCancel(w http.ResponseWriter, r *http.Request) {
	if pg := s.pg(w); pg == nil {
		return
	}
	if !s.m.CancelVulnIntelSync() {
		writeErr(w, 409, "현재 실행 중인 동기화 라운드가 없습니다")
		return
	}
	writeJSON(w, 200, map[string]any{"cancelling": true})
}

// --- 연결성 진단 ---
type probeResult struct {
	Source    string `json:"source"`
	Target    string `json:"target"`
	OK        bool   `json:"ok"`
	Status    int    `json:"status"`
	LatencyMS int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
	Hint      string `json:"hint,omitempty"`
	ProxyUsed string `json:"proxy_used,omitempty"`
}

// vulnintelProbe는 각 소스를 실제로 한 번씩 탐색하여 "소스가 죽었는지, 프록시가 죽었는지, 아니면 네트워크가 막혔는지"를 답합니다.
// 각 항목 10s 타임아웃, 전체가 느린 소스에 끌려 막히지 않습니다.
func (s *Server) vulnintelProbe(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req struct {
		Proxy *string `json:"proxy"`
	}
	_ = decode(r, &req)
	proxy := s.m.vulnIntelProxy()
	if req.Proxy != nil && strings.TrimSpace(*req.Proxy) != "" {
		proxy = strings.TrimSpace(*req.Proxy)
	}
	client, err := vulnintel.NewNvdClient("", proxy)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 하트비트는 전체 feed보다 훨씬 빠릅니다. 연결만 되면 되고, 전체 다운로드는 필요 없습니다.
	checks := []struct{ source, target string }{
		{"nvd", "https://services.nvd.nist.gov/rest/json/cves/2.0?resultsPerPage=1"},
		{"kev", "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
		{"github", "https://api.github.com/rate_limit"},
		// GHSA의 실제 엔드포인트: advisories API는 익명으로 읽을 수 있음. 탐색은 이것이어야 하며
		// api.github.com 루트 경로 — 루트 경로가 통한다고 해서 advisory를 가져올 수 있다는 뜻은 아닙니다.
		{"ghsa", "https://api.github.com/advisories?per_page=1"},
		// EPSS 일일 점수(gz, 약 2.8MB): probeURL은 처음 4KB만 읽고 연결을 끊으며, 전체를 다운로드하지 않습니다.
		// 그것을 탐색하는 것은 「EPSS가 켜졌지만 동기화 실패」가 네트워크 문제인지 소스 문제인지 구분하기 위해서다.
		{"epss", defaultEPSSProbeURL},
	}
	results := make([]probeResult, 0, len(checks)+1)
	for _, c := range checks {
		results = append(results, probeURL(r.Context(), client.HTTP, c.source, c.target, proxy))
	}
	// 템플릿 트리: 로컬에서 fetch를 한 번 직접 테스트하는 것이 단순 ls-remote보다 실제 업데이트 경로에 더 가깝습니다.
	tplTarget := "https://github.com/projectdiscovery/nuclei-templates.git/info/refs?service=git-upload-pack"
	results = append(results, probeURL(r.Context(), client.HTTP, "nuclei_templates", tplTarget, proxy))

	writeJSON(w, 200, map[string]any{
		"proxy":     proxy,
		"effective": proxy == "",
		"results":   results,
	})
}

// defaultEPSSProbeURL은 EPSS 일일 점수 주소의 프로브용 복사본입니다(활성 확인 시 처음 4KB만 읽습니다).
// vulnintel 패키지 내 기본값과 일치시킨다; 별도 상수는 server에서 파싱 구현을 노출하지 않기 위함이다.
const defaultEPSSProbeURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

func probeURL(ctx context.Context, hc *http.Client, source, target, proxy string) probeResult {
	res := probeResult{Source: source, Target: target, ProxyUsed: proxy}
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	qctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, target, nil)
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	start := time.Now()
	resp, err := hc.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		res.Hint = vulnIntelErrorHint(res.Error)
		return res
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	res.Status = resp.StatusCode
	res.OK = resp.StatusCode == http.StatusOK
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
	}
	res.Hint = vulnIntelErrorHint(res.Error)
	return res
}

// vulnIntelErrorHint는 하위 오류를 '따라 고칠 수 있는' 중국어 권장 사항으로 변환합니다.
// 동기화 실패 시 페이지에서 유일한 설명 진입점이므로, 다소 장황하더라도 다음 단계의 조치를 제시해야 합니다.
func vulnIntelErrorHint(err string) string {
	e := strings.ToLower(err)
	switch {
	case err == "":
		return ""
	case strings.Contains(e, "proxyconnect") || strings.Contains(e, "socks") ||
		strings.Contains(e, "proxy is unreachable"):
		return "프록시에 연결할 수 없음: 프록시 주소/포트가 사용 가능한지 확인하거나, 「동기화 프록시」를 비우고 시스템 설정의 설치 프록시를 사용하세요."
	case strings.Contains(e, "no such host") || strings.Contains(e, "dial tcp: lookup"):
		return "DNS 해석 실패: 직접 연결로는 해당 도메인을 해석할 수 없음(cisa.gov / github.com에서 흔함). 외부 통신이 가능한 프록시를 입력하면 됨."
	case strings.Contains(e, "context deadline") || strings.Contains(e, "client.timeout"):
		return "요청 시간 초과: 네트워크가 느리거나 프록시 노드를 사용할 수 없습니다. 다른 프록시로 바꾸거나 「단일 라운드 상한」을 늘려 재시도 시간을 더 확보하세요."
	case strings.Contains(e, "status 401"):
		return "401 미승인: API Key / Token이 유효하지 않거나 만료되었습니다. 다시 입력하세요."
	case strings.Contains(e, "status 403"):
		return "403 거부: 대개 데이터 소스 속도 제한 때문입니다(NVD 익명은 30초당 5회만 가능). NVD API Key를 입력하거나 프록시를 변경하세요."
	case strings.Contains(e, "status 404"):
		return "404: 데이터 소스 경로가 변경되었거나 프록시가 차단 페이지를 반환했습니다. 위쪽의 「연결 테스트」를 클릭해 어느 단계인지 확인하세요."
	case strings.Contains(e, "429") || strings.Contains(e, "rate limit"):
		return "속도 제한됨: 잠시 후 자동 재시도(커서가 이어서 실행됨), 또는 NVD API Key / GitHub Token을 구성하여 할당량을 높이세요."
	case strings.Contains(e, "x509") || strings.Contains(e, "tls"):
		return "TLS 인증서 검증 실패: 대부분 프록시가 MITM을 수행했기 때문입니다. CA가 포함된 기록 프록시를 사용하거나 일반 http 프록시로 전환하세요."
	case strings.Contains(e, "i/o timeout"):
		return "연결 시간 초과: 프록시를 변경하거나 나중에 다시 시도하세요."
	default:
		return "전체 오류를 확인하고, 먼저 「연결 테스트」를 눌러 네트워크/프록시 문제인지 데이터 소스 문제인지 구분하세요."
	}
}

// egressHint / egressPortMap은 연결 구성을 다시 읽습니다(settings; 읽기 실패는 빈 문자열로 처리).
func egressHint(pg *pgdb.DB) string {
	v, _, _ := pg.GetSetting("egress_hint")
	return strings.TrimSpace(v)
}

func egressPortMap(pg *pgdb.DB) string {
	v, _, _ := pg.GetSetting("egress_port_map")
	return strings.TrimSpace(v)
}
