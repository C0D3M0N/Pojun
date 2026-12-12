// 호스트 환경 API: 점검 + 원클릭 설치.
//
// 「원클릭 설치」 구현은 특권 도우미 pojun-hostd에 있습니다(hostd 패키지 참조) — 주 서비스는
// NoNewPrivileges + ProtectSystem=strict 제한으로는 권한 상승이 불가능하며, Unix socket을 통해서만
// 요청을 전달한다. 이 파일은 이 전달 계층 + 프런트엔드 계약이다.
package server

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/chu0119/pojun/hostd"
	"github.com/chu0119/pojun/hosttools"
	"github.com/chu0119/pojun/proxyprobe"
	"github.com/chu0119/pojun/selfupdate"
)

// 기본 socket 경로는 hostd 유닛의 -socket과 일치하며, 환경 변수로 덮어쓸 수 있습니다.
const defaultHostdSocket = "/run/pojun/hostd.sock"

func hostdSocket() string {
	if p := strings.TrimSpace(os.Getenv("POJUN_HOSTD_SOCKET")); p != "" {
		return p
	}
	return defaultHostdSocket
}

// hostdClient는 Unix socket을 통해서만 도우미에 접근합니다: TCP 면이 전혀 없습니다.
func hostdClient() *http.Client {
	sock := hostdSocket()
	return &http.Client{
		Timeout: 30 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", sock)
			},
		},
	}
}

// hostdProbe는 어시스턴트가 온라인인지 탐지해 (온라인, 이유)를 반환합니다. 이유는 프런트엔드가 설치 불가 사유를 설명하는 데 쓰입니다.
func (s *Server) hostdProbe(ctx context.Context) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://hostd/healthz", nil)
	if err != nil {
		return false, err.Error()
	}
	resp, err := hostdClient().Do(req)
	if err != nil {
		return false, "호스트 도우미가 실행 중이 아닙니다(pojun-hostd 미설치 또는 현재 Docker 배포)."
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, "호스트 도우미 응답 이상: HTTP " + resp.Status
	}
	return true, ""
}

// installProxy는 '설치 프록시' 설정을 읽어 호스트 도구 설치와 프로그램 업데이트 등 유지보수 요청에 사용합니다.
//
// 환경 변수 POJUN_INSTALL_PROXY는 폴백입니다. Docker 형태에는 config.json이 없으므로,
// install.sh는 compose를 통해서만 전달될 수 있습니다. 데이터베이스 setting 우선(페이지에서 수정 가능),
// 환경 변수는 setting이 구성되지 않은 경우에만 적용됩니다.
func (s *Server) installProxy() string {
	if s.m != nil && s.m.pg != nil {
		v, _, _ := s.m.pg.GetSetting(settingInstallProxy)
		if t := strings.TrimSpace(v); t != "" {
			return t
		}
	}
	return strings.TrimSpace(os.Getenv("POJUN_INSTALL_PROXY"))
}

// maintenanceProxy 유지보수용 외부 통신(업데이트 확인/다운로드, 호스트 도우미 업그레이드)이 어느 프록시를 타는지.
//
// 우선 '설치 프록시'——원래 'GitHub에 연결해 가져오기' 위해 준비된 것이다; 구 배포에서 설정한 적이 없으면
// 전역 프록시로 폴백하여 동작이 변하지 않도록 보장합니다. 둘의 의미는 다릅니다: 전역 프록시는 **대상 트래픽**의 소스 IP를 숨깁니다
// 쓰는 것이고, 그것으로 업데이트를 가져오는 것은 역사적으로 다른 선택지가 없었기 때문입니다.
func (s *Server) maintenanceProxy() string {
	if p := s.installProxy(); p != "" {
		return p
	}
	if s.m == nil {
		return ""
	}
	return s.m.GlobalProxy()
}

// pickUpdateProxy는 업데이트 경로(버전 확인 / 전체 패키지 다운로드 / hostd 따라 업그레이드)가 어느 프록시를 사용할지 결정합니다.
// 우선순위: 업데이트 전용 설정 → 환경 변수 → 설치 프록시 → 전역 프록시 → 직접 연결.
// 순수 함수라 단위 테스트가 용이하며, source는 페이지에서 「현재 유효 값이 어디서 오는지」를 표시하는 데 사용됩니다.
func pickUpdateProxy(saved, env, install, global string) (value, source string) {
	if v := strings.TrimSpace(saved); v != "" {
		return v, "update"
	}
	if v := strings.TrimSpace(env); v != "" {
		return v, "env"
	}
	if v := strings.TrimSpace(install); v != "" {
		return v, "install"
	}
	if v := strings.TrimSpace(global); v != "" {
		return v, "global"
	}
	return "", "direct"
}

// updateProxyInfo는 (저장된 원래 값, 적용 값, 출처)를 반환합니다. 원래 값은 페이지 채우기에만 사용됩니다.
//
// 업데이트 프록시는 「버전 확인 / 전체 패키지 다운로드 / hostd 따라 업그레이드」에만 적용됩니다 — 대상 트래픽 출구는
// 각 작업의 자체 egress가 결정하며, 둘은 의도적으로 공유하지 않습니다: 업데이트 프록시로 대상을 스캔하면 노드가 노출됩니다.
func (s *Server) updateProxyInfo() (saved, effective, source string) {
	if s != nil && s.m != nil && s.m.pg != nil {
		if v, _, err := s.m.pg.GetSetting(settingUpdateProxy); err == nil {
			saved = strings.TrimSpace(v)
		}
	}
	env := strings.TrimSpace(os.Getenv("POJUN_UPDATE_PROXY"))
	install := s.installProxy()
	global := ""
	if s != nil && s.m != nil {
		global = s.m.GlobalProxy()
	}
	effective, source = pickUpdateProxy(saved, env, install, global)
	return saved, effective, source
}

// updateProxy는 업데이트 경로에서 실제 사용되는 프록시입니다(비어 있음=직접 연결).
func (s *Server) updateProxy() string {
	_, effective, _ := s.updateProxyInfo()
	return effective
}

const settingHostInstallSources = "host_install_sources"

func (s *Server) hostInstallSources() (hostd.InstallSources, error) {
	var sources hostd.InstallSources
	if s.m == nil || s.m.pg == nil {
		return sources, nil
	}
	raw, ok, err := s.m.pg.GetSetting(settingHostInstallSources)
	if err != nil || !ok || raw == "" {
		return sources, err
	}
	if err := json.Unmarshal([]byte(raw), &sources); err != nil {
		return sources, err
	}
	return sources, sources.Validate()
}

func (s *Server) hostenvSaveSources(w http.ResponseWriter, r *http.Request) {
	var sources hostd.InstallSources
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&sources); err != nil {
		writeErr(w, http.StatusBadRequest, "설치 소스 설정 형식 오류")
		return
	}
	if err := sources.Validate(); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "설정 저장소 사용 불가")
		return
	}
	raw, _ := json.Marshal(sources)
	if err := s.m.pg.SetSetting(settingHostInstallSources, string(raw)); err != nil {
		writeErr(w, http.StatusInternalServerError, "설치 소스 설정 저장 실패")
		return
	}
	writeJSON(w, http.StatusOK, sources)
}

// hostenvStatus 검사 페이지의 총 진입점: 도구 목록 + 원클릭 설치 지원 여부.
func (s *Server) hostenvStatus(w http.ResponseWriter, r *http.Request) {
	sources, err := s.hostInstallSources()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "설치 소스 설정 읽기 실패")
		return
	}
	info, present := s.hostdInfo(r.Context())
	ver := info.Version
	reason := ""
	if !present {
		reason = "호스트 도우미가 실행 중이 아닙니다(pojun-hostd 미설치 또는 현재 Docker 배포)."
	}
	writeJSON(w, 200, map[string]any{
		"tools":       hosttools.Inventory(),
		"deploy_mode": deployMode(),
		"installer": map[string]any{
			"available": present,
			"reason":    reason,
			"version":   ver,
			// 구버전 어시스턴트(0.3.22 이전)는 버전을 보고하지도 않고 /self-upgrade도 없어서 스스로 업그레이드할 수 없습니다,
			// 운영팀이 install.sh 부트스트랩을 한 번 다시 실행해야 하며, 이후에는 메인 프로그램 업그레이드를 자동으로 따를 수 있습니다.
			"upgrade_required":  present && ver == "",
			"socket":            hostdSocket(),
			"proxy":             s.installProxy(),
			"sources":           sources,
			"sources_supported": info.InstallSources,
		},
	})
}

// hostenvInstall은 도구 설치를 요청하고 어시스턴트로 전달합니다.
func (s *Server) hostenvInstall(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.ID) == "" {
		writeErr(w, 400, "도구 id 누락")
		return
	}
	// 허용 목록이 메인 서비스 측에서 먼저 한 번 막고(어시스턴트 측에서도 다시 막음), 불필요한 프로세스 간 호출을 방지합니다.
	tool, ok := hosttools.Lookup(req.ID)
	if !ok {
		writeErr(w, 400, "알 수 없는 도구: "+req.ID)
		return
	}
	sources, err := s.hostInstallSources()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "설치 소스 설정 읽기 실패")
		return
	}
	body, code, err := s.forwardHostInstall(r.Context(), tool, s.installProxy(), sources)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

func (s *Server) forwardHostInstall(ctx context.Context, tool hosttools.Tool, proxy string, sources hostd.InstallSources) ([]byte, int, error) {
	path := "/jobs"
	if tool.Kind == hosttools.KindApt && sources.APT != "" || tool.Kind == hosttools.KindPip && sources.PyPI != "" {
		path = "/jobs/with-sources"
	}
	payload, _ := json.Marshal(map[string]any{
		"tool_id": tool.ID,
		"proxy":   proxy,
		"sources": sources,
	})
	body, code, err := s.hostdCall(ctx, http.MethodPost, path, payload)
	if err == nil && code == http.StatusNotFound && path == "/jobs/with-sources" {
		return []byte(`{"error":"호스트 도우미 버전이 설치 소스 옵션을 지원하지 않습니다. 도우미를 업그레이드하거나 시스템 기본 소스를 복원하세요"}`), http.StatusConflict, nil
	}
	return body, code, err
}

// hostenvInstallBatch는 일괄 설치를 시작합니다 — '한 번에 모두 설치'의 백엔드입니다.
//
// 어시스턴트 측 작업 모델은 기본적으로 큐잉을 지원합니다(실행 세마포어 용량 1, 이후 작업은 queued에 들어가 직렬로 대기).
// 그래서 여기서는 N개의 단일 도구 설치를 **순차 전달**만 합니다: 어시스턴트 측 프로토콜 추가 없음, 동시성 도입 없음
// 설치(apt 동시 실행 시 잠금 충돌). 특정 도구 시작 실패(이미 설치됨/원클릭 미지원/도우미 사용 중으로 거부)
// 나머지 도구에는 영향을 주지 않습니다——결과에 항목별 성공/건너뜀을 담아 반환하고, 프런트엔드는 이를 바탕으로 표시합니다.
func (s *Server) hostenvInstallBatch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		IDs []string `json:"ids"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if len(req.IDs) == 0 {
		writeErr(w, 400, "도구 id 목록이 누락되었습니다")
		return
	}
	if len(req.IDs) > 100 {
		writeErr(w, 400, "한 번에 최대 100개 도구")
		return
	}
	proxy := s.installProxy()
	sources, err := s.hostInstallSources()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "설치 소스 설정 읽기 실패")
		return
	}
	type jobOK struct {
		JobID  string `json:"job_id"`
		ToolID string `json:"tool_id"`
	}
	type skip struct {
		ToolID string `json:"tool_id"`
		Reason string `json:"reason"`
	}
	var started []jobOK
	var skipped []skip
	seen := map[string]bool{}
	for _, id := range req.IDs {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue // 빈 항목과 중복 항목은 조용히 건너뜁니다
		}
		seen[id] = true
		tool, ok := hosttools.Lookup(id)
		if !ok {
			skipped = append(skipped, skip{ToolID: id, Reason: "알 수 없는 도구"})
			continue
		}
		body, code, err := s.forwardHostInstall(r.Context(), tool, proxy, sources)
		if err != nil {
			// 어시스턴트 전체 사용 불가: 나머지를 계속 호출할 필요 없음, 어차피 실패.
			writeErr(w, 503, err.Error())
			return
		}
		if code/100 != 2 {
			// 어시스턴트가 명확히 거부함(이미 설치됨/KindManual/프록시 비정상) — 이유를 기록하고 다음으로 계속합니다.
			skipped = append(skipped, skip{ToolID: id, Reason: strings.TrimSpace(string(body))})
			continue
		}
		var j struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(body, &j) != nil || j.ID == "" {
			skipped = append(skipped, skip{ToolID: id, Reason: "어시스턴트 응답에 작업 id가 없음"})
			continue
		}
		started = append(started, jobOK{JobID: j.ID, ToolID: id})
	}
	if started == nil {
		started = []jobOK{}
	}
	if skipped == nil {
		skipped = []skip{}
	}
	// nil 슬라이스는 []가 아니라 null로 직렬화되어 프런트엔드 skipped.length가 곧바로 폭발——
	// 원클릭 전체 설치 성공/전체 건너뛰기라는 가장 흔한 두 경로 모두에서 발생한다(issue 피드백
	// "can't access property \"length\", t.skipped is null"）。
	writeJSON(w, 200, map[string]any{
		"started": started,
		"skipped": skipped,
	})
}

// hostenvProxyCheck는 프록시가 실제로 사용 가능한지 테스트합니다.
//
// 사용자가 원하는 것은 「프록시를 언제든 변경 가능」이다 — 프록시는 만료될 수 있으므로 변경 후 즉시 검증할 수 있어야 한다,
// 도구를 설치할 때에야 연결 불가를 발견하는 대신. proxy를 전달하지 않으면 현재 적용 중인 프록시를 테스트합니다.
//
// 판정 기준은 install.sh 설치 시점과 같다(둘 다 proxyprobe 패키지를 사용): 양쪽이 "통과"라고 말하면,
// 정말 같은 체인입니다.
func (s *Server) hostenvProxyCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy string `json:"proxy"`
		// UseCurrent = true일 때 현재 적용 중인 프록시를 테스트한다(body의 proxy는 무시).
		UseCurrent bool `json:"use_current"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}

	raw := strings.TrimSpace(req.Proxy)
	if req.UseCurrent || raw == "" {
		raw = s.installProxy()
	}
	raw = proxyprobe.Normalize(raw)

	clean, err := proxyprobe.Validate(raw)
	if err != nil {
		writeJSON(w, 400, map[string]any{
			"ok":    false,
			"proxy": raw,
			"error": err.Error(),
			"hint":  "형식은 http://host:port, https://host:port, socks5://host:port 또는 socks5h://host:port여야 합니다(user:pass@ 포함 가능)",
		})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := proxyprobe.Probe(ctx, clean, "", "https://api.ipify.org?format=json")

	// 200에 ok:false가 오는 것은 「테스트했지만 통하지 않음」입니다 — API 오류가 아니므로 프런트엔드가 구분할 수 있어야 합니다.
	writeJSON(w, 200, res)
}

// hostenvJob은 설치 작업 진행률을 조회합니다(프런트엔드 폴링).
func (s *Server) hostenvJob(w http.ResponseWriter, r *http.Request) {
	body, code, err := s.hostdCall(r.Context(), http.MethodGet, "/jobs/"+r.PathValue("id"), nil)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// hostenvCancel은 설치 작업을 취소합니다.
func (s *Server) hostenvCancel(w http.ResponseWriter, r *http.Request) {
	body, code, err := s.hostdCall(r.Context(), http.MethodPost, "/jobs/"+r.PathValue("id")+"/cancel", nil)
	if err != nil {
		writeErr(w, 503, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = w.Write(body)
}

// hostdCall은 요청을 어시스턴트에 전달하고 상태 코드와 응답 본문을 그대로 가져옵니다.
func (s *Server) hostdCall(ctx context.Context, method, path string, payload []byte) ([]byte, int, error) {
	var bodyReader io.Reader
	if payload != nil {
		bodyReader = bytes.NewReader(payload)
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, "http://hostd"+path, bodyReader)
	if err != nil {
		return nil, 0, err
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := hostdClient().Do(req)
	if err != nil {
		return nil, 0, errConnectHostd(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return body, resp.StatusCode, nil
}

type hostdUnavailable struct{ msg string }

func (e hostdUnavailable) Error() string { return e.msg }

func errConnectHostd(err error) error {
	return hostdUnavailable{"호스트 도우미를 사용할 수 없습니다(pojun-hostd가 설치되지 않았거나 현재 Docker 배포 환경입니다): " + err.Error()}
}

// hostdVersion 도우미 버전 조회.
//
// present=false는 어시스턴트가 없음을 나타낸다(Docker 배포 / 미설치 / 미시작).
// version="" 이고 present=true 이면 어시스턴트가 응답할 수 있지만 버전 보고 기능은 없음을 의미합니다——`/version`은
// 0.3.22에서야 추가되었으므로 이 어시스턴트는 반드시 0.3.22 이전이며, 따라서 **/self-upgrade가 없습니다**,
// 스스로 재설치할 수 없으며, 운영자가 install.sh를 한 번 다시 실행해 부트스트랩해야만 합니다.
func (s *Server) hostdVersion(ctx context.Context) (version string, present bool) {
	info, present := s.hostdInfo(ctx)
	return info.Version, present
}

type hostdInfo struct {
	Version        string `json:"version"`
	InstallSources bool   `json:"install_sources"`
}

func (s *Server) hostdInfo(ctx context.Context) (hostdInfo, bool) {
	if body, code, err := s.hostdCall(ctx, http.MethodGet, "/version", nil); err == nil && code == http.StatusOK {
		var info hostdInfo
		if json.Unmarshal(body, &info) == nil {
			info.Version = strings.TrimSpace(info.Version)
			if info.Version != "" || info.InstallSources {
				return info, true
			}
		}
	}
	// 폴백 /healthz: 구버전에는 이 경로가 있고 /version은 없음. 응답하면 어시스턴트가 있음.
	_, code, err := s.hostdCall(ctx, http.MethodGet, "/healthz", nil)
	return hostdInfo{}, err == nil && code == http.StatusOK
}

// StartHostdReconcile은 백그라운드에서 어시스턴트 버전을 주 프로그램 버전에 맞춥니다.
//
// 왜 필요한가: 어시스턴트 pojun-hostd가 root 소유의 /usr/local/bin에 설치되어 있고, 메인 서비스는 영향을 받습니다.
// ProtectSystem=strict 제한으로 기록할 수 없으므로, **어시스턴트 업그레이드는 어시스턴트가 직접 수행해야 합니다**.
// 메인 프로그램은 자체 업그레이드할 때마다 재시작하며, 여기서 버전이 뒤처진 것을 발견하면 어시스턴트에 자체 교체를 통지합니다; 어시스턴트는 스스로
// 공식 Release를 다운로드하고 SHA256SUMS로 검증하며, 메인 프로그램이 영향을 줄 수 있는 것은 "어느 릴리스 버전을 설치할지"뿐입니다.
func (s *Server) StartHostdReconcile() {
	s.goBackground(func() {
		// 메인 서비스와 어시스턴트가 안정될 때까지 기다리고, 시작 단계와 리소스를 다투지 마세요.
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(45 * time.Second):
		}
		// 약한 네트워크에서 어시스턴트가 스스로 갱신할 때 여러 차례 이어받기가 발생할 수 있어 10×30s로 완화(#104).
		for attempt := 1; attempt <= 10; attempt++ {
			if s.reconcileHostdOnce() {
				return
			}
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(30 * time.Second):
			}
		}
		log.Printf("[hostd] 버전 정렬 재시도 중단(도우미 항상 접근 불가)")
	})
}

// reconcileHostdOnce 는 버전 정렬을 한 번 수행합니다. true 를 반환하면 재시도가 필요 없음을 의미합니다.
func (s *Server) reconcileHostdOnce() bool {
	want := strings.TrimSpace(BuildVersion)
	// dev / git describe 빌드(접미사 포함)는 정렬에 참여하지 않아 개발 버전이 정식 어시스턴트를 덮어쓰지 않도록 합니다.
	if _, ok := selfupdate.CompareVersions(want, want); !ok {
		return true
	}
	ctx, cancel := context.WithTimeout(s.ctx, 30*time.Second)
	defer cancel()

	got, present := s.hostdVersion(ctx)
	if !present {
		return false // 어시스턴트가 아직 준비되지 않았습니다. 나중에 다시 시도하세요
	}
	if got == want {
		return true
	}
	if got == "" {
		// 구 어시스턴트는 버전을 보고하지도 않고 /self-upgrade도 없어 스스로 업그레이드할 수 없습니다.
		// 일회성 부트스트랩 창입니다: install.sh를 한 번 다시 실행해 자체 교체 기능을 갖춘 새 도우미로 바꾸면,
		// 이후 릴리스할 때마다 자동으로 따라갈 수 있습니다.
		log.Printf("[hostd] 도우미 버전이 너무 오래되었습니다(버전 보고 및 자체 교체 미지원). install.sh를 한 번 다시 실행하여 부팅을 완료해야 합니다")
		return true
	}
	// 감사 B9: 어시스턴트 버전이 메인 프로그램보다 높을 때 자동 다운그레이드하지 않는다——메인 프로그램이 수동으로 롤백될 때,
	// 정렬 루프는 어시스턴트도 구버전으로 끌어내리고, 알려진 수정을 조용히 되돌립니다. hostd 측도 마찬가지로 다운그레이드 요청을 거부합니다.
	if cmp, comparable := selfupdate.CompareVersions(got, want); comparable && cmp > 0 {
		log.Printf("[hostd] 어시스턴트 버전 %s이(가) 주 프로그램 %s보다 높으므로 자동 다운그레이드를 건너뜁니다(정렬하려면 install.sh를 다시 실행하세요)", got, want)
		return true
	}
	log.Printf("[hostd] 버전 불일치(어시스턴트 %s / 메인 프로그램 %s), 어시스턴트에 자체 재설치 요청", got, want)

	payload, _ := json.Marshal(map[string]any{
		"tag": want,
		// hostd가 업그레이드 시 함께 다운로드하는 것은 동일한 GitHub Release입니다: 메인 프로그램 업데이트와 같은 업데이트를 공유합니다
		// 링크 프록시(update_proxy/POJUN_UPDATE_PROXY 포함), 설치 프록시가 아님.
		"proxy": s.updateProxy(),
		// 이미지 접두사와 메인 프로그램 업데이트는 하나의 목록을 공유합니다(hostd 측은 https 형태로만 수렴하며,
		// 내용은 여전히 공식 SHA256SUMS로 최종 보증됩니다).
		"mirrors": s.updateMirrors(),
	})
	body, code, err := s.hostdCall(ctx, http.MethodPost, "/self-upgrade", payload)
	if err != nil {
		log.Printf("[hostd] 요청 자체 교체 실패: %v", err)
		return false
	}
	if code/100 != 2 {
		log.Printf("[hostd] 자기 교체 요청이 거부됨(HTTP %d): %s", code, strings.TrimSpace(string(body)))
		return true // 거부됨(잘못된 버전 번호 / 이미 업그레이드 중) 재시도는 무의미
	}
	log.Printf("[hostd] %s로 전환 요청됨, 어시스턴트가 자동으로 재시작됩니다", want)
	return true
}
