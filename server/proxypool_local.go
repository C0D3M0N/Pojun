package server

// 로컬 Clash / mihomo 포트 탐지.
//
// 배경: 사용자가 공항 구독을 가져온 후, 가장 흔한 실제 사용법은 '구독 안의 각 노드를
// 「모두 프록시 풀에 집어넣는」 것이 아니라 「이미 로컬에서 Clash가 실행 중이니 플랫폼이 그 mixed-port를 재사용하게 하는」 것입니다.
// 구현은 사용자가 직접 입력한 프록시 URL만 허용했고, 풀에 죽은 항목(예: 127.0.0.1:12500)이 있으면,
// 페이지에는 usable=0이 표시되고, 실제로 사용 가능한 127.0.0.1:7897은 자동으로 발견되지 않습니다.
//
// 여기서 세 가지를 합니다:
//  1. 일반적인 mixed-port(7890/7891/7897/1080/…)를 스캔하고 프록시를 통해 실제 요청으로 활성 여부를 검증한다;
//  2. global_proxy가 루프백 주소인 경우도 후보에 포함한다;
//  3. 시작 시 풀이 비었거나 모두 서킷 브레이커 상태면 사용 가능한 첫 로컬 포트를 자동으로 풀에 추가(끌 수 있음).

import (
	"context"
	"fmt"
	"log"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/traffic"
)

const (
	settingProxyLocalPorts = "proxypool_local_ports" // 쉼표로 구분, 기본 프로브 포트 재정의
	settingProxyAutoLocal  = "proxypool_auto_local"  // 기본 true: 풀 사용 불가 시 자동으로 로컬 Clash 인수
)

var defaultLocalProxyPorts = []int{7890, 7891, 7897, 7898, 7899, 1080, 10808, 10809, 12500, 2080, 8889, 9090}

type localProxyCandidate struct {
	URL  string `json:"url"`
	Port int    `json:"port"`
	// Listening은 TCP 포트가 수신 대기 중임을 의미. OK는 이를 통해 실제 외부 네트워크 접속까지 성공해야 함: 둘은 분리,
	// 프런트엔드에서만 ‘Clash가 시작되지 않음’과 ‘코어는 실행 중이나 출구 노드/규칙을 사용할 수 없음’을 구분할 수 있습니다.
	Listening bool   `json:"listening"`
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Error     string `json:"error,omitempty"`
	Source    string `json:"source"` // clash-port / mihomo-managed / global-proxy / subscription-port
}

// parseLocalPorts는 설정의 포트 목록을 파싱한다; 비었거나 잘못되면 기본 목록으로 폴백.
func parseLocalPorts(raw string) []int {
	seen := map[int]bool{}
	out := make([]int, 0, len(defaultLocalProxyPorts))
	for _, part := range strings.Split(raw, ",") {
		p, err := strconv.Atoi(strings.TrimSpace(part))
		if err != nil || p <= 0 || p > 65535 || seen[p] {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	if len(out) == 0 {
		return append([]int(nil), defaultLocalProxyPorts...)
	}
	return out
}

// localProxyPorts는 설정에서 포트 목록을 읽는다; 추가로 전달된 포트(예: 구독 YAML의
// mixed-port)는 앞에 병합됩니다.
func localProxyPorts(pg interface {
	GetSetting(string) (string, bool, error)
}, extra ...int) []int {
	raw := ""
	if pg != nil {
		if v, ok, err := pg.GetSetting(settingProxyLocalPorts); err == nil && ok {
			raw = v
		}
	}
	base := parseLocalPorts(raw)
	seen := map[int]bool{}
	out := make([]int, 0, len(base)+len(extra))
	for _, p := range append(append([]int{}, extra...), base...) {
		if p > 0 && p <= 65535 && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// detectLocalProxyCandidates는 로컬 포트 그룹을 병렬로 탐색합니다. target이 비어 있으면 기본 활성 확인 주소를 읽습니다.
// '실제로 해당 포트를 통해 외부 통신이 가능한' 후보만 OK로 표시; 포트가 닫혔거나 프록시가 통하지 않으면 모두 오류 사유를 제공.
func detectLocalProxyCandidates(ctx context.Context, pg interface {
	GetSetting(string) (string, bool, error)
}, extraPorts []int, target string) []localProxyCandidate {
	if strings.TrimSpace(target) == "" {
		target = defaultProxyCheckTarget
	}
	ports := localProxyPorts(pg, extraPorts...)

	// 중복 제거: 동일 포트는 한 번만 테스트합니다.
	cands := make([]localProxyCandidate, len(ports))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, p := range ports {
		wg.Add(1)
		go func(idx, port int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			url := fmt.Sprintf("http://127.0.0.1:%d", port)
			c := localProxyCandidate{URL: url, Port: port, Source: "clash-port"}
			// 먼저 TCP 사전 검사를 수행해 닫힌 포트에 전체 HTTP 타임아웃을 실행하지 않도록 합니다.
			conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 500*time.Millisecond)
			if err != nil {
				c.Error = "포트가 수신 대기 중이 아님: " + err.Error()
				cands[idx] = c
				return
			}
			_ = conn.Close()
			c.Listening = true
			// 주 활성 확인 대상이 실패할 때는 generate_204로 폴백: 일부 Clash 규칙이 ipify를 차단함,
			// 하지만 204 탐지는 여전히 '이 포트로 외부 네트워크에 나갈 수 있다'는 것을 증명할 수 있습니다.
			probes := []string{target, "http://www.gstatic.com/generate_204"}
			var last proxyCheckResult
			for _, probe := range probes {
				last = checkOneProxy(ctx, idx, maskProxy(url), url, probe, 5*time.Second)
				if last.OK {
					break
				}
			}
			c.OK = last.OK
			c.LatencyMS = last.LatencyMS
			c.ExitIP = last.ExitIP
			c.Error = last.Error
			cands[idx] = c
		}(i, p)
	}
	wg.Wait()
	sort.SliceStable(cands, func(i, j int) bool {
		if cands[i].OK != cands[j].OK {
			return cands[i].OK
		}
		return cands[i].LatencyMS < cands[j].LatencyMS
	})
	return cands
}

// addLocalCandidates는 사용 가능한 후보를 풀에 병합합니다(이미 존재하면 활성화하고 사용자 이름/가중치는 덮어쓰지 않음).
// 새로 추가/활성화된 URL 수를 반환합니다.
func addLocalCandidates(st *proxyPoolState, cands []localProxyCandidate, source string) int {
	if st == nil {
		return 0
	}
	byURL := map[string]int{}
	for i, e := range st.Entries {
		byURL[e.URL] = i
	}
	added := 0
	for _, c := range cands {
		if !c.OK || strings.TrimSpace(c.URL) == "" {
			continue
		}
		if idx, ok := byURL[c.URL]; ok {
			if !st.Entries[idx].Enabled {
				st.Entries[idx].Enabled = true
				added++
			}
			continue
		}
		name := fmt.Sprintf("local-clash-%d", c.Port)
		if c.Source == "global-proxy" {
			name = "global-proxy"
		}
		if source != "" {
			name = source
		}
		st.Entries = append(st.Entries, traffic.PoolEntry{URL: c.URL, Name: name, Enabled: true, Weight: 1})
		byURL[c.URL] = len(st.Entries) - 1
		added++
	}
	return added
}

// applyDetectedLocalProxies는 detect + add + save + apply의 조합이며, API와 자동 인수 양쪽에서 공용으로 사용됩니다.
func (s *Server) applyDetectedLocalProxies(ctx context.Context, cands []localProxyCandidate) (int, error) {
	st := s.loadProxyPool()
	added := addLocalCandidates(st, cands, "")
	if added == 0 {
		return 0, nil
	}
	if err := s.applyProxyPool(*st); err != nil {
		return 0, err
	}
	if err := s.saveProxyPool(*st); err != nil {
		return added, err
	}
	// 이번 활성 검증을 통과한 항목만 제거하여, 사용자 풀의 다른 죽은 항목의 서킷 브레이커 상태까지 함께 되살리는 것을 방지합니다.
	if s.m != nil && s.m.traffic != nil {
		for _, c := range cands {
			if c.OK {
				s.m.traffic.ProxyPoolClearBreak(c.URL)
			}
		}
		s.m.persistProxyBreaks()
	}
	return added, nil
}

// autoDetectLocalProxyForManager는 시작 시 호출됩니다: 풀이 비어 있거나 모두 서킷 브레이커가 열린 상태일 때 자동으로
// 사용 가능한 첫 번째 로컬 Clash 포트가 풀에 추가됩니다. 설정에서 proxypool_auto_local=false로 비활성화할 수 있습니다.
func autoDetectLocalProxyForManager(ctx context.Context, m *Manager) {
	if m == nil || m.pg == nil || m.traffic == nil {
		return
	}
	if v, ok, err := m.pg.GetSetting(settingProxyAutoLocal); err == nil && ok {
		v = strings.ToLower(strings.TrimSpace(v))
		if v == "false" || v == "0" || v == "off" || v == "no" {
			return
		}
	}
	st := loadProxyPoolState(m.pg)
	if !st.Enabled {
		return
	}
	if m.traffic.ProxyPoolAvailable() > 0 {
		return
	}
	// global_proxy가 루프백 포트이면 후보에도 포함합니다.
	extra := []int{}
	if gp, ok, _ := m.pg.GetSetting(settingGlobalProxy); ok {
		if u, err := traffic.ValidateProxyURL(gp); err == nil && isLoopbackHost(u.Hostname()) {
			if p, err := strconv.Atoi(u.Port()); err == nil {
				extra = append(extra, p)
			}
		}
	}
	// 플랫폼 자체 관리 커널의 포트는 무작위로 할당되므로 기본 포트 목록으로는 커버할 수 없다; 이를 포함하지 않으면,
	// 「로컬 프록시 감지」는 실행 중인 mihomo에 대해 「사용 가능한 포트를 찾지 못했습니다」라고 보고합니다.
	managedPort := managedMihomoPort(m)
	if managedPort > 0 {
		extra = append(extra, managedPort)
	}
	cands := detectLocalProxyCandidates(ctx, m.pg, extra, "")
	markCandidateSource(cands, managedPort, "mihomo-managed")
	added := addLocalCandidates(st, cands, "")
	if added == 0 {
		return
	}
	if err := m.traffic.SetProxyPool(st.Entries, st.Strategy); err != nil {
		return
	}
	if err := saveProxyPoolState(m.pg, *st); err != nil {
		return
	}
	for _, c := range cands {
		if c.OK {
			m.traffic.ProxyPoolClearBreak(c.URL)
		}
	}
	m.persistProxyBreaks()
	// 로그에는 포트/개수만 기록하고 URL은 기록하지 않습니다(URL에 자격 증명이 포함될 수 있음).
	ports := make([]string, 0, len(cands))
	for _, c := range cands {
		if c.OK {
			ports = append(ports, strconv.Itoa(c.Port))
		}
	}
	if len(ports) > 0 {
		log.Printf("[proxypool] 로컬 Clash 자동 인수: 사용 가능 포트 %s, 풀에 %d개 추가", strings.Join(ports, ","), added)
	}
}

// isLoopbackHost는 host가 루프백 주소인지 판단합니다(localhost 포함).
func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// managedMihomoPort는 플랫폼이 자체 관리하는 mihomo가 현재 수신 중인 mixed-port를 반환합니다. 실행 중이 아니면 0을 반환합니다.
func managedMihomoPort(m *Manager) int {
	if m == nil || m.mihomo == nil {
		return 0
	}
	st := m.mihomo.Status()
	if !st.Running || st.Port <= 0 {
		return 0
	}
	return st.Port
}

// markCandidateSource는 지정한 포트에 출처 표시를 추가합니다. 포트가 0이면 아무것도 하지 않습니다.
func markCandidateSource(cands []localProxyCandidate, port int, source string) {
	if port <= 0 {
		return
	}
	for i := range cands {
		if cands[i].Port == port {
			cands[i].Source = source
		}
	}
}

// proxyPoolDetectLocal은 UI의 「로컬 Clash 감지」 진입점입니다.
func (s *Server) proxyPoolDetectLocal(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Ports  []int  `json:"ports"`
		Target string `json:"target"`
		Use    bool   `json:"use"`
	}
	_ = decode(r, &req)
	if strings.TrimSpace(req.Target) == "" {
		req.Target = settingOr(s.m.pg, settingProxyCheckTarget, defaultProxyCheckTarget)
	}
	managedPort := managedMihomoPort(s.m)
	extra := append([]int(nil), req.Ports...)
	if managedPort > 0 {
		extra = append(extra, managedPort)
	}
	cands := detectLocalProxyCandidates(r.Context(), s.m.pg, extra, req.Target)
	markCandidateSource(cands, managedPort, "mihomo-managed")
	added := 0
	if req.Use {
		var err error
		added, err = s.applyDetectedLocalProxies(r.Context(), cands)
		if err != nil {
			writeErr(w, 500, "감지되었지만 프록시 풀에 쓰기 실패: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":         true,
		"target":     req.Target,
		"candidates": cands,
		"added":      added,
	})
}
