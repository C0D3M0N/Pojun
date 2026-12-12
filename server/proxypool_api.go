// 프록시 풀 API: CRUD + 일괄 가져오기 + 연결성 검증 + 능동 헬스 체크.
//
// 영속화는 여전히 settings(proxy_pool_entries JSONB + proxy_pool_strategy)에 있으며, 메모리 상태는 경유
// Traffic.SetProxyPool 원자적 푸시. 일괄 가져오기와 검증은 기존 페이지의 「한 줄씩만 추가할 수 있고, 고장인지 아닌지
// 「알아볼 수 없고 걸러낼 수 없다」는 문제; 헬스 체크는 백그라운드 고루틴으로, 「5회 연속 실패해야 서킷 브레이커」를 「능동
// 연결이 안 되면 즉시 회로를 끊습니다」.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	pgdb "github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/traffic"
	"golang.org/x/net/proxy"
)

const (
	settingProxyPoolEntries    = "proxy_pool_entries"
	settingProxyPoolStrategy   = "proxy_pool_strategy"
	settingProxyPoolEnabled    = "proxy_pool_enabled"
	settingProxyBreaks         = "proxy_pool_break_state" // 재시작 간 유지되는 서킷 브레이커 상태(URL→해제 unix)
	settingProxyCheckTarget    = "proxypool_check_target"
	settingProxyHealthMinutes  = "proxypool_health_minutes"
	settingProxyHealthCooldown = "proxypool_health_cooldown_minutes"
	// settingProxyAllowSocks5: socks5 업스트림을 풀에 허용할지 여부. 과거 go-mitmproxy에서는
	// socks5 다이얼 실패 시 nil conn에 Close()를 호출해 panic이 발생합니다(v1.9.4에서 수정됨). v0.8.0
	// 기본 허용으로 시작——SOCKS5는 Clash/mihomo 혼합 단말의 흔한 출구이므로, 기본 거부하면 「가져오기
	// Clash 노드」는 완전히 사용할 수 없어 보입니다. 명시적으로 false/0으로 설정할 때만 꺼집니다.
	settingProxyAllowSocks5 = "proxypool_allow_socks5"
)

const (
	defaultProxyCheckTarget    = "https://api.ipify.org?format=json"
	defaultProxyHealthMinutes  = 10 // 0 = 능동 상태 검사 끄기
	defaultProxyHealthCooldown = 30 // 능동 서킷 브레이커의 쿨다운 시간(분)
	defaultProxyCheckTimeout   = 8 * time.Second
	proxyCheckConcurrency      = 8
	// 가져오기 유효성 확인: 동시성이 더 높고 단건 타임아웃이 더 짧습니다—가져오기는 동기 요청이므로 240개도 ~1분 안에 결과가 나와야 합니다.
	importVerifyConcurrency = 32
	importVerifyTimeout     = 6 * time.Second
)

// proxyPoolState는 영속화된 풀 구성입니다. URL은 평문으로 DB에 저장됩니다(LLM 설정 비밀번호와 같은 등급,
// settings 테이블은 외부에 공개하지 않음), 외부 출력은 마스킹.
type proxyPoolState struct {
	Entries  []traffic.PoolEntry `json:"entries"`
	Strategy string              `json:"strategy"`
	Enabled  bool                `json:"enabled"` // 마스터 스위치: false이면 풀이 출구 선택에 참여하지 않습니다
}

func (s *Server) loadProxyPool() *proxyPoolState {
	return loadProxyPoolState(s.m.pg)
}
func loadProxyPoolState(pg *pgdb.DB) *proxyPoolState {
	st := proxyPoolState{Strategy: "round_robin", Enabled: true}
	if raw, ok, _ := pg.GetSetting(settingProxyPoolEntries); ok && raw != "" {
		_ = json.Unmarshal([]byte(raw), &st)
	}
	if v, ok, _ := pg.GetSetting(settingProxyPoolStrategy); ok && v != "" {
		st.Strategy = v
	}
	// 마스터 스위치는 별도 키: 기존 데이터에 없으면 기본적으로 켜짐(업그레이드 전 풀은 「항목이 있으면 유효」라는 의미).
	if v, ok, err := pg.GetSetting(settingProxyPoolEnabled); err == nil && ok {
		st.Enabled = !(v == "false" || v == "0")
	}
	if st.Entries == nil {
		st.Entries = []traffic.PoolEntry{}
	}
	return &st
}

// socks5Allowed는 ‘socks5 업스트림 허용’ 스위치를 읽습니다(v0.8.0부터 기본 true;
// 명시적으로 false/0을 써야만 꺼집니다). socks5 다이얼 panic은 v1.9.4에서 수정되었습니다.
func (s *Server) socks5Allowed() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return true
	}
	v, ok, err := s.m.pg.GetSetting(settingProxyAllowSocks5)
	if err != nil || !ok {
		return true
	}
	v = strings.TrimSpace(strings.ToLower(v))
	return !(v == "0" || v == "false" || v == "off" || v == "no")
}

// validateProxyScheme는 URL 검증 후 scheme 정책 검증을 수행합니다.
func (s *Server) validateProxyScheme(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return err
	}
	if (strings.EqualFold(u.Scheme, "socks5") || strings.EqualFold(u.Scheme, "socks5h")) && !s.socks5Allowed() {
		return fmt.Errorf("현재 버전은 기본적으로 socks5 업스트림을 사용하지 않습니다(이전 버전은 socks5 다이얼 실패 시 panic이 발생하고 핸드셰이크에 타임아웃이 없습니다). http(s):// 프록시를 사용하세요. socks5가 꼭 필요하면 시스템 설정에서 proxypool_allow_socks5를 활성화하세요")
	}
	return nil
}

// effectivePoolEntries는 실제로 MITM에 전달되는 항목을 반환하고, scheme 정책에 가로막힌 개수를 집계한다.
func (s *Server) effectivePoolEntries(st *proxyPoolState) ([]traffic.PoolEntry, int) {
	if st == nil {
		return nil, 0
	}
	if s.socks5Allowed() {
		return st.Entries, 0
	}
	kept := make([]traffic.PoolEntry, 0, len(st.Entries))
	blocked := 0
	for _, e := range st.Entries {
		if u, err := url.Parse(e.URL); err == nil && (strings.EqualFold(u.Scheme, "socks5") || strings.EqualFold(u.Scheme, "socks5h")) {
			blocked++
			continue
		}
		kept = append(kept, e)
	}
	return kept, blocked
}

func (s *Server) saveProxyPool(st proxyPoolState) error {
	return saveProxyPoolState(s.m.pg, st)
}

// saveProxyPoolState는 saveProxyPool의 패키지 레벨 버전이며, Manager 시작 시 자동 탐지에 사용됩니다.
func saveProxyPoolState(pg *pgdb.DB, st proxyPoolState) error {
	raw, err := json.Marshal(st)
	if err != nil {
		return err
	}
	if err := pg.SetSetting(settingProxyPoolEntries, string(raw)); err != nil {
		return err
	}
	if err := pg.SetSetting(settingProxyPoolStrategy, st.Strategy); err != nil {
		return err
	}
	enabled := "true"
	if !st.Enabled {
		enabled = "false"
	}
	return pg.SetSetting(settingProxyPoolEnabled, enabled)
}

// applyProxyPool은 구성을 런타임 상태로 푸시합니다: 마스터 스위치가 꺼져 있으면 '풀 비어 있음'과 동일합니다(전역 프록시/직접 연결로 폴백).
func (s *Server) applyProxyPool(st proxyPoolState) error {
	t := s.m.traffic
	if t == nil {
		return nil
	}
	entries, blocked := s.effectivePoolEntries(&st)
	if blocked > 0 {
		log.Printf("[proxypool] %d개의 socks5 업스트림을 건너뛰었습니다(기본 비활성화; 활성화하려면 proxypool_allow_socks5를 켜세요)", blocked)
	}
	var err error
	if !st.Enabled {
		err = t.SetProxyPool(nil, st.Strategy)
	} else {
		err = t.SetProxyPool(entries, st.Strategy)
	}
	if err != nil {
		return err
	}
	// 풀은 제자리에서 갱신되며(서킷 브레이커 상태는 그대로 유지), 현재 서킷 브레이커 상태를 동기화하여 디스크에 기록합니다;
	// 그렇지 않으면 페이지 저장 후 settings에 여전히 오래된 스냅샷이 남아, 재시작 시 불일치 상태로 복구됩니다.
	s.m.persistProxyBreaks()
	s.refreshAgentsForEgressChange()
	return nil
}

// refreshAgentsForEgressChange는 '트래픽 캡처 끔'일 때 Agent를 재생성합니다: 이그레스 주소는 생성 중
// Agent 시점에 worker에 구워진 HTTP_PROXY라서, 풀이 바뀌면 다시 조립해야 적용됨.
// 캡처가 켜져 있으면 프록시 주소는 상수(MITM 로컬 포트)이며, 풀은 MITM 훅에서 요청별로 선택되므로 재구성 불필요.
func (s *Server) refreshAgentsForEgressChange() {
	if s.m == nil || s.m.TrafficEnabled() {
		return
	}
	s.cfgMu.Lock()
	cfg, on := s.llmCfg, s.llmOn
	s.cfgMu.Unlock()
	if !on {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[proxypool] 이그레스 변경 후 Agent 재생성 실패: %v", err)
	}
}

// proxyPoolGet은 현재 구성을 반환합니다(실행 상태 포함: 서킷 브레이커 카운트/마스크/최근 검증).
func (s *Server) proxyPoolGet(w http.ResponseWriter, r *http.Request) {
	st := s.loadProxyPool()
	running := []traffic.PoolEntry{}
	if t := s.m.traffic; t != nil {
		running = t.ProxyPoolStatus()
	}
	s.m.proxyCheckMu.Lock()
	last := s.m.proxyCheckLast
	s.m.proxyCheckMu.Unlock()
	eff, socks5Blocked := s.effectivePoolEntries(st)
	writeJSON(w, 200, map[string]any{
		"entries":                st.Entries,
		"strategy":               st.Strategy,
		"enabled":                st.Enabled,
		"total":                  len(st.Entries),
		"effective_total":        len(eff),
		"socks5_blocked":         socks5Blocked,
		"socks5_allowed":         s.socks5Allowed(),
		"running":                running,
		"usable":                 s.usableProxyCount(running),
		"capturing":              s.m.TrafficEnabled(),
		"check_target":           settingOr(s.m.pg, settingProxyCheckTarget, defaultProxyCheckTarget),
		"health_minutes":         intSetting(s.m.pg, settingProxyHealthMinutes, defaultProxyHealthMinutes),
		"health_cooldown":        intSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown),
		"last_check":             last,
		"strict":                 s.m.traffic != nil && s.m.traffic.StrictEgress(),
		"direct_record_fallback": s.m.traffic != nil && s.m.traffic.DirectRecordFallback(),
		// effective_proxy는 Agent/Bash/WebFetch가 현재 실제로 받는 출구(마스킹된 자격 증명)이며,
		// 프록시를 구성한 후 직접 연결로 폴백하지 않았는지 확인하기 쉽게 합니다; 빈 문자열 = 직접 연결.
		"effective_proxy": maskProxyURL(s.m.ProxyAddr()),
		// 녹화 프록시 준비 상태: 시작 실패 시 페이지에서 원인을 바로 볼 수 있음(폴백 풀/전역/엄격 종료),
		// 단지 대상 요청이 알 수 없이 실패하는 것만 보는 대신.
		"recorder_ready": s.m.RecorderReady(),
		"recorder_error": s.m.RecorderError(),
	})
}

// maskProxyURL은 프록시 주소의 계정/비밀번호를 마스킹하여 상태 인터페이스에서 다시 표시할 수 있게 합니다.
func maskProxyURL(raw string) string {
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.User == nil {
		return raw
	}
	u.User = url.User("***")
	return u.String()
}

// usableProxyCount는 '서킷 브레이커에 걸리지 않은' 항목 수를 셉니다(running의 break_remaining==0).
func (s *Server) usableProxyCount(running []traffic.PoolEntry) int {
	n := 0
	for _, e := range running {
		if e.BreakRemaining == 0 {
			n++
		}
	}
	return n
}

// settingOr는 문자열 설정을 읽고, 누락/비어 있으면 기본값을 사용합니다.
func settingOr(pg *pgdb.DB, key, def string) string {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return def
	}
	return strings.TrimSpace(v)
}

// proxyPoolPut은 구성을 전체 교체하고 핫 적용합니다.
func (s *Server) proxyPoolPut(w http.ResponseWriter, r *http.Request) {
	// Enabled는 포인터로 "전달 안 됨"과 "명시적 false"를 구분한다: 구 클라이언트가 전달하지 않으면 원래 값을 유지한다.
	var in struct {
		Entries  []traffic.PoolEntry `json:"entries"`
		Strategy string              `json:"strategy"`
		Enabled  *bool               `json:"enabled"`
		Strict   *bool               `json:"strict"`
		// ConfirmClear는 「비어 있지 않은 풀 비우기」를 명시적으로 확인합니다. 페이지 상태가 만료된 경우(GET 실패 / 오래된 탭)
		// entries=[]일 때 잘못 저장하면 전체 풀이 조용히 비워지므로 호출자가 명시적으로 확인해야 합니다.
		ConfirmClear bool `json:"confirm_clear"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if in.Entries == nil {
		in.Entries = []traffic.PoolEntry{}
	}
	st := proxyPoolState{Entries: in.Entries, Strategy: in.Strategy, Enabled: true}
	prev := s.loadProxyPool()
	if len(st.Entries) == 0 && len(prev.Entries) > 0 && !in.ConfirmClear {
		writeErr(w, 400, "프록시 풀을 비우려면 confirm_clear=true가 필요합니다(페이지 상태 만료로 잘못 비우는 것 방지). 비활성화만 하려면 enabled=false를 전달하세요")
		return
	}
	if st.Strategy == "" {
		st.Strategy = prev.Strategy
	}
	if in.Enabled != nil {
		st.Enabled = *in.Enabled
	} else {
		st.Enabled = prev.Enabled
	}
	// 검증: URL 파싱 가능, 가중치 하한, 이름 중복 제거, 공백 유지
	seen := map[string]bool{}
	for i := range st.Entries {
		e := &st.Entries[i]
		norm, err := traffic.ValidateProxyURL(e.URL)
		if err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// 정규화된 URL로 통일 저장한다: 그렇지 않으면 "1.2.3.4:8080"과 "http://1.2.3.4:8080"은 별개로 취급된다
		// 서로 다른 프록시 2개, 일괄 가져오기 중복 제거도 어긋납니다(중복 항목이 가져올수록 증가).
		e.URL = norm.String()
		if err := s.validateProxyScheme(e.URL); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		if s.proxyLoopsToRecorder(e.URL) {
			writeErr(w, 400, "프록시 항목은 녹화 프록시 자신을 가리킬 수 없습니다(요청 루프가 발생해 502/트래픽이 녹화되지 않는 증상이 나타남)")
			return
		}
		if e.Weight < 1 {
			e.Weight = 1
		}
		if seen[e.URL] {
			writeErr(w, 400, "중복된 프록시 주소: "+e.URL)
			return
		}
		seen[e.URL] = true
	}
	if err := s.applyProxyPool(st); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := s.saveProxyPool(st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	// 엄격한 이그레스 스위치는 풀 엔트리와 별개입니다: 명시적으로 전달하면 영속화되고 즉시 적용됩니다(페이지 「저장 및 핫 적용」).
	if in.Strict != nil && s.m.traffic != nil {
		val := "true"
		if !*in.Strict {
			val = "false"
		}
		if err := s.m.pg.SetSetting(settingEgressStrict, val); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		s.m.traffic.SetStrictEgress(*in.Strict)
		// 엄격 스위치는 ProxyAddr를 변경하며(센티널 주소가 될 수 있음), Agent의 HTTP_PROXY는
		// Agent 생성 시 고정되며, 즉시 적용하려면 반드시 다시 생성해야 합니다.
		s.refreshAgentsForEgressChange()
	}
	s.proxyPoolGet(w, r)
}

// --- 일괄 가져오기 ---

type proxyBulkInvalid struct {
	Line   int    `json:"line"`
	Raw    string `json:"raw"`
	Reason string `json:"reason"`
}

// parseProxyLine은 프록시 한 줄을 파싱합니다. 지원 형식(사용자가 유료 사이트에서 내보낸 일반적인 형식):
//
//	1.2.3.4:8080
//	http://1.2.3.4:8080  /  socks5://user:pass@1.2.3.4:1080
//	1.2.3.4:8080:user:pass
//	이름 | 1.2.3.4:8080     (이름에는 세로줄을 사용해 URL의 콜론과 혼동하지 않도록)
//	#으로 시작하거나 빈 줄 = 주석
//
// scheme을 생략하면 일괄 http로 보완합니다 — socks5는 반드시 명시해야 하며, 그렇지 않으면 http 프록시로 처리되어 연결에 실패합니다.
func parseProxyLine(raw string) (name, u string, comment bool, err error) {
	line := strings.TrimSpace(raw)
	if line == "" {
		return "", "", true, nil
	}
	if strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
		return "", "", true, nil
	}
	if i := strings.Index(line, "|"); i >= 0 {
		name = strings.TrimSpace(line[:i])
		line = strings.TrimSpace(line[i+1:])
	}
	// host:port:user:pass(가장 흔한 유료 제공업체 내보내기 형식)
	if strings.Count(line, ":") == 3 && !strings.Contains(line, "://") {
		parts := strings.SplitN(line, ":", 4)
		if strings.Contains(parts[0], ".") && parts[1] != "" {
			u = fmt.Sprintf("http://%s:%s@%s:%s", parts[2], parts[3], parts[0], parts[1])
			return name, u, false, nil
		}
	}
	if strings.HasPrefix(strings.ToLower(line), "socks://") {
		line = "socks5://" + line[len("socks://"):]
	}
	if !strings.Contains(line, "://") {
		line = "http://" + line
	}
	if _, err := url.Parse(line); err != nil {
		return name, line, false, err
	}
	return name, line, false, nil
}

// proxyPoolBulk 일괄 가져오기. mode=append 추가(기본값), replace 전체 교체.
// verify 기본 활성화: 해당 프록시를 통해 check_target을 건별 요청하고, 연결되지 않는 행은 **가져오지 않으며** 행별로 이유를 설명
// (사용자 요청: 「가져올 때 통하지 않는 부분은 가져오지 않게 된다」). check_target 자체가
// 직접 연결 불가(내부망/차단) 시 검증을 자동 건너뛰고 응답에 경고하며, 검증 환경이 망가졌다고 패키지 전체를 버리지 않는다.
// 줄별 결과를 반환해 프런트엔드가 어느 줄이 어디서 잘못됐는지 명확히 알 수 있게 합니다.
func (s *Server) proxyPoolBulk(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Text             string `json:"text"`
		Mode             string `json:"mode"`
		Strategy         string `json:"strategy"`
		Weight           int    `json:"weight"`
		Verify           *bool  `json:"verify"`
		VerifyTimeoutSec int    `json:"verify_timeout_seconds"`
		Enabled          *bool  `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	req.Mode = strings.TrimSpace(req.Mode)
	if req.Mode == "" {
		req.Mode = "append"
	}
	if req.Mode != "append" && req.Mode != "replace" {
		writeErr(w, 400, "mode는 append 또는 replace만 가능합니다")
		return
	}
	weight := req.Weight
	if weight < 1 {
		weight = 1
	}

	st := s.loadProxyPool()
	if req.Mode == "replace" {
		st.Entries = []traffic.PoolEntry{}
	}
	if req.Enabled != nil {
		st.Enabled = *req.Enabled
	}
	byURL := map[string]int{}
	for i, e := range st.Entries {
		byURL[e.URL] = i
	}

	var invalid []proxyBulkInvalid
	added, updated := 0, 0
	// incoming은 이번 텍스트에서 파싱된 모든 항목(신규 + 기존)을 기록합니다. 두 경로 모두 활성 상태를 검증합니다:
	// 새로 추가된 것이 연결 불가면 버리고; 이미 존재하는 것이 연결 불가면 비활성화합니다(사용자 데이터는 삭제하지 않지만 더 이상 출구 선택에 참여하지 않습니다).
	type incomingEntry struct {
		line  int
		entry traffic.PoolEntry
		isNew bool
	}
	var incoming []incomingEntry
	lines := strings.Split(req.Text, "\n")
	for i, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		name, raw, isComment, _ := parseProxyLine(ln)
		if isComment {
			continue
		}
		norm, verr := traffic.ValidateProxyURL(raw)
		if verr != nil {
			invalid = append(invalid, proxyBulkInvalid{Line: i + 1, Raw: strings.TrimSpace(ln), Reason: verr.Error()})
			continue
		}
		if serr := s.validateProxyScheme(norm.String()); serr != nil {
			invalid = append(invalid, proxyBulkInvalid{Line: i + 1, Raw: strings.TrimSpace(ln), Reason: serr.Error()})
			continue
		}
		if s.proxyLoopsToRecorder(norm.String()) {
			invalid = append(invalid, proxyBulkInvalid{Line: i + 1, Raw: strings.TrimSpace(ln),
				Reason: "녹화 프록시 자체를 가리킴(요청 루프 발생)"})
			continue
		}
		if name == "" {
			name = norm.Host
		}
		key := norm.String()
		if idx, ok := byURL[key]; ok {
			st.Entries[idx].Name = name
			st.Entries[idx].Enabled = true
			if st.Entries[idx].Weight < 1 {
				st.Entries[idx].Weight = weight
			}
			updated++
			incoming = append(incoming, incomingEntry{line: i + 1, entry: st.Entries[idx], isNew: false})
			continue
		}
		e := traffic.PoolEntry{URL: key, Name: name, Enabled: true, Weight: weight}
		st.Entries = append(st.Entries, e)
		byURL[key] = len(st.Entries) - 1
		added++
		incoming = append(incoming, incomingEntry{line: i + 1, entry: e, isNew: true})
	}

	if req.Mode == "replace" && len(incoming) == 0 {
		// 교체 모드 + 빈 텍스트/전부 유효하지 않은 행/주석만 있음: st.Entries는 위에서 이미 비워졌으므로,
		// 더 진행하면 기존 풀을 실제로 지워 버립니다. 여기서 거부하고 원래 풀을 보존해야 합니다.
		msg := "대체 가져오기에 사용 가능한 프록시가 없어 거부했습니다(기존 풀은 지워지지 않습니다)"
		if strings.TrimSpace(req.Text) == "" {
			msg = "가져오기로 대체할 텍스트가 비어 있어 거부됨(기존 풀은 비우지 않음)"
		}
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": msg, "invalid": invalid})
		return
	}

	// --- 가져오기 활성 검증 ---
	verify := true
	if req.Verify != nil {
		verify = *req.Verify
	}
	var rejected []proxyBulkInvalid
	var verifiedOK []string
	verifySkipped, verifyNote := false, ""
	disabled := 0
	if verify && len(incoming) > 0 {
		target := settingOr(s.m.pg, settingProxyCheckTarget, defaultProxyCheckTarget)
		timeout := time.Duration(req.VerifyTimeoutSec) * time.Second
		if timeout <= 0 || timeout > 30*time.Second {
			timeout = importVerifyTimeout
		}
		if !targetReachableDirect(target, 4*time.Second) {
			// 검증 환경 자체가 사용 불가: 전부 가져올지언정 패키지 전체를 오탐으로 제거해선 안 된다.
			verifySkipped = true
			verifyNote = "검증 대상 " + target + " 직접 연결 불가하여 이번 연결성 검증은 생략합니다(설정 페이지에서 proxypool_check_target 변경 가능)"
		} else {
			entries := make([]traffic.PoolEntry, len(incoming))
			for i, f := range incoming {
				entries[i] = f.entry
			}
			results := probeProxies(context.Background(), entries, target, timeout, importVerifyConcurrency)
			dropNew := map[string]bool{}
			disableExisting := map[string]bool{}
			for i, res := range results {
				if res.OK {
					verifiedOK = append(verifiedOK, incoming[i].entry.URL)
					continue
				}
				if incoming[i].isNew {
					dropNew[incoming[i].entry.URL] = true
				} else {
					disableExisting[incoming[i].entry.URL] = true
				}
				reason := res.Error
				if !incoming[i].isNew {
					reason = "중지됨(연결 불가): " + reason
					disabled++
				}
				rejected = append(rejected, proxyBulkInvalid{
					Line:   incoming[i].line,
					Raw:    maskProxy(incoming[i].entry.URL),
					Reason: reason,
				})
			}
			if len(dropNew) > 0 || len(disableExisting) > 0 {
				kept := st.Entries[:0]
				for _, e := range st.Entries {
					if dropNew[e.URL] {
						continue
					}
					if disableExisting[e.URL] {
						e.Enabled = false
					}
					kept = append(kept, e)
				}
				st.Entries = kept
				added -= len(dropNew)
				if added < 0 {
					added = 0
				}
			}
		}
	}

	if req.Mode == "replace" && len(st.Entries) == 0 {
		// 활성 검사에서 모든 신규 프록시가 죽은 것으로 판정될 때도 풀을 비워서는 안 됩니다(그렇지 않으면 사용자는 단지 가져오기 실패일 뿐이며,
		// 그런데 작동 중인 기존 풀까지 함께 없애 버렸다).
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error": "가져온 교체 프록시가 모두 활성 검증을 통과하지 못해 기존 풀을 유지했습니다", "invalid": invalid, "rejected": rejected,
		})
		return
	}
	if req.Strategy != "" {
		st.Strategy = req.Strategy
	}
	if err := s.applyProxyPool(*st); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// 활성 검사를 통과한 항목은 기존 서킷 브레이커를 해제해야 함: applyProxyPool은 URL에 따라 기존 항목의
	// breakOpen, 여기서 정리하지 않으면 페이지에 「검증 성공했지만 사용 가능 0」이 표시된다.
	if len(verifiedOK) > 0 && s.m != nil && s.m.traffic != nil {
		for _, u := range verifiedOK {
			s.m.traffic.ProxyPoolClearBreak(u)
		}
		s.m.persistProxyBreaks()
	}
	if err := s.saveProxyPool(*st); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	out := map[string]any{
		"ok": true, "added": added, "updated": updated, "invalid": invalid,
		"rejected": rejected, "disabled": disabled, "total": len(st.Entries),
		"verified": verify && !verifySkipped,
	}
	if verifySkipped {
		out["verify_skipped"] = verifyNote
	}
	writeJSON(w, 200, out)
}

// targetReachableDirect는 생존 확인 대상의 '로컬 직접 연결' 도달 가능 여부를 판단합니다——도달할 수 없으면 생존 확인은 의미가 없습니다
// (모든 프록시가 오류를 발생시킴), 전체 패키지 프록시를 실패로 판정하지 말고 건너뛰어야 합니다.
func targetReachableDirect(target string, timeout time.Duration) bool {
	if strings.TrimSpace(target) == "" {
		return false
	}
	// 강제 직접 연결: 설치 환경의 HTTP_PROXY/HTTPS_PROXY가 기본 Transport를 오염시키므로,
	// 「활성 검사 대상 직접 연결 가능」을 오판하게 만들어(프록시 경유 가능 ≠ 직접 연결 가능), 활성 검사 결과가 왜곡됩니다.
	hc := &http.Client{
		Timeout:   timeout,
		Transport: &http.Transport{Proxy: nil},
	}
	resp, err := hc.Get(target)
	if err != nil {
		return false
	}
	_ = resp.Body.Close()
	return true
}

// probeProxies는 지정된 동시성/타임아웃으로 프록시 배치를 검증합니다(가져오기 활성 확인 전용: 수동 검증보다 동시성이 높음).
func probeProxies(ctx context.Context, entries []traffic.PoolEntry, target string, timeout time.Duration, concurrency int) []proxyCheckResult {
	if concurrency < 1 {
		concurrency = importVerifyConcurrency
	}
	results := make([]proxyCheckResult, len(entries))
	sem := make(chan struct{}, concurrency)
	var wg sync.WaitGroup
	for i, e := range entries {
		masked := maskProxy(e.URL)
		wg.Add(1)
		go func(idx int, entry traffic.PoolEntry, echo string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = checkOneProxy(ctx, idx, echo, entry.URL, target, timeout)
		}(i, e, masked)
	}
	wg.Wait()
	return results
}

// --- 연결성 검증 ---
type proxyCheckResult struct {
	Index     int    `json:"index"`
	URL       string `json:"url"` // 마스크
	OK        bool   `json:"ok"`
	LatencyMS int64  `json:"latency_ms"`
	ExitIP    string `json:"exit_ip,omitempty"`
	Error     string `json:"error,omitempty"`
	CheckedAt string `json:"checked_at"`
}

// proxyPoolCheck는 주어진(또는 전체) 프록시의 실제 사용 가능성을 검증합니다. 결과는 메모리 상태에 다시 기록됩니다.
// last_ok/last_fail, 실패 시 바로 회로를 차단——「원클릭으로 사용 가능 항목 필터링」이 바로 이러한 결과 위에 구축됩니다.
func (s *Server) proxyPoolCheck(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URLs        []string `json:"urls"` // 비어 있음 = 모든 활성 항목
		Target      string   `json:"target"`
		TimeoutSec  int      `json:"timeout_seconds"`
		BreakOnFail bool     `json:"break_on_fail"`
	}
	_ = decode(r, &req)
	st := s.loadProxyPool()
	target := strings.TrimSpace(req.Target)
	if target == "" {
		target = settingOr(s.m.pg, settingProxyCheckTarget, defaultProxyCheckTarget)
	}
	timeout := time.Duration(req.TimeoutSec) * time.Second
	if timeout <= 0 || timeout > 30*time.Second {
		timeout = defaultProxyCheckTimeout
	}

	want := map[string]bool{}
	for _, u := range req.URLs {
		want[u] = true
	}
	type pick struct {
		index int // 전체 entries 내 인덱스: 프런트엔드의 선택/삭제 무효화가 이에 의존하므로 부분 집합 인덱스여서는 안 됩니다
		entry traffic.PoolEntry
	}
	selected := make([]pick, 0, len(st.Entries))
	for i, e := range st.Entries {
		if len(want) > 0 && !want[e.URL] {
			continue
		}
		selected = append(selected, pick{index: i, entry: e})
	}
	results := make([]proxyCheckResult, len(selected))
	sem := make(chan struct{}, proxyCheckConcurrency)
	var wg sync.WaitGroup
	for i, sel := range selected {
		// 마스킹 URL은 표시용, 실제 자격 증명은 요청 시에만 사용.
		masked := maskProxy(sel.entry.URL)
		wg.Add(1)
		go func(slot int, fullIndex int, entry traffic.PoolEntry, echo string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[slot] = checkOneProxy(context.Background(), fullIndex, echo, entry.URL, target, timeout)
		}(i, sel.index, sel.entry, masked)
	}
	wg.Wait()

	// 검증 결과를 풀 상태에 기록(성공 시 연패 초기화, 실패 시 필요에 따라 서킷 브레이크)해 다음 Pick이
	// 즉시 불량 출구를 회피하고 페이지의 last_ok/last_fail을 새로 고칩니다.
	t := s.m.traffic
	cooldown := time.Duration(intSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown)) * time.Minute
	for i, res := range results {
		if t == nil {
			continue
		}
		raw := selected[i].entry.URL
		if res.OK {
			t.ProxyPoolReportOK(raw)
		} else if req.BreakOnFail {
			t.ProxyPoolMarkBad(raw, cooldown)
		} else {
			t.ProxyPoolReportFail(raw)
		}
	}

	// UI에서 타임스탬프를 표시할 수 있도록 「최근 검사」를 한 번 기록합니다.
	s.m.proxyCheckMu.Lock()
	s.m.proxyCheckLast = map[string]any{
		"at":       time.Now().Format(time.RFC3339),
		"target":   target,
		"count":    len(results),
		"ok_count": countOK(results),
	}
	s.m.proxyCheckMu.Unlock()
	s.m.persistProxyBreaks() // 수동 검증도 동일하게 디스크에 기록되어, 재시작 후에도 죽은 프록시를 계속 건너뜁니다.

	writeJSON(w, 200, map[string]any{
		"target":        target,
		"entries_total": len(st.Entries),
		"results":       results,
	})
}

func countOK(list []proxyCheckResult) int {
	n := 0
	for _, r := range list {
		if r.OK {
			n++
		}
	}
	return n
}

// s_probeAll은 업스트림 배치를 동시에 검증합니다. 수동 검증과 백그라운드 상태 검사는 동일한 탐지 로직을 공유합니다—
// 두 경로가 「무엇을 사용 가능이라 하는지」에 대한 이해가 반드시 일치해야 함, 그렇지 않으면 페이지에는 사용 가능으로 표시되지만 실제로는 통하지 않음.
func s_probeAll(ctx context.Context, m *Manager, entries []traffic.PoolEntry, target string) []proxyCheckResult {
	results := make([]proxyCheckResult, len(entries))
	sem := make(chan struct{}, proxyCheckConcurrency)
	var wg sync.WaitGroup
	for i, e := range entries {
		masked := maskProxy(e.URL)
		wg.Add(1)
		go func(idx int, entry traffic.PoolEntry, echo string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			results[idx] = checkOneProxy(ctx, idx, echo, entry.URL, target, defaultProxyCheckTimeout)
		}(i, e, masked)
	}
	wg.Wait()
	return results
}

// checkOneProxy가 해당 프록시를 통해 target을 요청하고 소요 시간과 출구 IP를 기록합니다.
func checkOneProxy(ctx context.Context, idx int, masked, raw, target string, timeout time.Duration) proxyCheckResult {
	res := proxyCheckResult{Index: idx, URL: masked, CheckedAt: time.Now().Format(time.RFC3339)}
	proxyURL, err := traffic.ValidateProxyURL(raw)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	transport := &http.Transport{}
	switch proxyURL.Scheme {
	case "socks5", "socks5h":
		// SOCKS5는 x/net/proxy로 다이얼링을 넘긴다: http.Transport는 HTTP 프록시만 인식한다.
		transport.Proxy = nil
		transport.DialContext = func(c context.Context, network, addr string) (net.Conn, error) {
			return socksDial(c, proxyURL, addr)
		}
	default:
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	hc := &http.Client{Timeout: timeout, Transport: transport}
	qctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(qctx, http.MethodGet, target, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	start := time.Now()
	resp, err := hc.Do(req)
	res.LatencyMS = time.Since(start).Milliseconds()
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
	res.OK = resp.StatusCode >= 200 && resp.StatusCode < 400
	if !res.OK {
		res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		return res
	}
	res.ExitIP = extractIP(string(body))
	return res
}

// socksDial은 SOCKS5 프록시를 통해 addr로 연결을 설정합니다.
func socksDial(ctx context.Context, proxyURL *url.URL, addr string) (net.Conn, error) {
	var auth *proxy.Auth
	if proxyURL.User != nil {
		pass, _ := proxyURL.User.Password()
		auth = &proxy.Auth{User: proxyURL.User.Username(), Password: pass}
	}
	dialer, err := proxy.SOCKS5("tcp", proxyURL.Host, auth, proxy.Direct)
	if err != nil {
		return nil, err
	}
	if cd, ok := dialer.(proxy.ContextDialer); ok {
		return cd.DialContext(ctx, "tcp", addr)
	}
	return dialer.Dial("tcp", addr)
}

// extractIP는 프로브 응답에서 출구 IP를 추출합니다(추출하지 못하면 비워 두며, 가용성 판정에는 영향 없음).
func extractIP(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, key := range []string{`"ip"`, `"origin"`, `"query"`} {
		if i := strings.Index(s, key); i >= 0 {
			rest := s[i+len(key):]
			if j := strings.IndexAny(rest, "\"'"); j >= 0 {
				rest = rest[j+1:]
			}
			if k := strings.IndexAny(rest, "\"'} \n"); k >= 0 {
				rest = rest[:k]
			}
			if looksLikeIP(rest) {
				return rest
			}
		}
	}
	if looksLikeIP(s) {
		return s
	}
	return ""
}

func looksLikeIP(v string) bool {
	parts := strings.Split(v, ".")
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if p == "" || len(p) > 3 {
			return false
		}
		for _, ch := range p {
			if ch < '0' || ch > '9' {
				return false
			}
		}
	}
	return true
}

// maskProxy는 자격 증명을 숨기고, 에코 표시에만 사용합니다(사용자 이름 유지, 비밀번호는 ****로 대체).
func maskProxy(raw string) string {
	u, err := traffic.ValidateProxyURL(raw)
	if err != nil {
		return raw
	}
	if u.User != nil {
		if _, has := u.User.Password(); has {
			u.User = url.UserPassword(u.User.Username(), "****")
		}
	}
	return u.String()
}
