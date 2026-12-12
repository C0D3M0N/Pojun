// 프록시 풀의 능동 헬스 체크와 Agent 측 도구.
//
// 수동 회로 차단은 "5회 연속 실패"를 기다려야 하는데, 이미 죽은 프록시를 5번 더 시도하는 것은 요청만 괜히 느리게 만듭니다.
// 여기에 백그라운드 점검을 추가합니다: N분마다 모든 활성화된 업스트림을 동시에 검증하고, 통하지 않는 것은 즉시 서킷 브레이커로 전환합니다.
//
// Agent 측은 두 도구를 제공합니다: proxy_status(풀 상태 확인)와 proxy_report("이 대상이 속도 제한 중/
// 연결 불가」, 플랫폼이 이에 따라 출구를 교체). Agent는 각 명령이 어느 프록시를 거쳤는지 알 필요가 없다——출구 선택
// 항상 플랫폼이 정책에 따라 수행하고, Agent는 '이 출구가 나에게 잘 작동하지 않는다'만 피드백한다.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/url"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/traffic"
)

// StartProxyPoolHealthCheck launches the background probe loop. It is a no-op
// when the interval is 0 (health check disabled).
func (m *Manager) StartProxyPoolHealthCheck() {
	if m == nil || m.pg == nil {
		return
	}
	interval := time.Duration(intSetting(m.pg, settingProxyHealthMinutes, defaultProxyHealthMinutes)) * time.Minute
	if interval <= 0 {
		log.Printf("[proxypool] 능동 상태 검사가 꺼져 있습니다(proxypool_health_minutes=0)")
		return
	}
	go func() {
		// 시작 지연: 프로세스가 막 시작할 때의 트래픽 피크를 피하고, hostd/traffic 프록시에 시간을 줍니다.
		time.Sleep(90 * time.Second)
		for {
			m.RunProxyPoolHealthCheck()
			time.Sleep(interval)
		}
	}()
}

// RunProxyPoolHealthCheck probes every enabled upstream once and melts down the
// dead ones. Safe to call from the API (manual "check all") as well.
func (m *Manager) RunProxyPoolHealthCheck() {
	if m == nil || m.traffic == nil || m.pg == nil {
		return
	}
	if !m.proxyCheckInFlight.CompareAndSwap(false, true) {
		return // 이미 한 라운드가 실행 중
	}
	defer m.proxyCheckInFlight.Store(false)

	st := loadProxyPoolState(m.pg)
	if !st.Enabled {
		return // 전체 스위치가 꺼져 있으면: 무의미한 프로브를 하지 않음
	}
	enabled := make([]traffic.PoolEntry, 0, len(st.Entries))
	for _, e := range st.Entries {
		if e.Enabled {
			enabled = append(enabled, e)
		}
	}
	if len(enabled) == 0 {
		return
	}
	target := settingOr(m.pg, settingProxyCheckTarget, defaultProxyCheckTarget)
	cooldown := time.Duration(intSetting(m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown)) * time.Minute
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	results := s_probeAll(ctx, m, enabled, target)
	dead := 0
	for i, res := range results {
		raw := enabled[i].URL
		if res.OK {
			m.traffic.ProxyPoolReportOK(raw)
			continue
		}
		dead++
		m.traffic.ProxyPoolMarkBad(raw, cooldown)
	}
	if dead > 0 {
		log.Printf("[proxypool] 헬스 체크: %d/%d개 업스트림 사용 불가, 서킷 브레이커 작동", dead, len(enabled))
		// 로컬 mihomo 프로세스가 죽으면 자동 재기동(실패한 출구가 loopback인 경우에만): mihomo는
		// 플랫폼이 자체 관리하는 로컬 커널로 systemd 데몬이 없습니다. 자동 복구하지 않으면 녹화 프록시 전체가
		// 출구가 장기간 작동하지 않음(작업 21에서 6시간 동안 트래픽이 없음을 실측).
		if dead == len(enabled) && m.mihomo != nil {
			for _, e := range enabled {
				u, err := url.Parse(e.URL)
				if err != nil || u.Hostname() != "127.0.0.1" {
					continue
				}
				port, _ := strconv.Atoi(u.Port())
				if st, rerr := m.mihomo.RestartFromConfig(ctx, port); rerr != nil {
					log.Printf("[proxypool] mihomo 자동 시작 실패: %v", rerr)
				} else if st.Running {
					log.Printf("[proxypool] mihomo(포트 %d)를 자동으로 기동했습니다. 다음 헬스 체크에서 재검증합니다", st.Port)
				}
				break
			}
		}
	}
	// 풀이 비어 있지 않지만 사용 가능한 항목이 0개: 반드시 명시적으로 경고해야 합니다. 엄격한 출구에서는 요청이 빠르게 실패합니다(실제 IP를 노출하지 않음),
	// 비엄격 모드에서만 직접 연결/전역 프록시로 폴백합니다 — 문구를 반드시 구분해야 하며, 그렇지 않으면 worker를 오도합니다.
	if n := m.traffic.ProxyPoolAvailable(); n == 0 && len(enabled) > 0 {
		if m.traffic.StrictEgress() && m.traffic.ProxyPoolConfigured() {
			log.Printf("[proxypool] 경고: 풀의 업스트림 %d개가 모두 사용 불가이고 strict egress가 직접 연결을 차단했습니다——대상 요청은 빠르게 실패합니다(실제 IP는 노출되지 않음). 업스트림을 복구하거나 strict egress를 일시적으로 비활성화해야 합니다", len(enabled))
		} else {
			log.Printf("[proxypool] 경고: 풀 내 %d개 업스트림이 모두 사용 불가하여 작업 이그레스가 직접 연결/전역 프록시로 폴백됨(실제 IP 노출)", len(enabled))
		}
	}
	// 페이지의 「최근 검사」 타임스탬프는 수동 검증과 동일한 스냅샷을 공유합니다.
	m.proxyCheckMu.Lock()
	m.proxyCheckLast = map[string]any{
		"at":       time.Now().Format(time.RFC3339),
		"target":   target,
		"count":    len(results),
		"ok_count": countOK(results),
		"auto":     true,
	}
	m.proxyCheckMu.Unlock()
	// 서킷 브레이커 결과를 디스크에 기록: 다음 재시작에서도 이 죽은 프록시들을 건너뜁니다.
	m.persistProxyBreaks()
}

// restoreProxyBreaks는 이전 프로세스가 저장한 서킷 브레이커 상태를 복원합니다: 복원하지 않으면 재시작 후 이미 판정된 모든
// 연결되지 않는 아웃바운드는 모두 다시 「사용 가능」이 되며, 작업은 타임아웃 한 라운드를 헛되이 기다려야 합니다(운영망 240개 중 231개가 죽은 프록시).
func (m *Manager) restoreProxyBreaks() {
	if m == nil || m.traffic == nil || m.pg == nil {
		return
	}
	raw, ok, err := m.pg.GetSetting(settingProxyBreaks)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return
	}
	state := map[string]int64{}
	if json.Unmarshal([]byte(raw), &state) != nil {
		return
	}
	if n := m.traffic.RestoreProxyBreaks(state); n > 0 {
		log.Printf("[proxypool] %d개 출구의 서킷 브레이커 상태를 복구했습니다(재시작해도 죽은 프록시가 되살아나지 않음)", n)
	}
}

// persistProxyBreaks는 현재 만료되지 않은 회로 차단 상태를 settings에 다시 기록하여 재시작 후에도 유지합니다.
func (m *Manager) persistProxyBreaks() {
	if m == nil || m.traffic == nil || m.pg == nil {
		return
	}
	state := m.traffic.SnapshotProxyBreaks()
	raw, err := json.Marshal(state)
	if err != nil {
		return
	}
	if err := m.pg.SetSetting(settingProxyBreaks, string(raw)); err != nil {
		log.Printf("[proxypool] 회로 차단 상태 영속화 실패: %v", err)
	}
}

// proxyTools가 agent에 반환하는 프록시 풀 도구입니다. 수집 중 비활성화되면 풀은 효력이 없고, 도구가 이를 명확히 설명합니다
// 오류가 아니라 이 점을——agent는 「현재 직결/전역 프록시를 사용 중」임을 알아야 합니다.
func (s *Server) proxyTools() []actool.CoreTool {
	proxyStatus := actool.Build(actool.Spec{
		Name:        "proxy_status",
		Description: "현재 이그레스 프록시 풀 상태 확인: 정책, 각 업스트림의 가용성/서킷 브레이커 잔여/최근 성공·실패 시간, 현재 적용 여부. '대상 연결 불가'가 이그레스 문제인지 판단할 때 먼저 확인.",
		Schema: map[string]any{
			"type":       "object",
			"properties": map[string]any{},
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return s.proxyStatusResult()
		},
	})
	proxyReport := actool.Build(actool.Spec{
		Name: "proxy_report",
		Description: "「현재 출구가 이 대상에 통하지 않음」을 보고하면(속도 제한 / 연결 불가 / 차단됨) 플랫폼이 즉시 해당 출구를 차단(서킷 브레이크)하고 다른 출구로 교체합니다." +
			"target에는 방금 액세스한 대상 host를 입력하세요(포트 포함 가능). egress 문제로 확인된 경우에만 호출하세요—대상 자체의 서비스 거부는 해당되지 않습니다.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"target": map[string]any{"type": "string", "description": "방금 액세스한 대상 host(포트 포함 가능, 예: 10.10.0.5:8080)"},
				"reason": map[string]any{"type": "string", "description": "원인(속도 제한/시간 초과/연결 거부 등)으로, 감사에 용이함"},
			},
			"required": []any{"target"},
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return s.proxyReportResult(in)
		},
	})
	return []actool.CoreTool{proxyStatus, proxyReport}
}

func (s *Server) proxyStatusResult() (actool.Result, error) {
	if s.m == nil || s.m.traffic == nil {
		return actool.Errorf("프록시 풀이 초기화되지 않았습니다"), nil
	}
	st := s.loadProxyPool()
	available := 0
	if s.m.traffic != nil {
		available = s.m.traffic.ProxyPoolAvailable()
	}
	eff, socks5Blocked := s.effectivePoolEntries(st)
	out := map[string]any{
		"enabled":        st.Enabled,
		"strategy":       st.Strategy,
		"total":          len(st.Entries),
		"usable":         available,
		"effective":      len(eff),
		"socks5_blocked": socks5Blocked,
		"capturing":      s.m.TrafficEnabled(),
		"global_proxy":   s.m.GlobalProxy() != "",
		"upstreams":      s.m.traffic.ProxyPoolStatus(),
		"health_check":   settingOr(s.m.pg, settingProxyCheckTarget, defaultProxyCheckTarget),
	}
	if socks5Blocked > 0 {
		out["socks5_note"] = fmt.Sprintf("%d개의 socks5 업스트림이 기본 정책으로 인해 활성화되지 않았습니다(이전 버전에서는 socks5 연결 실패 시 panic이 발생했습니다). 활성화하려면 설정에서 proxypool_allow_socks5를 켜세요.", socks5Blocked)
	}
	switch {
	case len(st.Entries) == 0:
		out["note"] = "프록시 풀이 비어 있음: 트래픽이 로컬에서 직접 나감(또는 「전역 출구 프록시」 경유). 출구를 순환하려면 시스템 → 프록시 풀에서 설정하세요."
	case !st.Enabled:
		out["note"] = "프록시 풀이 마스터 스위치로 비활성화됨: 출구는 전역 프록시/직접 연결로 폴백."
	case available == 0:
		if s.m.traffic != nil && s.m.traffic.StrictEgress() && s.m.traffic.ProxyPoolConfigured() {
			out["note"] = "풀 내 모든 업스트림이 현재 서킷 브레이커 상태이며, 엄격한 이그레스가 직접 연결을 차단했습니다: 대상 요청은 빠르게 실패합니다(실제 IP는 노출되지 않음). 먼저 업스트림을 복구하거나 엄격한 이그레스를 일시적으로 비활성화한 후 계속하세요."
		} else {
			out["note"] = "풀 내 모든 업스트림 현재 서킷 브레이커 작동: 출구가 직접 연결/전역 프록시로 폴백됨(실제 IP 노출). 연결성 검증 후 계속하세요."
		}
	case !s.m.TrafficEnabled():
		out["note"] = "프록시 풀이 활성화됨(트래픽 캡처 꺼짐): Agent의 Bash/WebFetch가 풀 내 출구로 직접 주입되며, 각 worker는 고정된 업스트림 하나를 사용하고 트래픽 흔적을 남기지 않습니다."
	}
	return jsonResult(out)
}

func (s *Server) proxyReportResult(in json.RawMessage) (actool.Result, error) {
	var a struct {
		Target string `json:"target"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(in, &a)
	target := strings.TrimSpace(a.Target)
	if target == "" {
		return actool.Errorf("target은 필수입니다"), nil
	}
	if s.m == nil || s.m.traffic == nil {
		return actool.Errorf("프록시 풀이 초기화되지 않았습니다"), nil
	}
	cooldown := time.Duration(intSetting(s.m.pg, settingProxyHealthCooldown, defaultProxyHealthCooldown)) * time.Minute
	broken := s.m.traffic.ProxyPoolReportBad(target, cooldown)
	if broken == "" {
		return jsonResult(map[string]any{
			"ok":   false,
			"note": "해당 대상은 프록시 풀을 거치지 않았습니다(직접 연결 또는 전역 출구 프록시 사용). 전환할 수 있는 출구가 없습니다.",
		})
	}
	return jsonResult(map[string]any{
		"ok":              true,
		"broken_upstream": broken,
		"cooldown_min":    int(cooldown / time.Minute),
		"note":            "해당 출구를 차단했습니다. 이후 요청은 자동으로 다른 업스트림으로 전환됩니다. 그래도 연결되지 않으면 대상 측 문제입니다.",
	})
}
