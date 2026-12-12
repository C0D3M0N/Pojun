// 취약점 인텔리전스 동기화의 런타임 구성, 수동 트리거 및 동시성 제어.
//
// 정기 루프(runVulnIntelSync)와 페이지의 「즉시 동기화」는 동일한 pass를 공유합니다: 같은 시점에
// 한 라운드만 허용하여 두 goroutine이 vuln_sync_state를 동시에 쓰거나 NVD 속도 제한을 두고 경쟁하는 것을 피한다.
package server

import (
	"context"
	"errors"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/vulnintel"
)

// 취약점 정보의 구성 가능 항목(settings).
const (
	settingVulnIntelGitHubToken   = "vulnintel_github_token"
	settingVulnIntelPocEnabled    = "vulnintel_poc_enabled"
	settingVulnIntelBackfillDays  = "vulnintel_backfill_days"
	settingVulnIntelMaxRuntimeMin = "vulnintel_max_runtime_minutes"
	// settingVulnIntelEPSSEnabled는 EPSS 일일 점수 동기화 스위치입니다.
	//
	// 공개판은 기본 비활성화: EPSS는 '정렬 강화'이지 기본 인텔리전스가 아니며, 첫 동기화 시 약
	// 2.8MB의 CSV.gz를 처리하고 기존 CVE를 업데이트합니다. 기본으로 켜면 새 배포마다 예상치 못하게 추가로
	// 한 번의 외부 통신과 한 번의 전체 테이블 갱신. 활성화하면 NVD/KEV와 한 라운드 동기화를 공유하지만 독립 예산이 있음.
	// (NVD 백필이 30분을 다 먹어도 굶주리지 않음, vulnintel.Run 참조).
	settingVulnIntelEPSSEnabled = "vulnintel_epss_enabled"
	// 동기화 전용 이그레스 프록시. 비어 있음 = 유지보수 이그레스 폴백 체인 사용(프로비저닝 프록시 → 전역 → 검색 프록시).
	settingVulnIntelProxy = "vulnintel_proxy"
)

const (
	defaultVulnIntelMaxRuntimeMin = 30
	defaultVulnIntelInterval      = 6 * time.Hour
)

// errVulnSyncRunning은 이미 동기화 한 라운드가 실행 중임을 나타낸다; 호출자는 「수락됨/나중에 다시 시도」로 처리한다.
var errVulnSyncRunning = errors.New("vulnintel sync already running")

// vulnIntelProxy는 intel sync의 이그레스 프록시를 해석합니다. 전용 프록시 우선, 그다음
// 유지보수 체인 재사용(설치 프록시 → 전역 → 검색 프록시) — 업데이트 가져오기/도구 설치와 같은 출구를 사용.
func (m *Manager) vulnIntelProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	if v, _, _ := m.pg.GetSetting(settingVulnIntelProxy); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return m.maintenanceProxy()
}

// vulnIntelConfig assembles the full sync config from settings. Every field is
// read fresh so a change in the UI applies on the next pass without a restart.
func (m *Manager) vulnIntelConfig() vulnintel.Config {
	cfg := vulnintel.Config{
		PocEnabled:   m.pg.GetBool(settingVulnIntelPocEnabled, false),
		EPSSEnabled:  m.pg.GetBool(settingVulnIntelEPSSEnabled, false),
		BackfillDays: intSetting(m.pg, settingVulnIntelBackfillDays, 0),
	}
	cfg.ProxyURL = m.vulnIntelProxy()
	cfg.NvdAPIKey = strings.TrimSpace(settingString(m.pg, settingNvdApiKey))
	if cfg.NvdAPIKey == "" {
		cfg.NvdAPIKey = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	cfg.GitHubToken = strings.TrimSpace(settingString(m.pg, settingVulnIntelGitHubToken))
	if cfg.GitHubToken == "" {
		cfg.GitHubToken = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	if mins := intSetting(m.pg, settingVulnIntelMaxRuntimeMin, defaultVulnIntelMaxRuntimeMin); mins > 0 {
		cfg.MaxRuntime = time.Duration(mins) * time.Minute
	}
	return cfg
}

// SyncVulnIntelNow starts one pass in the background (manual trigger). Returns
// false when a pass is already running. The enabled switch is intentionally
// ignored: clicking "sync now" means sync now.
func (m *Manager) SyncVulnIntelNow() bool {
	if m == nil || m.vulnintel == nil {
		return false
	}
	if !m.vulnSyncMu.TryLock() {
		return false
	}
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
	m.storeSyncCancel(cancel)
	go func() {
		defer m.vulnSyncMu.Unlock()
		defer m.vulnSyncRunning.Store(false)
		defer m.clearSyncCancel()
		if err := m.vulnIntelPassLocked(ctx); err != nil {
			log.Printf("[vulnintel] 수동 동기화가 완전히 완료되지 않았습니다: %v", err)
		}
	}()
	return true
}

// storeSyncCancel / clearSyncCancel / CancelVulnIntelSync / SyncPhase：
// '중단 가능한 동기화' 3종 세트(v0.3.96). 이전 라운드는 최대 45분을 실행했고 중단 경로가 전혀 없었으며,
// 막힌 상태에서는 사용자가 멈출 수도, 새 라운드를 시작할 수도 없고(TryLock 거부) 그냥 기다려야 합니다——UI에서는 바로
// 「계속 동기화 중」.
func (m *Manager) storeSyncCancel(cancel context.CancelFunc) {
	m.vulnSyncCancel.Store(cancel)
}

func (m *Manager) clearSyncCancel() {
	m.vulnSyncCancel.Store(context.CancelFunc(func() {}))
}

// CancelVulnIntelSync는 현재 진행 중인 동기화 라운드를 중단합니다(있는 경우). false 반환 = 현재 실행 중인 라운드 없음.
// 취소는 협조적입니다: ctx가 vulnintel.Run / EnsureTemplates의 exec.CommandContext에 도달하며,
// 하위 프로세스(git/curl)가 종료되고, 이번 라운드는 '취소됨' 오류로 종료되며, 잠금과 상태는 defer에 의해 복원됩니다.
func (m *Manager) CancelVulnIntelSync() bool {
	if !m.vulnSyncRunning.Load() {
		return false
	}
	if cancel, ok := m.vulnSyncCancel.Load().(context.CancelFunc); ok {
		cancel()
		log.Printf("[vulnintel] 중단 요청을 받았으며 현재 동기화 라운드가 취소됩니다")
		return true
	}
	return false
}

// SetVulnSyncPhase는 현재 라운드의 단계 설명을 갱신합니다(상태 페이지 표시). f = "취약점 정보 동기화 중(CVE/KEV/GHSA/PoC)" 등.
func (m *Manager) SetVulnSyncPhase(f string) {
	if m == nil {
		return
	}
	m.vulnSyncPhase.Store(f)
}

// SyncPhase는 현재 단계 설명을 반환(빈 문자열 = 실행 중 아님 또는 아직 설정 안 됨).
func (m *Manager) SyncPhase() string {
	if m == nil {
		return ""
	}
	if v, ok := m.vulnSyncPhase.Load().(string); ok {
		return v
	}
	return ""
}

// VulnIntelSyncState reports whether a pass is running and when it started
// (unix seconds, 0 = never). Used by the status API.
func (m *Manager) VulnIntelSyncState() (running bool, startedAt int64) {
	if m == nil {
		return false, 0
	}
	return m.vulnSyncRunning.Load(), m.vulnSyncStartedAt.Load()
}

// runVulnIntelPass is the scheduled-loop entry: it takes the same lock, so a
// manual trigger and the timer can never overlap.
func (m *Manager) runVulnIntelPass(ctx context.Context) error {
	if !m.vulnSyncMu.TryLock() {
		return errVulnSyncRunning
	}
	defer m.vulnSyncMu.Unlock()
	m.vulnSyncRunning.Store(true)
	m.vulnSyncStartedAt.Store(time.Now().Unix())
	runCtx, runCancel := context.WithCancel(ctx)
	m.storeSyncCancel(runCancel)
	defer m.vulnSyncRunning.Store(false)
	defer m.clearSyncCancel()
	return m.vulnIntelPassLocked(runCtx)
}

// ── 최근 고위험 고속 채널 ──────────────────────────────────────────────────────
//
// 주 동기화는 lastModifiedDate 윈도우(≤120일)를 사용하며, 커서는 윈도우 단위로 전진하고 한 라운드는 MaxRuntime
// 다 못 봄—이 구조는 '과거 디렉터리 보완'에는 적합하지만 '갓 터진 취약점'에는 틀림：
// 어제 공개된 CRITICAL 하나는 메인 동기화 커서가 해당 윈도우까지 올라가야 DB에 들어갑니다.
//
// 패스트 채널은 publishedDate 기준으로 작은 범위를 가져와 CVSS≥9.0 또는 CISA KEV만 남기고, ‘방금 공개된
// 의 고위험」을 몇십 분 만에 DB에 넣도록 압축합니다. 이는 메인 동기화와 **vuln_cves 테이블을 공유**합니다(agent가 같은
// DB), 하지만 **커서 독립**, **락 독립** (주 동기화 한 라운드 30분, 빠른 채널이 그것에 끌려가면 안 되며,
// 그 반대도 마찬가지).
//
// 2026-10-22 실측 결과는 두 개의 실제 타깃: CVE-2026-109618 / CVE-2026-109619
// (어제 공개된 PHP CRITICAL RCE) — 메인 동기화가 아직 그 윈도에 도달하지 못했고, 그들의 NVD
// 버전 범위가 비어 있습니다(「버전 미정」은 vulnintel.VersionRangeUndetermined로 표시됩니다).

const (
	// settingVulnIntelFastLaneOn은 빠른 채널의 독립 스위치입니다.
	settingVulnIntelFastLaneOn = "vulnintel_fast_lane_enabled"
	// settingVulnIntelFastLaneMinutes는 빠른 채널의 폴링 간격(분).
	settingVulnIntelFastLaneMinutes = "vulnintel_fast_lane_interval_minutes"
	// settingVulnIntelFastLaneWindowDays는 빠른 채널의 조회 기간(일)입니다.
	settingVulnIntelFastLaneWindowDays = "vulnintel_fast_lane_window_days"
	// settingVulnIntelGhsaCursor는 GHSA 동기화 커서임(마지막 동기화된 최신 updated 시간).
	settingVulnIntelGhsaCursor = "vulnintel_ghsa_cursor"
)

// vulnintelSourceGhsa는 GHSA 데이터 소스가 vuln_sync_state에서 사용하는 source 이름입니다.
const vulnintelSourceGhsa = "ghsa"

const (
	// defaultVulnIntelGhsaMaxPages는 GHSA 한 회차에서 최대 몇 페이지를 가져오는지 지정합니다.
	//
	// 3페이지 × 100건 = 300건/라운드, 30분에 한 라운드면 충분—GHSA의 가치는 버전 범위를 보완하는 것,
	// 히스토리 디렉터리를 보완하는 것이 아닙니다(히스토리는 NVD 주 동기화가 담당).
	defaultVulnIntelGhsaMaxPages = 3
)

const (
	// defaultVulnIntelFastLaneInterval은 빠른 채널의 기본 폴링 간격입니다.
	//
	// 30분: 실측 시 7일 창을 전부 가져오는 데 17초만 걸렸고, 간격은 주로 '얼마나 빨리 DB에 들어가는지'를 결정합니다.
	// 15분은 큰 의미가 없고(NVD 쪽 신규 레코드 인덱싱 지연은 시간 단위), 1시간은 너무 느립니다
	// ('막 터진' 것의 가치는 몇 시간 안에 있습니다).
	defaultVulnIntelFastLaneInterval = 30 * time.Minute
	// defaultVulnIntelFastLaneWindowDays는 빠른 채널의 기본 조회 기간입니다.
	//
	// 하한은 vulnintel.fastLaneMinWindowDays가 보장(실측 1~3일 창은 타임아웃).
	defaultVulnIntelFastLaneWindowDays = 7
	// defaultVulnIntelFastLaneMaxRuntime은 패스트 레인의 단일 라운드 wall-clock 상한입니다.
	//
	// 메인 동기화보다 짧다: 빠른 채널의 가치는 적시성에 있으므로 한 라운드의 예산을 모두 차지해서는 안 된다.
	defaultVulnIntelFastLaneMaxRuntime = 5 * time.Minute
)

// fastLaneEnabled reports whether the recent-critical fast lane is on.
//
// 총 스위치(vulnintel_enabled)를 따릅니다: 인텔리전스 동기화가 전체적으로 꺼지면 빠른 채널도 실행할 필요가 없습니다.
// 또한 「빠른 채널을 먼저 끄고 메인 동기화 성능을 관찰」하는 시나리오를 위한 독립 스위치가 있습니다.
func (m *Manager) fastLaneEnabled() bool {
	if m == nil || m.pg == nil {
		return false
	}
	if !m.pg.GetBool(settingVulnIntelOn, true) {
		return false
	}
	return m.pg.GetBool(settingVulnIntelFastLaneOn, true)
}

// fastLaneConfig는 고속 레인 구성을 조립합니다.
func (m *Manager) fastLaneConfig() vulnintel.FastLaneConfig {
	cfg := vulnintel.FastLaneConfig{
		ProxyURL:  m.vulnIntelProxy(),
		NvdAPIKey: strings.TrimSpace(settingString(m.pg, settingNvdApiKey)),
		WindowDays: intSetting(m.pg, settingVulnIntelFastLaneWindowDays,
			defaultVulnIntelFastLaneWindowDays),
		MaxRuntime: defaultVulnIntelFastLaneMaxRuntime,
	}
	if cfg.NvdAPIKey == "" {
		cfg.NvdAPIKey = strings.TrimSpace(os.Getenv("NVD_API_KEY"))
	}
	// 페이지 간격은 반드시 API key로부터 도출해야 하며, 감으로 정하면 안 됩니다.
	//
	// NVD 익명 접근 속도 제한은 약 5회/30s(약 6.5s/회), key가 있으면 50회/30s
	// (0.7s/회). 기존 빠른 채널은 1초로 하드코딩되어 key가 없으면 반드시 429에 걸립니다
	// (2026-10-22 첫 실제 실행에서 바로 문제가 발생했습니다: nvd rate limited, 한 페이지도 가져오지 못했습니다).
	//
	// 유도 로직은 메인 동기화와 공유한다(vulnintel 패키지의 pageDelayFor). 두 곳에 각각 작성하지 않도록.
	// 속도 제한 수치, 나중에 한 곳만 고치고 다른 곳을 잊는 일.
	cfg.PageDelay = vulnintel.PageDelayFor(cfg.NvdAPIKey)
	return cfg
}

// runVulnIntelFastLane drives the recent-critical fast lane.
//
// 독립 goroutine, 독립 락: 메인 동기화 1회는 최대 30분이며, 빠른 채널은 그동안 정상 동작해야 함
// 새로 공개된 고위험을 DB에 넣습니다. 둘은 vuln_cves 테이블을 공유하고 upsert는 멱등적이므로, 중복분은 끌어옵니다.
// 같은 레코드는 문제없다.
func (m *Manager) runVulnIntelFastLane() {
	// 시작 지연은 메인 동기화의 90s와 **크게 엇갈리게** 해야 합니다.
	//
	// 원래는 30초만 어긋나 있었음 — 메인 동기화는 90s에 시작하고 빠른 채널은 120s에 시작하니, 둘 다 때려야 함
	// NVD이며, NVD 익명 접근 속도 제한은 5회/30s(**공유 할당량**)입니다. 실제 첫 실행 측정:
	// 패스트 채널은 0페이지에서 바로 "nvd rate limited"라 한 페이지도 가져오지 못함.
	//
	// 7분으로 어긋나게 함: 메인 동기화 라운드(최대 30분)가 거의 끝나거나 끝나갈 때,
	// 빠른 채널이 시작된 뒤에야 양측이 할당량을 두고 경쟁하지 않습니다.
	time.Sleep(7 * time.Minute)
	for {
		if m.fastLaneEnabled() {
			m.fastLaneOnce()
		}
		interval := defaultVulnIntelFastLaneInterval
		if m.pg != nil {
			if mins := intSetting(m.pg, settingVulnIntelFastLaneMinutes, 0); mins > 0 {
				interval = time.Duration(mins) * time.Minute
			}
		}
		time.Sleep(interval)
	}
}

// fastLaneOnce runs one fast-lane pass: pull → store → link assets.
//
// 메인 동기화와 마찬가지로 패스트 채널도 가져온 뒤에는 자산 연동을 해야 합니다—그렇지 않으면 새 취약점이 DB에는 들어갔지만 작업 쪽은
// hint를 볼 수 없으면, 「방금 터진」 항목은 DB에만 남습니다.
func (m *Manager) fastLaneOnce() {
	if m == nil || m.vulnintel == nil {
		return
	}
	// 독립 락: 빠른 채널끼리도 자체적으로 동시 실행되면 안 됩니다(같은 창을 중복으로 가져옴).
	if !m.vulnFastLaneMu.TryLock() {
		return
	}
	defer m.vulnFastLaneMu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), defaultVulnIntelFastLaneMaxRuntime+time.Minute)
	defer cancel()

	res, err := vulnintel.RunFastLane(ctx, m.vulnintel, m.fastLaneConfig())
	if err != nil {
		log.Printf("[vulnintel] 빠른 채널 이번 라운드 실패: %v", err)
		return
	}
	if res.Stored > 0 {
		log.Printf("[vulnintel] 빠른 채널: %d건 스캔, %d건 저장(버전 미정 %d건 포함), 커서 %s",
			res.Scanned, res.Stored, res.VersionUndetermined, res.Cursor)
		// 새 취약점이 저장소에 들어오면 → 즉시 자산 연동을 수행하여 영향받는 작업에서 볼 수 있도록 합니다.
		m.linkVulnIntelAssets()
	}
	if res.Truncated {
		log.Printf("[vulnintel] 빠른 채널이 이번 라운드에 모두 가져오지 못했습니다(페이지 수/시간 한도), 커서 %s는 유지되었습니다", res.Cursor)
	}

	// GHSA 보충 버전 범위(두 번째 데이터 소스).
	//
	// 연결하는 이유: NVD는 새로 공개된 CVE에 버전 범위를 자주 비워 둡니다(PHP의 그 두 CVE가 바로
	// `cpe:2.3:a:php:php:*:*`), 우리는 '버전 미정'으로 표시할 수밖에 없다—그건 손실을 막는 것이지 해결책은 아니다.
	// GHSA의 버전 범위는 필수이며, 이 부분을 보완할 수 있습니다.
	//
	// 빠른 채널에 두고 메인 동기화에는 두지 않음: GHSA의 가치는 '버전 범위를 제때 보완하는 것'입니다,
	// 빠른 채널의 정체성은 바로 ‘방금 공개된 취약점 우선’입니다.
	m.syncGhsaVersions(ctx)
}

// syncGhsaVersions는 GHSA 동기화를 한 번 실행해 버전 범위를 보완합니다.
//
// 기존 GitHub token(settingVulnIntelGitHubToken) 재사용—동일한 자격 증명,
// 구성 항목은 추가하지 않습니다. token이 비어 있어도 사용할 수 있습니다(GHSA 공개 advisory는 익명으로 읽을 수 있고, 속도 제한이 느슨함).
//
// 실패는 주 흐름에 영향을 주지 않습니다. GHSA는 보충 소스일 뿐이며, GHSA가 죽어도 NVD 동기화까지 죽으면 안 됩니다.
func (m *Manager) syncGhsaVersions(ctx context.Context) {
	if m == nil || m.vulnintel == nil {
		return
	}
	token := strings.TrimSpace(settingString(m.pg, settingVulnIntelGitHubToken))
	if token == "" {
		token = strings.TrimSpace(os.Getenv("GITHUB_TOKEN"))
	}
	client, err := vulnintel.NewGhsaClient(token, m.vulnIntelProxy())
	if err != nil {
		log.Printf("[vulnintel] GHSA 클라이언트 초기화 실패: %v", err)
		return
	}
	// 커서: 마지막 동기화 시간. 첫 회차는 「7일 전」——GHSA의 updated_at 정렬과 함께
	// since 필터가 곧 증분입니다. 첫 회차에는 이력을 따라잡지 않습니다(이력 보완은 NVD 기본 동기화에 맡김).
	since := time.Now().Add(-7 * 24 * time.Hour)
	if v := strings.TrimSpace(settingString(m.pg, settingVulnIntelGhsaCursor)); v != "" {
		if t, perr := time.Parse(time.RFC3339, v); perr == nil {
			since = t
		}
	}
	res, err := m.vulnintel.SyncGhsa(ctx, client, since, defaultVulnIntelGhsaMaxPages)
	if err != nil {
		log.Printf("[vulnintel] GHSA 동기화 실패: %v", err)
		m.recordGhsaState(ctx, since, 0, err)
		return
	}
	if res.Upserted > 0 || res.Merged > 0 {
		log.Printf("[vulnintel] GHSA: %d개 가져옴, %d개 추가, 버전 범위 %d개 보완",
			res.Fetched, res.Upserted, res.Merged)
	}
	if len(res.Errors) > 0 {
		log.Printf("[vulnintel] GHSA 이번 라운드 %d건 오류（첫 번째: %s）", len(res.Errors), res.Errors[0])
	}
	// 커서 기록: 이번 라운드에서 가장 늦은 updated를 사용.
	latest := m.latestGhsaUpdated(ctx)
	if latest.After(since) {
		_ = m.pg.SetSetting(settingVulnIntelGhsaCursor, latest.UTC().Format(time.RFC3339))
		since = latest
	}
	m.recordGhsaState(ctx, since, int64(res.Upserted+res.Merged), nil)
}

// recordGhsaState는 GHSA 소스의 동기화 상태를 기록합니다(상태 페이지는 소스별로 표시).
//
// 실패 시 오류를 last_error에 기록한다 — 상태 페이지가 이를 근거로 사람이 이해할 수 있는 조언을 제공한다.
func (m *Manager) recordGhsaState(ctx context.Context, cursor time.Time, total int64, syncErr error) {
	if m == nil || m.pg == nil {
		return
	}
	st, err := m.vulnintel.GetSyncState(ctx, vulnintelSourceGhsa)
	if err != nil {
		return
	}
	st.Source = vulnintelSourceGhsa
	st.Enabled = true
	st.Cursor = cursor.UTC().Format(time.RFC3339)
	st.TotalSynced += total
	if syncErr != nil {
		st.LastError = syncErr.Error()
	} else {
		st.LastError = ""
	}
	_ = m.vulnintel.SaveSyncState(ctx, st)
}

// latestGhsaUpdated는 가장 최근에 동기화된 GHSA 항목의 updated 시간을 조회합니다.
func (m *Manager) latestGhsaUpdated(ctx context.Context) time.Time {
	if m == nil || m.pg == nil {
		return time.Time{}
	}
	var v string
	err := m.pg.QueryRowContext(ctx, `SELECT COALESCE(MAX(modified_at)::text,'') FROM vuln_cves WHERE source='ghsa'`).Scan(&v)
	if err != nil || v == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339, v)
	if err != nil {
		return time.Time{}
	}
	return t
}

// vulnIntelPassLocked is one full pass: CVE/KEV/PoC sync → asset linking →
// nuclei template tree. The caller holds vulnSyncMu.
func (m *Manager) vulnIntelPassLocked(ctx context.Context) error {
	cfg := m.vulnIntelConfig()
	m.SetVulnSyncPhase("취약점 정보 동기화 중(CVE / KEV / GHSA / EPSS / PoC)")
	err := vulnintel.Run(ctx, m.vulnintel, cfg)
	if ctx.Err() != nil {
		m.SetVulnSyncPhase("중단됨")
		log.Printf("[vulnintel] 이번 동기화가 중단됨(진행 상황은 유지되며 다시 시작 가능)")
		return ctx.Err()
	}
	if err != nil {
		log.Printf("[vulnintel] 이번 라운드 동기화가 완전히 완료되지 않았습니다: %v (커서는 유지되었으며, 다음 라운드에서 계속 실행됩니다)", err)
	}
	// 자산 연동: 새로 동기화된 CVE를 service 자산 지문에 역매칭하고, 영향을 받는 작업에 hint를 붙인다.
	// 동기화가 완전히 끝나지 않아도 그대로 실행합니다 — KEV stub과 이미 upsert된 레코드는 모두 조회할 수 있습니다.
	m.SetVulnSyncPhase("자산 지문 연동")
	m.linkVulnIntelAssets()
	m.SetVulnSyncPhase("nuclei 템플릿 트리 업데이트")
	m.refreshNucleiTemplates(cfg.ProxyURL)
	m.SetVulnSyncPhase("")
	return nil
}

// refreshNucleiTemplates keeps the local template tree moving. It is deliberately
// called outside the "enabled" gate: scan_with_nuclei is an independent feature
// and the tree must not rot when intel sync is switched off. Caller owns
// vulnSyncMu.
func (m *Manager) refreshNucleiTemplates(proxyURL string) {
	// 15분: nuclei-templates depth-1은 약 100-200MB이며 느린 프록시를 거치면 5분에 반드시 타임아웃됩니다——
	// 타임아웃으로 강제 종료된 clone이 미완성 디렉터리를 남긴 것이 Kali「0개 템플릿」사고의 근본 원인입니다(v0.3.96).
	tplCtx, tplCancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer tplCancel()
	if err := vulnintel.EnsureTemplates(tplCtx, m.nucleiDir, proxyURL); err != nil {
		log.Printf("[vulnintel] nuclei 템플릿 트리 업데이트 실패: %v", err)
	}
}

// intSetting reads an integer setting with a default.
func intSetting(pg interface {
	GetSetting(string) (string, bool, error)
}, key string, def int) int {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return def
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return def
	}
	return n
}

func settingString(pg interface {
	GetSetting(string) (string, bool, error)
}, key string) string {
	v, _, _ := pg.GetSetting(key)
	return v
}
