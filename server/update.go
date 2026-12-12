package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/url"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/hostd"
	"github.com/chu0119/pojun/selfupdate"
)

// 페이지 원클릭 업데이트의 HTTP 인터페이스입니다. 실제 다운로드/검증/교체 로직은 모두 selfupdate 패키지에 있으며,
// 여기서는 인증 경계, 동시성 상호 배제, 진행 상황 브로드캐스트, 그리고 "이제 종료해야 한다"를 main에 알리는 일만 담당한다.
//
// 재시작은 이 프로세스가 수행하지 않습니다: 새 버전을 스테이징한 뒤 프로세스는 selfupdate.ExitRestart로 종료하며,
// 데몬 스크립트(start.sh / start.bat, Docker에서는 ENTRYPOINT)가 다시 시작합니다.

// restartCh는 업그레이드 준비 완료 또는 롤백 완료 후 닫히며, main은 이를 수신하면 ExitRestart로 종료합니다.
var (
	restartOnce sync.Once
	restartCh   = make(chan struct{})
)

// RestartRequested는 "종료하고 데몬이 나를 다시 시작하게 해 주세요"일 때 닫히는 channel을 반환합니다.
func RestartRequested() <-chan struct{} { return restartCh }

func requestRestart() { restartOnce.Do(func() { close(restartCh) }) }

// bootState는 이번 시작 시 selfupdate.Bootstrap의 결론입니다(업그레이드 성공 / 방금 롤백 /
// 임시 파일이 버려짐), main이 주입해 /api/update/check가 지난 업그레이드의 결과를 프런트엔드에 그대로 알리게 합니다.
var (
	bootStateMu sync.Mutex
	bootState   selfupdate.State
)

// SetBootUpdateState는 main이 시작 시 한 번 호출한다.
func SetBootUpdateState(st selfupdate.State) {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	bootState = st
}

func bootUpdateState() selfupdate.State {
	bootStateMu.Lock()
	defer bootStateMu.Unlock()
	return bootState
}

// releaseCache는 GitHub의 최신 버전 조회 결과를 캐시합니다.
//
// 상단 바의 "새 버전 있음" 알림은 전체 페이지 로드 때마다 한 번 조회하며, 인증되지 않은 GitHub API는
// IP당 시간당 60회 — 캐시하지 않으면 탭을 몇 개 더 열거나 페이지를 몇 번 새로고침하는 것만으로 할당량이 소진됩니다,
// 나중에 정말 업데이트하고 싶을 때 오히려 조회가 되지 않습니다. 사용자가 명시적으로 "업데이트 확인"을 클릭하면 force로 캐시를 우회할 수 있습니다.
type releaseCache struct {
	mu  sync.Mutex
	rel *selfupdate.Release
	err error
	at  time.Time
	// fetch는 데이터 조회 함수로, 테스트용으로만 남긴 주입 지점; nil이면 실제 GitHub 쿼리를 수행.
	fetch func(context.Context, *http.Client) (*selfupdate.Release, error)
}

const (
	releaseTTL = 30 * time.Minute
	// 실패 결과도 잠시 캐시합니다. 그렇지 않으면 GitHub에 연결할 수 없을 때 페이지 로드마다 타임아웃을 한 번씩 기다려야 합니다;
	// 하지만 TTL은 짧아야 하며, 네트워크가 복구되면 곧 스스로 정상화됩니다.
	releaseErrTTL = 2 * time.Minute
	// 조회용 타임아웃. NewClient의 30분 타임아웃은 패키지 전체 다운로드용이라 버전 조회에 그렇게 오래 기다릴 수 없습니다.
	releaseTimeout = 20 * time.Second
)

var relCache = &releaseCache{}

// invalidate 캐시 비우기: 업데이트 프록시 전환 후 다음 확인/다운로드는 즉시 원본으로 가야 하며,
// 그렇지 않으면 이전 프록시가 남긴 오류는 2분, 성공 결과는 30분이 지나야 만료됩니다.
func (c *releaseCache) invalidate() {
	c.mu.Lock()
	c.rel, c.err, c.at = nil, nil, time.Time{}
	c.mu.Unlock()
}

// 체인 설정 키 업데이트.
const (
	// settingUpdateProxy는 업데이트 전용 프록시입니다(비어 있으면 환경 변수/설치/전역 설정을 따름).
	settingUpdateProxy = "update_proxy"
	// settingUpdateLastRun은 가장 최근 업데이트의 결과입니다(재시작 후에도 유지).
	settingUpdateLastRun = "update_last_run"
	// settingUpdateMirrors는 미러 접두사 후보입니다(쉼표/줄바꿈 구분; 비어 있으면=내장 탐지 테이블만 사용).
	// zip 자산 다운로드에만 적용됩니다. SHA256SUMS는 항상 공식 소스를 사용하며, 미러 내용은 반드시 공식 검증을 통과해야 합니다
	// 다이제스트 검증 후에만 디스크에 기록.
	settingUpdateMirrors = "update_mirrors"
)

// updateMirrors는 미러 접두사 후보 목록을 반환합니다: 사용자 구성이 먼저, 내장 프로브 표가 보충(중복 제거,
// 총 개수 상한 8). 각 항목은 https://host 형식의 접두사이며, 실제 조합 방식과 화이트리스트 검증은 참조
// selfupdate/mirror.go。
func (s *Server) updateMirrors() []string {
	out := make([]string, 0, 8)
	seen := map[string]bool{}
	add := func(m string) {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m == "" || !strings.HasPrefix(m, "https://") || seen[m] || len(m) > 128 {
			return
		}
		seen[m] = true
		out = append(out, m)
	}
	if s != nil && s.m != nil && s.m.pg != nil {
		if raw, ok, _ := s.m.pg.GetSetting(settingUpdateMirrors); ok {
			for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
				add(part)
			}
		}
	}
	for _, m := range selfupdate.BuiltinMirrors() {
		add(m)
	}
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

// saveUpdateMirrors는 미러 접두사 목록을 검증하고 저장합니다. 빈 문자열=지우기(내장 탐지 테이블로 복귀).
func (s *Server) saveUpdateMirrors(raw string) error {
	for _, part := range strings.FieldsFunc(raw, func(r rune) bool { return r == ',' || r == '\n' || r == '\r' }) {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if len(part) > 128 || strings.ContainsAny(part, " \t") {
			return fmt.Errorf("이미지 접두사는 https://host 형식이어야 합니다(공백 없음): %q", part)
		}
		u, err := url.Parse(part)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" {
			return fmt.Errorf("이미지 접두사는 반드시 https://host 형식이어야 합니다: %q", part)
		}
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("설정 저장소 사용 불가")
	}
	if err := s.m.pg.SetSetting(settingUpdateMirrors, strings.TrimSpace(raw)); err != nil {
		return err
	}
	relCache.invalidate()
	return nil
}

// updateLastRun은 최근 업데이트 결과이며, 프로세스 재시작 후에도 유지됩니다.
//
// 다운로드 진행 상황 자체는 프로세스 안에만 존재; 프로세스 재시작 후 프런트엔드는 이 기록으로 '업데이트 성공'을 구분함
// 「업데이트 실패」「지난 업데이트 미완료」이지, 단지 바뀐 버전 번호만 보는 것이 아님.
type updateLastRun struct {
	From   string    `json:"from"`
	To     string    `json:"to"`
	Status string    `json:"status"` // running | staged | failed
	Error  string    `json:"error,omitempty"`
	At     time.Time `json:"at"`
}

// saveUpdateLast는 마지막 업데이트 상태를 기록합니다. 쓰기 실패는 업그레이드 자체에 영향을 주지 않습니다.
func (s *Server) saveUpdateLast(run updateLastRun) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	b, err := json.Marshal(run)
	if err != nil {
		return
	}
	if err := s.m.pg.SetSetting(settingUpdateLastRun, string(b)); err != nil {
		log.Printf("[update] 업데이트 결과 기록 실패: %v", err)
	}
}

// loadUpdateLast는 마지막 업데이트 상태를 읽습니다. 기록이 없으면 ok=false입니다.
func (s *Server) loadUpdateLast() (updateLastRun, bool) {
	var run updateLastRun
	if s == nil || s.m == nil || s.m.pg == nil {
		return run, false
	}
	raw, ok, err := s.m.pg.GetSetting(settingUpdateLastRun)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return run, false
	}
	if err := json.Unmarshal([]byte(raw), &run); err != nil {
		return run, false
	}
	return run, true
}

// get은 최신 Release를 반환하며, 캐시에 적중하면 네트워크에 접근하지 않습니다.
//
// 조회하는 동안 계속 잠금을 보유: 동시 요청은 각자 GitHub를 호출하지 않고 동일한 한 번의 조회 결과를 기다리며 대기한다
// (페이지가 막 로드될 때 여러 탭이 동시에 조회하는 것이 바로 레이트 리밋이 가장 쉽게 걸리는 순간입니다).
func (c *releaseCache) get(ctx context.Context, client *http.Client, force bool) (*selfupdate.Release, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	if !force {
		ttl := releaseTTL
		if c.err != nil {
			ttl = releaseErrTTL
		}
		if !c.at.IsZero() && time.Since(c.at) < ttl {
			return c.rel, c.err
		}
	}

	fetch := c.fetch
	if fetch == nil {
		fetch = selfupdate.FetchLatest
	}
	ctx, cancel := context.WithTimeout(ctx, releaseTimeout)
	defer cancel()
	rel, err := fetch(ctx, client)
	// 요청 취소(사용자가 탭을 닫음)는 GitHub에 문제가 있음을 의미하지 않으므로 캐시에 기록하지 말 것,
	// 그렇지 않으면 다음 방문자가 이해할 수 없는 "취소됨" 오류를 받게 됩니다.
	if err != nil && ctx.Err() != nil && errors.Is(ctx.Err(), context.Canceled) {
		return c.rel, err
	}
	c.rel, c.err, c.at = rel, err, time.Now()
	return rel, err
}

// updateProgress는 프런트엔드로 푸시되는 진행 상황입니다.
type updateProgress struct {
	Phase   selfupdate.Phase `json:"phase"`
	Percent int              `json:"percent"` // 다운로드 단계에서만 의미 있음; 나머지는 -1
	Message string           `json:"message"`
	Version string           `json:"version,omitempty"`
	Error   string           `json:"error,omitempty"`
}

// updateHub는 한 번의 업그레이드 진행 상황을 보유하고 SSE 구독자에게 브로드캐스트합니다.
//
// running은 동시에 뮤텍스 역할도 합니다: 업그레이드 중에 다시 POST /api/update/apply 하면 바로 409,
// 두 goroutine이 동시에 같은 pojun.new에 쓰지 않도록 합니다.
type updateHub struct {
	mu      sync.Mutex
	running bool
	cur     updateProgress
	subs    map[chan updateProgress]struct{}
}

var updHub = &updateHub{
	cur:  updateProgress{Phase: selfupdate.PhaseIdle, Percent: -1},
	subs: map[chan updateProgress]struct{}{},
}

// begin은 업그레이드 권한을 선점하며, 이미 진행 중이면 false를 반환합니다.
func (h *updateHub) begin(version string) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.running {
		return false
	}
	h.running = true
	h.cur = updateProgress{Phase: selfupdate.PhaseDownload, Percent: 0, Message: "준비 중…", Version: version}
	h.fanout(h.cur)
	return true
}

// finish는 업그레이드 한 번을 종료. err가 nil이면 임시 저장 성공, 재시작 대기.
func (h *updateHub) finish(err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.running = false
	if err != nil {
		h.cur = updateProgress{Phase: selfupdate.PhaseFailed, Percent: -1, Message: "업데이트 실패", Error: err.Error(), Version: h.cur.Version}
	} else {
		h.cur = updateProgress{Phase: selfupdate.PhaseStaged, Percent: 100, Message: "새 버전이 준비되었습니다. 재시작 중…", Version: h.cur.Version}
	}
	h.fanout(h.cur)
}

func (h *updateHub) publish(ph selfupdate.Phase, pct int, msg string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.cur = updateProgress{Phase: ph, Percent: pct, Message: msg, Version: h.cur.Version}
	h.fanout(h.cur)
}

// fanout은 반드시 h.mu를 보유한 상태에서 호출해야 합니다. 구독자 channel은 버퍼형이며, 가득 차면 버립니다—
// 진행률은 버려도 되는 일시적 정보이므로, 멈춘 SSE 연결이 업그레이드 자체를 막게 해서는 절대 안 된다.
func (h *updateHub) fanout(p updateProgress) {
	for ch := range h.subs {
		select {
		case ch <- p:
		default:
		}
	}
}

func (h *updateHub) snapshot() (updateProgress, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.cur, h.running
}

func (h *updateHub) subscribe() (<-chan updateProgress, func()) {
	ch := make(chan updateProgress, 64)
	h.mu.Lock()
	h.subs[ch] = struct{}{}
	h.mu.Unlock()
	var once sync.Once
	return ch, func() {
		once.Do(func() {
			h.mu.Lock()
			delete(h.subs, ch)
			h.mu.Unlock()
			close(ch)
		})
	}
}

// updateCheck는 GitHub의 최신 정식 버전을 조회하고 현재 버전과 비교한다.
//
// 프런트엔드도 api.github.com에 직접 연결합니다(GitHub의 CORS는 *). 하지만 **이 인터페이스를 기준으로 합니다**:
// 다운로드는 백엔드가 수행하므로, 백엔드가 GitHub에 접근할 수 있어야만 업데이트가 가능합니다. 브라우저는 연결되지만 서버는 연결되지 않음
// 상황이 매우 흔합니다(서버가 내부망에 있거나 프록시가 브라우저에만 설정된 경우), 그때 업데이트를 누르면 반드시 실패하며,
// 검사 단계에서 솔직하게 오류를 보고하는 편이 낫다.
func (s *Server) updateCheck(w http.ResponseWriter, r *http.Request) {
	current := BuildVersion
	mode := "binary"
	if selfupdate.InDocker() {
		mode = "docker"
	}
	boot := bootUpdateState()
	out := map[string]any{
		"current":     current,
		"mode":        mode,
		"os":          runtime.GOOS,
		"arch":        runtime.GOARCH,
		"has_backup":  selfupdate.HasBackup(),
		"repo":        selfupdate.Repo,
		"boot_notice": boot.Detail,
		"rolled_back": boot.RolledBack,
	}
	// 실행 상태: 페이지를 새로 고친 후 이를 기반으로 SSE에 자동 재연결하며, 진행 중인 업데이트를 “업데이트 중이 아님”으로 취급하지 않습니다.
	cur, running := updHub.snapshot()
	out["update"] = map[string]any{
		"running": running,
		"phase":   cur.Phase,
		"percent": cur.Percent,
		"message": cur.Message,
		"version": cur.Version,
		"error":   cur.Error,
	}
	// 프록시 업데이트: 원래 값은 페이지 채우기에 사용되고, 적용 값+출처는 '결국 어느 경로로 가는가'를 설명하는 데 사용됩니다.
	savedProxy, effectiveProxy, proxySource := s.updateProxyInfo()
	out["update_proxy"] = savedProxy
	out["update_proxy_effective"] = effectiveProxy
	out["update_proxy_source"] = proxySource
	// 미러 접두사: 원값 채우기 + 적용 목록 수(내장 탐지 테이블 포함), 설정 카드에 표시.
	savedMirrors := ""
	if s.m != nil && s.m.pg != nil {
		if raw, ok, _ := s.m.pg.GetSetting(settingUpdateMirrors); ok {
			savedMirrors = raw
		}
	}
	out["update_mirrors"] = savedMirrors
	out["update_mirrors_effective"] = s.updateMirrors()
	// 마지막 업데이트 결과(재시작을 넘어 유지): 페이지 새로고침 후에도 성공/실패/미완료가 보입니다.
	if last, ok := s.loadUpdateLast(); ok {
		out["last_update"] = last
	}

	// 상단 바 알림은 캐시를 사용하며(기본값), 사용자가 "업데이트 확인"을 누르면 force=1로 강제 재조회합니다.
	force := r.URL.Query().Get("force") != ""
	// 업데이트 확인에 vulnintel의 GitHub token을 재사용 — 동일한 자격 증명, 동일한 API 속도 제한.
	// 호출할 때마다 읽음(설정 페이지에서 token 저장 후 즉시 적용), 빈 값은 익명 60/hour로 폴백.
	if s.m != nil && s.m.pg != nil {
		selfupdate.SetGitHubToken(settingString(s.m.pg, settingVulnIntelGitHubToken))
	}
	client := selfupdate.NewClient(effectiveProxy)
	rel, err := relCache.get(r.Context(), client, force)
	if err != nil {
		out["error"] = err.Error()
		writeJSON(w, 200, out)
		return
	}

	latest := rel.TagName
	out["latest"] = latest
	out["notes"] = rel.Body
	out["html_url"] = rel.HTMLURL
	if !rel.PublishedAt.IsZero() {
		out["published_at"] = rel.PublishedAt.Format(time.RFC3339)
	}

	asset := selfupdate.AssetName(latest, runtime.GOOS, runtime.GOARCH)
	out["asset"] = asset
	if a, ok := rel.FindAsset(asset); ok {
		out["asset_available"] = true
		out["size"] = a.Size
	} else {
		out["asset_available"] = false
	}

	cmp, comparable := selfupdate.CompareVersions(current, latest)
	out["comparable"] = comparable
	out["has_update"] = comparable && cmp < 0
	if !comparable {
		// 개발 빌드(dev / git describe 접미사 포함)에는 비교 가능한 버전 번호가 없습니다. 통과시키는 것은 단지
		// 정식 버전으로 로컬에서 디버깅 중인 바이너리를 덮어쓰기 때문에 아예 업데이트를 제공하지 않습니다.
		out["reason"] = fmt.Sprintf("현재 버전 %q은(는) 정식 릴리스 버전이 아니므로 원클릭 업데이트가 비활성화되었습니다.", current)
	}
	writeJSON(w, 200, out)
}

// updateApply는 새 버전을 다운로드하고 임시 저장하며, 완료 후 프로세스를 종료시켜 데몬 스크립트가 재시작하도록 합니다.
//
// 즉시 202를 반환하고, 실제 작업은 백그라운드 goroutine에서 실행됩니다: 전체 패키지 다운로드는 몇 분 걸릴 수 있습니다,
// 요청에 매달면 리버스 프록시 타임아웃으로 끊깁니다. 진행 상황은 /api/update/stream으로 전송됩니다.
func (s *Server) updateApply(w http.ResponseWriter, r *http.Request) {
	current := BuildVersion

	// 캐시 사용: 설치되는 것이 사용자가 UI에서 보고 확인한 바로 그 버전임을 보장합니다. 하지만 캐시 안에는
	// 실패 결과(2분 오류 TTL)일 때는 502를 사용자에게 바로 던지지 말고 — 강제 새로고침 한 번,
	// 네트워크가 복구되면 이 단계에서 되살릴 수 있습니다.
	if s.m != nil && s.m.pg != nil {
		selfupdate.SetGitHubToken(settingString(s.m.pg, settingVulnIntelGitHubToken))
	}
	client := selfupdate.NewClient(s.updateProxy())
	rel, err := relCache.get(r.Context(), client, false)
	if err != nil {
		rel, err = relCache.get(r.Context(), client, true)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
	}
	cmp, comparable := selfupdate.CompareVersions(current, rel.TagName)
	if !comparable {
		writeErr(w, 400, fmt.Sprintf("현재 버전 %q은(는) 정식 릴리스 버전이 아니므로 원클릭 업데이트가 비활성화되었습니다.", current))
		return
	}
	if cmp >= 0 {
		writeErr(w, 400, fmt.Sprintf("현재 최신 버전 %s입니다", current))
		return
	}
	if !updHub.begin(rel.TagName) {
		writeErr(w, 409, "이미 업데이트가 진행 중입니다")
		return
	}
	s.saveUpdateLast(updateLastRun{From: current, To: rel.TagName, Status: "running", At: time.Now()})

	go func() {
		// 의도적으로 요청의 ctx가 아니라 s.ctx를 사용합니다: HTTP 응답이 반환되면 요청이 바로 종료되므로,
		// 그것에 연결해 다운로드하면 즉시 취소됩니다.
		err := selfupdate.Stage(s.ctx, client, rel, s.updateMirrors(), current, func(ph selfupdate.Phase, pct int, msg string) {
			updHub.publish(ph, pct, msg)
		})
		if err != nil {
			s.saveUpdateLast(updateLastRun{From: current, To: rel.TagName, Status: "failed", Error: err.Error(), At: time.Now()})
		} else {
			s.saveUpdateLast(updateLastRun{From: current, To: rel.TagName, Status: "staged", At: time.Now()})
		}
		updHub.finish(err)
		if err != nil {
			log.Printf("[update] 업데이트 실패: %v", err)
			return
		}
		log.Printf("[update] %s → %s이(가) 임시 저장되었으며, 교체를 완료하기 위해 곧 종료됩니다", current, rel.TagName)
		// 마지막 진행 상황을 프런트엔드로 보낼 시간을 조금 남긴 뒤 종료를 트리거합니다.
		time.Sleep(1500 * time.Millisecond)
		requestRestart()
	}()

	writeJSON(w, 202, map[string]any{"ok": true, "target": rel.TagName})
}

// updateRollback은 이전 버전으로 능동적으로 롤백한다(교체 전 백업된 pojun.old).
func (s *Server) updateRollback(w http.ResponseWriter, r *http.Request) {
	if _, running := updHub.snapshot(); running {
		writeErr(w, 409, "업데이트 진행 중, 롤백할 수 없음")
		return
	}
	if err := selfupdate.Rollback(); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	log.Printf("[update] 이전 버전으로 수동 롤백했습니다. 전환을 완료하기 위해 곧 종료됩니다.")
	writeJSON(w, 202, map[string]any{"ok": true})
	go func() {
		time.Sleep(500 * time.Millisecond)
		requestRestart()
	}()
}

// errUpdateProxyInvalid는 '프록시 형식 오류'(400)와 '설정을 쓸 수 없음'(500)을 구분합니다.
var errUpdateProxyInvalid = errors.New("업데이트 프록시가 유효하지 않음")

// saveUpdateProxy는 업데이트 프록시를 검증하고 저장합니다. 빈 문자열=지우기, 환경 변수/설치/전역 폴백 체인으로 복귀합니다.
func (s *Server) saveUpdateProxy(raw string) error {
	clean, err := hostd.ValidateProxy(strings.TrimSpace(raw))
	if err != nil {
		return fmt.Errorf("%w：%v", errUpdateProxyInvalid, err)
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return errors.New("설정 저장소 사용 불가")
	}
	if err := s.m.pg.SetSetting(settingUpdateProxy, clean); err != nil {
		return err
	}
	// 프록시가 바뀌면 버전 조회/다운로드는 즉시 새 경로를 타야 하며, 캐시 만료를 기다릴 수 없습니다.
	relCache.invalidate()
	return nil
}

// updateProxyProbe는 프록시 연결성 테스트의 데이터 조회 함수이며, 단위 테스트에서 교체 가능해 외부 네트워크 호출을 피합니다.
var updateProxyProbe = selfupdate.FetchLatest

// updateProxyTest는 주어진(또는 현재 적용 중인) 프록시로 GitHub Release를 실제 한 번 조회합니다.
//
// 고정된 Release API만 접근하고 임의 URL은 허용하지 않습니다—업데이트 경로를 검증하면서 SSRF 표면도 없습니다.
func (s *Server) updateProxyTest(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Proxy string `json:"proxy"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	clean, err := hostd.ValidateProxy(strings.TrimSpace(req.Proxy))
	if err != nil {
		writeErr(w, 400, "업데이트 프록시 무효:"+err.Error())
		return
	}
	if clean == "" {
		clean = s.updateProxy() // 빈 값=현재 유효한 프록시 테스트(여전히 빈 값=직접 연결일 수 있음)
	}
	ctx, cancel := context.WithTimeout(r.Context(), releaseTimeout)
	defer cancel()
	start := time.Now()
	rel, err := updateProxyProbe(ctx, selfupdate.NewClient(clean))
	latency := time.Since(start).Milliseconds()
	if err != nil {
		writeJSON(w, 200, map[string]any{
			"ok": false, "proxy": clean, "latency_ms": latency, "error": err.Error(),
		})
		return
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "proxy": clean, "latest": rel.TagName, "latency_ms": latency,
	})
}

// updateStream은 SSE로 업데이트 진행 상황을 푸시한다.
func (s *Server) updateStream(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := updHub.subscribe()
	defer unsub()

	send := func(p updateProgress) {
		b, _ := json.Marshal(p)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	// 우선 현재 상태를 하나 추가해, 페이지를 새로고침하면 진행 중인 업그레이드를 바로 볼 수 있도록 합니다.
	cur, _ := updHub.snapshot()
	send(cur)

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case p, ok := <-ch:
			if !ok {
				return
			}
			send(p)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}
