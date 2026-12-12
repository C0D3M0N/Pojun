package traffic

// 프록시 풀: 다중 업스트림 출구를 요청별로 순환합니다. 접점은 바로 go-mitmproxy의 per-request
// upstream 훅(SetUpstreamProxy의 함수 시그니처가 자연스럽게 지원), selector는 훅 내부에
// 정책에 따라 사용 가능한 프록시 하나를 선택하고, 요청 실패(RequestError)는 업스트림 실패 수로 집계하며, 연속 실패 시 서킷 브레이커를 작동시킵니다.
//
// global_proxy와의 관계: 풀이 비어 있지 않으면 풀이 우선(전역 프록시 무시), 풀이 비면 전역으로 폴백
// 단일 프록시/직접 연결——기존 사용자 마이그레이션 비용 0.
// 서킷 브레이커 의미는 llmpool과 같은 사고방식: N회 연속 실패 시 쿨다운에 진입하고, 쿨다운 기간이 끝나면 자동으로 복구를 시도한다.

import (
	"fmt"
	"hash/fnv"
	"net/url"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// PoolEntry는 풀에 있는 업스트림 프록시 하나다.
type PoolEntry struct {
	URL      string `json:"url"`      // http/https/socks5, user:pass 포함 가능(출력 시 마스킹)
	Name     string `json:"name"`     // 표시 이름
	Enabled  bool   `json:"enabled"`  // 수동 스위치
	Weight   int    `json:"weight"`   // 폴링 가중치(round_robin 유효, ≥1)
	Failures int    `json:"failures"` // 연속 실패 카운트(서킷 브레이커 윈도우)
	LastOK   string `json:"last_ok,omitempty"`
	LastFail string `json:"last_fail,omitempty"`
	// BreakRemaining은 해당 업스트림의 현재 서킷 브레이커 잔여 초입니다(0=미작동). 능동 헬스 체크와
	// 수동 검증은 모두 last_ok/last_fail/break를 읽고 씁니다, 페이지는 이를 기준으로 실패한 프록시를 필터링합니다.
	BreakRemaining int `json:"break_remaining,omitempty"`
}

// selector는 풀의 메모리 상태와 정책을 보유합니다. 영속화는 server 측(settings+json)에 있으며, 여기서는 선택만 담당합니다.
type selector struct {
	mu       sync.Mutex
	entries  []*poolUpstream // enabled 항목
	strategy string          // round_robin / sticky_host / sticky_host_random / random
	rr       atomic.Uint64   // 폴링 커서(round_robin/random 공용)
	// hostPick은 sticky_host_random의 '대상 → 선택된 업스트림' 바인딩을 기록하여, 동일 대상이
	// 한 세션에서는 실제 사용자처럼 동일한 출구를 안정적으로 사용하며, 동시에 각 host마다 다시 주사위를 굴릴 필요가 없습니다.
	// 포인터 대신 URL 문자열을 저장합니다: 풀 전체 재로드 시 항목 포인터는 교체되지만 문자열은 여전히 대응됩니다.
	hostPick      sync.Map
	hostPickCount atomic.Int64
}

type poolUpstream struct {
	raw       *url.URL
	name      string
	weight    int
	failures  atomic.Int64
	lastFail  atomic.Int64 // unix
	lastOK    atomic.Int64 // unix
	breakOpen atomic.Int64 // 서킷 브레이커 만료 시각(unix;0=미차단)
}

const (
	breakAfterFails = 5                // 연속 N회 실패 → 서킷 브레이커
	breakCooldown   = 10 * time.Minute // 쿨다운 기간
)

// SetPool은 전체 풀을 원자적으로 교체합니다(server가 CRUD 후마다 전체를 푸시).
//
// 저장 풀은 헬스 상태를 0으로 만들면 안 된다: 같은 URL 항목은 연속 실패 횟수, 회로 차단 기간을 완전히 상속해야 한다,
// 최근 성공/실패 시간. 그렇지 않으면 페이지에서 저장할 때마다 모든 죽은 에이전트가 되살아납니다.
func (s *selector) SetPool(items []PoolEntry, strategy string) error {
	strategy = strings.ToLower(strings.TrimSpace(strategy))
	switch strategy {
	case "", "round_robin", "sticky_host", "sticky_host_random", "random":
	default:
		return fmt.Errorf("알 수 없는 정책 %q(round_robin/sticky_host/sticky_host_random/random)", strategy)
	}
	s.mu.Lock()
	prev := s.entries
	s.mu.Unlock()
	ups := make([]*poolUpstream, 0, len(items))
	for _, it := range items {
		if !it.Enabled {
			continue
		}
		u, err := ValidateProxyURL(it.URL)
		if err != nil {
			continue // server 측에서 이미 검증됨; 이중 보험으로 잘못된 항목을 건너뜁니다
		}
		w := it.Weight
		if w < 1 {
			w = 1
		}
		nu := &poolUpstream{raw: u, name: it.Name, weight: w}
		// 전체 풀을 다시 푸시할 때 기존 항목의 건강 상태를 상속합니다(URL로 매칭). 매번 저장할 때 서킷 브레이커가 리셋되는 것을 막습니다.
		// 이전 구현은 잠금 없이 s.entries를 읽어 데이터 레이스가 발생했다; 이제 먼저 스냅샷 후 매칭한다.
		for _, old := range prev {
			if old.raw.String() == nu.raw.String() {
				nu.failures.Store(old.failures.Load())
				nu.breakOpen.Store(old.breakOpen.Load())
				nu.lastFail.Store(old.lastFail.Load())
				nu.lastOK.Store(old.lastOK.Load())
				break
			}
		}
		ups = append(ups, nu)
	}
	s.mu.Lock()
	s.entries = ups
	s.strategy = strategy
	s.mu.Unlock()

	// 풀에 더 이상 없는 sticky_host_random 고정 관계를 정리해, 장기 실행 후 map이 증가만 하지 않도록 한다.
	keep := make(map[string]struct{}, len(ups))
	for _, u := range ups {
		keep[u.raw.String()] = struct{}{}
	}
	s.hostPick.Range(func(k, v any) bool {
		if raw, ok := v.(string); ok {
			if _, still := keep[raw]; !still {
				s.hostPick.Delete(k)
			}
		}
		return true
	})
	return nil
}

// Pick은 대상 요청 하나에 업스트림을 선택합니다. 풀이 비었거나 모두 서킷 브레이커면 nil을 반환합니다(직접 연결, 전역 로직으로 폴백).
// host는 대상 "host:port"이며, sticky_host 정책은 이를 기준으로 안정 해시합니다.
func (s *selector) Pick(host string) *url.URL {
	s.mu.Lock()
	entries := s.entries
	strategy := s.strategy
	s.mu.Unlock()
	if len(entries) == 0 {
		return nil
	}
	now := time.Now().Unix()
	available := make([]*poolUpstream, 0, len(entries))
	for _, e := range entries {
		if bo := e.breakOpen.Load(); bo != 0 && now < bo {
			continue // 서킷 브레이커 작동 중
		}
		available = append(available, e)
	}
	if len(available) == 0 {
		return nil
	}
	switch strategy {
	case "sticky_host":
		h := fnv.New32a()
		_, _ = h.Write([]byte(host))
		return available[h.Sum32()%uint32(len(available))].raw
	case "sticky_host_random":
		// 해당 목표를 처음 만났을 때 업스트림 하나를 무작위로 고정한 뒤 유지 — '같은 목표는 같은 출구'도 함께 확보
		// '서로 다른 대상의 출구 분포 무작위'와 함께. 고정된 것이 서킷 브레이커되면 자동 재고정.
		if raw, ok := s.hostPick.Load(host); ok {
			if u := findUpstream(available, raw.(string)); u != nil {
				return u.raw
			}
		}
		u := available[s.rr.Add(1)%uint64(len(available))]
		s.hostPick.Store(host, u.raw.String())
		s.capHostPick() // 수십만 host를 장시간 스캔할 때 바인딩 테이블이 늘기만 하고 줄지 않는 것을 방지합니다.
		return u.raw
	case "random":
		return available[s.rr.Add(1)%uint64(len(available))].raw
	default: // round_robin, 가중치에 따라 전개(가중치가 큰 항목이 더 자주 등장)
		total := 0
		for _, e := range available {
			total += e.weight
		}
		n := s.rr.Add(1) - 1
		idx := n % uint64(total)
		for _, e := range available {
			if idx < uint64(e.weight) {
				return e.raw
			}
			idx -= uint64(e.weight)
		}
		return available[0].raw
	}
}

func (s *selector) ReportResult(proxyRaw string, ok bool) {
	if proxyRaw == "" {
		return
	}
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	for _, e := range entries {
		if e.raw.String() != proxyRaw {
			continue
		}
		now := time.Now().Unix()
		if ok {
			e.failures.Store(0)
			e.breakOpen.Store(0) // 한 번 성공하면 서킷 브레이커 해제
			e.lastOK.Store(now)
			return
		}
		e.lastFail.Store(now)
		if n := e.failures.Add(1); n >= breakAfterFails {
			e.breakOpen.Store(time.Now().Add(breakCooldown).Unix())
			e.failures.Store(0)
		}
		return
	}
}

// MarkBad는 특정 업스트림을 즉시 cooldown으로 회로 차단합니다(능동 상태 확인 / Agent 보고용).
// 패시브 회로 차단기는 연속 5회 실패를 기다려야 하지만, '알려진 불통' 프록시를 5회 더 시도하는 것은 요청을 괜히 느리게 할 뿐입니다—
// 능동 판정이 성립하면 즉시 쿨다운합니다. 서킷 브레이커가 열린 업스트림의 마스킹된 URL을 반환하며, 빈 문자열은 찾지 못했음을 의미합니다.
func (s *selector) MarkBad(proxyRaw string, cooldown time.Duration) string {
	if proxyRaw == "" {
		return ""
	}
	if cooldown <= 0 {
		cooldown = breakCooldown
	}
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	for _, e := range entries {
		if e.raw.String() != proxyRaw {
			continue
		}
		e.breakOpen.Store(time.Now().Add(cooldown).Unix())
		e.lastFail.Store(time.Now().Unix())
		e.failures.Store(0)
		// 고정 관계도 함께 무효화되어, sticky_host_random은 다음 Pick에서 다른 출구를 선택합니다.
		s.hostPick.Range(func(k, v any) bool {
			if raw, _ := v.(string); raw == proxyRaw {
				s.hostPick.Delete(k)
			}
			return true
		})
		return maskURL(e.raw)
	}
	return ""
}

// BreakRemaining은 해당 업스트림의 현재 서킷 브레이커 남은 초를 반환합니다(0 = 미차단 / 풀에 없음).
func (s *selector) BreakRemaining(proxyRaw string) int {
	if proxyRaw == "" {
		return 0
	}
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	for _, e := range entries {
		if e.raw.String() != proxyRaw {
			continue
		}
		rest := int(e.breakOpen.Load() - time.Now().Unix())
		if rest < 0 {
			return 0
		}
		return rest
	}
	return 0
}

// Status 풀 상태 내보내기(UI 표시; URL 마스킹 자격 증명).
func (s *selector) Status() []PoolEntry {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().Unix()
	out := make([]PoolEntry, 0, len(s.entries))
	for _, e := range s.entries {
		item := PoolEntry{
			URL:      maskURL(e.raw),
			Name:     e.name,
			Enabled:  true,
			Weight:   e.weight,
			Failures: int(e.failures.Load()),
		}
		if bo := e.breakOpen.Load(); bo > now {
			item.BreakRemaining = int(bo - now)
		}
		if t := e.lastOK.Load(); t > 0 {
			item.LastOK = time.Unix(t, 0).Format(time.RFC3339)
		}
		if t := e.lastFail.Load(); t > 0 {
			item.LastFail = time.Unix(t, 0).Format(time.RFC3339)
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// maskURL은 user:pass를 숨깁니다(user는 유지, pass → ****).
func maskURL(u *url.URL) string {
	c := *u
	if c.User != nil {
		if _, hasPass := c.User.Password(); hasPass {
			c.User = url.UserPassword(c.User.Username(), "****")
		}
	}
	return c.String()
}

// SetProxyPool은 프록시 풀을 원자적으로 교체합니다(Traffic 파사드).
//
// 기존 selector가 있으면 새로 만들지 말고 항목과 정책을 제자리에서 업데이트: 저장 풀은 반드시 서킷 브레이커 상태를 보존해야 하며,
// 최근 성공/실패 시간을 sticky에 바인딩해야 한다, 그렇지 않으면 페이지에서 저장할 때마다 죽은 프록시가 모두 되살아난다.
func (t *Traffic) SetProxyPool(items []PoolEntry, strategy string) error {
	t.poolSetMu.Lock()
	defer t.poolSetMu.Unlock()
	if len(items) == 0 {
		t.pool.Store(nil) // 풀 비우기 = 전역 프록시/직접 연결로 폴백
		return nil
	}
	if sel := t.pool.Load(); sel != nil {
		return sel.SetPool(items, strategy)
	}
	sel := &selector{}
	if err := sel.SetPool(items, strategy); err != nil {
		return err
	}
	t.pool.Store(sel)
	return nil
}

// ProxyPoolStatus는 풀 내 항목(마스킹된 URL + 서킷 브레이커 횟수)을 내보내 UI에 표시합니다.
func (t *Traffic) ProxyPoolStatus() []PoolEntry {
	if pool := t.pool.Load(); pool != nil {
		return pool.Status()
	}
	return []PoolEntry{}
}

// ProxyPoolReportOK는 성공 1회를 보고합니다(연속 실패 초기화, 시간 기록).
func (t *Traffic) ProxyPoolReportOK(proxyRaw string) {
	pool := t.pool.Load()
	if pool == nil {
		return
	}
	pool.ReportResult(proxyRaw, true)
}

// ProxyPoolReportFail는 실패 1회를 보고함(연속 실패만 누적, 즉시 회로 차단하지 않음 — 패시브 경로의 임계값은 5회).
func (t *Traffic) ProxyPoolReportFail(proxyRaw string) {
	pool := t.pool.Load()
	if pool == nil {
		return
	}
	pool.ReportResult(proxyRaw, false)
}

// ProxyPoolMarkBad는 특정 업스트림을 즉시 cooldown으로 차단합니다(능동 상태 확인 / 수동 검증 실패 시 사용).
// 서킷 브레이커로 차단된 마스킹 URL을 반환하고, 빈 문자열은 풀에 없음을 뜻합니다.
func (t *Traffic) ProxyPoolMarkBad(proxyRaw string, cooldown time.Duration) string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	return pool.MarkBad(proxyRaw, cooldown)
}

// ProxyPoolReportBad는 호출자(Agent)가 특정 대상의 '현재 사용 중인 이그레스'를 즉시 서킷 브레이크하도록 합니다.
// target은 전체 host:port가 될 수 있다——MITM 측은 host별로 최근 선택된 업스트림을 기록했다,
// 따라서 요청자는 실제로 어떤 프록시를 탔는지 알 필요가 없다. 서킷 브레이커로 차단된 마스크 URL을 반환하며, 빈 문자열은
// 풀이 비어 있음 / 해당 대상이 풀 업스트림을 거치지 않음(예: 직접 연결 또는 전역 단일 프록시).
func (t *Traffic) ProxyPoolReportBad(target string, cooldown time.Duration) string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	raw, ok := t.lastPick.Load(hostOnly(target))
	if !ok {
		return ""
	}
	u, _ := raw.(string)
	return pool.MarkBad(u, cooldown)
}

// Available은 현재 서킷 브레이커에 걸리지 않은 업스트림 수를 반환합니다.
func (s *selector) Available() int {
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	now := time.Now().Unix()
	n := 0
	for _, e := range entries {
		if bo := e.breakOpen.Load(); bo != 0 && now < bo {
			continue
		}
		n++
	}
	return n
}

// SnapshotBreaks는 「아직 만료되지 않은」 서킷 브레이커 상태를 내보냅니다(마스킹 전 원본 URL → 해제 시각 unix).
// 프로세스가 재시작되면 selector가 재생성되며, 영속화하지 않으면 사용 불가로 판정된 모든 출구가 다시 '사용 가능'으로 바뀝니다,
// 작업이 또 한 라운드 타임아웃을 헛되이 기다려야 함——실제 환경 측정에서 240개 중 231개의 죽은 프록시가 재시작 후 모두 되살아났다.
func (s *selector) SnapshotBreaks() map[string]int64 {
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	now := time.Now().Unix()
	out := map[string]int64{}
	for _, e := range entries {
		if bo := e.breakOpen.Load(); bo > now {
			out[e.raw.String()] = bo
		}
	}
	return out
}

// RestoreBreaks는 영속화된 서킷 브레이커 상태를 적용합니다(여전히 유효 기간 내에 있는 항목만 인정).
func (s *selector) RestoreBreaks(state map[string]int64) int {
	if len(state) == 0 {
		return 0
	}
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	now := time.Now().Unix()
	n := 0
	for _, e := range entries {
		until, ok := state[e.raw.String()]
		if !ok || until <= now {
			continue
		}
		e.breakOpen.Store(until)
		if e.lastFail.Load() == 0 {
			e.lastFail.Store(now)
		}
		n++
	}
	return n
}

// maxHostPick은 sticky_host_random 바인딩 테이블의 소프트 상한이며, 초과하면 전체를 비우고 다시 고정합니다,
// 장기 작업이 /16을 스캔할 때 map이 무한히 커지는 것을 방지합니다(「동일 대상 고정 출구」의 안정성에만 영향을 주며 정확성에는 영향 없음).
const maxHostPick = 100000

func (s *selector) capHostPick() {
	if s.hostPickCount.Add(1)%4096 != 0 {
		return
	}
	n := 0
	s.hostPick.Range(func(_, _ any) bool { n++; return true })
	if n <= maxHostPick {
		return
	}
	s.hostPick.Range(func(k, _ any) bool { s.hostPick.Delete(k); return true })
	s.hostPickCount.Store(0)
}

// findUpstream은 후보 목록에서 원본 URL로 항목을 찾아낸다(관계 고정은 URL 문자열로 대조하고, 풀 재적재 후에도 유효하다).
func findUpstream(list []*poolUpstream, raw string) *poolUpstream {
	for _, e := range list {
		if e.raw.String() == raw {
			return e
		}
	}
	return nil
}

// ReportFailure는 업스트림 프록시의 실패 한 건을 보고합니다(진단용 대상 host 포함, 현재는 카운트만).
// 연속 실패가 임계값에 도달 → 10분간 서킷 브레이크; 한 번 성공하면 즉시 0으로 초기화.

// ClearBreak는 특정 업스트림의 서킷 브레이커/연속 실패 상태를 지웁니다(가져오기 검증 또는 수동 검증 통과 후 호출).
// 리셋하지 않으면 '활성 검사는 통과했지만 페이지에는 여전히 0개 사용 가능으로 표시'되는 문제가 발생합니다. 풀을 다시 푸시할 때 기존 서킷 브레이커 상태가 상속되기 때문입니다.
func (s *selector) ClearBreak(proxyRaw string) bool {
	if proxyRaw == "" {
		return false
	}
	s.mu.Lock()
	entries := s.entries
	s.mu.Unlock()
	for _, e := range entries {
		if e.raw.String() != proxyRaw {
			continue
		}
		e.failures.Store(0)
		e.breakOpen.Store(0)
		return true
	}
	return false
}

// MarkBad는 특정 업스트림을 즉시 서킷 브레이크 cooldown(능동 상태 검사 / Agent 보고용)합니다. // 패시브 서킷 브레이크는 5연속 실패를 기다려야 하는데, ‘이미 불통’인 프록시를 5번 더 시도하는 것은 요청만 늦출 뿐입니다—
// 능동 판정이 성립하면 즉시 쿨다운합니다. 서킷 브레이커가 열린 업스트림의 마스킹된 URL을 반환하며, 빈 문자열은 찾지 못했음을 의미합니다.

// ProxyPoolClearBreak는 특정 업스트림의 서킷 브레이커 상태를 해제합니다(가져오기 검증/수동 검증 성공 후 호출).
// 해당 항목을 찾았는지 반환; 풀이 비어 있으면 false 반환.
func (t *Traffic) ProxyPoolClearBreak(proxyRaw string) bool {
	pool := t.pool.Load()
	if pool == nil {
		return false
	}
	return pool.ClearBreak(proxyRaw)
}

// ProxyPoolMarkBad는 특정 업스트림을 즉시 cooldown으로 차단합니다(능동 상태 확인 / 수동 검증 실패 시 사용).
// 서킷 브레이커로 차단된 마스킹 URL을 반환하고, 빈 문자열은 풀에 없음을 뜻합니다.

// host가 비어 있으면 정책에 따라 동일한 '가상 대상'으로 간주합니다; sticky_host_random은 이 때문에 머신 전체를
// 동일한 출구에 고정되어, 「하나의 작업에 하나의 출구」라는 직관과 부합합니다.
func (t *Traffic) ProxyPoolPick(host string) string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	if u := pool.Pick(host); u != nil {
		return u.String()
	}
	return ""
}

// ProxyPoolAvailable은 현재 차단되지 않은 업스트림 수를 반환합니다(UI에서 '사용 가능 N/M' 안내에 사용).
func (t *Traffic) ProxyPoolAvailable() int {
	pool := t.pool.Load()
	if pool == nil {
		return 0
	}
	return pool.Available()
}

// SnapshotProxyBreaks는 만료되지 않은 서킷 브레이커 상태를 내보냅니다(server가 영속화하여 재시작 간 유지).
func (t *Traffic) SnapshotProxyBreaks() map[string]int64 {
	pool := t.pool.Load()
	if pool == nil {
		return nil
	}
	return pool.SnapshotBreaks()
}

// RestoreProxyBreaks는 영속화된 서킷 브레이커 상태를 적용하고, 복구된 항목 수를 반환합니다.
func (t *Traffic) RestoreProxyBreaks(state map[string]int64) int {
	pool := t.pool.Load()
	if pool == nil {
		return 0
	}
	return pool.RestoreBreaks(state)
}

// strictBlockProxy는 '엄격 출구' 모드에서 풀이 전부 서킷 브레이크될 때 반환되는 센티널 주소입니다:
// 127.0.0.1:1은 연결이 반드시 실패하므로 요청이 직접 연결로 실제 IP를 노출하는 대신 빠르게 오류를 반환합니다.
const strictBlockProxy = "http://127.0.0.1:1"

// SetStrictEgress는 엄격한 이그레스를 켭니다: 풀이 구성되었지만 사용 가능한 업스트림이 없으면 MITM과 Agent 모두 실패합니다,
// 직접 연결로 폴백하지 않는다. server가 설정 항목 egress_strict_proxy에 따라 주입한다.
func (t *Traffic) SetStrictEgress(on bool) { t.strictEgress.Store(on) }

// SetDirectRecordFallback enables "direct dial but still record" when strict
// egress is on and every pool upstream is broken. Operators opt in explicitly;
// it trades real-IP exposure for continuous traffic evidence.
func (t *Traffic) SetDirectRecordFallback(on bool) { t.directRecordFallback.Store(on) }

// DirectRecordFallback reports the current fallback switch.
func (t *Traffic) DirectRecordFallback() bool { return t.directRecordFallback.Load() }

// StrictEgress는 현재 엄격 이그레스 스위치 상태를 반환한다.
func (t *Traffic) StrictEgress() bool { return t.strictEgress.Load() }

// ProxyPoolConfigured는 풀에 활성화된 항목이 있는지 보고합니다(전부 서킷 브레이커가 열려도 구성된 것으로 간주).
func (t *Traffic) ProxyPoolConfigured() bool {
	pool := t.pool.Load()
	if pool == nil {
		return false
	}
	return pool.Configured()
}

// ProxyPoolStrategy는 선택기에 현재 적용된 로테이션 전략을 반환합니다. 풀이 로드되지 않았으면 빈 문자열을 반환합니다.
// 읽기 전용 접근자로, 출구 영수증 등 관측 지점에서 사용되며 Pick/서킷 브레이커 동작에는 영향을 주지 않습니다.
func (t *Traffic) ProxyPoolStrategy() string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	return pool.Strategy()
}

// Strategy는 현재 전략 이름(round_robin/sticky_host/sticky_host_random/random)을 반환합니다.
func (s *selector) Strategy() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.strategy
}

// Configured는 선택기에 활성화된 항목이 하나 이상 로드되었는지 보고합니다.
func (s *selector) Configured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries) > 0
}

// HasExit는 '현재 사용 가능한 출구가 있는지'를 보고합니다: 풀에 미차단 업스트림이 있거나 전역 설정이 된 경우
// 단일 프록시. 녹화 프록시를 사용할 수 없을 때 송신 폴백 판정에서 이를 사용해 '아직 사용할 프록시가 있음'과 '직접 연결만 가능함'을 구분한다.
func (t *Traffic) HasExit() bool {
	if t == nil {
		return false
	}
	if t.ProxyPoolAvailable() > 0 {
		return true
	}
	return t.upstream.Load() != nil
}
