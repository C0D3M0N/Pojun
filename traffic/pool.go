package traffic

// 代理池:多上游出口的按请求轮换。接入点就是 go-mitmproxy 的 per-request
// upstream 钩子( SetUpstreamProxy 的函数签名天然支持),selector 在钩子里
// 按策略挑一个可用代理;请求失败(RequestError)按上游计失败数,连败熔断。
//
// 与 global_proxy 的关系:池非空时池优先(全局代理被忽略),池空回退全局
// 单代理/直连——老用户零迁移成本。
// 熔断语义与 llmpool 一致思路:连败 N 次进入冷却,冷却期满自动恢复尝试。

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

// PoolEntry 是池中的一个上游代理。
type PoolEntry struct {
	URL      string `json:"url"`      // http/https/socks5,可含 user:pass(输出时掩码)
	Name     string `json:"name"`     // 展示名
	Enabled  bool   `json:"enabled"`  // 手动开关
	Weight   int    `json:"weight"`   // 轮询权重(round_robin 有效,≥1)
	Failures int    `json:"failures"` // 连败计数(熔断窗口)
	LastOK   string `json:"last_ok,omitempty"`
	LastFail string `json:"last_fail,omitempty"`
	// BreakRemaining 是该上游当前熔断的剩余秒数(0=未熔断)。主动健康检查与
	// 手动验证都会读写 last_ok/last_fail/break,页面据此筛选失效代理。
	BreakRemaining int `json:"break_remaining,omitempty"`
}

// selector 持池的内存态与策略。持久化在 server 侧(settings+json),这里只管选。
type selector struct {
	mu       sync.Mutex
	entries  []*poolUpstream // enabled 项
	strategy string          // round_robin / sticky_host / sticky_host_random / random
	rr       atomic.Uint64   // 轮询游标(round_robin/random 共用)
	// hostPick 记录 sticky_host_random 的「目标 → 已选定上游」绑定,让同一目标在
	// 一段会话里稳定走同一出口(像真实用户),同时不用给每个 host 重新掷骰子。
	// 存 URL 字符串而不是指针:池整体重载时条目指针会换,字符串仍能对上。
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
	breakOpen atomic.Int64 // 熔断到期时间(unix;0=未熔断)
}

const (
	breakAfterFails = 5                // 连败 N 次 → 熔断
	breakCooldown   = 10 * time.Minute // 冷却期
)

// SetPool 原子替换整池(server 每次 CRUD 后全量推送)。
//
// 保存池不能把健康状态清零：同一个 URL 的条目要完整继承连败计数、熔断期、
// 最近成功/失败时间。否则每次在页面上保存一次，所有死代理都会复活。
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
			continue // server 侧已校验;双保险跳过坏条目
		}
		w := it.Weight
		if w < 1 {
			w = 1
		}
		nu := &poolUpstream{raw: u, name: it.Name, weight: w}
		// 重推整池时继承旧条目的健康状态(按 URL 匹配),避免每次保存都重置熔断。
		// 旧实现不加锁读 s.entries 是数据竞争;现在先快照再匹配。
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

	// 清掉已不在池里的 sticky_host_random 钉住关系，避免长期运行后 map 只增不减。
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

// Pick 为一个目标请求挑上游。池空/全熔断返回 nil(直连,回退全局逻辑)。
// host 是目标 "host:port",sticky_host 策略按它稳定散列。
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
			continue // 熔断中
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
		// 首次遇到该目标时随机钉住一个上游,之后固定 —— 兼得「同目标走同一出口」
		// 与「不同目标的出口分布随机」。钉住的那个被熔断时自动重钉。
		if raw, ok := s.hostPick.Load(host); ok {
			if u := findUpstream(available, raw.(string)); u != nil {
				return u.raw
			}
		}
		u := available[s.rr.Add(1)%uint64(len(available))]
		s.hostPick.Store(host, u.raw.String())
		s.capHostPick() // 长时间扫描几十万 host 时避免绑定表只增不减
		return u.raw
	case "random":
		return available[s.rr.Add(1)%uint64(len(available))].raw
	default: // round_robin,按权重展开(权重大的出现更密)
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
			e.breakOpen.Store(0) // 一次成功即解除熔断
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

// MarkBad 把某个上游立即熔断 cooldown(主动健康检查 / Agent 上报用)。
// 被动熔断要等连败 5 次,而「已知不通」的代理再试 5 次只是白白拖慢请求——
// 主动判定成立就立刻冷却。返回被熔断上游的掩码 URL,空串表示没找到。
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
		// 钉住关系一并作废,sticky_host_random 下次 Pick 会换一个出口。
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

// BreakRemaining 返回该上游当前熔断的剩余秒数(0 = 未熔断 / 不在池里)。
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

// Status 导出池状态(UI 展示;URL 掩码凭据)。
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

// maskURL 隐藏 user:pass(user 保留,pass → ****)。
func maskURL(u *url.URL) string {
	c := *u
	if c.User != nil {
		if _, hasPass := c.User.Password(); hasPass {
			c.User = url.UserPassword(c.User.Username(), "****")
		}
	}
	return c.String()
}

// SetProxyPool 原子替换代理池(Traffic 门面)。
//
// 已有 selector 时原地更新条目与策略，而不是新建一个：保存池必须保留熔断状态、
// 最近成功/失败时间与 sticky 绑定，否则页面上每次保存都会让死代理全部复活。
func (t *Traffic) SetProxyPool(items []PoolEntry, strategy string) error {
	t.poolSetMu.Lock()
	defer t.poolSetMu.Unlock()
	if len(items) == 0 {
		t.pool.Store(nil) // 池清空 = 回退全局代理/直连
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

// ProxyPoolStatus 导出池内条目(掩码 URL + 熔断计数),供 UI 展示。
func (t *Traffic) ProxyPoolStatus() []PoolEntry {
	if pool := t.pool.Load(); pool != nil {
		return pool.Status()
	}
	return []PoolEntry{}
}

// ProxyPoolReportOK 上报一次成功(清零连败,记录时间)。
func (t *Traffic) ProxyPoolReportOK(proxyRaw string) {
	pool := t.pool.Load()
	if pool == nil {
		return
	}
	pool.ReportResult(proxyRaw, true)
}

// ProxyPoolReportFail 上报一次失败(只累计连败,不立刻熔断——被动路径的阈值是 5 次)。
func (t *Traffic) ProxyPoolReportFail(proxyRaw string) {
	pool := t.pool.Load()
	if pool == nil {
		return
	}
	pool.ReportResult(proxyRaw, false)
}

// ProxyPoolMarkBad 把某个上游立即熔断 cooldown(主动健康检查 / 手动验证失败时用)。
// 返回被熔断的掩码 URL,空串表示不在池里。
func (t *Traffic) ProxyPoolMarkBad(proxyRaw string, cooldown time.Duration) string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	return pool.MarkBad(proxyRaw, cooldown)
}

// ProxyPoolReportBad 让调用方(Agent)把某个目标「当前正在用的出口」立即熔断。
// target 可以是完整 host:port —— MITM 侧按 host 记录了最近一次选中的上游,
// 所以不需要请求方知道它到底走了哪个代理。返回被熔断的掩码 URL,空串表示
// 池为空 / 该目标没走过池上游(例如直连或全局单代理)。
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

// Available 返回当前未被熔断的上游数量。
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

// SnapshotBreaks 导出「尚未到期」的熔断状态（掩码前的原始 URL → 解禁时间 unix）。
// 进程重启会重建 selector，若不持久化，所有已判定不通的出口会重新变成「可用」，
// 任务又要白等一轮超时——现网实测 240 条里 231 条死代理重启后全部复活。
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

// RestoreBreaks 应用持久化的熔断状态（只认仍在有效期内的条目）。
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

// maxHostPick 是 sticky_host_random 绑定表的软上限；超过后整体清空重钉，
// 避免长任务扫 /16 时 map 无限增长（只影响「同目标固定出口」的稳定性，不影响正确性）。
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

// findUpstream 从一段候选里按原始 URL 找回条目(钉住关系用 URL 串对账,池重载后仍有效)。
func findUpstream(list []*poolUpstream, raw string) *poolUpstream {
	for _, e := range list {
		if e.raw.String() == raw {
			return e
		}
	}
	return nil
}

// ReportFailure 上报某上游代理的一次失败(带目标 host 用于诊断,当前只计数)。
// 连败达阈值 → 熔断 10 分钟;成功一次即清零。

// ClearBreak 清除某上游的熔断/连败状态（导入验活或手动验活通过后调用）。
// 不复位会导致「验活显示通了，页面仍显示 0 可用」——旧熔断状态在池重推时被继承。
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

// MarkBad 把某个上游立即熔断 cooldown(主动健康检查 / Agent 上报用)。// 被动熔断要等连败 5 次,而「已知不通」的代理再试 5 次只是白白拖慢请求——
// 主动判定成立就立刻冷却。返回被熔断上游的掩码 URL,空串表示没找到。

// ProxyPoolClearBreak 清除某上游的熔断状态（导入验活/手动验活成功后调用）。
// 返回是否找到该条目；池为空时返回 false。
func (t *Traffic) ProxyPoolClearBreak(proxyRaw string) bool {
	pool := t.pool.Load()
	if pool == nil {
		return false
	}
	return pool.ClearBreak(proxyRaw)
}

// ProxyPoolMarkBad 把某个上游立即熔断 cooldown(主动健康检查 / 手动验证失败时用)。
// 返回被熔断的掩码 URL,空串表示不在池里。

// host 为空时按策略视作同一个「虚拟目标」;sticky_host_random 会因此把整台机器
// 钉在同一个出口上,符合「一个任务一个出口」的直觉。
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

// ProxyPoolAvailable 返回当前未被熔断的上游数量(UI 用于提示「可用 N/M」)。
func (t *Traffic) ProxyPoolAvailable() int {
	pool := t.pool.Load()
	if pool == nil {
		return 0
	}
	return pool.Available()
}

// SnapshotProxyBreaks 导出未到期的熔断状态（供 server 持久化，跨重启保留）。
func (t *Traffic) SnapshotProxyBreaks() map[string]int64 {
	pool := t.pool.Load()
	if pool == nil {
		return nil
	}
	return pool.SnapshotBreaks()
}

// RestoreProxyBreaks 应用持久化的熔断状态，返回恢复的条目数。
func (t *Traffic) RestoreProxyBreaks(state map[string]int64) int {
	pool := t.pool.Load()
	if pool == nil {
		return 0
	}
	return pool.RestoreBreaks(state)
}

// strictBlockProxy 是「严格出口」模式下池全部熔断时返回的哨兵地址：
// 127.0.0.1:1 必然连接失败，请求快速报错而不是直连泄露真实 IP。
const strictBlockProxy = "http://127.0.0.1:1"

// SetStrictEgress 开关严格出口：池已配置但无可用上游时，MITM 与 Agent 均失败，
// 不回退直连。由 server 按设置项 egress_strict_proxy 注入。
func (t *Traffic) SetStrictEgress(on bool) { t.strictEgress.Store(on) }

// SetDirectRecordFallback enables "direct dial but still record" when strict
// egress is on and every pool upstream is broken. Operators opt in explicitly;
// it trades real-IP exposure for continuous traffic evidence.
func (t *Traffic) SetDirectRecordFallback(on bool) { t.directRecordFallback.Store(on) }

// DirectRecordFallback reports the current fallback switch.
func (t *Traffic) DirectRecordFallback() bool { return t.directRecordFallback.Load() }

// StrictEgress 返回当前严格出口开关状态。
func (t *Traffic) StrictEgress() bool { return t.strictEgress.Load() }

// ProxyPoolConfigured 报告池里是否有启用的条目（全部熔断也算已配置）。
func (t *Traffic) ProxyPoolConfigured() bool {
	pool := t.pool.Load()
	if pool == nil {
		return false
	}
	return pool.Configured()
}

// ProxyPoolStrategy 返回选择器当前生效的轮换策略；池未装载时返回空串。
// 只读访问器，供出口回执等观测面使用，不影响 Pick/熔断行为。
func (t *Traffic) ProxyPoolStrategy() string {
	pool := t.pool.Load()
	if pool == nil {
		return ""
	}
	return pool.Strategy()
}

// Strategy 返回当前策略名（round_robin/sticky_host/sticky_host_random/random）。
func (s *selector) Strategy() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.strategy
}

// Configured 报告选择器是否装载了至少一个启用条目。
func (s *selector) Configured() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.entries) > 0
}

// HasExit 报告「当前是否还有可用的出口」：池里有未熔断的上游，或配置了全局
// 单代理。录制代理不可用时，出口回退判定用它区分「还有代理可走」与「只能直连」。
func (t *Traffic) HasExit() bool {
	if t == nil {
		return false
	}
	if t.ProxyPoolAvailable() > 0 {
		return true
	}
	return t.upstream.Load() != nil
}
