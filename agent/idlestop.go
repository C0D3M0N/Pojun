package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 无增量自动收尾（idle-stop）：worker 连续若干轮没有写回任何东西时，
// 主动结束这一轮 run，而不是等墙钟预算耗尽被强行掐断。
//
// ## 为什么需要它
//
// 现状是「限定目标 → 限时 → 到点强制总结 → planner 重新派」。这个结构有三个
// 实测出来的问题：
//
//  1. **收尾是被动的**：worker 不知道「该收手了」，只知道「时间快到了赶紧写」。
//     线上实测意图 summary 平均 737 字、最长 2267 字——它把有东西都倒出来，
//     因为死线强制它这么做。
//  2. **耗尽远多于完成**：线上意图终态分布是 done 18 / exhausted 99 /
//     blocked 82。exhausted 是 done 的 5.5 倍，说明绝大多数探测是**被掐断的**，
//     不是跑完的。
//  3. **接续链正反馈**：planner 看到 exhausted 时的指令是「接近突破被预算掐 →
//     派『接上次进度继续』」。但「接近突破」由 planner 判断，而 planner 只看得到
//     一句 summary 和 trace——summary 越长，planner 越觉得「快到了，再给一次
//     机会」。长 summary → 续派 → 更长的意图 → 更长的 summary。
//
// 线上实测到一条三代接续的链：#635 → #578 → #660，摘要在说「接续两次被后端
// 重启打断的 #635/#578 继续攻 ZStack 管理 API 凭据这条皇冠链（#635 上一轮已
// 跑到 56 轮/28 分钟）」。
//
// ## 判据：产出率，不是时长
//
// 用「连续 N 轮没有写回任何 fact/asset/finding」作为收尾判据，而不是用时长。
// 时长是噪声——一个 worker 连着 10 轮扫同一批端口不写回，那是没产出；但一个
// worker 每轮都在写回新资产，它跑满 30 分钟也不该被砍。
//
// 产出率直接对应「这个方向还有没有价值」，而时长不。
//
// ## 挂在哪个钩子上（2026-10-21 修正）
//
// 原先只挂在 **Stop** hook 上，注释写的是「harness.HookRunner.Stop 在每个
// assistant 回合之后被调用」——**这个前提是错的**。SDK 实际只在
// `len(toolUses) == 0`（模型该轮没调任何工具）时才调 Stop
// （harness/query.go:466）。于是：
//
//	持续干活的 worker（每轮都调工具）→ Stop 永远不被调用
//	→ 空转判据形同虚设
//
// 线上实测：任务 5 的 5 个意图跑了 34~58 轮、**一次写回都没有**，却一直
// 不被收场；journal 里「无增量自动收场」一条都没有。
//
// 现在**两处都挂**：
//   - **PreToolUse**（harness/tools.go:78，每次工具调用前都调）——主判据。
//     达到阈值就**阻止本次工具调用**并把「请把已确认的写回并收手」回传给
//     模型（与 steer_work 的纠偏机制同一个模式：block=true + message）。
//     一个持续干活的 worker 走的正是这条路，所以它收得住。
//   - **Stop**（模型该轮没调工具时）——保留，覆盖「模型只是想说话」的场景。
//
// ## 为什么不影响「深度优先」
//
// 深度优先（发现高价值入口就往深打穿）与「限定时长」是直接冲突的。这里的
// 判据绕开了这个冲突：**只在该方向已经不再产出时才收**。一个持续产出的
// worker 不会被这个机制打断——深度探索不受影响，被打断的只有空转。

// idleStopDefaults 是无增量收尾的默认参数。
const (
	// idleStopRounds 是「连续多少轮没有写回就收场」。
	//
	// 3 轮的由来：worker 的正常节奏是「探测 → 写回 → 探测 → 写回」。偶尔有
	// 1-2 轮只探测不写回是正常的（比如在准备一个多步利用链的中间步骤）。
	// 连续 3 轮没有任何写回，基本可以判定这个方向已经探到边界或走偏了。
	//
	// 不取 1：单轮不写回太常见（写回前要先把结论想清楚），会误杀正常 worker。
	// 不取 5：实测一个空转的 worker 能在 5 轮里烧掉几分钟 LLM 时间，而这段时间
	// 完全不产生任何可用的产出。
	idleStopRounds = 3

	// idleStopMinElapsed 是「至少已经跑了多久才允许按无增量收场」。
	//
	// 存在的意义：worker 刚起手的前几轮可能在做准备工作（建工作目录、读前期
	// 事实、拉取目标信息），这些轮次不写回是正常的。给它一段起跑宽限期，
	// 避免开局就被判定为空转。v0.4.105 起基线为 300s：价值分高的方向会被
	// 动态延长，低价值方向仍可在 3 轮时先 SOFT_WARN，不靠缩短宽限期抢时间。
	idleStopMinElapsed = 5 * time.Minute

	// idleStopPreventRounds 是「提示后仍无写回」多久才真收场。
	//
	// 与 nudge 轮数分开（issue #2 的核心诉求）：3 轮无写回先提示（给模型写回
	// 机会），提示后再给 2 轮；仍无写回就结束本轮——而不是像以前那样每次工具
	// 调用都 blocked 但 run 不结束，模型跟 hook 逐轮辩论烧 token（线上实测
	// 单条意图被拦到「连续 20 轮」才结束，journal 里 2583 条收场日志）。
	idleStopPreventRounds = 5

	// v0.4.105 价值分阈值（P1-2）。价值分是「最近工具行为的产出期望」，
	// 不是模型自述：写回/深度验证/高价值资产命中加分，工具失败/连续空转衰减。
	//
	//   score >= 2.0 → 阈值从 3 延到 5 轮（正在深挖，给它时间）
	//   score >= 5.0 → 阈值延到 7 轮（高价值链，别在突破前掐断）
	//   失败率 >= 60% 且 score < 1.0 → 阈值缩到 2 轮（工具/环境在坏，先收）
	idleStopValueExtend  = 2.0
	idleStopValueHigh    = 5.0
	idleStopValueLow     = 1.0
	idleStopLowFailRatio = 0.6
	idleStopLowFailMin   = 3
	idleStopHighRounds   = 5
	idleStopMaxRounds    = 7
)

// idleStopper 在一轮 worker run 内跟踪「连续无写回的轮数」，到阈值就要求收场。
//
// 计数口径：**每一次 Stop 回调算一轮**。Stop 在每个 assistant 回合后调用，
// 所以一轮 ≈ 一次「模型思考 + 一批工具调用」。
type idleStopper struct {
	// writes 指向本 run 的写回计数器（ToolSet.Writes 的来源）。
	writes func() WriteCounts

	// rounds 是连续没有写回的轮数。
	rounds int
	// lastWrites 是上一次看到的写回总量，用来判断「这一轮有没有新增」。
	lastWrites int
	// start 是本 run 的起点，用于起跑宽限期。
	start time.Time
	// stopped 标记是否已经要求过收场（只要求一次）。
	stopped bool
	// nudged 记录是否已经给过「请写回并收手」的提示。提示过一次后若仍不停，
	// 下一次才真收场。跟 idleStopHooks.nudged 是同一件事的两份计数——stopper
	// 里的这份用于「有写回后重置」（恢复后允许再提示一次）。
	nudged bool
	// nudgedRound 是第一次 nudge 时的 rounds 快照。同轮并发工具调用（一次 assistant
	// 回合发多个 tool_use 是正常且被鼓励的行为）会先后走进 PreToolUse 的 nudge/prevent
	// 分支——prevent 必须**额外要求 nudge 之后又推进过至少一轮**，否则第二个工具调用会
	// 从「首次提示」直接跳到「已多次提示，本轮结束」，worker 没机会写回就被终结
	// （issue #8 实测：正在写回已确认 RCE 结果的那一轮被这样打断，结果永久丢失）。
	nudgedRound int
	// mu 保护并发访问（Stop 可能与工具执行并发）。
	mu sync.Mutex
	// reason 记录收场原因，落日志/落库用。
	reason string
	// value 是本 run 的价值分（v0.4.105）：决定空转阈值是延长还是缩短。
	value valueTracker
}

// valueTracker 把最近工具行为折算成一个带衰减的价值分。
//
// 它刻意不看模型说了什么（模型可以自称"快突破了"），只看可核对的信号：
//   - 写回：record_fact / report_finding / save_evidence / insert_assets；
//   - 深度验证：audit_finding、带 verification_strategy 的 finding；
//   - 高价值命中：高权限/数据面/敏感端口的资产或入口；
//   - 工具成功率：连续失败说明环境/路径在坏，继续烧 token 没意义。
//
// 分数每次工具执行后衰减 10%（observe 内），所以它衡量的是"最近的产出期望"，
// 不是总产出。
type valueTracker struct {
	score         float64
	success       int
	failure       int
	depthProgress int
	highValueHits int
}

func (v *valueTracker) observe(name string, input []byte, isErr bool) {
	v.decay()
	if isErr {
		v.failure++
		v.score -= 0.6
	} else {
		v.success++
		v.score += 0.05
		switch name {
		case "record_fact":
			v.score += 1.2
		case "report_finding":
			v.score += 2.4
			low := strings.ToLower(string(input))
			if strings.Contains(low, "critical") || strings.Contains(low, `"high"`) {
				v.score += 0.8
			}
			if strings.Contains(low, "verification_strategy") {
				v.score += 0.8
				v.depthProgress++
			}
		case "save_evidence":
			v.score += 0.9
		case "insert_assets":
			v.score += 0.7
			if n := highValueAssetHits(input); n > 0 {
				v.score += float64(n) * 0.4
				v.highValueHits += n
			}
		case "audit_finding":
			v.score += 2.5
			v.depthProgress++
		case "search_experience":
			v.score += 0.5
		case "http_request", "session_login", "Bash", "WebFetch":
			v.score += 0.1
		case "graph_overview", "list_facts", "list_findings", "node_detail", "get_worker_output", "get_worker_trace":
			v.score += 0.05
		}
		// 探测输入里出现高权限/数据面入口，给一点正向信号。只在"新命中"的前
		// 5 次加分——否则反复扫同一批 admin 路径会靠关键词把价值分刷高，正好
		// 保护了最该被收掉的空转扫描。
		if v.highValueHits < 5 && name != "insert_assets" && name != "report_finding" && inputHighValue(string(input)) {
			v.score += 0.4
			v.highValueHits++
		}
	}
	if v.score < 0 {
		v.score = 0
	}
	if v.score > 20 {
		v.score = 20
	}
}

func (v *valueTracker) decay() { v.score *= 0.9 }

func (v *valueTracker) failRatio() float64 {
	total := v.success + v.failure
	if total == 0 {
		return 0
	}
	return float64(v.failure) / float64(total)
}

// highValueAssetHits 从 insert_assets 的入参里数高价值资产（高权限/数据面/敏感端口）。
func highValueAssetHits(input []byte) int {
	low := strings.ToLower(string(input))
	if !inputHighValue(low) {
		return 0
	}
	if strings.Contains(low, "admin") || strings.Contains(low, "manage") ||
		strings.Contains(low, "export") || strings.Contains(low, "upload") {
		return 2
	}
	return 1
}

func inputHighValue(input string) bool {
	low := strings.ToLower(input)
	for _, kw := range []string{
		"admin", "manage", "internal", "export", "upload", "token", "jwt",
		"secret", "actuator", "swagger", "graphql", "debug", "/api/",
		":3306", ":6379", ":9200", ":27017", ":8080", ":8443",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func newIdleStopper(writes func() WriteCounts) *idleStopper {
	return &idleStopper{writes: writes, start: time.Now()}
}

// check 记录本轮情况，必要时返回 prevent=true 要求收场。
//
// messages 参数不使用——判据只看写回增量，不看模型说了什么。看文本会有两个
// 坏处：模型可以自己宣称「我已经探完了」来骗过判据；而一个正在认真做
// 多步利用链的 worker 会说很多话，被误判成「还在产出」。
//
// 「一轮」的口径：**一次工具执行**（PreToolUse 放行 → PostToolUse 记一次）。
// 早期版本把「一轮」定义成 assistant 回合，但 SDK 只在「该轮没调工具」时才
// 调 Stop，那个口径在持续干活的 worker 上永远推进不了（见文件头注释）。
func (s *idleStopper) check() (prevent bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 先看有没有新写回——有就清零（这一轮是产出的）。
	if s.refreshLocked() {
		return false, ""
	}
	// 这一轮过去了，计数 +1。
	s.rounds++
	s.value.decay()
	// 起跑宽限期内不收场。
	if time.Since(s.start) < idleStopMinElapsed {
		return false, ""
	}
	if s.rounds < s.thresholdLocked() {
		return false, ""
	}
	// 已经达过阈值：持续返回 prevent。
	if s.stopped {
		return true, s.reason
	}
	s.stopped = true
	s.reason = s.reasonLocked()
	return true, s.reason
}

// peek 判断「当前是否已经空转到该收场的程度」，**不推进计数**。
//
// 为什么要单独的 peek：check() 的语义是「调用即推进一轮」（Stop 路径靠这个
// 推进）。而 PreToolUse 在一次工具执行前也会被调用——如果它也用 check()，
// 同一轮就会被推进两次（PreToolUse 一次、随后的 Stop 又一次），阈值从
// 「连续 3 轮」缩成「连续 1.5 轮」，太激进，会误杀正在准备写回的 worker。
func (s *idleStopper) peek() (prevent bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() {
		return false, ""
	}
	if s.stopped {
		return true, s.reason
	}
	if time.Since(s.start) < idleStopMinElapsed {
		return false, ""
	}
	if s.rounds < s.thresholdLocked() {
		return false, ""
	}
	return true, s.reasonLocked()
}

// advance 记一轮过去（一次工具执行）。
//
// 计数由 PostToolUse 推进——它是**每轮都调工具的 worker** 唯一会走的路径。
// Stop 路径另有一次推进（见 check），两者互斥：一条回合要么调了工具
// （PostToolUse 推进、Stop 不被调），要么没调（Stop 推进），不会重复计数。
func (s *idleStopper) advance() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() {
		// 这一轮有产出 → refreshLocked 已清零，不再 +1。
		return
	}
	s.rounds++
}

// observeTool 记录一次工具执行的产出信号（成功/失败、写回、深度验证、高价值命中）。
// 与 rounds 分开：写回类工具也会被观察，但它们不推进空转计数。
func (s *idleStopper) observeTool(name string, input []byte, isErr bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value.observe(name, input, isErr)
}

// thresholdLocked 根据价值分决定「连续多少轮无写回才进入 SOFT_WARN」。
// 高价值方向动态延长，工具持续失败的低价值方向缩短。调用方持有 s.mu。
func (s *idleStopper) thresholdLocked() int {
	th := idleStopRounds
	switch {
	case s.value.score >= idleStopValueHigh:
		th = idleStopMaxRounds
	case s.value.score >= idleStopValueExtend:
		th = idleStopHighRounds
	}
	if s.value.failure >= idleStopLowFailMin && s.value.failRatio() >= idleStopLowFailRatio && s.value.score < idleStopValueLow {
		if th > 2 {
			th = 2
		}
	}
	return th
}

// preventRoundsLocked 是「提示后仍无写回」的真收场轮。高价值方向延长后，
// prevent 必须跟着后移（至少 nudge+2），否则 nudge 和终止会落在同一轮。
func (s *idleStopper) preventRoundsLocked() int {
	if th := s.thresholdLocked(); th+2 > idleStopPreventRounds {
		return th + 2
	}
	return idleStopPreventRounds
}

func (s *idleStopper) reasonLocked() string {
	return fmt.Sprintf("연속 %d회 쓰기 없음(이번 회차 쓰기 %d건, 산출률 0으로 회귀; 가치 점수 %.1f, 도구 성공 %d/실패 %d, 심층 탐색 %d, 고가치 적중 %d)",
		s.rounds, s.totalLocked(), s.value.score, s.value.success, s.value.failure, s.value.depthProgress, s.value.highValueHits)
}

// refreshLocked 在有新增写回时清零计数，返回「本轮是否有产出」。
// 调用方必须持有 s.mu。
func (s *idleStopper) refreshLocked() bool {
	total := s.totalLocked()
	if total > s.lastWrites {
		s.lastWrites = total
		s.rounds = 0
		s.stopped = false
		s.nudged = false
		s.nudgedRound = 0
		return true
	}
	return false
}

// totalLocked 读当前累计写回数。调用方必须持有 s.mu。
func (s *idleStopper) totalLocked() int {
	if s.writes == nil {
		return 0
	}
	return s.writes().Total()
}

// markNudged 记录本次 nudge 时的 rounds 快照（调用方持有 idleStopHooks.mu）。
func (s *idleStopper) markNudged() {
	s.mu.Lock()
	s.nudgedRound = s.rounds
	s.mu.Unlock()
}

// advancedSinceNudge 判断 nudge 之后是否又推进过至少一轮工具执行。
// 同一轮内并发发出的其他工具调用 rounds 不变——它们必须仍然落在提示档，
// 不能直接升级成收场。
func (s *idleStopper) advancedSinceNudge() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rounds > s.nudgedRound
}

// currentRounds / preventRounds 是并发安全的只读快照（PreToolUse 与 PostToolUse
// 可能并发，直接读 s.rounds 会与 advance 竞争）。
func (s *idleStopper) currentRounds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rounds
}

func (s *idleStopper) preventRounds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preventRoundsLocked()
}

// idleStopHooks 把 idleStopper 挂在 harness 的 hook 链上。
//
// 它是**旁路观察 + 收场请求**的组合：
//   - PreToolUse/PostToolUse：原样转发给 inner（日志层不拦截）。
//   - Stop：在 inner 的 Stop 之后检查；inner 决定要停就停，inner 没意见而
//     产出率归零，就要求收场。
//
// 顺序：先转发 inner 再判断。inner 是拦截管控（guard），它说停就必须停；
// 我们只在 inner 放行、且本轮确实没产出时才追加「收场」的要求。
//
// ## 为什么用 blocking 而不是直接 prevent
//
// harness 的 Stop hook 有两种返回：
//   - prevent=true → 立刻终止 run，模型**没有机会写回**。
//   - blocking=[]string → SDK 把这些字符串作为 user 消息注入，模型**再跑一轮**。
//
// 这里要的是后者：worker 跑到一半被判空转时，它可能正拿着一堆「探到了但还没
// 写回」的东西。直接 prevent 会把这些全丢掉——那才是真正的浪费。所以流程是：
//
//	第 1 次触发 → blocking：告诉模型「这个方向探不到新东西了，把已确认的写回，
//	                 然后用一句话总结收手」
//	第 2 次触发 → prevent：模型已经给过总结、还不肯停，就真的收场
//
// stopHookActive 机制保证不会死循环：SDK 注入 blocking 后会把 stopHookActive
// 置位，直到发生一次真正的工具回合才复位。
type idleStopHooks struct {
	inner harness.HookRunner
	stop  *idleStopper
	// cancel 取消本 run 的 context（v0.4.62）：提示后仍无写回时用它真正收场——
	// PreToolUse 的 block 只拦单次工具调用，run 会继续，模型会逐轮辩论。
	cancel func(err error)
	// onStop 被调用一次（带收场原因），用于落日志/落库。
	onStop func(reason string)
	// nudged 记录是否已经给过 blocking 提示（给过之后才允许 prevent）。
	nudged bool
	// mu 保护 nudged（Stop 可能被并发调用）。
	mu sync.Mutex
}

// PreToolUse 是空转判据的**主挂点**：SDK 每次工具执行前都调它
// （harness/tools.go:78），而 Stop 只在「该轮没调工具」时才调。
//
// 达到阈值时：阻止本次工具调用，并把「请把已确认的结果写回、然后收手」
// 作为工具结果回传给模型（block=true + message，与 steer_work 纠偏同一个
// 模式）。模型收到后可以用 record_fact / report_finding / insert_assets
// 把成果写回——那三样**不经过**这个钩子（它们是普通工具调用，但写回本身
// 会让计数归零）。
//
// 第一次拦是提示，模型若仍不停（继续调工具且仍零写回），第二次才真收场。
func (h *idleStopHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// 写回类工具直接放行：worker 正要把成果落库时拦它 = 把成果丢掉。
	if idleStopWriteTools[name] {
		if h.inner != nil {
			return h.inner.PreToolUse(ctx, name, input)
		}
		return false, "", nil
	}
	// inner（guard 管控链）先走——空转判据不能绕过拦截规则。
	if h.inner != nil {
		if block, msg, updated := h.inner.PreToolUse(ctx, name, input); block {
			return block, msg, updated
		}
	}
	prevent, reason := h.stop.peek()
	if !prevent {
		return false, "", nil
	}
	h.mu.Lock()
	alreadyNudged := h.nudged
	h.nudged = true
	h.mu.Unlock()
	if !alreadyNudged {
		// 第一次：拦住这次工具调用，提示模型写回并收手（它还有机会把成果落库）。
		// 记录 nudge 时的 rounds 快照：同轮并发发出的其他 tool_use 必须落在提示档。
		h.stop.markNudged()
		return true, idleStopMessage, nil
	}
	// 提示后仍无写回：再给 idleStopPreventRounds 轮机会；到点就取消 run context
	// 真正收场（block 只拦单次工具调用，不 cancel 的话模型会逐轮跟 hook 辩论）。
	// **nudge 之后必须至少推进过一轮工具执行**才允许收场——同轮并发调用的其余
	// tool_use 不能直接跳到终结（issue #8）。
	if h.stop.currentRounds() >= h.stop.preventRounds() && h.stop.advancedSinceNudge() {
		// 先记原因（落日志/可落库），再取消 run context；cancel 缺省时退化为
		// 只拦截——由 Stop hook 的 prevent 路径兜底收场。
		if h.onStop != nil {
			h.onStop(reason)
		}
		if h.cancel != nil {
			h.cancel(AbortIdleStop)
		}
		return true, idleStopMessage + "(여러 번 알렸지만 마무리되지 않아 이번 턴은 여기서 종료합니다)", nil
	}
	return true, idleStopMessage + "(즉시 다시 작성해 반환하고 도구 호출을 중지하세요. 계속하면 이번 라운드는 종료됩니다)", nil
}

// PostToolUse 推进「一轮」的计数：一次工具执行 = 一轮。
//
// 为什么放在这里而不是 PreToolUse：PreToolUse 放行后工具**可能失败**（命令
// 报错、网络不通），那仍然是一次「这一轮没产出」——应该计入。放在 PostToolUse
// 能把成功和失败的工具调用都算上。
func (h *idleStopHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	// 价值分先记：写回类工具虽然不推进空转计数，但它们的产出信号要计入价值分。
	h.stop.observeTool(name, input, isErr)
	// 写回类工具不推进计数（它是结束动作，见 idleStopWriteTools 的说明）。
	if idleStopWriteTools[name] {
		return
	}
	// 一次工具执行 = 一轮，推进计数。
	//
	// 为什么由这里推进：PreToolUse 只做判断（peek），Stop 只在「该轮没调工具」
	// 时才被调用。持续干活的 worker 走的正是「每轮都调工具」这条路——它的
	// 轮次计数只能由 PostToolUse 推进，否则计数永远停在 0，空转判据不成立。
	h.stop.advance()
}

func (h *idleStopHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		prevent, blocking, msg := h.inner.Stop(ctx, messages)
		if prevent {
			return prevent, blocking, msg
		}
	}
	prevent, reason := h.stop.check()
	if !prevent {
		return false, nil, ""
	}
	h.mu.Lock()
	alreadyNudged := h.nudged
	h.nudged = true
	rounds := h.stop.currentRounds()
	h.mu.Unlock()
	if !alreadyNudged {
		// 第一次触发：给模型一次把已确认结果写回的机会。
		return false, []string{idleStopMessage}, ""
	}
	// 提示后仍无写回：到 prevent 轮才真收场（未到只提醒，避免 Stop 路径
	// 比 PreToolUse 更早切断）。prevent 轮随价值分动态后移。
	if rounds < h.stop.preventRounds() {
		return false, []string{idleStopMessage + "(즉시 다시 작성해 반환하고 도구 호출을 중지하세요. 계속하면 이번 라운드는 종료됩니다)"}, ""
	}
	if h.onStop != nil {
		h.onStop(reason)
	}
	return true, nil, reason
}

// wrapIdleStop 把 idleStopper 套在已有 hook 链外层。
func wrapIdleStop(inner harness.HookRunner, writes func() WriteCounts, onStop func(string), cancel ...func(error)) *idleStopHooks {
	h := &idleStopHooks{inner: inner, stop: newIdleStopper(writes), onStop: onStop}
	if len(cancel) > 0 {
		h.cancel = cancel[0]
	}
	return h
}

// idleStopWriteTools 是「写回类」工具：它们是**结束动作**而不是探测动作。
//
// 为什么它们不参与空转判据：
//   - 绝不能被拦。worker 攒了一堆成果正要 record_fact 写回，这时拦住它 =
//     把成果全丢掉——那比空转更糟。
//   - 不推进计数。写回会让 writes 增长，计数自然被 refreshLocked 清零；
//     再额外推进一次等于把「有产出」的一轮算成两轮。
var idleStopWriteTools = map[string]bool{
	"record_fact":    true,
	"insert_assets":  true,
	"report_finding": true,
	// save_evidence：附证据=有具体发现（截图/数据样本/日志），且它是收尾动作，
	// 绝不能拦。计入写回后「找到东西先落证据」也能重置空转计数。
	"save_evidence": true,
}

// idleStopMessage 是收场时给模型的说明。
//
// 说清「为什么收」很重要：模型看到「预算耗尽被终止」会以为是被惩罚，于是
// 倾向于把还没验证的东西也写成结论；看到「这个方向没有新产出，请把已确认的
// 写回并停手」它会正确地把已确认的收好。
const idleStopMessage = "이번 라운드는 연속 여러 라운드 동안 아무런 쓰기 반환이 없었다—이 방향에서는 당분간 새로운 것을 탐색할 수 없다. 즉시 도구 호출을 중지하고 마무리로 전환하라:\n\n" +
	"1. **이미 확인된** 결과를 기록합니다(이 네 가지 모두 산출물로 간주되며, 기록 후 카운트가 재설정됩니다):\n" +
	"   - 결론/관찰/배제 → record_fact（**부정 결과도 사실입니다**: 「X를 측정했고, Y는 없으며, 현상은 Z」는 하나의 사실입니다）\n" +
	"   - 신규 자산 → insert_assets；확인된 취약점 → report_finding；현장 증거 → save_evidence\n" +
	"2. 기록 완료 후, 무엇을 탐색했고 어디서 막혔는지 한 문장의 순수 텍스트로 요약하고 이번 라운드를 종료하세요.\n\n" +
	"3. 이번 라운드에 이미 고가치 검증 결과가 있다면(critical/high, audit 통과, 데이터 샘플 확보), **먼저 report_finding + save_evidence를 하고, 그다음 record_fact** — 텍스트 요약 한 단락만 남기지 말 것, 그것은 저장으로 치지 않는다.\n\n" +
	"이것은 처벌이 아니라, 결과를 DB에 저장할 기회입니다——이미 기록된 내용은 모두 유지됩니다. 「산출물이 있다」는 이유로 검증되지 않은 추측을 사실로 작성하지 마세요."

// logIdleStop 记一条收场日志（统一格式，便于事后统计）。
func logIdleStop(worker string, taskID int64, intentID int64, reason string) {
	log.Printf("[worker %s] task %d intent #%d 증분 없어 자동 종료: %s", worker, taskID, intentID, reason)
}

// summarizeWriteDelta 描述一轮的写回增量（调试/日志用）。
func summarizeWriteDelta(cur, prev WriteCounts) string {
	return fmt.Sprintf("사실+%d 자산+%d 취약점+%d",
		cur.Facts-prev.Facts, cur.Assets-prev.Assets, cur.Findings-prev.Findings)
}

// idleStopStateText 是给 planner 看的一句话说明（写进意图的停止原因）。
//
// planner 靠它区分两种 exhausted：
//   - 「被墙钟掐断」（还有明确的下一步，只是没时间）
//   - 「探到边界」（这个方向本身没东西了）
//
// 这两种在 planner 的决策里完全相反，混在一起就会导致「一直续派同一方向」。
func idleStopStateText(reason string) string {
	return strings.TrimSpace(reason)
}
