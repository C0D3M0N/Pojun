// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB intercept rules (seeded as ordinary [内置] rules, so users can disable or
// delete them), evaluated via applyIntercept.
package guard

import (
	"context"
	"encoding/json"
	"log"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/hook"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/honeyguard"
	"github.com/chu0119/pojun/intercept"
	"github.com/chu0119/pojun/opsec"
)

// AuditEntry records one gated tool call.
type AuditEntry struct {
	TS      int64  `json:"ts"`
	Tool    string `json:"tool"`
	Action  string `json:"action"` // allow|block
	Reason  string `json:"reason,omitempty"`
	Command string `json:"command,omitempty"`
}

// Guard enforces the side-effect policy via agent-core hooks.
type Guard struct {
	mu          sync.Mutex
	audit       []AuditEntry
	attrib      map[string]int // failure attribution counts (Observer / G5)
	attribSamps map[string][]AttribSample
	reg         *hook.Registry
	interceptor *intercept.Interceptor // optional; nil disables user-configured rules
	// honeypot 是蜜罐反制防线策略（issue #118）。零值 = 未配置 → 用默认策略
	// （开启；危险命令 audit；隔离目录执行 block）。
	honeypot honeyguard.Policy
}

// AttribSample 是一条 blocked/error 归因的最近样本（B6）：planner 只看计数时对不上
// 「哪条命令被拦了」，复盘/换打法需要看实物。Command 截断到 attribSampleMax（防御
// 超长命令刷爆态势块），TS 用 Unix 秒便于展示时间。
type AttribSample struct {
	Tool    string `json:"tool"`
	Command string `json:"command,omitempty"`
	TS      int64  `json:"ts"`
}

// attribSampleMax 每类保留的样本条数（最近）。计数仍是全量的；样本只是「最近3条」。
const attribSampleMax = 3

// attribSampleMaxBytes 单条 command 的截断长度（字节）。
const attribSampleMaxBytes = 200

// New creates a Guard without user-configured intercept rules (used for pentest
// tasks where the Interceptor is not yet available).
func New() *Guard { return newGuard(nil) }

// NewWithInterceptor creates a Guard with user-configured intercept rules.
func NewWithInterceptor(ic *intercept.Interceptor) *Guard { return newGuard(ic) }

func newGuard(ic *intercept.Interceptor) *Guard {
	g := &Guard{
		attrib: map[string]int{}, attribSamps: map[string][]AttribSample{}, interceptor: ic,
		honeypot: honeyguard.DefaultPolicy(),
	}
	g.reg = hook.NewRegistry().
		On(hook.PreToolUse, g.preToolUse).
		On(hook.PostToolUse, g.postToolUse)
	return g
}

// Hooks returns the hook registry to attach to an agent session.
func (g *Guard) Hooks() *hook.Registry { return g.reg }

// SetHoneypotPolicy 覆盖蜜罐反制防线策略（server 装配时用 PolicyFromEnv 喂入）。
// 传入 Enabled=false 关闭整层防线（危险命令扫描 + 隔离目录执行检测都停用）。
func (g *Guard) SetHoneypotPolicy(p honeyguard.Policy) {
	g.mu.Lock()
	g.honeypot = p
	g.mu.Unlock()
}

// HoneypotPolicy 返回当前策略（供测试/设置页读取）。
func (g *Guard) HoneypotPolicy() honeyguard.Policy {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.honeypot
}

// unwrapDeferredEvent maps an ExecuteExtraTool call back to the tool it actually
// invokes: rules, the fallback Judge and the audit log must see the real tool
// name/params, not the deferred-execution wrapper. Without this, a rule configured
// for `shell_exec` never fires when the model reaches it through ExecuteExtraTool.
func unwrapDeferredEvent(ev hook.Event) hook.Event {
	if ev.ToolName != actool.ExecuteExtraToolName {
		return ev
	}
	var in struct {
		ToolName string          `json:"tool_name"`
		Params   json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(ev.Input, &in); err != nil || strings.TrimSpace(in.ToolName) == "" {
		return ev
	}
	ev.ToolName = in.ToolName
	if len(in.Params) > 0 {
		ev.Input = in.Params
	} else {
		ev.Input = json.RawMessage("{}")
	}
	return ev
}

func (g *Guard) preToolUse(ctx context.Context, ev hook.Event) hook.Result {
	ev = unwrapDeferredEvent(ev)
	// Extract the shell-command surface for the audit log: Bash + the interactive-shell
	// tools (shell_open's command, shell_send's text) + job_start（后台作业等价于
	// Bash，同样在本地执行）。Destructive/exfil gating is no
	// longer hard-coded here — it now lives in the DB intercept rules, evaluated by
	// applyIntercept below. Other tools record an empty command.
	var cmdField string
	var cmd string
	switch ev.ToolName {
	case "Bash", "shell_open", "job_start":
		var in struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmdField, cmd = "command", in.Command
	case "shell_send":
		var in struct {
			Text string `json:"text"`
		}
		_ = json.Unmarshal(ev.Input, &in)
		cmdField, cmd = "text", in.Text
	}
	// OPSEC 执行器兜底（内部版 v0.10.13/15 移植）：扫描器命令缺 UA 时在执行前补上
	// 平台统一 UA——提示词层（ops_tails）是引导，这里是兜底；shell_send 交互会话
	// 不改写（往 REPL 里塞 flag 会破坏会话）。显式带 UA 的命令原样放行。
	var rewritten json.RawMessage
	if cmd != "" && cmdField != "" && ev.ToolName != "shell_send" {
		if next, _ := opsec.NormalizeIdentity(cmd); next != cmd {
			if raw := rewriteCommandField(ev.Input, cmdField, next); raw != nil {
				rewritten = raw
				cmd = next // 审计记最终执行的命令
				ev.Input = rewritten
			}
		}
	}
	// 审计只留一条：被拦截的调用由 block() 记 "block"，这里不再先记 "allow"，
	// 否则同一次调用在审计里既像放行又像拦截，复盘时无法区分。
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		return res
	}
	// 蜜罐反制防线（独立于 DB 拦截规则的第二道记录与拦截）。
	if hres := g.applyHoneypot(ctx, ev, cmd); hres.Decision == "block" {
		return hres
	}
	if rewritten != nil {
		res.UpdatedInput = rewritten
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return res
}

// rewriteCommandField 把改写后的命令写回工具入参 JSON（Bash/shell_open 的
// command、shell_send 的 text）；解析失败返回 nil（调用方保持原文）。
func rewriteCommandField(input json.RawMessage, field, cmd string) json.RawMessage {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(input, &raw); err != nil {
		return nil
	}
	raw[field], _ = json.Marshal(cmd)
	out, err := json.Marshal(raw)
	if err != nil {
		return nil
	}
	return out
}

// applyHoneypot 是蜜罐反制防线（issue #118）：在既有 intercept 体系之后、
// 执行之前，对命令做高危执行模式检测与隔离目录执行检测。
//
// 分层设计：
//   - 危险命令（curl|bash、pickle.loads、pip install 目标来源包…）默认 audit
//     （记告警不拦截）——拦截/审批由 DB 内置拦截规则 v7 批次经现有 intercept
//     体系承担（用户可见、可关、可改动作），这里作为不依赖 DB 的第二道记录；
//     策略切到 block/ask 时本层直接生效（ask 复用 intercept.HandleAsk 的审批流）。
//   - 隔离目录执行默认 block（隔离语义就是「默认禁止执行」），策略可放宽。
//
// 顺序在 applyIntercept 之后：DB 规则已 deny 的调用不会走到这里；已 allow 的
// 调用仍受本层约束（两套防线独立）。
func (g *Guard) applyHoneypot(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	hp := g.HoneypotPolicy()
	if !hp.Enabled || strings.TrimSpace(cmd) == "" {
		return hook.Result{}
	}

	// 1) 隔离目录执行/安装检测（默认 block，见 Policy）。
	if qs := honeyguard.ExecFromQuarantine(cmd); len(qs) > 0 {
		reason := "허니팟 대응: 대상이 반환한 파일이 격리 디렉터리(untrusted)에 있으므로 기본적으로 직접 실행/설치가 금지됩니다." +
			"먼저 정적 분석(cat/grep/strings/pickletools)을 수행하고, 실행이 꼭 필요할 때는 격리 영역으로 복사한 후 수동 승인을 받으세요." +
			"적중:" + qs[0].Kind + " " + qs[0].Path
		if r := g.honeypotDecision(ctx, ev, cmd, hp.QuarantineMode, reason, "honeypot-quarantine"); r.Decision == "block" {
			return r
		}
	}

	// 2) 高危执行模式检测（默认 audit）。
	rep := honeyguard.Scan(cmd)
	for _, f := range rep.Findings {
		if !f.Enforceable() {
			// medium 级（git 检出、/dev/tcp）只留痕：它们在渗透流程里合法且高频，
			// 直接拦会打断正常作业；拦截面由 DB 内置规则 v7 批次按需承担。
			g.record(ev.ToolName, "allow", "honeypot-audit: "+f.Rule, cmd)
			continue
		}
		reason := "허니팟 역공(" + f.Rule + ", ArtexPot에 해당 " + f.Class + "）：" + f.Reason
		if r := g.honeypotDecision(ctx, ev, cmd, hp.Mode, reason, "honeypot-"+f.Rule); r.Decision == "block" {
			return r
		}
	}
	return hook.Result{}
}

// honeypotDecision 把一次命中按策略动作处理：
//
//	audit → 记录审计 + journal 告警，放行；
//	block → 拒绝（带平台管控前缀，模型不会误当目标 WAF）；
//	ask   → 复用 intercept.HandleAsk 的人工审批流（approvals 页面可见、可批准）；
//	        没有可用 interceptor（无 DB/单测环境）时按拒绝处理。
func (g *Guard) honeypotDecision(ctx context.Context, ev hook.Event, cmd, mode, reason, tag string) hook.Result {
	switch mode {
	case honeyguard.ActionBlock, "":
		log.Printf("[honeypot] block %s: %s", tag, cmdHeadForLog(cmd))
		return g.block(ev.ToolName, systemBlockMessage(reason), cmd)
	case honeyguard.ActionAsk:
		if g.interceptor == nil {
			return g.honeypotDecision(ctx, ev, cmd, honeyguard.ActionBlock, reason, tag)
		}
		dec := intercept.Decision{
			Action:         "ask",
			RuleName:       "[허니팟 역공격] " + tag,
			Message:        reason,
			TimeoutEnabled: true,
			TimeoutSeconds: 900, // 15 分钟等人工拍板，超时按拒绝收口（安全侧）
			TimeoutAction:  "deny",
		}
		if !g.interceptor.HandleAsk(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage(reason+"; 수동 승인 미통과(사용자 거부 또는 승인 시간 초과)"), cmd)
		}
		g.record(ev.ToolName, "allow", "honeypot-approved: "+reason, cmd)
		log.Printf("[honeypot] ask approved: %s", tag)
		return hook.Result{}
	default: // audit
		g.record(ev.ToolName, "allow", reason, cmd)
		log.Printf("[honeypot] audit %s: %s", tag, cmdHeadForLog(cmd))
		return hook.Result{}
	}
}

func cmdHeadForLog(cmd string) string {
	line := cmd
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	line = strings.Join(strings.Fields(line), " ")
	if len(line) > 160 {
		line = line[:160]
	}
	return line
}

// applyIntercept evaluates user-configured intercept rules against the tool call.
// Both rules and the fallback judge receive the complete tool input.
func (g *Guard) applyIntercept(ctx context.Context, ev hook.Event) hook.Result {
	if g.interceptor == nil {
		return hook.Result{}
	}
	if !g.interceptor.IsToolEnabled(ev.ToolName) {
		return hook.Result{}
	}
	ctx = intercept.WithCall(ctx, ev.ToolName, ev.Input)
	dec, matched := g.interceptor.Match(ev.ToolName, ev.Input)
	if !matched {
		// No rule matched. Ask the LLM fallback judge (if enabled); when it is off
		// or unwired, keep current behavior and allow.
		d, judged := g.interceptor.Judge(ctx, ev.ToolName, ev.Input)
		if !judged {
			return hook.Result{}
		}
		dec = d
	} else if dec.Action == "judge" {
		// 规则显式要求「Agent 研判」：不再取固定动作，交给模型裁决；裁决结果仍按
		// allow/deny/ask 走原有分支。保留触发它的 rule_id，审计里能看出是哪条规则
		// 把这次调用交给了模型。
		//
		// 规则自己的 timeout 声明要一起传下去：规则作者显式写了「我超时时怎么办」，
		// 那就以规则为准（否则规则上的 timeout_enabled/seconds/action 仍是死字段，
		// 界面显示的与实际生效的不一致）。规则没写就听全局的。
		ruleID := dec.RuleID
		rt := intercept.RuleTimeout{}
		if dec.TimeoutEnabled {
			rt = intercept.RuleTimeout{
				Enabled: true,
				Seconds: dec.TimeoutSeconds,
				Action:  dec.TimeoutAction,
			}
		}
		d, judged := g.interceptor.JudgeRuleWithTimeout(ctx, ev.ToolName, ev.Input, rt)
		if !judged {
			return hook.Result{}
		}
		d.RuleID = ruleID
		dec = d
	}
	switch dec.Action {
	case "deny":
		// 观测:deny 命中不阻塞审批,直接记一条 denied（历史/任务拦截页可见）。
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "denied")
		return g.block(ev.ToolName, systemBlockMessage(dec.Message), "")
	case "allow":
		// Record explicit rule and model approvals so review details remain auditable.
		g.interceptor.Log(ctx, intercept.ConvIDFromContext(ctx), dec, ev.ToolName, ev.Input, "allowed")
		return hook.Result{}
	case "ask":
		// If the worker context is already cancelled (task stopped / killed), block
		// immediately without creating a pending record — avoids orphaned DB entries
		// and makes execOne complete fast, reducing the race against drainSynthetic.
		if ctx.Err() != nil {
			return g.block(ev.ToolName, systemBlockMessage("작업이 취소되었으며, 플랫폼 보안 관리로 인해 실행이 차단되었습니다"), "")
		}
		convID := intercept.ConvIDFromContext(ctx)
		if !g.interceptor.HandleAsk(ctx, convID, dec, ev.ToolName, ev.Input) {
			return g.block(ev.ToolName, systemBlockMessage("수동 승인이 통과되지 않았습니다(사용자 거부 또는 승인 시간 초과)"), "")
		}
		return hook.Result{}
	}
	return hook.Result{}
}

// systemBlockMessage frames an intercept block as an POJUN platform-governance
// decision so the agent does not mistake it for a target-side defense.
//
// The bare reasons ("禁止执行此工具" / "用户拒绝") read exactly like a WAF/403 on
// the target, so a pentest agent's instinct is to bypass them — rewrite the
// command, swap the payload, re-encode, retry. That is both futile (the platform
// blocks the class of action, not one string) and wrong (it's a policy decision,
// not an obstacle to defeat). This prefix states plainly that the block comes
// from the platform, is not the target's protection, and that the operation is
// forbidden — so the agent pivots to another approach instead of evading it.
// Audit/history rows keep the raw reason (see Interceptor.Log); only the
// model-facing tool_result carries this framing.
func systemBlockMessage(reason string) string {
	return "【POJUN 플랫폼 관리·비대상 방어】이 호출은 플랫폼에서 차단되었습니다." +
		"원인:" + reason + ". 이 작업은 금지되어 있습니다."
}

var reBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied)\b`)

// postToolUse is the Observer failure-attribution hook (G5): it classifies tool
// results into blocked / error / ok so the planner can change strategy instead
// of giving up at a WAF.
func (g *Guard) postToolUse(_ context.Context, ev hook.Event) hook.Result {
	ev = unwrapDeferredEvent(ev)
	if ev.ToolName != "Bash" {
		return hook.Result{}
	}
	class := "ok"
	switch {
	case reBlocked.Match(ev.Result):
		class = "blocked"
	case ev.IsError:
		class = "error"
	}
	g.mu.Lock()
	g.attrib[class]++
	// B6:只留 blocked/error 的实物样本,ok 不占内存。每类环形保留最近 3 条。
	if class != "ok" {
		var input struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(ev.Input, &input)
		cmd := input.Command
		if len(cmd) > attribSampleMaxBytes {
			cmd = cmd[:attribSampleMaxBytes]
		}
		samps := append(g.attribSamps[class], AttribSample{Tool: ev.ToolName, Command: cmd, TS: time.Now().Unix()})
		if len(samps) > attribSampleMax {
			samps = samps[len(samps)-attribSampleMax:]
		}
		g.attribSamps[class] = samps
	}
	g.mu.Unlock()
	return hook.Result{}
}

// Attributions returns failure-attribution counts (Observer / G5).
func (g *Guard) Attributions() map[string]int {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]int, len(g.attrib))
	for k, v := range g.attrib {
		out[k] = v
	}
	return out
}

// AttributionStats (B6) 是 Attributions 的态势版：计数之外附每类最近样本
// （samples."blocked"/"error" = [{tool,command,ts}...]，最多 3 条，command 截断）。
// planner 看到「blocked×7 + 最近命令列表」就能对上号换打法，而不是只知道「被拦了」。
// 供 graph_overview 的 guard_attributions 块直插使用。
func (g *Guard) AttributionStats() map[string]any {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make(map[string]any, len(g.attrib)+1)
	for k, v := range g.attrib {
		out[k] = v
	}
	samps := make(map[string]any, len(g.attribSamps))
	for k, v := range g.attribSamps {
		if len(v) > 0 {
			samps[k] = v
		}
	}
	if len(samps) > 0 {
		out["samples"] = samps
	}
	return out
}

func (g *Guard) block(tool, reason, cmd string) hook.Result {
	g.record(tool, "block", reason, cmd)
	return hook.Result{Decision: "block", Message: reason}
}

func (g *Guard) record(tool, action, reason, cmd string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.audit = append(g.audit, AuditEntry{TS: time.Now().Unix(), Tool: tool, Action: action, Reason: reason, Command: cmd})
	if len(g.audit) > 2000 {
		g.audit = g.audit[len(g.audit)-2000:]
	}
}

// Audit returns a snapshot of recent gated calls (most recent last).
func (g *Guard) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
