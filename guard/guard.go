// Package guard implements the safety boundary layer (docs §11): an audit log,
// user-configured intercept-rule evaluation, and Observer/G5 failure attribution.
// Every tool call passes through the PreToolUse hook before executing.
// (The RoE authorization-scope mechanism was removed; a replacement may be added
// later.) Destructive/exfil gating is no longer hard-coded here — it lives in the
// DB 인터셉트 규칙(일반 [내장] 규칙으로 시드되므로 사용자가 비활성화하거나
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
	// honeypot은 허니팟 역공 방어선 전략입니다(issue #118). 0값 = 미구성 → 기본 전략 사용
	// (활성화; 위험 명령 audit; 격리 디렉터리 실행 block).
	honeypot honeyguard.Policy
}

// AttribSample은 blocked/error 원인 귀속의 최근 샘플입니다(B6): planner가 카운트만 보면 맞지 않습니다
// 「어느 명령이 차단됐는지」, 회고/전술 변경에는 실물을 봐야 합니다. Command는 attribSampleMax까지 잘림(방어
// 초장문 명령이 상황 블록을 폭주시킴), TS는 Unix 초를 사용해 시간 표시를 용이하게 함.
type AttribSample struct {
	Tool    string `json:"tool"`
	Command string `json:"command,omitempty"`
	TS      int64  `json:"ts"`
}

// attribSampleMax: 유형별 보관 샘플 수(최근순). 집계는 여전히 전체이고, 샘플은 '최근 3개'뿐이다.
const attribSampleMax = 3

// attribSampleMaxBytes는 단일 command의 절단 길이(바이트)입니다.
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

// SetHoneypotPolicy는 허니팟 역공 방어선 정책을 재정의합니다(server 조립 시 PolicyFromEnv로 주입).
// Enabled=false를 전달하면 전체 방어 계층을 끈다(위험 명령 스캔 + 격리 디렉터리 실행 감지 모두 비활성화).
func (g *Guard) SetHoneypotPolicy(p honeyguard.Policy) {
	g.mu.Lock()
	g.honeypot = p
	g.mu.Unlock()
}

// HoneypotPolicy는 현재 정책을 반환합니다(테스트/설정 페이지에서 읽기용).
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
	// tools (shell_open's command, shell_send's text) + job_start(백그라운드 작업은 ...과 동등)
	// Bash, 역시 로컬에서 실행됩니다). Destructive/exfil gating is no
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
	// OPSEC 실행기 폴백(내부 버전 v0.10.13/15 이식): 스캐너 명령에 UA가 없으면 실행 전에 보충
	// 플랫폼 통일 UA—프롬프트 계층(ops_tails)은 유도이고, 여기는 폴백입니다; shell_send 대화형 세션
	// 재작성하지 않음(REPL에 flag를 넣으면 세션이 깨짐). UA를 명시한 명령은 그대로 통과시킴.
	var rewritten json.RawMessage
	if cmd != "" && cmdField != "" && ev.ToolName != "shell_send" {
		if next, _ := opsec.NormalizeIdentity(cmd); next != cmd {
			if raw := rewriteCommandField(ev.Input, cmdField, next); raw != nil {
				rewritten = raw
				cmd = next // 감사에는 최종 실행된 명령이 기록됩니다.
				ev.Input = rewritten
			}
		}
	}
	// 감사 로그는 한 건만 남깁니다: 차단된 호출은 block()이 "block"으로 기록하며, 여기서는 더 이상 먼저 "allow"를 기록하지 않습니다,
	// 그렇지 않으면 동일한 호출이 감사 로그에서 허용처럼도 차단처럼도 보여 사후 분석 시 구분할 수 없습니다.
	res := g.applyIntercept(ctx, ev)
	if res.Decision == "block" {
		return res
	}
	// 허니팟 대응 방어선(DB 차단 규칙과 독립적인 두 번째 기록 및 차단).
	if hres := g.applyHoneypot(ctx, ev, cmd); hres.Decision == "block" {
		return hres
	}
	if rewritten != nil {
		res.UpdatedInput = rewritten
	}
	g.record(ev.ToolName, "allow", "", cmd)
	return res
}

// rewriteCommandField는 재작성된 명령을 도구 입력 인자 JSON에 다시 기록합니다(Bash/shell_open의
// command, shell_send의 text); 파싱 실패 시 nil 반환(호출자는 원문 유지).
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

// applyHoneypot은 허니팟 대응 방어선(issue #118)입니다: 기존 intercept 체계 이후,
// 실행 전에 명령에 대해 고위험 실행 모드 검사와 격리 디렉터리 실행 검사를 한다.
//
// 계층형 설계:
//   - 위험 명령(curl|bash, pickle.loads, pip install 대상 출처 패키지…)은 기본 audit
//     (경고만 기록하고 차단하지 않음) —— 차단/승인은 DB 내장 차단 규칙 v7 배치가 기존 intercept를 통해 수행
//     시스템이 담당(사용자에게 보이고, 끌 수 있고, 동작 변경 가능)하며, 여기서는 DB에 의존하지 않는 두 번째 기록으로 둡니다;
//     정책을 block/ask로 전환하면 이 계층에서 바로 적용됩니다(ask는 intercept.HandleAsk의 승인 흐름을 재사용).
//   - 격리 디렉터리 실행은 기본 block(격리 의미는 '기본 실행 금지'), 정책은 완화 가능.
//
// 순서는 applyIntercept 이후: DB 규칙에서 이미 deny된 호출은 여기까지 오지 않는다; 이미 allow된
// 호출은 여전히 이 계층의 제약을 받는다(두 방어선은 독립적이다).
func (g *Guard) applyHoneypot(ctx context.Context, ev hook.Event, cmd string) hook.Result {
	hp := g.HoneypotPolicy()
	if !hp.Enabled || strings.TrimSpace(cmd) == "" {
		return hook.Result{}
	}

	// 1) 격리 디렉터리 실행/설치 감지(기본 block, Policy 참고).
	if qs := honeyguard.ExecFromQuarantine(cmd); len(qs) > 0 {
		reason := "허니팟 대응: 대상이 반환한 파일이 격리 디렉터리(untrusted)에 있으므로 기본적으로 직접 실행/설치가 금지됩니다." +
			"먼저 정적 분석(cat/grep/strings/pickletools)을 수행하고, 실행이 꼭 필요할 때는 격리 영역으로 복사한 후 수동 승인을 받으세요." +
			"적중:" + qs[0].Kind + " " + qs[0].Path
		if r := g.honeypotDecision(ctx, ev, cmd, hp.QuarantineMode, reason, "honeypot-quarantine"); r.Decision == "block" {
			return r
		}
	}

	// 2) 고위험 실행 모드 감지(기본 audit).
	rep := honeyguard.Scan(cmd)
	for _, f := range rep.Findings {
		if !f.Enforceable() {
			// medium 등급(git 체크아웃, /dev/tcp)은 흔적만 남김: 이들은 침투 흐름에서 합법적이고 빈도가 높음,
			// 직접 차단하면 정상 작업이 중단됨; 차단 범위는 DB 내장 규칙 v7 배치가 필요에 따라 담당.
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

// honeypotDecision은 한 번의 적중을 정책 동작으로 처리:
//
//	audit → 감사 기록 + journal 경고, 허용;
//	block → 거부(플랫폼 관리 접두사 포함, 모델이 대상 WAF로 오인하지 않음);
//	ask   → intercept.HandleAsk의 수동 승인 흐름 재사용(approvals 페이지에서 확인 및 승인 가능);
//	        사용 가능한 interceptor가 없을 때(DB 없음/단위 테스트 환경)는 거부로 처리합니다.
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
			TimeoutSeconds: 900, // 15분간 사람의 결정을 기다리고, 시간 초과 시 거부로 마무리(보안 측)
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
		// 규칙이 「Agent 판단」을 명시적으로 요구: 더 이상 고정 동작을 취하지 않고 모델에 판정을 맡김; 판정 결과는 여전히
		// allow/deny/ask는 기존 분기를 따름. 이를 트리거한 rule_id를 보존해 감사에서 어떤 규칙인지 알 수 있게 함
		// 이번 호출을 모델에 맡겼습니다.
		//
		// 규칙 자체의 timeout 선언도 함께 전달해야 한다: 규칙 작성자가 "내가 타임아웃되면 어떻게 할지"를 명시적으로 썼다면,
		// 그러면 규칙을 기준으로 합니다(그렇지 않으면 규칙의 timeout_enabled/seconds/action은 여전히 사용되지 않는 필드이며,
		// UI에 표시되는 것과 실제 적용되는 것이 다릅니다). 규칙이 없으면 전역 설정을 따릅니다.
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
		// 관측: deny 적중은 승인을 막지 않고 denied를 바로 기록합니다(이력/작업 차단 페이지에서 확인 가능).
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
// The bare reasons ("이 도구 실행 금지" / "사용자 거부") read exactly like a WAF/403 on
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
	// B6: blocked/error의 실제 샘플만 남기고, ok는 메모리를 차지하지 않습니다. 각 유형의 링에는 최근 3건만 보관합니다.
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

// AttributionStats (B6)는 Attributions의 상황 요약판: 카운트 외에 유형별 최근 샘플을 첨부한다.
// （samples."blocked"/"error" = [{tool,command,ts}...], 최대 3개, command는 잘림).
// planner가 「blocked×7 + 최근 명령 목록」을 보면 바로 짚고 전략을 바꿀 수 있지, 그저 「차단됐다」만 아는 게 아니라.
// graph_overview의 guard_attributions 블록에 바로 삽입해 사용하도록 제공합니다.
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
