package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/harness"
)

// 收尾提示词(wrap-up / settlement prompt):当 agent 因【步数耗尽(MaxTurns)】或
// 【超时(run_seconds/MaxDuration)】被终止时,SDK 的 settlement 阶段会注入这段提示,
// 让 agent 先把已识别但未写回的内容落库、再输出一句总结,避免烂尾。
//
// 每个 agent 的收尾提示词可在后台按需覆盖(存 agents.wrapup_prompt),留空则用这里的
// 内置默认。仅【提示词正文】可编辑;禁用哪些工具、收尾自身给几轮预算属代码固定策略。

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty → the built-in default is used.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / ≤0 → the built-in per-agent default (wrapupTurnDefaults) is used.
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// 内置默认收尾提示词,按 agent key 索引。worker 复用历史上硬编码的 settleWrapUpPrompt
// (定义在 worker.go),planner/mainagent 各有一版;未命中的(自定义 agent)走通用兜底。
var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

// wrapupTurnDefaults: 各 agent 收尾阶段【自身】的轮数预算内置默认(可被后台 >0 覆盖)。
// 均给 10 轮,保证收尾阶段有足够步数落库。未命中走 genericWrapupTurns。
var wrapupTurnDefaults = map[string]int{
	"worker":    10,
	"planner":   10,
	"mainagent": 10,
}

const genericWrapupTurns = 10

const plannerWrapUpDefault = "이번 라운드에 계획한 스텝이 곧 소진됩니다——주의: 단지 【이번 라운드】가 끝나는 것일 뿐이며, 시스템은 이후에도 상황 변화에 따라 다시 깨워 계획을 계속하게 하므로 작업이 종료된 것이 아니며, 여기서 전체 계획을 마무리할 필요는 없습니다. 이번 라운드에서 이미 명확히 생각한 결론을 반영해 이번 라운드가 헛돌지 않게 하되, 【마무리를 위해 억지로 의도를 채우지 마세요】(이번 라운드 0개의 의도도 완전히 정상적인 결과입니다): (1) 【지금 바로 배포해야 한다】고 판단한 탐색 방향이 있으면 add_intent를 한 번 호출해 일괄 제출하세요(생각한 것을 참지 말고 보내세요); (2) 어떤 발견/사실로 달성이 입증된 목표에 대해서는 prove_goal을 호출해 met으로 표시하세요(누락 판정하지 마세요); (3) 단계별로 나눠야 하는 직렬 이용 체인이 식별되면 TodoWrite로 기록해 다음번 깨울 때 이어서 배포할 수 있게 하세요. 완료 후 바로 이번 라운드를 종료하며, 요약 텍스트를 출력할 필요는 없습니다."

const mainAgentWrapUpDefault = "곧 스텝이 모두 소진되어 이번 상호작용이 끝납니다. 새로운 탐색/조작을 시작하지 마세요. 사용자에게 현재 진행 상황, 핵심 결론, 권장 다음 단계를 **한 문장의 순수 텍스트로만** 요약하세요."

const genericWrapUpDefault = "곧 예산 소진으로 종료됩니다. 먼저 완료되었지만 아직 저장되지 않은 결과를 기록한 뒤, **한 문장의 순수 텍스트로만** 무엇을 했고 어떤 핵심 결론을 얻었는지 요약하세요(이 문장은 이번 실행의 결과로 표시됩니다)."

// WrapupDefault returns the built-in default wrap-up prompt for an agent key —
// used by the admin UI as the "restore default" value and empty-field placeholder.
func WrapupDefault(agentKey string) string {
	if d, ok := wrapupDefaults[agentKey]; ok {
		return d
	}
	return genericWrapUpDefault
}

// WrapupTurnsDefault returns the built-in wrap-up turn budget for an agent key —
// used by the admin UI as the "0 = default N" hint.
func WrapupTurnsDefault(agentKey string) int {
	if n, ok := wrapupTurnDefaults[agentKey]; ok {
		return n
	}
	return genericWrapupTurns
}

// resolveWrapup returns the effective wrap-up prompt: the DB override (if set and
// non-empty) over the built-in default.
func resolveWrapup(agentKey string) string {
	if WrapupOverride != nil {
		if t, ok := WrapupOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return WrapupDefault(agentKey)
}

// resolveWrapupTurns returns the effective wrap-up turn budget: a positive DB
// override over the built-in per-agent default.
func resolveWrapupTurns(agentKey string) int {
	if WrapupMaxTurnsOverride != nil {
		if v, ok := WrapupMaxTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return WrapupTurnsDefault(agentKey)
}

// wrapupSettlement builds the settlement config for an agent's run. Prompt and the
// turn budget are admin-editable per agent; disabled tools are code-owned policy so
// a user can't edit away the "stop probing" guardrail. Resolved fresh each run
// (reads DB live), so edits apply on the next run without a restart.
// settlementDisabledTools 返回收尾阶段要隐藏的工具：只藏 Bash 不够——job_start、
// http_request、session_login、listener_*、payment_* 等都能绕过 Bash 继续执行/打目标，
// 收尾预算会被新探测吃掉，真正的 record_fact/report_finding 写不完。
func settlementDisabledTools() []string {
	out := make([]string, 0, len(localExecToolNames)+12)
	for name := range localExecToolNames {
		out = append(out, name)
	}
	out = append(out,
		"Monitor", // SDK 后台任务：能跑 shell
		"shell_open", "shell_exec", "shell_input", "shell_close", "shell_list", "shell_write",
		// 绕过 Bash 的执行/触目标工具（注释里点名的都要真隐藏）：
		"job_start", "job_stop", "job_status", "job_output",
		"http_request", "session_login", "session_request",
		"listener_start", "listener_stop", "listener_sessions",
		"payment_probe", "payment_verify",
		"run_script", "poc_scaffold", "http_probe", "diff_responses",
	)
	sort.Strings(out)
	return out
}

// IsSettlementAllowedTool 报告 hard 预算模式（v0.4.92）下是否放行该工具：
// settlement 时被禁用的执行类工具全部拦截，写回/答复类放行。
func IsSettlementAllowedTool(name string) bool {
	for _, d := range settlementDisabledTools() {
		if d == name {
			return false
		}
	}
	return true
}

func wrapupSettlement(agentKey string, disabledTools []string) *harness.Settlement {
	return &harness.Settlement{
		Prompt:        resolveWrapup(agentKey),
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
}

// ---------- 任务级超时收尾词（见 docs/任务级超时与收尾设计.md）----------
//
// 与 per-run 收尾词是【两套】：per-run 是"你这一次 run 的预算用完了"；任务超时是
// "整个任务到点、即将结束"。语义常相反（尤其 planner：per-run 说"别停继续规划"，
// 任务超时说"到点停止规划、做最后判定"）。只给 worker/planner 配置。

// WrapupTaskTimeoutOverride / …TurnsOverride：任务超时收尾词与轮数的 DB 覆盖
// （wire 到 agents.task_timeout_wrapup_prompt / _max_turns，仅 worker/planner）。
var (
	WrapupTaskTimeoutOverride      func(agentKey string) (string, bool)
	WrapupTaskTimeoutTurnsOverride func(agentKey string) (int, bool)
)

var taskTimeoutWrapupDefaults = map[string]string{
	"worker":  workerTaskTimeoutDefault,
	"planner": plannerTaskTimeoutDefault,
}

const workerTaskTimeoutDefault = "**전체 작업이 타임아웃 상한에 도달하여 곧 종료됩니다**（이번 run의 예산이 아니라, 전체 탐색이 시간 종료된 것입니다）. 이것이 마지막 기회입니다: (1) 이미 식별했지만 아직 기록하지 않은 내용을 【전부】 저장하세요 — 신규 자산 insert_assets, 탐색 결론/사실 record_fact, 확인된 취약점 report_finding; (2) 더 이상 새로운 명령/탐지를 시작하지 마세요; (3) **마지막으로 단독으로 한 문장의 순수 텍스트로** 이 인텐트에서의 핵심 결론을 요약하세요."

const plannerTaskTimeoutDefault = "**전체 작업이 시간 초과 상한에 도달하여 곧 종료됩니다**(이번 라운드가 아니라 전체 작업 종료). 현재 【전체】 사실과 발견을 바탕으로 마지막 목표 판정을 수행하십시오: 증거로 달성됨이 증명된 목표에 대해 prove_goal을 호출하여 met으로 표시하십시오(누락 판정하지 마십시오). **더 이상 새로운 의도를 생성하지 마십시오**(이때 의도를 파견해도 더 이상 실행되지 않습니다). 판정을 마치면 수렴하고, 요약 텍스트를 출력할 필요는 없습니다."

const plannerAutoFinishDefault = "**전체 작업이 자동 마무리 정책에 따라 종료되었다**(사유: %s). 타임아웃도 아니고 이번 라운드 예산 소진도 아니다. 현재【전부】사실과 발견을 바탕으로 마지막 목표 판정을 하라: 증거로 달성이 입증된 목표는 prove_goal을 호출해 met으로 표시하라(누락 판정하지 말 것); **더 이상 새 의도를 생성하지 말라**(이 시점에 의도를 배정해도 더는 실행되지 않는다). 마지막으로 한 문장으로 이번 작업의 주요 산출과 미커버 범위를 요약하라."

func autoFinishReasonText(reason string) string {
	switch reason {
	case "auto_idle":
		return "여러 라운드 연속으로 새 사실/발견/테스트된 자산이 없어 한계 이득이 0이 되었습니다"
	case "auto_coverage":
		return "자산 커버리지가 설정 임계값에 도달함"
	case "auto_rounds":
		return "최대 계획 라운드 수 상한에 도달"
	default:
		return reason
	}
}

// AutoFinishWrapup 返回自动收尾的 planner 终局词（内置，不可在 Agent 页覆盖）。
func AutoFinishWrapup(agentKey, reason string) string {
	if agentKey != "planner" {
		return ""
	}
	return fmt.Sprintf(plannerAutoFinishDefault, autoFinishReasonText(reason))
}

// TaskTimeoutWrapupDefault 返回某 agent 的任务超时内置默认收尾词（供后台占位/恢复默认）。
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // 未配置(mainagent/chat)返回空串
}

// resolveTaskTimeoutWrapup：DB 覆盖(非空) > 内置默认。空串表示该 agent 无任务超时词
// （非 worker/planner），此时调用方应回退 per-run 词。
func resolveTaskTimeoutWrapup(agentKey string) string {
	if WrapupTaskTimeoutOverride != nil {
		if t, ok := WrapupTaskTimeoutOverride(agentKey); ok && strings.TrimSpace(t) != "" {
			return t
		}
	}
	return TaskTimeoutWrapupDefault(agentKey)
}

func resolveTaskTimeoutTurns(agentKey string) int {
	if WrapupTaskTimeoutTurnsOverride != nil {
		if v, ok := WrapupTaskTimeoutTurnsOverride(agentKey); ok && v > 0 {
			return v
		}
	}
	return resolveWrapupTurns(agentKey) // 默认沿用 per-run 轮数
}

// wrapupSettlementForTask builds settlement for a worker/planner run that is aware
// of the task deadline. See §5 of the design doc:
//   - clamped=true  → 本次 run 被任务 deadline 夹逼：因 Timeout 收尾=任务到点→任务超时词；
//     因 MaxTurns 收尾=夹逼窗口内步数先耗尽、任务还剩几分钟→回落 per-run 词。
//   - clamped=false → 任务还早：两种 reason 都用 per-run 词（即退化为 wrapupSettlement）。
//
// 交给 harness 的 PromptByReason 在收尾时按【实际】reason 现场挑，无 build 时错配。
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{
		Prompt:        perRun, // 兜底(也是非 clamped 时两种 reason 的取值)
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,     // 任务到点
				harness.ReasonMaxTurns: perRun, // 步数先耗尽、任务还剩时间
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
