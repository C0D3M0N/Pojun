package agent

import (
	"fmt"
	"sort"
	"strings"

	"github.com/Autumn-27/norma/harness"
)

// 마무리 프롬프트(wrap-up / settlement prompt): agent가 【스텝 수 소진(MaxTurns)】 또는
// 【시간 초과(run_seconds/MaxDuration)】로 종료되면 SDK의 settlement 단계에서 이 안내 문구가 주입됩니다.
// agent가 식별했지만 아직 기록하지 않은 내용을 먼저 DB에 저장한 뒤 한 문장 요약을 출력하게 하여 미완성으로 끝나지 않게 합니다.
//
// 각 agent의 마무리 프롬프트는 백그라운드에서 필요 시 재정의 가능(agents.wrapup_prompt에 저장), 비워 두면 여기의 것을 사용
// 내장 기본값. 【프롬프트 본문】만 편집 가능; 어떤 도구를 비활성화할지, 마무리 시 자체적으로 몇 라운드 예산을 줄지는 코드 고정 정책입니다.

// WrapupOverride, if set, returns the stored wrap-up prompt for an agent key and
// whether a non-empty one exists. Wired by the server to the agents table (like
// PromptOverride for system prompts). nil / empty → the built-in default is used.
var WrapupOverride func(agentKey string) (string, bool)

// WrapupMaxTurnsOverride, if set, returns the admin-configured turn budget for the
// wrap-up phase of an agent and whether a positive one exists. Wired to the agents
// table. nil / ≤0 → the built-in per-agent default (wrapupTurnDefaults) is used.
var WrapupMaxTurnsOverride func(agentKey string) (int, bool)

// 내장 기본 마무리 프롬프트, agent key로 색인됨. worker는 과거에 하드코딩된 settleWrapUpPrompt를 재사용
// (worker.go에 정의됨), planner/mainagent에 각각 한 버전이 있습니다; 매칭되지 않는 (사용자 정의 agent)는 공통 폴백을 탑니다.
var wrapupDefaults = map[string]string{
	"worker":    settleWrapUpPrompt,
	"planner":   plannerWrapUpDefault,
	"mainagent": mainAgentWrapUpDefault,
}

// wrapupTurnDefaults: 각 agent 마무리 단계【자체】의 턴 예산 내장 기본값(백엔드 >0으로 재정의 가능).
// 모두 10턴을 부여해 마무리 단계에서 DB에 기록할 충분한 스텝 수를 보장합니다. 미일치 시 genericWrapupTurns로 갑니다.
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
// settlementDisabledTools는 마무리 단계에서 숨길 도구를 반환한다: Bash만 숨기는 것으로는 부족하다——job_start,
// http_request, session_login, listener_*, payment_* 등은 모두 Bash를 우회해 계속 실행하거나 대상에 공격을 가할 수 있습니다,
// 마무리 예산은 새 탐색에 소모되어 실제 record_fact/report_finding을 다 쓰지 못한다.
func settlementDisabledTools() []string {
	out := make([]string, 0, len(localExecToolNames)+12)
	for name := range localExecToolNames {
		out = append(out, name)
	}
	out = append(out,
		"Monitor", // SDK 백그라운드 작업: shell 실행 가능
		"shell_open", "shell_exec", "shell_input", "shell_close", "shell_list", "shell_write",
		// Bash를 우회하는 실행/대상 도구(주석에 명시된 것은 모두 실제로 숨겨야 함):
		"job_start", "job_stop", "job_status", "job_output",
		"http_request", "session_login", "session_request",
		"listener_start", "listener_stop", "listener_sessions",
		"payment_probe", "payment_verify",
		"run_script", "poc_scaffold", "http_probe", "diff_responses",
	)
	sort.Strings(out)
	return out
}

// IsSettlementAllowedTool은 hard 예산 모드(v0.4.92)에서 해당 도구를 허용하는지 보고한다:
// settlement 시 비활성화된 실행형 도구는 모두 차단하고, 쓰기/응답형은 통과시킵니다.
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
// per-run 종료 문구와는 【두 세트】입니다: per-run은 "이번 run의 예산을 다 썼습니다"이고, 작업 타임아웃은
// "전체 작업이 시간에 도달해 곧 종료됨". 의미는 종종 반대입니다(특히 planner: per-run은 "멈추지 말고 계속 계획하라"고 말함,
// 작업 타임아웃 시 '시간이 되면 계획을 멈추고 최종 판정을 내림'). worker/planner에만 설정합니다.

// WrapupTaskTimeoutOverride / …TurnsOverride: 작업 타임아웃 마무리 단어와 턴 수의 DB 오버라이드
// (agents.task_timeout_wrapup_prompt / _max_turns로 wire되며, worker/planner 전용).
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

// AutoFinishWrapup는 자동 마무리의 planner 종국어를 반환합니다(내장, Agent 페이지에서 재정의 불가).
func AutoFinishWrapup(agentKey, reason string) string {
	if agentKey != "planner" {
		return ""
	}
	return fmt.Sprintf(plannerAutoFinishDefault, autoFinishReasonText(reason))
}

// TaskTimeoutWrapupDefault는 특정 agent의 작업 타임아웃에 대한 내장 기본 마무리 문구를 반환합니다(백그라운드 자리표시/기본값 복원용).
func TaskTimeoutWrapupDefault(agentKey string) string {
	return taskTimeoutWrapupDefaults[agentKey] // 구성되지 않은 경우(mainagent/chat) 빈 문자열을 반환합니다
}

// resolveTaskTimeoutWrapup: DB 오버라이드(비어 있지 않음) > 내장 기본값. 빈 문자열은 해당 agent에 작업 타임아웃 단어가 없음을 의미합니다.
// (worker/planner가 아닌 경우), 이때 호출자는 per-run 단어로 되돌아가야 합니다.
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
	return resolveWrapupTurns(agentKey) // 기본적으로 per-run 라운드 수를 따름
}

// wrapupSettlementForTask builds settlement for a worker/planner run that is aware
// of the task deadline. See §5 of the design doc:
//   - clamped=true → 이번 run은 작업 deadline에 의해 제한됨: Timeout으로 마무리=작업 시간 도달→'작업 초과' 문구;
//     MaxTurns 마무리 = 제한 윈도 안에서 스텝이 먼저 고갈되고 작업이 몇 분 남음 → per-run 단어로 폴백.
//   - clamped=false → 작업이 아직 이릅니다: 두 reason 모두 per-run 단어를 사용합니다(즉 wrapupSettlement로 퇴화).
//
// harness에 전달하는 PromptByReason은 마무리 시 [실제] reason에 따라 그 자리에서 고르며, build가 없으면 잘못 매칭된다.
func wrapupSettlementForTask(agentKey string, disabledTools []string, clamped bool) *harness.Settlement {
	perRun := resolveWrapup(agentKey)
	st := &harness.Settlement{
		Prompt:        perRun, // 폴백(clamped가 아닐 때 두 가지 reason의 값이기도 함)
		DisabledTools: disabledTools,
		MaxTurns:      resolveWrapupTurns(agentKey),
	}
	if clamped {
		if tt := resolveTaskTimeoutWrapup(agentKey); tt != "" {
			st.PromptByReason = map[harness.TerminalReason]string{
				harness.ReasonTimeout:  tt,     // 작업 시간 도달
				harness.ReasonMaxTurns: perRun, // 스텝 수가 먼저 소진되고 작업 시간은 남아 있음
			}
			st.MaxTurns = resolveTaskTimeoutTurns(agentKey)
		}
	}
	return st
}
