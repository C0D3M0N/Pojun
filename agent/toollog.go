package agent

import (
	"context"
	"encoding/json"
	"log"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// toolLogHooks는 「누가 어떤 작업에서 어떤 도구를 호출했고, 결과는 어땠으며, 어떻게 끝났는지」를 journal에 기록한다.
//
// 왜 필요한가: worker/planner/main의 도구 호출은 이전에 **전혀 관측할 수 없었습니다**——journal에는
// planner의 하트비트와 vulnintel의 로그 도배, worker가 실제로 일하고 있는지, 어느 단계에서 막혔는지, 오류가 났는지,
// 모두 transcripts/*.jsonl의 mtime을 뒤져야만 확인 가능. 튜닝 루프(로그 수집→도구 사용 확인→
// 파라미터 조정) 이 신호가 없으면 눈 감고 조정하는 것과 다름없습니다.
//
// 설계 트레이드오프:
//   - **전체 명령/출력을 기록하지 않음**. Bash 명령은 흔히 수백 바이트이고 도구 출력은 수십 KB에 달하므로, 전부 기록하면
//     journal이 넘쳐 디스크를 느리게 합니다. 【첫 줄 요약 + 바이트 수】+【결과 분류】만 출력합니다.
//   - **원문이 아닌 결과 분류**. ok/error/blocked 세 상태는 튜닝에 가장 필요한 신호입니다(모델이 ...인지 판단
//     WAF에 부딪혔는지, 도구가 파라미터 오류를 냈는지), 원문은 transcript에서 확인하세요.
//   - **호출마다 두 줄**(pre + post). pre 줄은 "무엇을 할지"를, post 줄은 "해냈는지"를 제공합니다.
//     두 줄이 모두 있어야 "호출 전에 멈춤"(모델이 도구를 출력하지 않음)과 "호출 후에 멈춤"(도구 실패)을 구분할 수 있다.
//
// 순수 바이패스입니다: 차단하지 않고, 입력을 바꾸지 않으며, 결정에 영향을 주지 않습니다. 비어 있는지 확인 후 반환하면 됩니다.
type toolLogHooks struct {
	// kind는 agent 역할 태그(planner/worker/main/chat)로, 로그 접두사에 사용.
	kind string
	// label은 더 구체적인 실행 레이블(예: "worker-1 · #42")이며 선택 사항입니다.
	label string
	// inner는 기존 hook 체인(차단/관리)이며, 이 계층은 옆에서 관찰한 뒤 전달만 합니다.
	inner harness.HookRunner
}

// toolLogSink는 관찰만 하고 개입하지 않는 hook 체인을 구성합니다(inner 없음).
func toolLogSink(kind string) *toolLogHooks {
	return &toolLogHooks{kind: kind}
}

// wrapToolLog는 로그 레이어를 기존 hook 체인 바깥에 씌웁니다: 먼저 로그를 기록한 뒤 inner로 전달합니다.
// inner가 nil이면 이 계층이 전부입니다.
func wrapToolLog(inner harness.HookRunner, kind string, label string) *toolLogHooks {
	return &toolLogHooks{kind: kind, label: label, inner: inner}
}

// PreToolUse는 도구 호출의 시작을 한 번 기록한다.
//
// 순서가 중요합니다: **먼저 inner로 전달하고, 그다음 로그를 기록합니다**. inner(차단/steer)가 반환하기 때문입니다
// 「이번 호출이 차단됨」, 로그 계층은 이 결과를 알아야 정확히 표시할 수 있습니다——
//
//	먼저 기록한 뒤 전달 → 로그에는 「이 도구를 호출하려 함」만 적히고, 실제 차단 여부는 추측임;
//	먼저 전달하고 나중에 기록 → 로그에 바로 BLOCKED로 표시됩니다.
//
// 그리고 「차단됨」의 판단 기준은 반드시 【플랫폼 자체의 차단 결정】이어야 하며, 출력에 403/denied가 나타나는 것이 아닙니다
// 이런 문구—실측으로 취약점 보고서를 생성하는 명령(출력에 취약점 설명 포함)이 blocked로 오판되었습니다.
func (h *toolLogHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	var (
		block   bool
		message string
		updated []byte
	)
	if h.inner != nil {
		block, message, updated = h.inner.PreToolUse(ctx, name, input)
	}
	tag := ""
	if block {
		tag = " BLOCKED"
	}
	log.Printf("%s → %s%s %s", h.prefix(ctx), name, tag, summarizeToolInput(name, input))
	return block, message, updated
}

// PostToolUse는 도구 호출 한 번의 결과를 기록합니다.
func (h *toolLogHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	h.logPost(ctx, name, input, result, isErr)
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
}

// Stop은 한 번의 run 마무리를 기록합니다.
func (h *toolLogHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	h.logStop(ctx, messages)
	if h.inner != nil {
		return h.inner.Stop(ctx, messages)
	}
	return false, nil, ""
}

// --- 로그 줄 ---
func (h *toolLogHooks) prefix(ctx context.Context) string {
	ri := RunInfoFrom(ctx)
	kind := ri.Kind
	if kind == "" {
		kind = h.kind
	}
	p := "[tool] " + kind
	if h.label != "" {
		p += " " + h.label
	}
	switch {
	case ri.TaskID != 0:
		p += " task=" + strconv.FormatInt(ri.TaskID, 10)
	case ri.SessionID != "":
		p += " session=" + shortID(ri.SessionID)
	}
	if ri.ExplorationID != 0 {
		p += " exp=" + strconv.FormatInt(ri.ExplorationID, 10)
	}
	if ri.IntentID != 0 {
		p += " intent=#" + strconv.FormatInt(ri.IntentID, 10)
	}
	return p
}

func (h *toolLogHooks) logPost(ctx context.Context, name string, input, result []byte, isErr bool) {
	log.Printf("%s ← %s %s out=%dB", h.prefix(ctx), name, classifyToolResult(name, result, isErr), len(result))
}

// logStop은 마무리 줄을 기록합니다: 마지막 어시스턴트 턴에 본문/도구 호출이 있었는지 여부. 이는 구분하기 위한
// '정상 완료', '공회전 종료', '모델 오류'의 일차 신호.
func (h *toolLogHooks) logStop(ctx context.Context, messages []llm.Message) {
	var textLen int
	var tools int
	for i := len(messages) - 1; i >= 0; i-- {
		m := messages[i]
		if m.Role != llm.RoleAssistant {
			continue
		}
		textLen = len(strings.TrimSpace(m.Text()))
		tools = len(m.ToolUses())
		break
	}
	log.Printf("%s ⏹ stop text=%dB tools=%d msgs=%d", h.prefix(ctx), textLen, tools, len(messages))
}

// --- 도구 입력/결과 요약 ---

// summarizeToolInput은 도구 입력 인자의 한 줄 요약을 제공합니다. 명령은 첫 줄만 취하고(앞쪽 공백 제거) 길이를 제한합니다,
// 전체 여러 줄 스크립트를 journal에 통째로 넣지 않기.
func summarizeToolInput(name string, input []byte) string {
	if len(input) == 0 {
		return ""
	}
	switch name {
	case "Bash":
		var in struct {
			Command string `json:"command"`
		}
		if json.Unmarshal(input, &in) == nil && in.Command != "" {
			return cmdHead(in.Command)
		}
	case "record_fact", "report_finding", "insert_assets", "record_asset":
		var in struct {
			Type  string `json:"type"`
			Title string `json:"title"`
			Kind  string `json:"kind"`
			Name  string `json:"name"`
		}
		if json.Unmarshal(input, &in) == nil {
			var bits []string
			for _, s := range []string{in.Type, in.Kind, in.Name, in.Title} {
				if s != "" {
					bits = append(bits, trunc(s, 48))
				}
			}
			if len(bits) > 0 {
				return strings.Join(bits, " ")
			}
		}
	}
	// 폴백: 전체 JSON을 한 줄로 압축하고 길이를 제한합니다. 빈 객체/빈 배열은 정보가 없으므로 "{}" 대신 빈 문자열을 반환합니다.
	s := strings.Join(strings.Fields(string(input)), " ")
	if s == "{}" || s == "[]" {
		return ""
	}
	return trunc(s, 96)
}

// cmdHead는 명령의 첫 줄을 취하며 최대 96자로 제한됩니다.
func cmdHead(cmd string) string {
	line := cmd
	if i := strings.IndexAny(line, "\r\n"); i >= 0 {
		line = line[:i]
	}
	return trunc(strings.TrimSpace(line), 96)
}

// 활동 로그/도구 요약은 명령줄 원문을 유지합니다(v0.4.37: 퍼스트파티 증거는 추적 가능해야 하며, 더 이상 마스킹하지 않음).

func trunc(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func shortID(s string) string {
	if len(s) <= 8 {
		return s
	}
	return s[:8]
}

// reToolBlocked는 '대상 측 차단'의 전형적 표현(WAF/403/캡차/속도 제한)을 식별합니다. guard의
// 귀인 정규식은 동일 출처이나, 여기서는 태깅에만 쓰이고 의사결정에는 관여하지 않음.
var reToolBlocked = regexp.MustCompile(`(?i)\b(403|forbidden|waf|blocked|rate.?limit|429|captcha|denied|too many requests)\b`)

// platformBlockMarker는 플랫폼 차단 메시지의 고정 접두사입니다(guard.systemBlockMessage 참고).
// 이것이 나타나면 = 이번 호출이 POJUN 자체에서 차단된 것이며, 대상 측 WAF와는 별개입니다.
const platformBlockMarker = "[POJUN 플랫폼 관리·비목표 방어]"

// classifyToolResult는 도구 결과를 하나의 분류 레이블로 압축합니다.
//
// 의미 계층을 구분하고 섞지 말 것:
//   - blocked: 플랫폼이 **직접** 이번 호출을 차단했습니다. 판단 기준은 POJUN의 고정 접두사로, 정확하고 신뢰할 수 있습니다.
//     (PreToolUse 줄은 BLOCKED로 표시되며, 여기는 안전장치입니다—이론상 차단된 호출에는 post 줄이 없습니다.)
//   - waf: 출력에 WAF/403/denied 표현이 나타나며, **Bash에만 적용됩니다**. Bash는 타깃을 공격하며,
//     명령 출력의 403은 대상에 의해 막혔다는 뜻입니다——planner가 원인 분석에 쓰는 유용한 신호입니다.
//     하지만 데이터 도구(list_findings/list_assets)의 출력에 403/denied가 나타나는 것은 흔히 단지
//     **취약점 설명 자체**—실측에서 30KB 취약점 목록과 취약점 보고서 한 부가 모두 오판된 적이 있습니다.
//   - error: 도구 실행 오류.
//   - ok: 나머지.
//
// waf를 blocked에 포함하지 않는 이유: 실제 측정된 「취약점 보고서 생성」 명령(출력에 취약점 설명 포함)
// blocked로 판정되는 것과 '플랫폼에서 차단됨'은 완전히 다른 의미입니다——전자는 정상 작업이고, 후자는
// 플랫폼에서 관리됩니다. 섞으면 blocked 카운트가 완전히 의미를 잃습니다.
func classifyToolResult(name string, result []byte, isErr bool) string {
	s := string(result)
	if isErr {
		return "error"
	}
	if strings.Contains(s, platformBlockMarker) {
		return "blocked"
	}
	if name == "Bash" && reToolBlocked.MatchString(s) {
		return "waf"
	}
	return "ok"
}
