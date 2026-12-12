package agent

import (
	"bytes"
	"context"
	"fmt"
	"text/template"
	"time"
	"unicode/utf8"
)

// PromptOverride, if set, returns the stored system-prompt template for an agent
// key and whether one exists. The server wires it to the PG agent_prompts table.
// When nil or no override exists, agents use their built-in default prompt — so
// behavior is identical until a user edits a prompt in the UI.
var PromptOverride func(agentKey string) (string, bool)

// Prompt-variable structs — fields mirror each agent's catalog (docs §5a) so a
// user template referencing a catalog variable renders; referencing anything else
// fails template execution and falls back to the built-in default.
type PlannerVars struct{ Goal, Scope, AssetSummary, DataDir, Now string }
type WorkerVars struct{ ProxyAddr, WorkerName, DataDir, Now string }
type MainVars struct{ Goal, AssetSummary, FindingsSummary, DataDir, Now string }
type GoalsVars struct{ EngagementDescription, DataDir, Now string }

// nowStr is the server-local wall-clock string exposed as the universal {{.Now}}
// prompt variable. renderSystem runs on every agent turn/round, so this is fresh
// each run — a prompt can subtract it from a fixed start stamp to reason about
// elapsed time (e.g. a timed benchmark's "last N hours" window).
func nowStr() string { return time.Now().Format("2006-01-02 15:04:05 MST") }

// renderSystem은 agentKey에 대해 렌더링된 system-prompt BODY(구간 [A])를 반환합니다.
// Precedence: the DB-stored template (if any) over the built-in default template
// (def). BOTH are Go templates now — the built-in default is seeded into the DB
// verbatim, so the two paths render identically until a user edits the prompt.
// Rendering always runs (def used to be pre-substituted plain text; it is now a
// {{.Var}} template like the DB one). On any render error we fall back to the
// default template, then to the raw default string — an agent never starts with a
// half-rendered prompt. Callers append the code-owned tail (trafficTool / 중간 산출물
// 출력 규약) AFTER this, so those can't be edited away via the DB body.
// SkillIndexBlock(v0.4.60, 호스트 주입): 해당 agent에 이미 바인딩된 skill 인덱스 블록을 추가합니다
// system prompt. 왜 반드시 prompt에 들어가야 하고 단순한 도구 설명이 아닌가: Skill은 메타 도구이고, 모델은
// 명시적으로 알림을 받으면 거의 스스로 호출하지 않음(실측 56k회 호출 중 Skill 트리거 8회, 작업 18은 0회
// ——당시 호스트 도구가 "설치했지만 활용하지 못함"과 같은 근본 원인이며, 해법도 같습니다: 목록을 system prompt에 넣는 것입니다).
// 빈 문자열 반환 = 해당 agent는 스킬이 연결되지 않아 블록을 추가하지 않음.
var SkillIndexBlock func(agentKey string) string

// ProfilePrompt is the LLM-profile-scoped prompt segment applied to an agent's
// system prompt when that profile is in effect for the agent. Text is plain text
// (never rendered as a Go template); Mode is "prepend", "append" or "replace".
type ProfilePrompt struct {
	Text      string
	Mode      string
	ProfileID int64
	// Source reports why this overlay is active: agent_binding | conversation_pin |
	// task_chain | global_profile | preview_override | agent_override. Empty = no overlay.
	Source string
}

// Active reports whether this overlay should be injected.
func (p ProfilePrompt) Active() bool {
	if p.Text == "" {
		return false
	}
	switch p.Mode {
	case "prepend", "append", "replace":
		return true
	}
	return false
}

type profilePromptCtxKey struct{}

// WithProfilePrompt attaches a per-run overlay to ctx. Chat and goals read it
// back; planner/worker/mainagent use per-instance resolvers because they are
// long-lived task objects, while a chat turn belongs to one conversation.
func WithProfilePrompt(ctx context.Context, p ProfilePrompt) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, profilePromptCtxKey{}, p)
}

// ProfilePromptFrom returns the overlay attached to ctx, or the zero value.
func ProfilePromptFrom(ctx context.Context) ProfilePrompt {
	if ctx == nil {
		return ProfilePrompt{}
	}
	if p, ok := ctx.Value(profilePromptCtxKey{}).(ProfilePrompt); ok {
		return p
	}
	return ProfilePrompt{}
}

func renderSystem(agentKey, def string, vars any) string {
	return renderSystemWith(agentKey, def, vars, ProfilePrompt{})
}

// renderSystemWith renders the editable body, the host-injected skill index and
// the optional profile-scoped prompt. Ordering:
//
//	prepend: [P] + body + skills
//	append:  body + skills + [P]
//	replace: [P] + skills        (the original body is dropped, skills/tails kept)
//
// Without an active overlay the output is byte-for-byte identical to before.
func renderSystemWith(agentKey, def string, vars any, pp ProfilePrompt) string {
	segs, _ := renderSystemSegments(agentKey, def, vars, pp)
	return JoinPromptSegments(segs)
}

// renderSystemSegments is renderSystemWith's segment form. It also reports a
// non-empty warning when the selected template failed to render and the built-in
// default was used instead. The runtime text is unchanged by the warning.
func renderSystemSegments(agentKey, def string, vars any, pp ProfilePrompt) ([]PromptSegment, string) {
	tmpl := def
	bodySource := "builtin_default"
	if PromptOverride != nil {
		if t, ok := PromptOverride(agentKey); ok && t != "" {
			tmpl = t
			bodySource = "db_template"
		}
	}
	rendered := def
	warning := ""
	if out, err := renderTmpl(tmpl, vars); err == nil {
		rendered = out
	} else if bodySource == "db_template" {
		if alt, altErr := renderTmpl(def, vars); altErr == nil {
			rendered = alt
			warning = "DB 프롬프트 템플릿 렌더링 실패, 내장 기본 본문으로 대체됨"
		} else {
			warning = "DB 프롬프트 템플릿과 내장 기본값 모두 렌더링 실패, 내장 기본 원문으로 폴백함"
		}
		bodySource = "builtin_default"
	} else {
		warning = "내장 기본 프롬프트 템플릿 렌더링에 실패하여 원문으로 대체했습니다"
	}

	skill := ""
	if SkillIndexBlock != nil {
		skill = SkillIndexBlock(agentKey)
	}

	var out []PromptSegment
	appendProfile := func(text string) {
		out = append(out, PromptSegment{
			Key: "profile_prompt", Title: "독립 프롬프트(LLM 구성)", Source: "profile_prompt",
			Present: true, Available: true, Text: text,
		})
	}
	bodySeg := PromptSegment{
		Key: "body", Title: "프롬프트 본문", Source: bodySource, Editable: true,
		Present: true, Available: true, Text: rendered,
	}
	skillSeg := PromptSegment{
		Key: "skill_index", Title: "스킬 빠른 참조(호스트 주입)", Source: "host",
		Gate: "이 Agent는 Skill에 바인딩되어 있습니다", Present: skill != "", Available: true,
	}
	if skill != "" {
		skillSeg.Text = "\n\n" + skill
	} else {
		skillSeg.Reason = "이 Agent는 Skill에 바인딩되지 않았습니다"
	}

	switch {
	case pp.Active() && pp.Mode == "replace":
		appendProfile(pp.Text)
		bodySeg.Present = false
		bodySeg.Text = ""
		bodySeg.OriginalChars = utf8.RuneCountInString(rendered)
		bodySeg.Reason = fmt.Sprintf("독립 프롬프트로 교체됨(원본 본문 %d자; 스킬 인덱스와 코드 하드 테일은 유지됨)", bodySeg.OriginalChars)
		out = append(out, bodySeg, skillSeg)
	case pp.Active() && pp.Mode == "prepend":
		appendProfile(pp.Text + "\n\n")
		out = append(out, bodySeg, skillSeg)
	default:
		out = append(out, bodySeg, skillSeg)
		if pp.Active() && pp.Mode == "append" {
			appendProfile("\n\n" + pp.Text)
		}
	}
	return out, warning
}

func renderTmpl(tmpl string, vars any) (string, error) {
	t, err := template.New("p").Option("missingkey=error").Parse(tmpl)
	if err != nil {
		return "", err
	}
	var b bytes.Buffer
	if err := t.Execute(&b, vars); err != nil {
		return "", err
	}
	return b.String(), nil
}
