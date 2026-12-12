package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/guard"
	"github.com/chu0119/pojun/honeyguard"
	"github.com/chu0119/pojun/intercept"
	"github.com/chu0119/pojun/llmrec"
)

// judgeWorkerLane is the usage-ledger "worker" label for intercept fallback-judge
// calls, so judge spend can be queried apart from the worker/planner/main lanes.
const judgeWorkerLane = "judge"

// honeypotGuard returns a guard wired with the manager's interceptor plus the
// honeypot countermeasure policy (issue #118), read from environment variables
// (POJUN_HONEYPOT_GUARD / POJUN_HONEYPOT_MODE / POJUN_HONEYPOT_QUARANTINE_MODE).
// Used by both chat and task runtimes so every agent lane gets the same floor.
func honeypotGuard(ic *intercept.Interceptor) *guard.Guard {
	g := guard.NewWithInterceptor(ic)
	g.SetHoneypotPolicy(honeyguard.PolicyFromEnv())
	return g
}

// chatGuard returns a guard wired with the manager's interceptor, used for chat
// conversations. Called once per applyLLM so a new LLM config always gets a fresh guard.
func (s *Server) chatGuard() *guard.Guard {
	return honeypotGuard(s.m.interceptor)
}

// wireInterceptReviewer installs the LLM fallback judge into the interceptor. The
// judge runs only on tool calls that matched no rule (see intercept.Judge). It
// resolves the configured judge profile (0 → active/default), builds a provider,
// runs a one-shot JSON classification with an explanation for every verdict.
func (s *Server) wireInterceptReviewer() {
	s.m.interceptor.SetReviewer(func(ctx context.Context, profileID int64, prompt string, input intercept.ReviewInput) (intercept.Decision, error) {
		if profileID == 0 {
			if p, err := s.m.pg.ActiveProfile(); err == nil && p != nil {
				profileID = p.ID
			}
		}
		if profileID == 0 {
			return intercept.Decision{}, fmt.Errorf("사용 가능한 판정 모델이 구성되지 않았습니다")
		}
		prov, _, ok := s.providerForProfile(profileID)
		if !ok {
			return intercept.Decision{ProfileID: profileID}, fmt.Errorf("판정 모델 profile %d 사용 불가", profileID)
		}
		// Tag this call's usage as the "judge" lane so the config page can report
		// how much the fallback approval has spent, separate from model profiles.
		ctx = llmrec.WithWorker(ctx, judgeWorkerLane)
		text, err := reviewCompletion(ctx, prov, prompt, input)
		if err != nil {
			return intercept.Decision{ProfileID: profileID}, err
		}
		v := intercept.ParseVerdict(text)
		if v.Action == "" {
			// 모델 원본 응답을 일부 잘라 오류에 넣습니다: 파싱 실패 시에는 「형식 무효」 네 글자만
			// 도저히 문제를 찾을 수 없습니다(세 구간이 빠졌나? 구분자가 잘못됐나? 아니면 max_tokens로 잘렸나?).
			//
			// 두 가지 '파싱 실패'는 구분해서 봐야 합니다:
			//   - 응답이 비어 있음: 사고가 예산을 다 태워 본문은 한 글자도 나오지 못함(긴 명령에서 흔함).
			//   - 응답이 `{"decision":"al`로 잘림: JSON이 완성되지 않았으며, 이 또한 예산 부족입니다.
			// 둘 다 같은 해법을 가리킨다: 예산을 충분히 주기 + 예산을 올려 재시도. 위의
			// streamCollectTextBudget는 이미 '빈 응답' 상황을 처리함; 여기서 추가로 보완
			// 「내용은 있지만 파싱되지 않음」의 예산 상향 재시도.
			if retryText, retryErr := reviewCompletionEscalate(ctx, prov, prompt, input, text); retryErr == nil {
				text = retryText
				v = intercept.ParseVerdict(text)
			}
		}
		if v.Action == "" {
			return intercept.Decision{ProfileID: profileID},
				fmt.Errorf("모델 판정 형식이 유효하지 않습니다(decision + 3단 comment 필요): 원본 응답 %.400q", text)
		}
		return intercept.Decision{Action: v.Action, Message: v.Reason, ProfileID: profileID}, nil
	})
}

// reviewCompletionEscalate는 「내용은 있지만 판정을 파싱할 수 없을 때」 더 높은 예산으로 한 번 재시도합니다.
// 일반적인 경우는 JSON이 절반쯤 기록되다 max_tokens로 잘리는 상황입니다(`{"decision":"al`).
func reviewCompletionEscalate(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput, first string) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	for _, b := range judgeRetryBudgets {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		text, err := oneCompletion(ctx, prov, prompt, string(user), b)
		if err != nil {
			return "", err
		}
		if intercept.ParseVerdict(text).Action != "" {
			return text, nil
		}
	}
	return first, nil
}

func reviewCompletion(ctx context.Context, prov llm.Provider, prompt string, input intercept.ReviewInput) (string, error) {
	user, err := json.Marshal(input)
	if err != nil {
		return "", err
	}
	return streamCollectText(ctx, prov, prompt, string(user))
}

// streamCollectText runs a single non-streaming-style completion (low
// temperature, bounded output) and returns the concatenated text.
//
// thinking 처리: 원래 여기서 Thinking:"disabled"로 하드코딩되어, MiniMax-M3.1 같은
// **adaptive thinking을 강제로 요구**하는 모델은 업스트림에서 바로 거부됨(400 "requires adaptive
// thinking; thinking.type=disabled is not allowed")——그래서 판정이 100% 실패했고, 실패
// 정책이 기본 allow이면 이 관문이 완전히 무효가 된다.
//
// 이제 기본적으로 thinking 필드를 【보내지 않습니다】(빈 문자열 = 모델/게이트웨이가 자체 기본값을 따르게 함),
// profile의 thinking_type 설정에 따라 결정되며, 명시적으로 설정된 경우에만 포함됩니다.
//
// max_tokens는 충분히 줘야 합니다: 사고를 켠 모델은 사고 내용을 출력 할당량에 포함하므로, **사고와 본문
// 동일한 예산**을 공유합니다. 실측상 긴 명령(수백~수천 자의 shell 스크립트)은 2048 예산에서
// 사고가 소진되고 본문이 비어 있음(판정 기록에는 「원본 응답 ""」로 표시); 짧은 명령은 2048이면 충분.
// 그래서 여기서는 한 번에 32768을 주고, 본문이 비어 있을 때는 **예산을 단계적으로 올려 재시도**합니다—
// 약간의 할당량을 더 쓰더라도 예산 부족 때문에 이 관문이 조용히 무효화되게 해서는 안 됩니다.
func streamCollectText(ctx context.Context, prov llm.Provider, system, user string) (string, error) {
	return streamCollectTextBudget(ctx, prov, system, user, judgeMaxTokens)
}

// judgeMaxTokens는 판정의 출력 예산입니다(사고+본문 공용).
//
// 32768의 유래: 동일 모델을 긴 명령에 적용한 실측에서 2048은 '사고 소진, 본문 비어 있음'이 됩니다,
// 짧은 명령은 2048이면 충분합니다. 예산을 충분히 주면 긴 명령도 3단 구성 JSON을 정상적으로 생성합니다.
const judgeMaxTokens = 32768

// judgeRetryBudgets는 본문이 비어 있을 때의 재시도 예산 단계입니다.
//
// 왜 계단식이 필요한가: 빈 본문의 원인은 명령 길이에 따라 달라집니다(입력이 길수록, 생각이 길수록), 고정 예산
// 항상 부족하거나, 짧은 명령에 과도하게 낭비됩니다. 예산을 단계적으로 올리면 긴 명령도 결과를 낼 수 있고,
// 짧은 명령의 할당량이 불필요하게 늘어나지도 않습니다.
//
// 주의: 계단은 **엄격히 커야** 합니다. 최초 예산은 32768이므로 계단은 65536부터 시작합니다,
// 그렇지 않으면 첫 재시도에서 같은 예산으로 다시 질의해 왕복 한 번을 낭비합니다.
var judgeRetryBudgets = []int{65536, 131072}

// streamCollectTextBudget은 지정된 예산으로 한 번의 응답을 가져옵니다. 본문이 비어 있으면 단계적으로 예산을 올려 재시도합니다.
func streamCollectTextBudget(ctx context.Context, prov llm.Provider, system, user string, budget int) (string, error) {
	var last string
	for i, b := range append([]int{budget}, judgeRetryBudgets...) {
		if i > 0 {
			// 재시도 전에 ctx에 아직 예산이 있는지 먼저 확인합니다: 판정에는 독립 타임아웃이 있습니다(기본 90s),
			// 긴 명령은 원래 느리니, 어차피 시간 초과될 재시도에 시간을 쓰지 마세요.
			if ctx.Err() != nil {
				return last, ctx.Err()
			}
		}
		text, err := oneCompletion(ctx, prov, system, user, b)
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(text) != "" {
			return text, nil
		}
		last = text
	}
	return last, nil
}

// oneCompletion은 예산이 포함된 완료 요청을 한 번 보내고, 이어 붙인 텍스트를 반환합니다.
func oneCompletion(ctx context.Context, prov llm.Provider, system, user string, maxTokens int) (string, error) {
	temp := 0.0
	req := llm.CompletionRequest{
		System:      []string{system},
		Messages:    []llm.Message{llm.UserText(user)},
		MaxTokens:   maxTokens,
		Temperature: &temp,
	}
	var sb strings.Builder
	for ev, err := range prov.Stream(ctx, req) {
		if err != nil {
			return "", err
		}
		if ev.Type == llm.SETextDelta {
			sb.WriteString(ev.Text)
		}
	}
	return sb.String(), nil
}

// --- intercept rule CRUD ---

func (s *Server) interceptListRules(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	rules, err := pg.ListInterceptRules()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if rules == nil {
		rules = []db.InterceptRule{}
	}
	writeJSON(w, 200, map[string]any{"rules": rules})
}

func (s *Server) interceptCreateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := buildInterceptRuleInput(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.CreateInterceptRule(in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptUpdateRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req interceptRuleReq
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateInterceptRuleReq(req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := buildInterceptRuleInput(req)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rule, err := pg.UpdateInterceptRule(id, in)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, rule)
}

func (s *Server) interceptDeleteRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	if err := pg.DeleteInterceptRule(id); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"deleted": id})
}

func (s *Server) interceptToggleRule(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad rule id")
		return
	}
	var req struct {
		Enabled bool `json:"enabled"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := pg.ToggleInterceptRule(id, req.Enabled); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	s.m.interceptor.Invalidate()
	writeJSON(w, 200, map[string]any{"ok": true, "enabled": req.Enabled})
}

// --- pending (ask) ---

func (s *Server) interceptListPending(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	pending, err := pg.ListPendingIntercepts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if pending == nil {
		pending = []db.InterceptPending{}
	}
	writeJSON(w, 200, map[string]any{"pending": pending})
}

func (s *Server) interceptGetOne(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	p, err := pg.GetInterceptPending(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if p == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) interceptListTaskItems(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	taskID := r.PathValue("taskID")
	if taskID == "" {
		writeErr(w, 400, "bad task id")
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListTaskIntercepts(taskID)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListTaskInterceptsPage(taskID, page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func (s *Server) interceptHistory(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	q := r.URL.Query()
	filter, err := interceptFilterParams(q)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if q.Get("page") == "" && q.Get("size") == "" && filter == (db.InterceptApprovalFilter{}) {
		items, err := pg.ListAllIntercepts(200)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if items == nil {
			items = []db.InterceptApprovalRow{}
		}
		writeJSON(w, 200, map[string]any{"items": items, "total": len(items)})
		return
	}
	page, size := interceptPageParams(q)
	items, total, err := pg.ListAllInterceptsPage(page, size, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if items == nil {
		items = []db.InterceptApprovalRow{}
	}
	writeJSON(w, 200, map[string]any{"items": items, "total": total, "page": page, "page_size": size})
}

func interceptFilterParams(q url.Values) (db.InterceptApprovalFilter, error) {
	filter := db.InterceptApprovalFilter{Status: q.Get("status"), DecisionSource: q.Get("decision_source")}
	switch filter.Status {
	case "", "pending", "allowed", "denied", "timeout":
	default:
		return filter, fmt.Errorf("status는 pending, allowed, denied 또는 timeout이어야 합니다")
	}
	switch filter.DecisionSource {
	case "", "model", "rule", "unknown":
	default:
		return filter, fmt.Errorf("decision_source는 model, rule 또는 unknown이어야 합니다")
	}
	return filter, nil
}

func interceptPageParams(q url.Values) (int, int) {
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	if page < 1 {
		page = 1
	}
	if size < 1 {
		size = 20
	}
	if size > 100 {
		size = 100
	}
	return page, size
}

func (s *Server) interceptDecide(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad pending id")
		return
	}
	var req struct {
		Decision string `json:"decision"` // "allowed" | "denied"
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Decision != "allowed" && req.Decision != "denied" {
		writeErr(w, 400, "decision은 allowed 또는 denied여야 합니다")
		return
	}
	if err := s.m.interceptor.Decide(id, req.Decision == "allowed"); err != nil {
		if errors.Is(err, intercept.ErrAlreadyDecided) {
			writeErr(w, 409, err.Error())
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- tool-config (전역 도구 인터셉트 범위) ---

// interceptGetToolConfig returns the list of tool names that are currently
// configured to enter the intercept rule system.
func (s *Server) interceptGetToolConfig(w http.ResponseWriter, r *http.Request) {
	tools, err := s.m.interceptor.GetEnabledTools()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"enabled_tools": tools})
}

// interceptSetToolConfig replaces the list of tool names that should enter
// the intercept rule system.
func (s *Server) interceptSetToolConfig(w http.ResponseWriter, r *http.Request) {
	var req struct {
		EnabledTools []string `json:"enabled_tools"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.EnabledTools == nil {
		req.EnabledTools = []string{}
	}
	if err := s.m.interceptor.SetEnabledTools(req.EnabledTools); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// --- LLM fallback judge config (전역 모델 폴백) ---

// interceptGetJudgeConfig returns the resolved judge configuration. Prompt is the
// effective prompt (built-in template when unset), so the UI can prefill it.
func (s *Server) interceptGetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.m.interceptor.GetJudgeConfig())
}

// interceptSetJudgeConfig persists the judge configuration.
func (s *Server) interceptSetJudgeConfig(w http.ResponseWriter, r *http.Request) {
	var req intercept.JudgeConfig
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	switch req.FailAction {
	case "allow", "ask", "deny":
	default:
		writeErr(w, 400, "fail_action은 allow, ask 또는 deny여야 합니다")
		return
	}
	switch req.AskTimeoutAction {
	case "allow", "deny":
	default:
		writeErr(w, 400, "ask_timeout_action은 allow 또는 deny여야 합니다")
		return
	}
	if err := s.m.interceptor.SetJudgeConfig(req); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}

// interceptJudgeUsage returns the fallback judge's cumulative token spend plus a
// recent daily series, for the config page. ?days bounds the daily series (default 30).
func (s *Server) interceptJudgeUsage(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, db.JudgeUsage{Daily: []db.JudgeDayUsage{}})
		return
	}
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	usage, err := pg.JudgeUsageStats(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, usage)
}

// --- helpers ---

type interceptRuleReq struct {
	Name        string `json:"name"`
	Enabled     bool   `json:"enabled"`
	Priority    int    `json:"priority"`
	MatchTarget string `json:"match_target"`
	MatchType   string `json:"match_type"`
	// ToolScope는 이 규칙이 적용되는 도구 이름 목록이다; 기본값(nil)은 수정하지 않음을, 빈 배열은 도구 제한 없음을 의미한다.
	// 포인터로 '전달 안 됨'과 '빈 배열 전달됨'을 구분하세요——그렇지 않으면 구 클라이언트가 규칙을 편집할 때 범위가 조용히 비워집니다.
	ToolScope      *[]string `json:"tool_scope"`
	Pattern        string    `json:"pattern"`
	Action         string    `json:"action"`
	Message        string    `json:"message"`
	TimeoutEnabled bool      `json:"timeout_enabled"`
	TimeoutSeconds int       `json:"timeout_seconds"`
	TimeoutAction  string    `json:"timeout_action"`
}

const (
	maxInterceptToolScopeItems = 32
	maxInterceptToolScopeLen   = 128
)

// normalizeInterceptToolScope trims, de-duplicates and bounds the tool list.
// 원래 순서를 유지하고, 빈 항목은 버리지 않고 바로 오류를 냅니다—조용히 버리면 작성자가 규칙이 도구를 제한했다고 오해할 수 있습니다.
func normalizeInterceptToolScope(in []string) ([]string, error) {
	if len(in) > maxInterceptToolScopeItems {
		return nil, fmt.Errorf("tool_scope 최대 %d개 항목", maxInterceptToolScopeItems)
	}
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, raw := range in {
		s := strings.TrimSpace(raw)
		if s == "" {
			return nil, fmt.Errorf("tool_scope에 빈 항목이 포함될 수 없습니다")
		}
		if len(s) > maxInterceptToolScopeLen {
			return nil, fmt.Errorf("tool_scope 단일 항목 최대 %d자", maxInterceptToolScopeLen)
		}
		if seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out, nil
}

// buildInterceptRuleInput는 요청 본문을 db 계층 입력 파라미터로 변환하고, tool_scope도 함께 정규화합니다.
// 두 handler(create/update)가 공유하도록 하여, 검증 로직을 각각 작성한 뒤 달라지는 것을 방지합니다.
func buildInterceptRuleInput(req interceptRuleReq) (db.InterceptRuleInput, error) {
	in := db.InterceptRuleInput{
		Name:           req.Name,
		MatchTarget:    req.MatchTarget,
		MatchType:      req.MatchType,
		Pattern:        req.Pattern,
		Action:         req.Action,
		Message:        req.Message,
		Priority:       req.Priority,
		Enabled:        req.Enabled,
		TimeoutEnabled: req.TimeoutEnabled,
		TimeoutSeconds: req.TimeoutSeconds,
		TimeoutAction:  req.TimeoutAction,
	}
	if req.ToolScope == nil {
		return in, nil // 전달되지 않음 → 수정하지 않음(Update 시 저장된 값 유지)
	}
	scope, err := normalizeInterceptToolScope(*req.ToolScope)
	if err != nil {
		return in, err
	}
	// match_target=tool_name 규칙은 원래 도구 이름으로 매칭되므로, 도구 목록을 추가로 제한하는 것은 의미가 없습니다,
	// 또한 '규칙이 결국 누구에게 적용되는가'에 두 가지 진실이 생기므로 바로 거부합니다.
	if req.MatchTarget == "tool_name" && len(scope) > 0 {
		return in, fmt.Errorf("match_target=tool_name 규칙은 도구 이름으로 매칭되며 tool_scope를 추가로 제한할 수 없음")
	}
	in.ToolScope, in.ToolScopeSet = scope, true
	return in, nil
}

func validateInterceptRuleReq(req interceptRuleReq) error {
	if req.Name == "" {
		return fmt.Errorf("name은 비워 둘 수 없습니다")
	}
	switch req.MatchTarget {
	case "tool_name", "tool_input":
	default:
		return fmt.Errorf("match_target은(는) tool_name 또는 tool_input이어야 합니다")
	}
	switch req.MatchType {
	case "string", "regex":
	default:
		return fmt.Errorf("match_type은 string 또는 regex여야 합니다")
	}
	if req.Pattern == "" {
		return fmt.Errorf("pattern은 비어 있을 수 없습니다")
	}
	switch req.Action {
	case "allow", "deny", "ask", "judge":
	default:
		return fmt.Errorf("action은 allow, deny, ask 또는 judge여야 함")
	}
	if req.MatchType == "regex" {
		if _, err := regexp.Compile(req.Pattern); err != nil {
			return fmt.Errorf("pattern이(가) 유효한 정규식이 아닙니다: %w", err)
		}
	}
	// timeout_action은 반드시 허용 집합 안에 있어야 합니다.
	//
	// 이 필드는 이제 **정말로 적용됩니다**(2026-10-22부터 규칙 자체의 timeout 선언이 우선
	// 전역 judge 설정에), 그래서 더 이상 DB에 저장되는 문자열일 뿐이 아닙니다: 임의의 값을 써넣으면
	// 「타임아웃 후 허용인지 거부인지」를 미정의 동작으로 만들게 된다——판정할 때
	// `dec.TimeoutAction == "allow"`는 "allow"가 아닌 모든 값을 거부로 처리합니다,
	// 반면 UI에는 그 잘못 작성된 문자열이 표시됩니다.
	switch req.TimeoutAction {
	case "allow", "deny":
	default:
		return fmt.Errorf("timeout_action은 allow 또는 deny여야 합니다")
	}
	if req.TimeoutEnabled && req.TimeoutSeconds <= 0 {
		return fmt.Errorf("타임아웃 활성화 시 timeout_seconds는 양수여야 합니다")
	}
	return nil
}

func (s *Server) interceptDetail(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	detail, err := pg.GetInterceptDetail(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if detail == nil {
		writeErr(w, 404, "not found")
		return
	}
	writeJSON(w, 200, detail)
}

// The navigation endpoint returns only the original call and its paired result.
func (s *Server) interceptExecution(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok || id <= 0 {
		writeErr(w, 400, "bad approval id")
		return
	}
	target, err := pg.GetInterceptExecution(id)
	if errors.Is(err, db.ErrInterceptTaskDeleted) || errors.Is(err, db.ErrInterceptSessionDeleted) {
		writeErr(w, http.StatusGone, err.Error())
		return
	}
	if errors.Is(err, db.ErrInterceptExecutionUnavailable) {
		writeErr(w, 409, err.Error())
		return
	}
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if target == nil {
		// Conversation deletion cascades approval rows. A stale source link still
		// carries its conversation ID, allowing a precise message without retaining
		// deleted conversations or changing their deletion semantics.
		if convID, parseErr := strconv.ParseInt(r.URL.Query().Get("conversation"), 10, 64); parseErr == nil && convID > 0 {
			conv, getErr := pg.GetConversation(convID)
			if getErr != nil {
				writeErr(w, 500, getErr.Error())
				return
			}
			if conv == nil {
				writeErr(w, http.StatusGone, "대화가 삭제되었습니다")
				return
			}
		}
		writeErr(w, 404, "승인 기록이 삭제되었거나 존재하지 않습니다")
		return
	}
	writeJSON(w, 200, map[string]any{"conversation_id": target.ConversationID, "task_id": target.TaskID, "session": target.Session, "seq": target.Seq, "items": activityDTOs(target.Items)})
}
