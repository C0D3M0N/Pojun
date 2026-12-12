package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"iter"
	"log"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/llmrec"
)

type taskAgentBundle struct {
	runtime        *taskLLMRuntime // goal decomposition runtime
	plannerRuntime *taskLLMRuntime
	workerRuntime  *taskLLMRuntime
	mainRuntime    *taskLLMRuntime
	pl             *agent.Planner
	wk             *agent.Worker
	main           *agent.MainAgent
}

type llmAuditProfile struct {
	ID     int64  `json:"id"`
	Name   string `json:"name"`
	Format string `json:"format"`
	Model  string `json:"model"`
	// Effort/EffortSource are the EFFECTIVE values for the role that hit the
	// transition, resolved at emit time. Empty/absent means "not recorded" (e.g. a
	// manual task-level switch with no single role context) — readers must not
	// backfill from the current override.
	Effort       string `json:"effort,omitempty"`
	EffortSource string `json:"effort_source,omitempty"`
}

type llmTransitionAudit struct {
	AgentKey string           `json:"agent_key,omitempty"` // role that hit the transition
	Mode     string           `json:"mode"`                // automatic | manual | exhausted
	Reason   string           `json:"reason"`
	Previous *llmAuditProfile `json:"previous,omitempty"`
	Next     *llmAuditProfile `json:"next,omitempty"`
}

type llmActivityMetadata struct {
	LLMTransition llmTransitionAudit `json:"llm_transition"`
}

type taskLLMRuntime struct {
	s        *Server
	taskID   string
	agentKey string
	// pin > 0이면 이 runtime은 항상 해당 profile에서 실행됩니다(B10: 압축기 등 고정 용도의 시나리오),
	// agent 바인딩 및 작업 체인을 덮어씀; profile이 무효(삭제됨/key 없음)면 원래 체인으로 되돌아가 계속 실행.
	// 작업 체인의 페일오버 상태를 진행시키지 않고(바인딩 의미론), 체인 로테이션에도 참여하지 않습니다.
	pin int64
}

type taskLLMError struct {
	taskID         string
	chainExhausted bool
	cause          error
}

func (e *taskLLMError) Error() string {
	if e.chainExhausted {
		return fmt.Sprintf("task %s LLM profile chain exhausted: %v", e.taskID, e.cause)
	}
	return e.cause.Error()
}

func (e *taskLLMError) Unwrap() error { return e.cause }

func isTaskLLMRuntimeError(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target)
}

func isTaskLLMChainExhausted(err error) bool {
	var target *taskLLMError
	return errors.As(err, &target) && target.chainExhausted
}

// isQuotaExhaustedError is intentionally strict. A generic 429, auth error,
// network failure, or 5xx does not rotate providers; the response must explicitly
// identify quota, credits, billing balance, or payment exhaustion.
func isQuotaExhaustedError(err error) bool {
	return err != nil && agent.IsQuotaExhaustedMessage(err.Error())
}

type taskLLMSelection struct {
	task      *Task
	profileID int64
	revision  int64
	provider  llm.Provider
	// retry는 이번에 선택된 구성에서 해석된 재시도 매개변수입니다(profile 재정의 → 전역 정책 → 내장 기본값).
	// 같은 provider의 보안 윈도 재시도는 이를 따르므로, profile을 바꾸면 재시도 리듬도 달라집니다.
	retry agent.RetryConfig
}

type taskLLMStreamHooks struct {
	current    func() (taskLLMSelection, error)
	exhaust    func(taskLLMSelection, error) (db.TaskLLMTransition, error)
	transition func(taskLLMSelection, db.TaskLLMTransition, error)
	// withoutThinking은 **thinking.type 필드를 보내지 않는** 동등한 provider를 파싱합니다,
	// 「모델이 thinking 파라미터를 거부할 때」 다운그레이드 재시도용입니다(thinking_fallback.go 참조).
	//
	// 왜 필요한가: thinking 파라미터는 **provider 설정 계층**에서 주입됩니다 (llm.Config
	// .ThinkingType）은 llm.CompletionRequest에 없습니다——따라서 폴백은 요청 변경으로 해결할 수 없습니다,
	// provider 하나만 교체할 수 있습니다.
	//
	// nil = 다운그레이드 미지원(이때 2013은 평소대로 버블링됩니다).
	withoutThinking func() (llm.Provider, error)
}

// current resolves the provider this role runs on, by precedence:
// pinned profile (B10) → Agent 바인딩 → 작업 LLM 구성 체인 → 전역/환경 구성.
// pin은 바인딩과 같은 의미다: 할당량 오류는 작업 체인을 진행시키지 않는다. 바인딩은 작업 체인보다 우선한다: 특정 역할에 모델이 명시적으로 지정되면,
// 계속 해당 모델에서 실행합니다. 바인딩이 없거나 빌드에 실패할 때만 작업 체인으로 폴백하고, 작업 체인이 비어 있으면 전역 설정으로 다시 폴백합니다.
// 반환된 profile id는 작업 체인을 탈 때만 0이 아님 — streamTaskLLM은 이로써 할당량 오류 여부를 판단
// 작업의 장애 조치 상태를 진행해야 합니다(바인딩/전역 경로는 작업 체인 상태를 변경하지 않고 기존 의미를 유지합니다).
func (r *taskLLMRuntime) current() (taskLLMSelection, error) {
	// pin 측(B10 압축기 등 고정 용도): 지정된 profile이 유효하면 바로 반환하여 작업 상태를 생략합니다.
	// DB 읽기. profile이 무효(삭제됨/key 없음) → 아래의 원래 체인으로 돌아가 계속 실행하며, 강제 실패하지 않습니다.
	if r.pin > 0 {
		if prov, cfg, ok := r.s.providerForProfile(r.pin); ok {
			return taskLLMSelection{provider: prov, retry: cfg.Retry}, nil
		}
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return taskLLMSelection{}, err
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil {
		return taskLLMSelection{}, err
	}
	if pt == nil {
		return taskLLMSelection{}, fmt.Errorf("task %s not found", r.taskID)
	}
	r.s.syncTaskLLMState(pt)
	t, _ := r.s.m.Task(r.taskID)
	sel := taskLLMSelection{task: t, revision: pt.LLMChainRevision}
	if prov, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	if len(pt.LLMProfileIDs) > 0 {
		if pt.ActiveLLMProfileID == nil {
			return sel, &taskLLMError{taskID: r.taskID, chainExhausted: true, cause: errors.New("all selected profiles are quota exhausted")}
		}
		sel.profileID = *pt.ActiveLLMProfileID
		// Resolve this role's effort for the active profile: a failover to another
		// profile goes through this same branch and therefore re-resolves, never
		// carrying the previous profile's override over.
		prov, cfg, ok := r.s.providerForAgentProfile(r.agentKey, sel.profileID)
		if !ok {
			return sel, fmt.Errorf("LLM profile #%d is missing or invalid", sel.profileID)
		}
		sel.provider, sel.retry = prov, cfg.Retry
		return sel, nil
	}
	prov, cfg, ok := r.s.globalProviderForAgent(r.agentKey)
	if !ok {
		return sel, fmt.Errorf("task %s has no available fallback LLM provider", r.taskID)
	}
	sel.provider, sel.retry = prov, cfg.Retry
	return sel, nil
}

// activeCfg resolves the task's currently-active LLM config, mirroring current()'s
// source precedence (pin → agent binding → active chain profile → global). Read-only and
// best-effort: ok=false when nothing resolves, leaving the per-setting fallback to
// the caller. If failover switches profiles, the change takes effect on the next
// agent run (a fresh Session is built per run in captureRun).
func (r *taskLLMRuntime) activeCfg() (agent.Config, bool) {
	// pin 측(B10): current()의 pin 분기와 일치하며, 고정된 구성을 우선 사용합니다.
	if r.pin > 0 {
		if _, cfg, ok := r.s.providerForProfile(r.pin); ok {
			return cfg, true
		}
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return agent.Config{}, false
	}
	pt, err := r.s.m.pg.GetTask(taskNum)
	if err != nil || pt == nil {
		return agent.Config{}, false
	}
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg, true
	}
	if len(pt.LLMProfileIDs) > 0 && pt.ActiveLLMProfileID != nil {
		if _, cfg, ok := r.s.providerForAgentProfile(r.agentKey, *pt.ActiveLLMProfileID); ok {
			return cfg, true
		}
	}
	if _, cfg, ok := r.s.globalProviderForAgent(r.agentKey); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// nonStreaming reports whether the task's currently-active LLM source is set to
// non-streaming. Unresolvable → streaming (false), the safe default.
func (r *taskLLMRuntime) nonStreaming() bool {
	cfg, ok := r.activeCfg()
	return ok && !cfg.Stream
}

// vision reports whether the currently-active source accepts images. Unresolvable
// → false: view_image stays unavailable and no image is sent.
func (r *taskLLMRuntime) vision() bool {
	cfg, ok := r.activeCfg()
	return ok && cfg.Vision
}

// maxTokens returns the currently-active source's per-reply output cap.
// Unresolvable → 0, i.e. send no cap, matching the pre-setting behaviour.
func (r *taskLLMRuntime) maxTokens() int {
	cfg, _ := r.activeCfg() // 설정이 파싱되지 않았을 때는 영값 0이다
	return cfg.MaxTokens
}

func parseTaskID(id string) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil || n <= 0 {
		return 0, fmt.Errorf("invalid task id %q", id)
	}
	return n, nil
}

// streamHooks builds the failover/exhaustion callbacks shared by Stream and
// Complete: how to read the current profile selection, how to mark it quota
// exhausted, and how to emit a failover transition.
func (r *taskLLMRuntime) streamHooks() taskLLMStreamHooks {
	return taskLLMStreamHooks{
		current: r.current,
		exhaust: func(selection taskLLMSelection, cause error) (db.TaskLLMTransition, error) {
			taskNum, _ := parseTaskID(r.taskID)
			transition, err := r.s.m.pg.MarkTaskLLMProfileQuotaExhaustedAtRevision(taskNum, selection.profileID, selection.revision, cause.Error())
			if err != nil {
				return transition, err
			}
			if pt, getErr := r.s.m.pg.GetTask(taskNum); getErr == nil && pt != nil {
				r.s.syncTaskLLMState(pt)
			}
			return transition, nil
		},
		transition: func(selection taskLLMSelection, transition db.TaskLLMTransition, cause error) {
			r.s.emitTaskLLMTransition(selection.task, r.agentKey, transition, cause)
		},
		withoutThinking: r.withoutThinking,
	}
}

// configForSelection은 selection에 해당하는 LLM 설정을 해석합니다(current()와 우선순위 동일).
//
// current()는 provider만 내놓는다; 폴백 재시도는 **설정 자체**가 있어야 '없는' 대상을 재구성할 수 있다.
// thinking의 provider이므로 여기서도 같은 순서로 다시 파싱한다.
//
// agentKey를 빈 값으로 전달 = agent 바인딩 단계를 거치지 않음(호출자가 이미 바인딩 결과를 알고 있음).
func (s *Server) configForSelection(agentKey string, sel taskLLMSelection) (agent.Config, bool) {
	// 1) agent 바인딩
	if agentKey != "" {
		if prov, cfg, ok := s.agentBindingProvider(agentKey); ok && prov != nil {
			return cfg, true
		}
	}
	// 2) 작업 체인의 현재 profile
	if sel.profileID > 0 {
		if _, cfg, ok := s.providerForAgentProfile(agentKey, sel.profileID); ok {
			return cfg, true
		}
	}
	// 3) 전역
	if _, cfg, ok := s.globalProviderForAgent(agentKey); ok {
		return cfg, true
	}
	return agent.Config{}, false
}

// withoutThinking은 thinking.type 필드를 보내지 않는 동등한 provider를 파싱합니다.
//
// current()의 해석 경로(바인딩 → 작업 체인 → 전역)를 재사용하되, 해석된 설정의
// ThinkingType을 지운 뒤 provider를 재생성합니다. 재생성된 provider는 **provider 캐시에 들어가지 않습니다**
// ——이것은 이번 폴백 재시도에만 사용되며, 캐시에 저장되면 이후 모든 호출이 thinking 파라미터를 잃게 됩니다,
// 그건 사용자 설정을 몰래 바꾼 것과 같습니다.
//
// 동등한 설정을 얻을 수 없으면(해석 가능한 profile 없음) 오류를 반환하고, 호출자는 원래 오류를 그대로 전파.
func (r *taskLLMRuntime) withoutThinking() (llm.Provider, error) {
	sel, err := r.current()
	if err != nil {
		return nil, err
	}
	// current()는 이미 설정을 파싱했지만 provider만 넘겨줌; 여기서는 cfg 자체가 필요함
	// 그래야 재구성할 수 있습니다. 따라서 같은 우선순위로 설정을 한 번 더 파싱합니다.
	cfg, ok := r.s.configForSelection(r.agentKey, sel)
	if !ok {
		return nil, fmt.Errorf("LLM 구성을 해석할 수 없어 다운그레이드 재시도합니다(profile %d)", sel.profileID)
	}
	if cfg.ThinkingType == "" {
		// 애초에 thinking.type을 보내지 않았으므로——다운그레이드는 무의미, 호출자가 원래 오류를 그대로 전파하게 함.
		return nil, fmt.Errorf("현재 구성에서 thinking 매개변수를 전송하지 않아 다운그레이드할 수 없습니다")
	}
	cfg.SuppressThinking = true
	prov, err := cfg.NewProvider()
	if err != nil {
		return nil, err
	}
	return prov, nil
}

func (r *taskLLMRuntime) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return streamTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

// Complete is the non-streaming counterpart of Stream. A non-streaming call is
// atomic — it never delivers partial output — so every failure is safe to retry
// on the same provider or fail over to the next profile without risking
// duplicated model output or tool execution (the "committed" bookkeeping the
// streaming path needs is unnecessary here).
func (r *taskLLMRuntime) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	ctx = llmrec.WithTaskID(ctx, r.taskID)
	return completeTaskLLM(ctx, r.taskID, req, r.streamHooks())
}

func completeTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) (llm.Message, string, llm.Usage, error) {
	// thinking 폴백은 한 번만 수행(streamTaskLLM과 동일한 원리, thinking_fallback.go 참조).
	// 다운그레이드는 【provider 교체】이지 요청 변경이 아님 — thinking 파라미터는 provider 구성 계층에 있음.
	// downgradedFor는 다운그레이드가 어느 profile에 속하는지 기억: failover로 profile을 바꾼 뒤에는 반드시 버려야 함,
	// 그렇지 않으면 이전 profile의 cfg(이전 effort 포함)가 대상 profile로 넘어가 위반됩니다.
	// 「대상 설정에 따라 재해석」하는 규칙.
	downgradedProv, thinkingDowngraded, downgradedFor := llm.Provider(nil), false, int64(0)
	for {
		selection, err := hooks.current()
		if err != nil {
			return llm.Message{}, "", llm.Usage{}, err
		}
		if downgradedProv != nil && downgradedFor != selection.profileID {
			downgradedProv, thinkingDowngraded = nil, false
		}
		var (
			msg     llm.Message
			sr      string
			usage   llm.Usage
			callErr error
		)
		// 같은 provider 안전 창 재시도: 비스트리밍 호출은 전부 성공하거나 전부 실패하며, 부분 성공은 없습니다.
		// 중간에 이미 출력을 전달한 문제이므로, 어떤 일시적 실패도 그대로 재시도할 수 있습니다.
		retries, backoffOf := sameProviderRetryPolicy(selection.retry)
		for attempt := 0; ; attempt++ {
			prov := selection.provider
			if downgradedProv != nil {
				prov = downgradedProv
			}
			msg, sr, usage, callErr = prov.Complete(ctx, req)
			// 모델이 thinking 파라미터를 거부하면 → thinking을 보내지 않는 provider로 바꿔 한 번 재시도합니다.
			if callErr != nil && !thinkingDowngraded && ctx.Err() == nil &&
				hooks.withoutThinking != nil && isThinkingRejected(callErr) {
				alt, altErr := hooks.withoutThinking()
				if altErr == nil {
					thinkingDowngraded = true
					downgradedProv = alt
					downgradedFor = selection.profileID
					log.Printf("[task-llm] task %s 모델이 thinking 매개변수를 거부하여 thinking 없이 provider로 재시도합니다: %v", taskID, callErr)
					continue
				}
				log.Printf("[task-llm] task %s 모델이 thinking 파라미터를 거부했지만 다운그레이드할 수 없습니다(%v). 원래 오류로 처리합니다", taskID, altErr)
			}
			if callErr != nil && ctx.Err() == nil &&
				attempt < retries && isRetryableStreamError(callErr) {
				backoff := retryBackoffFor(callErr, attempt, backoffOf)
				log.Printf("[task-llm] task %s 비스트리밍 호출 실패, %v 후 동일 provider로 재시도 (%d/%d): %v",
					taskID, backoff, attempt+1, retries, callErr)
				if sleepCtx(ctx, backoff) {
					break // 백오프 중 ctx 취소 → 재시도 중지
				}
				continue
			}
			break
		}
		if callErr == nil {
			return msg, sr, usage, nil
		}
		// profileID=0: 명시적 체인이 비워졌습니다; 비할당량 오류: 그대로 전달. 둘 다 작업 failover 상태를 변경하지 않습니다.
		if selection.profileID == 0 || !isQuotaExhaustedError(callErr) {
			return llm.Message{}, "", llm.Usage{}, callErr
		}
		transition, markErr := hooks.exhaust(selection, callErr)
		if markErr != nil {
			return llm.Message{}, "", llm.Usage{}, fmt.Errorf("mark profile quota exhausted after %v: %w", callErr, markErr)
		}
		if transition.Advanced && !transition.Stale && hooks.transition != nil {
			hooks.transition(selection, transition, callErr)
		}
		if !transition.Stale && transition.NextProfileID == nil {
			return llm.Message{}, "", llm.Usage{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: callErr}
		}
		// 호출자에게 전달되는 출력이 없으므로, 다음 profile로 바꿔 동일한 논리 요청을 재생하는 것은 안전합니다.
	}
}

func streamTaskLLM(ctx context.Context, taskID string, req llm.CompletionRequest, hooks taskLLMStreamHooks) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		// thinking 폴백은 한 번만 수행: 모델이 thinking 매개변수를 거부하면 provider를 바꿔 재시도합니다.
		// 강등된 provider는 **동일한 profile**에만 유효하다; failover로 profile을 바꾸면
		// 반드시 이를 버려야 한다(downgradedFor). 그렇지 않으면 이전 profile의 cfg/effort가 그대로 넘어간다.
		cur := req
		downgradedProv, thinkingDowngraded, downgradedFor := llm.Provider(nil), false, int64(0)
		for {
			selection, err := hooks.current()
			if err != nil {
				yield(llm.StreamEvent{}, err)
				return
			}
			if downgradedProv != nil && downgradedFor != selection.profileID {
				downgradedProv, thinkingDowngraded = nil, false
			}
			committed := false
			var pending []llm.StreamEvent
			var streamErr error
			retries, backoffOf := sameProviderRetryPolicy(selection.retry)
			// 동일 provider 안전 창 내 재시도: committed 전(호출자에게 아직 어떤 출력도 전달되지 않음)
			// 일시적 실패는 그대로 재생할 수 있고, 모델 출력이나 도구 실행이 중복되지 않습니다. committed 이후,
			// ctx 취소 또는 결정성/할당량 오류면 빠져나와, 아래의 기존 패스스루/페일오버 로직에 맡깁니다.
			for attempt := 0; ; attempt++ {
				committed = false
				pending = nil
				streamErr = nil
				prov := selection.provider
				if downgradedProv != nil {
					prov = downgradedProv
				}
				for event, err := range prov.Stream(ctx, cur) {
					if err != nil {
						streamErr = err
						break
					}
					if !committed && !streamEventCommitsOutput(event) {
						pending = append(pending, event)
						continue
					}
					if !committed {
						for _, buffered := range pending {
							if !yield(buffered, nil) {
								return
							}
						}
						pending = nil
						committed = true
					}
					if !yield(event, nil) {
						return
					}
				}
				// 모델이 thinking 파라미터를 거부합니다(adaptive thinking 모델은 받지 않음
				// thinking.type=disabled）→ thinking을 보내지 않는 다른 provider로 한 번 재시도합니다.
				//
				// 왜 여기서 안전망을 두고 각 호출자가 스스로 조심하게 하지 않는가: 이 400은
				// POJUN에서는 이미 세 번 겪었습니다(판정/압축/우회 요약), 매번 어떤
				// 새 호출자가 thinking을 하드코딩했습니다. 통합 진입점에 두면 한 곳만 고쳐도 전역에 적용됩니다.
				//
				// 다운그레이드는 반드시 【provider 교체】여야 하며 요청 수정이 아닙니다: thinking 파라미터는 provider
				// 구성 계층(llm.Config.ThinkingType), llm.CompletionRequest 안에는 없음
				// ——첫 구현은 요청을 바꿨지만 조건이 항상 거짓이라 한 번도 트리거되지 않음(실측 2013에서 23회 발생
				// 그리고 강등 0회).
				//
				// 한 번만 폴백: provider를 교체한 후 같은 오류가 다시 나면 이 때문이 아니라는 의미,
				// 계속 재시도하는 것은 낭비일 뿐입니다.
				if streamErr != nil && !committed && !thinkingDowngraded &&
					ctx.Err() == nil && hooks.withoutThinking != nil && isThinkingRejected(streamErr) {
					alt, altErr := hooks.withoutThinking()
					if altErr == nil {
						thinkingDowngraded = true
						downgradedProv = alt
						downgradedFor = selection.profileID
						log.Printf("[task-llm] task %s 모델이 thinking 매개변수를 거부하여 thinking 없이 provider로 재시도합니다: %v", taskID, streamErr)
						continue
					}
					log.Printf("[task-llm] task %s 모델이 thinking 파라미터를 거부했지만 다운그레이드할 수 없습니다(%v). 원래 오류로 처리합니다", taskID, altErr)
				}
				if streamErr != nil && !committed && ctx.Err() == nil &&
					attempt < retries && isRetryableStreamError(streamErr) {
					backoff := retryBackoffFor(streamErr, attempt, backoffOf)
					log.Printf("[task-llm] task %s 제출 전 스트림 실패, %v 후 동일 provider로 재시도 (%d/%d): %v",
						taskID, backoff, attempt+1, retries, streamErr)
					if sleepCtx(ctx, backoff) {
						break // 백오프 중 ctx 취소 → 재시도 중지
					}
					continue
				}
				break
			}
			if streamErr == nil {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				return
			}
			// profileID=0 means the explicit chain was cleared while this stable task
			// bundle was still in use. Agent/global fallback errors follow the legacy
			// behavior and never mutate task failover state.
			if selection.profileID == 0 || !isQuotaExhaustedError(streamErr) {
				for _, buffered := range pending {
					if !yield(buffered, nil) {
						return
					}
				}
				yield(llm.StreamEvent{}, streamErr)
				return
			}
			transition, markErr := hooks.exhaust(selection, streamErr)
			if markErr != nil {
				cause := fmt.Errorf("mark profile quota exhausted after %v: %w", streamErr, markErr)
				if committed {
					// Output may already have driven tool execution. Report the persistence
					// failure, but classify it as router-handled so the worker does not
					// replay the entire intent and duplicate those side effects.
					yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, cause: cause})
				} else {
					yield(llm.StreamEvent{}, cause)
				}
				return
			}
			if transition.Advanced && !transition.Stale && hooks.transition != nil {
				hooks.transition(selection, transition, streamErr)
			}
			if committed || (!transition.Stale && transition.NextProfileID == nil) {
				yield(llm.StreamEvent{}, &taskLLMError{taskID: taskID, chainExhausted: transition.ChainExhausted, cause: streamErr})
				return
			}
			// No event reached the caller, so replaying the same logical request on
			// the next profile cannot duplicate model output or tool execution.
		}
	}
}

func streamEventCommitsOutput(event llm.StreamEvent) bool {
	// v0.4.96(내부 버전 v0.9.50): SEThinkingDelta는 커밋된 것으로 간주하지 않습니다——생각 증분이 유실되면
	// 재생성되며 재생은 무해함; 본문/도구 호출만 제출로 간주되며, thinking 후 스트림이 끊겨도 안전하게 재생할 수 있습니다.
	switch event.Type {
	case llm.SETextDelta, llm.SEToolInputJSON:
		return event.Text != ""
	case llm.SEToolUseStart, llm.SEMessageDelta, llm.SEMessageStop:
		return true
	default:
		return false
	}
}

// 제출 전 안전 윈도 내에서 동일 provider에 대한 【기본】 재시도 횟수. SDK의 doStream은 연결 수립만 재시도
// 단계(200을 받기 전); 스트림이 시작되면 중도 스트림 끊김 / overloaded / 스트림 내 429 등 일시적 장애가 곧바로
// model_error로 전파되며 재시도 없음. 단 하나의 token도 호출자에게 넘겨지지 않았다면(!committed), 재생
// 완전히 동일한 요청은 모델 출력이나 도구 부작용을 반복하지 않으므로, 여기서 동일 provider 백오프 재시도를 한 겹 추가한다,
// 이런 흔들림을 의도 전체 재실행 전에 차단합니다. LLM 설정 재시도로 덮어쓰거나 전역 재시도 정책으로 재작성할 수 있습니다.
const sameProviderStreamRetries = 2

// sameProviderRetryBackoff는 attempt번째 재시도 전의 【기본】 백오프(0.5s, 1s…, 최대 4s)입니다.
// SDK의 지수 그라디언트와 같은 스타일이지만 상한이 더 작아 worker의 종료/취소 응답을 지연시키지 않습니다.
// 변수 형태로 노출해 테스트에서 백오프를 0으로 설정하기 쉽게 함.
var sameProviderRetryBackoff = func(attempt int) time.Duration {
	return min(500*time.Millisecond*(1<<attempt), 4*time.Second)
}

// sameProviderRetryPolicy는 이번 호출에 사용할 동일 provider 재시도 파라미터 세트를 해석합니다: 설정에 횟수가 지정되어 있으면
// 설정값 사용(음수 = 이 계층 재시도 끔), 간격이 설정되면 지수 백오프를 고정 간격으로 바꾸고, 둘 다 설정되지 않았을 때
// 구성 가능으로 바꾸기 전과 바이트 단위로 일치한다.
func sameProviderRetryPolicy(r agent.RetryConfig) (retries int, backoff func(int) time.Duration) {
	retries, backoff = sameProviderStreamRetries, sameProviderRetryBackoff
	if r.StreamAttempts != 0 {
		retries = max(r.StreamAttempts, 0)
	}
	if r.StreamInterval > 0 {
		d := r.StreamInterval
		backoff = func(int) time.Duration { return d }
	}
	return retries, backoff
}

// retryBackoffFor는 일반 백오프 위에 429/레이트 리밋에 하한을 추가합니다.
//
// 공급업체의 429는 대개 “순간적 변동”이 아니라 동시성 슬롯이 꽉 찼거나 윈도별 과금 할당 한도입니다;
// 몇백 밀리초 뒤에도 분명 여전히 가득합니다——로컬 랩 10개 작업 실측: 같은 순간 30개 스트림이 deepseek로 몰리면,
// 워크스페이스 동시성 상한 20, 동일 provider 재시도가 0.3~1s 내 100% 다시 429가 되면 그저 쿼터만 낭비합니다.
// 여기서는 레이트 리밋 오류에 대해 2s/4s/8s… 백오프합니다(최대 30s). 슬롯이 해제될 시간을 확보합니다.
func retryBackoffFor(err error, attempt int, base func(int) time.Duration) time.Duration {
	d := base(attempt)
	if err == nil || !isRateLimitedError(err) {
		return d
	}
	if attempt > 3 {
		attempt = 3
	}
	floor := 2 * time.Second << attempt
	if floor > 30*time.Second {
		floor = 30 * time.Second
	}
	if floor > d {
		return floor
	}
	return d
}

// isRateLimitedError는 속도 제한 오류를 식별합니다: HTTP 429, rate_limit, 동시성 슬롯이 모두 찼습니다.
func isRateLimitedError(err error) bool {
	if err == nil {
		return false
	}
	s := strings.ToLower(err.Error())
	return strings.Contains(s, "status 429") ||
		strings.Contains(s, "rate_limit") || strings.Contains(s, "rate limit") ||
		strings.Contains(s, "too many requests") || strings.Contains(s, "concurrency limit")
}

// isRetryableStreamError는 「제출 전 스트림 실패」가 같은 provider에서 재생할 가치가 있는지 판단.
// 일시적인 전송 중단 / 공급자 과부하 / 속도 제한은 스스로 복구되므로 안전하게 재시도할 수 있습니다. 반면 다음 세 가지 유형은 재시도하지 않습니다:
//   - 할당량 소진: profile 장애 조치로 넘기고 여기서 쓸데없이 재시도하지 마세요
//   - 컨텍스트 과다: 동일 요청 재생도 무효이며, harness의 reactive 압축 폴백에 맡김
//   - 4xx 확정적 거부(400/401/403/404/422): 어느 provider로 가도 똑같이 실패합니다
func isRetryableStreamError(err error) bool {
	if err == nil {
		return false
	}
	if isQuotaExhaustedError(err) {
		return false
	}
	s := strings.ToLower(err.Error())
	if strings.Contains(s, "too long") || strings.Contains(s, "context length") ||
		strings.Contains(s, "context_length") || strings.Contains(s, "maximum context") ||
		strings.Contains(s, "status 413") {
		return false
	}
	for _, code := range []string{"status 400", "status 401", "status 403", "status 404", "status 422"} {
		if strings.Contains(s, code) {
			return false
		}
	}
	// 나머지(전송 reset/EOF/timeout, 408/429/5xx, 스트림 내 error 이벤트 예: anthropic
	// overloaded_error 등)은 모두 일시적 오류로 간주하여 재시도를 허용합니다.
	return true
}

// CompactionWindow mirrors current()'s precedence so the context window always
// matches the provider the role will actually stream on.
func (r *taskLLMRuntime) CompactionWindow() int {
	if _, cfg, ok := r.s.agentBindingProvider(r.agentKey); ok {
		return cfg.CompactionWindow()
	}
	taskNum, err := parseTaskID(r.taskID)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	chain, err := r.s.m.pg.TaskLLMProfiles(taskNum)
	if err != nil {
		return (agent.Config{}).CompactionWindow()
	}
	if len(chain) == 0 {
		if _, cfg, ok := r.s.globalProvider(); ok {
			return cfg.CompactionWindow()
		}
		return (agent.Config{}).CompactionWindow()
	}
	minimum := 0
	for _, entry := range chain {
		if cfg, ok := r.s.loadProfileConfig(entry.ProfileID); ok {
			window := cfg.CompactionWindow()
			if minimum == 0 || window < minimum {
				minimum = window
			}
		}
	}
	if minimum == 0 {
		return (agent.Config{}).CompactionWindow()
	}
	return minimum
}

// agentBindingProvider resolves the profile a role is explicitly bound to
// (agents.llm_profile_id) — the highest-precedence level for task agents. ok=false
// when the role has no binding or the bound profile no longer builds, so callers
// fall through to the task chain. A bound profile stays exclusive unless
// llm_pool_bind_fallback is on, which is what poolForBinding encodes.
func (s *Server) agentBindingProvider(agentKey string) (llm.Provider, agent.Config, bool) {
	id := s.effectiveProfileForAgent(agentKey, nil)
	if id == nil {
		return nil, agent.Config{}, false
	}
	prov, cfg, ok := s.providerForAgentProfile(agentKey, *id)
	if !ok {
		return nil, agent.Config{}, false
	}
	return s.poolForBinding(agentKey, *id, prov, cfg), cfg, true
}

// globalProvider returns the process-wide provider (persisted active profile or
// environment config) — the last resort once a role has neither a binding nor a
// task chain.
func (s *Server) globalProvider() (llm.Provider, agent.Config, bool) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	if !s.llmOn || s.llmProv == nil {
		return nil, agent.Config{}, false
	}
	return s.llmProv, s.llmCfg, true
}

// globalProviderForAgent is the global fallback with a per-(agent, profile)
// effort override applied. With no override it returns the shared global pair
// unchanged, so the default path keeps one provider and one rate limiter. With an
// override it builds (and pools) a provider for exactly this agent.
func (s *Server) globalProviderForAgent(agentKey string) (llm.Provider, agent.Config, bool) {
	if agentKey == "" || s == nil || s.m == nil || s.m.pg == nil {
		return s.globalProvider()
	}
	// Any override — including one on a fallback member — means the shared global
	// pool cannot serve this agent: its members must be built per (agent, profile).
	overrides, err := s.m.pg.EffortOverrides(agentKey)
	if err != nil || len(overrides) == 0 {
		return s.globalProvider()
	}
	act, err := s.m.pg.ActiveProfile()
	if err != nil || act == nil {
		return s.globalProvider()
	}
	prov, cfg, ok := s.providerForAgentProfile(agentKey, act.ID)
	if !ok {
		return s.globalProvider()
	}
	return s.poolForAgent(agentKey, act.ID, prov, cfg), cfg, true
}

// taskRuntimeAvailable reports whether every listed role can resolve a provider
// under the runtime precedence in current(): the role's own binding first, then
// the task chain, then global. An exhausted chain is a hard stop for unbound
// roles rather than a silent fall through to global — same as current().
func (s *Server) taskRuntimeAvailable(t *Task, agentKeys ...string) bool {
	if t == nil || len(agentKeys) == 0 {
		return false
	}
	state := t.llmStateSnapshot()
	unboundReady := false
	if len(state.ProfileIDs) > 0 {
		if state.ActiveID != nil {
			_, _, unboundReady = s.providerForProfile(*state.ActiveID)
		}
	} else {
		_, _, unboundReady = s.globalProvider()
	}
	for _, key := range agentKeys {
		if _, _, ok := s.agentBindingProvider(key); ok {
			continue
		}
		if !unboundReady {
			return false
		}
	}
	return true
}

func (s *Server) invalidateTaskAgents() {
	s.taskAgentMu.Lock()
	s.taskAgents = map[string]*taskAgentBundle{}
	s.taskAgentMu.Unlock()
}

func (s *Server) agentsForTask(t *Task) *taskAgentBundle {
	s.taskAgentMu.Lock()
	var egressSnap *TaskEgressSnapshot
	// defer 순서(LIFO): 저장을 먼저 등록하고 잠금 해제를 나중에 등록하므로 잠금 해제가 먼저 실행되고 저장은 잠금 밖에서 일어납니다.
	// 스냅샷은 빌드 산출물의 부수 기록일 뿐이며, DB 쓰기 실패는 조립이나 작업 실행에 영향을 주지 않습니다.
	defer func() {
		if egressSnap != nil {
			s.persistTaskEgress(t, egressSnap)
		}
	}()
	defer s.taskAgentMu.Unlock()
	if bundle := s.taskAgents[t.ID]; bundle != nil {
		return bundle
	}
	goalRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "goals"}
	plannerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner"}
	workerRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "worker"}
	mainRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "mainagent"}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	window := workerRuntime.CompactionWindow()
	// 권한 경계 가드 스위치(v0.4.63): 각 agent bundle 조립 시 설정을 한 번 읽습니다.
	var scopeGuard, scopeInherit, notifyDedup bool
	if s.m.PG() != nil {
		scopeGuard = s.m.PG().GetBool("scope_write_guard", true)
		scopeInherit = s.m.PG().GetBool("scope_inherit_writes", false)
		notifyDedup = s.m.PG().GetBool("notify_cross_task_dedup", true)
	} else {
		scopeGuard, notifyDedup = true, true
	}
	// SRC/크라우드소싱 테스트 program profile(v0.4.112): nil=미구성, 프롬프트/속도 제한/신원 헤더 전부
	// 기준선을 유지합니다. 읽기 실패는 로그만 남기고 Agent 조립에 영향을 주지 않습니다.
	var programProfile *db.ProgramProfile
	if s.m.pg != nil {
		if p, found, err := s.m.pg.GetTaskProgramProfile(t.ID); err != nil {
			log.Printf("[program] task %s에서 profile 읽기 실패: %v", t.ID, err)
		} else if found {
			programProfile = p
		}
	}
	wk := agent.NewWorker(workerRuntime, "task-router", s.m.dir, tx, window, s.agentMaxTurns("worker"))
	wk.SetProfilePromptResolver(func() agent.ProfilePrompt { return s.profilePromptForTaskRole(t, "worker") })
	wk.SetScopeFlags(scopeGuard, scopeInherit, notifyDedup)
	wk.SetProgramProfile(programProfile)
	wk.SetFindingRecorder(s.evidenceStore())
	wk.SetArtifactRecorder(s) // v0.5.0 증거 첨부: save_evidence 디스크 등록
	wk.SetCompactionWindowResolver(workerRuntime.CompactionWindow)
	wk.SetNonStreaming(workerRuntime.nonStreaming) // 작업에서 현재 활성화된 profile의 스트리밍 스위치에 따름(매 라운드 읽음)
	wk.SetVision(workerRuntime.vision)             // 시각 기능은 현재 활성화된 profile을 따릅니다(매 라운드 읽음).
	wk.SetMaxTokens(workerRuntime.maxTokens)       // 위와 같음, 출력 상한도 현재 활성 profile을 따릅니다
	wk.SetNoaEnabled(s.m.NoaCompactionEnabled)     // 실험 기능: noa 컨텍스트 압축(플랫폼 수준 스위치, run마다 읽음)
	wk.SetRunTimeout(time.Duration(s.agentRunSeconds("worker")) * time.Second)
	// 출구 영수증(#39): 이번에 실제 주입된 값을 저장하며, 호출 횟수/순서는 기존 이력과 완전히 동일합니다.
	wkProxy, wkCA := s.m.ProxyAddr(), s.m.ProxyCACert()
	wk.SetProxy(wkProxy, wkCA)
	wk.SetWebSearch(s.webSearchFor("worker"))
	wk.SetConstraintInject(s.constraintInjectWorker) // 작업 제약 주입 worker(구성 가능, 기본 켜짐)
	// 작업 수준 로그인 자격 증명(v0.4.8 / #24): 조립 시 한 번 읽고, 다음 라운드에 다시 조립합니다.
	// 다중 역할 풀이 있으면 ID/역할/헬스 상태 요약만 주입(비밀은 prompt에 미포함);
	// 기존 단일 계정 설정은 여전히 원래 PromptBlock대로 주입되어 호환성을 유지합니다.
	authBlock := ""
	if s.m.PG() != nil {
		if id64, err := strconv.ParseInt(t.ID, 10, 64); err == nil {
			creds, cerr := s.m.PG().ListTaskCredentials(context.Background(), id64)
			if cerr != nil {
				log.Printf("[credentials] task %s 다중 역할 자격 증명 읽기 실패: %v", t.ID, cerr)
			} else if len(creds) > 0 {
				authBlock = taskCredentialsPromptBlock(creds)
			}
			if authBlock == "" {
				if pgTask, err2 := s.m.PG().GetTask(id64); err2 == nil && pgTask != nil && pgTask.AuthConfig != nil && pgTask.AuthConfig.Enabled {
					authBlock = pgTask.AuthConfig.PromptBlock()
				}
			}
		}
	}
	wk.SetTaskAuthBlock(authBlock)
	wk.SetTaskCredentialResolver(s)
	pl := agent.NewPlanner(plannerRuntime, "task-router", s.m.dir, tx, plannerRuntime.CompactionWindow(), s.agentMaxTurns("planner"))
	pl.SetProfilePromptResolver(func() agent.ProfilePrompt { return s.profilePromptForTaskRole(t, "planner") })
	pl.SetScopeFlags(scopeGuard, scopeInherit, notifyDedup)
	pl.SetProgramProfile(programProfile)
	pl.SetTaskAuthBlock(authBlock)              // #24: 자격 증명 ID/역할/건강 상태만 포함, 비밀은 미포함
	pl.SetIntentQueueLimit(s.intentQueueBudget) // 디스패치 스로틀링(v0.4.68): 이번 라운드에 추가된 상한
	pl.SetFindingRecorder(s.evidenceStore())
	pl.SetCompactionWindowResolver(plannerRuntime.CompactionWindow)
	pl.SetNonStreaming(plannerRuntime.nonStreaming)
	pl.SetVision(plannerRuntime.vision) // planner는 view_image를 호출하지 않지만 도구 세트/프롬프트는 같은 출처입니다.
	pl.SetMaxTokens(plannerRuntime.maxTokens)
	pl.SetNoaEnabled(s.m.NoaCompactionEnabled) // 실험 기능: noa 컨텍스트 압축(플랫폼 수준 스위치, run마다 읽음)
	pl.SetKillWork(s.engine.KillWork)
	pl.SetSteerWork(s.engine.SteerWork)
	// Guard 귀인 → graph_overview의 guard_attributions 블록(카운트 + B6 최근 샘플,
	// planner는 blocked/error 카운트와 차단된 명령을 보고 전략을 바꿀 수 있습니다, v0.3.88 점검 N5).
	// t.Guard는 manager.go에서 작업을 만들 때 반드시 생성된다.
	pl.SetAttributions(t.Guard.AttributionStats)
	plProxy, plCA := s.m.ProxyAddr(), s.m.ProxyCACert()
	pl.SetProxy(plProxy, plCA)
	pl.SetWebSearch(s.webSearchFor("planner"))
	pl.SetConstraintInject(s.constraintInjectPlanner) // 작업 제약 주입 planner(구성 가능, 기본 켜짐)
	// cold-digest §7: 콜드 노드 백그라운드 압축. 엔진이 권위 있는 파서를 통해 실제로 구동하는 것이 바로 이 per-task planner입니다
	// (agentsForTask), Compactor는 여기에 연결해야 합니다. 압축은 Complete로 body를 한 번에 생성합니다.
	// B10: 압축기는 기본적으로 planner와 runtime을 공유합니다(동일 작업 체인, 기존 동작); 설정한 경우
	// compactor_profile_id일 때 압축기에게 해당 profile에 고정된 독립 runtime을 부여——기계적 압축
	// 한 번에 하나씩 전송하므로 체감상 저가 고속 모델에 적합하고, planner의 긴 세션 모델을 따라가며 할당량을 소모할 필요가 없습니다.
	// pin이 무효화되면 runtime 내부에서 원래 체인으로 되돌아가며, 하드 실패는 없다. 설정은 업데이트 후 새 작업에만
	// bundle이 적용된다(putSettings의 invalidateTaskAgents가 실행 중인 작업의 다음 라운드에서도 받도록 한다).
	compactorRuntime := &taskLLMRuntime{s: s, taskID: t.ID, agentKey: "planner", pin: s.m.CompactorProfileID()}
	if compactorRuntime.pin > 0 {
		log.Printf("[compactor] task %s: 압축기가 profile #%d에 고정됨", t.ID, compactorRuntime.pin)
	}
	compactor := agent.NewCompactor(compactorRuntime, "task-router")
	// 압축 출력 예산과 월클록 상한은 설정에서 읽습니다(0=패키지 내 기본값 사용). 이 두 값은 충분히 제공해야 합니다:
	// 사고형 모델의 사고 길이는 max_tokens 예산에 비례해 선형으로 늘어나며, 예산이 작으면 모델이 계속 생각합니다,
	// 본문을 한 글자도 출력하지 못함(실측 1500/2048/4096/8192 모두 본문이 비어 있음).
	compactor.SetOutputTokens(s.m.CompactionTokens())
	if secs := s.m.CompactionTimeout(); secs > 0 {
		compactor.SetMaxDuration(time.Duration(secs) * time.Second)
	}
	compactor.SetMaxBlockMembers(s.m.CompactionMaxMembers())
	pl.SetCompactor(compactor)
	main := agent.NewMainAgent(mainRuntime, "task-router", s.m.dir, tx, mainRuntime.CompactionWindow(), s.agentMaxTurns("mainagent"))
	main.SetProfilePromptResolver(func() agent.ProfilePrompt { return s.profilePromptForTaskRole(t, "mainagent") })
	main.SetScopeFlags(scopeGuard, scopeInherit, notifyDedup)
	main.SetProgramProfile(programProfile)
	main.SetFindingRecorder(s.evidenceStore())
	main.SetCompactionWindowResolver(mainRuntime.CompactionWindow)
	main.SetNonStreaming(mainRuntime.nonStreaming)
	main.SetVision(mainRuntime.vision) // 메인 Agent는 스크린샷을 모델에게 보여줄 수 있습니다
	main.SetMaxTokens(mainRuntime.maxTokens)
	main.SetNoaEnabled(s.m.NoaCompactionEnabled) // 실험 기능: noa 컨텍스트 압축(플랫폼 수준 스위치, run마다 읽음)
	maProxy, maCA := s.m.ProxyAddr(), s.m.ProxyCACert()
	main.SetProxy(maProxy, maCA)
	main.SetWebSearch(s.webSearchFor("mainagent"))
	main.SetSteerWork(s.engine.SteerWork)          // steer_work: 사람이 실행 중인 work를 실시간으로 교정
	main.SetAttributions(t.Guard.AttributionStats) // Guard 귀인 샘플(B6) → 개요(휴먼 인 더 루프가 반려 횟수와 실물을 함께 공유)
	bundle := &taskAgentBundle{
		runtime: goalRuntime, plannerRuntime: plannerRuntime, workerRuntime: workerRuntime,
		mainRuntime: mainRuntime, pl: pl, wk: wk, main: main,
	}
	s.taskAgents[t.ID] = bundle
	// 세 역할이 실제로 얻는 이그레스를 수집합니다(순수 메모리 구성; 저장은 위의 defer가 잠금 해제 후 수행).
	egressSnap = s.captureTaskEgress(wkProxy, wkCA, plProxy, plCA, maProxy, maCA)
	return bundle
}

func (s *Server) syncTaskLLMState(pt *db.Task) {
	if pt == nil {
		return
	}
	id := fmt.Sprintf("%d", pt.ID)
	s.m.mu.Lock()
	if task := s.m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	s.m.mu.Unlock()
}

func (s *Server) emitTaskLLMTransition(t *Task, agentKey string, transition db.TaskLLMTransition, cause error) {
	if t == nil {
		return
	}
	previous := s.llmAuditProfileFor(agentKey, transition.PreviousProfileID)
	var next *llmAuditProfile
	if transition.NextProfileID != nil {
		next = s.llmAuditProfileFor(agentKey, *transition.NextProfileID)
	}
	mode := "automatic"
	kind := "llm_switch"
	summary := fmt.Sprintf("%s 쿼터가 부족합니다", llmAuditProfileLabel(previous))
	if transition.NextProfileID != nil {
		summary += fmt.Sprintf(", 이후 호출은 %s(으)로 전환됩니다", llmAuditProfileLabel(next))
	} else {
		mode = "exhausted"
		kind = "llm_failover"
		summary += ", 구성 체인이 소진되었습니다"
	}
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		AgentKey: agentKey, Mode: mode, Reason: cause.Error(), Previous: previous, Next: next,
	}})
	s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: kind, IsError: transition.ChainExhausted, Summary: summary, Detail: cause.Error(), Metadata: metadata})
	log.Printf("[llm-failover] task %s: %s", t.ID, summary)
}

func (s *Server) llmAuditProfile(id int64) *llmAuditProfile {
	return s.llmAuditProfileFor("", id)
}

// llmAuditProfileFor snapshots a profile plus the effective effort this role runs
// it at. agentKey=="" (manual task-level switch) leaves effort unrecorded rather
// than guessing one.
func (s *Server) llmAuditProfileFor(agentKey string, id int64) *llmAuditProfile {
	if id <= 0 || s.m == nil || s.m.pg == nil {
		return nil
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return &llmAuditProfile{ID: id, Name: fmt.Sprintf("구성 #%d", id)}
	}
	out := &llmAuditProfile{ID: p.ID, Name: p.Name, Format: p.Format, Model: p.Model}
	if agentKey != "" {
		out.Effort, out.EffortSource = s.resolveEffort(agentKey, p)
	}
	return out
}

func llmAuditProfileLabel(profile *llmAuditProfile) string {
	if profile == nil {
		return "기본 설정"
	}
	name := profile.Name
	if name == "" {
		name = fmt.Sprintf("구성 #%d", profile.ID)
	}
	detail := []string{}
	if profile.Format != "" {
		detail = append(detail, profile.Format)
	}
	if profile.Model != "" {
		detail = append(detail, profile.Model)
	}
	if len(detail) == 0 {
		return name
	}
	return fmt.Sprintf("%s（%s）", name, strings.Join(detail, " / "))
}

func sameOptionalID(a, b *int64) bool {
	if a == nil || b == nil {
		return a == nil && b == nil
	}
	return *a == *b
}

func (s *Server) emitManualTaskLLMSwitch(t *Task, previousID, nextID *int64) db.Activity {
	previous := (*llmAuditProfile)(nil)
	next := (*llmAuditProfile)(nil)
	if previousID != nil {
		previous = s.llmAuditProfile(*previousID)
	}
	if nextID != nil {
		next = s.llmAuditProfile(*nextID)
	}
	summary := fmt.Sprintf("사용자가 작업 LLM을 %s에서 %s로 수동 전환", llmAuditProfileLabel(previous), llmAuditProfileLabel(next))
	metadata, _ := json.Marshal(llmActivityMetadata{LLMTransition: llmTransitionAudit{
		Mode: "manual", Reason: "사용자가 작업 LLM을 수동으로 전환", Previous: previous, Next: next,
	}})
	return s.engine.emitActivity(t, db.Activity{Worker: "system", Kind: "llm_switch", Summary: summary, Detail: summary, Metadata: metadata})
}
