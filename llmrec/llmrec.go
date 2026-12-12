// Package llmrec implements a recording decorator for llm.Provider. It intercepts
// every Stream call, captures the full request and accumulated response, and
// persists them to PostgreSQL for later inspection.
package llmrec

import (
	"context"
	"encoding/json"
	"iter"
	"log"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/db"
)

// BodyMode controls how much request/response content is persisted.
//   - off:    metadata only (tokens/status/error).
//   - errors: bodies only for failed calls, truncated to 64 KiB each.
//   - full:   everything (historical behavior).
//
// The server passes a live settings resolver to Wrap; library users/tests keep
// the historical "full" default.
var BodyMode = func() string { return "full" }

const maxErrorBodyBytes = 64 << 10

func applyBodyMode(mode, status, reqBody, respBody, rawReq, rawResp string) (string, string, string, string) {
	// 이미지 base64는 먼저 정리한 뒤 자르기/DB 저장: 스크린샷 한 장 ~1MB면 감사 테이블이 터지고, 작업 삭제 시
	// 이러한 큰 TEXT도 정리를 느리게 합니다. 프로덕션 요청은 영향을 받지 않습니다(여기서는 감사 사본만 처리).
	reqBody, rawReq = scrubImageB64(reqBody), scrubImageB64(rawReq)
	respBody, rawResp = scrubImageB64(respBody), scrubImageB64(rawResp)
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "off":
		return "", "", "", ""
	case "errors":
		if status != "error" {
			return "", "", "", ""
		}
		return truncateRecordedBody(reqBody), truncateRecordedBody(respBody),
			truncateRecordedBody(rawReq), truncateRecordedBody(rawResp)
	default:
		return reqBody, respBody, rawReq, rawResp
	}
}

// imageJSONDataRE matches "data":"<long base64>" in a serialized image block.
var imageJSONDataRE = regexp.MustCompile(`("data"\s*:\s*")[A-Za-z0-9+/=]{512,}"`)

// imageStructDataRE matches the unambiguous image-block shape
// ("type":"image" … "source":{… "data":"…"}) at ANY payload length, so even a
// tiny probe image (a 64×64 solid PNG is only a couple hundred base64 chars)
// never lands in the audit table.
var imageStructDataRE = regexp.MustCompile(`("type"\s*:\s*"image"[^{}]*?"source"\s*:\s*\{[^{}]*?"data"\s*:\s*")[A-Za-z0-9+/=]+"`)

// imageDataURIRE matches a data:image/...;base64 payload inside an
// image_url (OpenAI shape). The prefix alone identifies it as image data, so no
// length floor is needed.
var imageDataURIRE = regexp.MustCompile(`data:image/[A-Za-z0-9.+-]+;base64,[A-Za-z0-9+/=]+`)

// scrubImageB64 replaces base64 image payloads with a short marker so audit rows
// stay small. The request that actually goes on the wire is unaffected.
func scrubImageB64(s string) string {
	if s == "" || (!strings.Contains(s, "base64") && !strings.Contains(s, `"data"`)) {
		return s
	}
	replaceData := func(m string) string {
		// Keep everything up to and including `"data":"`, replace the payload up to
		// the closing quote. LastIndex matters for the struct-shaped match, which
		// also contains `"type":"image"` ahead of the data field.
		const marker = `"data":"`
		i := strings.LastIndex(m, marker)
		if i < 0 {
			return m
		}
		start := i + len(marker)
		return m[:start] + `[image omitted ` + strconv.Itoa(len(m)-start-1) + ` bytes]"`
	}
	s = imageStructDataRE.ReplaceAllStringFunc(s, replaceData)
	s = imageJSONDataRE.ReplaceAllStringFunc(s, replaceData)
	return imageDataURIRE.ReplaceAllStringFunc(s, func(m string) string {
		return "data:image/…;base64,[omitted " + strconv.Itoa(len(m)) + " bytes]"
	})
}

func resolveBodyMode(mode func() string) string {
	if mode != nil {
		return mode()
	}
	if BodyMode != nil {
		return BodyMode()
	}
	return "full"
}

func truncateRecordedBody(s string) string {
	if len(s) <= maxErrorBodyBytes {
		return s
	}
	cut := maxErrorBodyBytes
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + "\n...[truncated]"
}

type taskIDContextKey struct{}
type workerContextKey struct{}

// WithTaskID attaches the owning task registry id to an LLM call. Session ids
// are based on exploration ids, which are not interchangeable with task ids.
func WithTaskID(ctx context.Context, taskID string) context.Context {
	taskID = strings.TrimSpace(taskID)
	if taskID == "" {
		return ctx
	}
	return context.WithValue(ctx, taskIDContextKey{}, taskID)
}

// TaskIDFrom returns the explicit task registry id attached by the task runtime.
func TaskIDFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	taskID, _ := ctx.Value(taskIDContextKey{}).(string)
	return strings.TrimSpace(taskID)
}

// WithWorker overrides the agent-lane ("worker") label for an LLM call. The lane
// is normally parsed from the transcript session id (exp<N>-<role>); calls made
// outside the engine's worker/planner sessions — e.g. the intercept fallback judge
// — carry no such session, so they attach their lane explicitly here. This lets the
// usage ledger single out that spend (worker='judge') for the config page.
func WithWorker(ctx context.Context, worker string) context.Context {
	worker = strings.TrimSpace(worker)
	if worker == "" {
		return ctx
	}
	return context.WithValue(ctx, workerContextKey{}, worker)
}

// workerFrom returns the explicit lane override, or "" when none is set.
func workerFrom(ctx context.Context) string {
	if ctx == nil {
		return ""
	}
	worker, _ := ctx.Value(workerContextKey{}).(string)
	return strings.TrimSpace(worker)
}

// Recorder wraps an llm.Provider and records every completion call.
type Recorder struct {
	inner llm.Provider
	pg    *db.DB
	model string // model name (from config, not in CompletionRequest)
	prof  string // LLM profile name (from llm_profiles)
	// thinkingType / reasoningEffort는 구성 수준 사고 파라미터입니다(사고 스위치 / 사고 강도). 이들은
	// norma의 buildBody()에서 provider 설정으로 실제 HTTP body를 주입하며, 나타나지 않음
	// CompletionRequest에 있으므로 Recorder는 여기서 별도 사본을 보유해야 하며, 직렬화 시 녹화에 기록합니다.
	thinkingType    string
	reasoningEffort string
	enabled         func() bool // reports whether recording is currently on; nil = always record
	bodyMode        func() string
}

// Wrap returns a Provider that records calls to pg when enabled() reports true.
// profName is the LLM profile name (e.g. "default"); may be empty. thinkingType /
// reasoningEffort are the config-level thinking params actually sent to the API
// (empty = not sent). A nil enabled predicate records unconditionally.
func Wrap(inner llm.Provider, pg *db.DB, model, profName, thinkingType, reasoningEffort string, enabled func() bool, bodyMode ...func() string) *Recorder {
	rec := &Recorder{
		inner: inner, pg: pg, model: model, prof: profName,
		thinkingType: thinkingType, reasoningEffort: reasoningEffort, enabled: enabled,
	}
	if len(bodyMode) > 0 {
		rec.bodyMode = bodyMode[0]
	}
	return rec
}

// parseSession extracts task id, worker role and intent id from session strings:
// "exp1-worker-i3" → ("1", "worker", 3)；"exp2-planner" → ("2", "planner", 0)。
// 접미사가 없거나 접미사가 i<n>이 아님(exp%d-compactor, mainagent 등) → intent 0 = 이 호출은 소속되지 않음
// 특정 의도(B7: 의도 수준 token 집계가 이것에 의존).
func parseSession(s string) (taskID, worker string, intentID int64) {
	// format: exp<N>-<role>[-suffix]
	if !strings.HasPrefix(s, "exp") {
		return "", "", 0
	}
	rest := s[3:] // after "exp"
	// split task number
	i := strings.IndexByte(rest, '-')
	if i < 0 {
		return rest, "", 0
	}
	taskID = rest[:i]
	rest = rest[i+1:]
	// worker role is up to the next '-' (e.g. "worker" from "worker-i3")
	if j := strings.IndexByte(rest, '-'); j >= 0 {
		worker = rest[:j]
		// intent suffix (B7): "i3" → 3. 더 오래되었거나 알 수 없는 접미사(compactor 등)는 0으로 유지된다.
		if n, err := strconv.Atoi(strings.TrimPrefix(rest[j+1:], "i")); err == nil && n > 0 {
			intentID = int64(n)
		}
	} else {
		worker = rest
	}
	return taskID, worker, intentID
}

// Stream implements llm.Provider. It delegates to the inner provider, accumulates
// the streamed events to reconstruct the response, and records the full exchange.
//
// The session identifier (e.g. "exp1-worker-i3") is carried on ctx by the norma
// harness via transcript.WithSessionID; reading it per-call is race-free even when
// planner and multiple workers share one Recorder instance.
func (r *Recorder) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	// Body recording (the heavy debug trace: full request/response) is gated by the
	// llm_record setting. Lightweight usage metering always runs — it powers token
	// stats and must be complete even for interrupted/failed runs, so it is NOT
	// gated. Only body serialization + response accumulation are skipped when off.
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker, intentID := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		// Backward compatibility for non-task callers. For task calls, the task
		// runtime always supplies the registry id explicitly.
		taskID = parsedID
	}

	// Serialize the request only when storing bodies (this is the expensive part).
	// Alongside it, attach a Capture so the HTTP transport can hand back the
	// untouched wire bodies — the normalized view below cannot reconstruct them
	// (tool schemas are dropped, tool_use blocks never reach this layer, and the
	// SSE framing is already decoded). See capture.go.
	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	return func(yield func(llm.StreamEvent, error) bool) {
		var (
			textBuf     strings.Builder
			thinkingBuf strings.Builder
			usage       llm.Usage
			stopReason  string
			streamErr   error
		)

		finished := false
		finish := func(err error) {
			if finished {
				return
			}
			finished = true
			status := "ok"
			if err != nil {
				status = "error"
			}
			// Lightweight metering row — always written.
			r.recordUsage(taskID, expID, worker, intentID, usage, int(time.Since(start).Milliseconds()), status)
			// Heavy trace row — only when body recording is on.
			if recordBodies {
				r.record(req, session, taskID, worker, reqBody, capt, start, textBuf.String(), thinkingBuf.String(), usage, stopReason, err)
			}
		}
		defer func() { finish(ctx.Err()) }()

		for ev, err := range r.inner.Stream(ctx, req) {
			if err != nil {
				streamErr = err
				finish(streamErr)
				if !yield(ev, err) {
					return
				}
				return
			}
			// Always track usage (cheap); accumulate text/thinking only for bodies.
			// Anthropic (and the other providers) split token usage across events:
			// message_start carries ONLY the input side (input + cache), message_delta
			// ONLY the output. They must be FOLDED with Add — overwriting on delta
			// would zero out the input already counted at start (mirrors the SDK's own
			// llm.Accumulator; see norma/llm/accumulate.go).
			switch ev.Type {
			case llm.SETextDelta:
				if recordBodies {
					textBuf.WriteString(ev.Text)
				}
			case llm.SEThinkingDelta:
				if recordBodies {
					thinkingBuf.WriteString(ev.Text)
				}
			case llm.SEMessageStart:
				usage.Add(ev.Usage)
			case llm.SEMessageDelta:
				if ev.StopReason != "" {
					stopReason = ev.StopReason
				}
				usage.Add(ev.Usage)
			}
			if !yield(ev, err) {
				return
			}
		}

		// Stream completed normally.
		finish(streamErr)
	}
}

// Complete implements the atomic completion path while preserving the same
// usage metering, normalized body recording and raw wire capture as Stream.
func (r *Recorder) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	recordBodies := r.enabled == nil || r.enabled()
	start := time.Now()
	session := transcript.SessionIDFrom(ctx)
	parsedID, worker, intentID := parseSession(session)
	if ov := workerFrom(ctx); ov != "" {
		worker = ov
	}
	expID := db.ParseExpID(parsedID)
	taskID := TaskIDFrom(ctx)
	if taskID == "" {
		taskID = parsedID
	}

	reqBody := ""
	var capt *Capture
	if recordBodies {
		reqBody = r.serializeRequest(req)
		ctx, capt = NewCapture(ctx)
	}

	msg, stopReason, usage, err := r.inner.Complete(ctx, req)
	status := "ok"
	if err != nil {
		status = "error"
	}
	r.recordUsage(taskID, expID, worker, intentID, usage, int(time.Since(start).Milliseconds()), status)
	if recordBodies {
		r.record(req, session, taskID, worker, reqBody, capt, start, msg.Text(), thinkingText(msg), usage, stopReason, err)
	}
	return msg, stopReason, usage, err
}

func thinkingText(msg llm.Message) string {
	var b strings.Builder
	for _, block := range msg.Content {
		if block.Type == llm.BlockThinking && block.Thinking != "" {
			b.WriteString(block.Thinking)
		}
	}
	return b.String()
}

// recordUsage appends one lightweight metering row to llm_usage (no bodies). Skips
// zero-token calls with no model, which carry nothing worth metering. intentID (B7)
// is the intent the session suffix i<n> points at, 0 = not tied to one intent
// (planner / mainagent / compactor / 의도 없는 worker 호출).
func (r *Recorder) recordUsage(taskID string, expID int64, worker string, intentID int64, usage llm.Usage, latencyMs int, status string) {
	if r.pg == nil {
		return
	}
	if r.model == "" && usage.InputTokens == 0 && usage.OutputTokens == 0 &&
		usage.CacheReadTokens == 0 && usage.CacheWriteTokens == 0 {
		return
	}
	err := r.pg.InsertLLMUsage(&db.LLMUsage{
		TaskID:        taskID,
		ExplorationID: expID,
		IntentID:      intentID,
		Worker:        worker,
		Model:         r.model,
		ProfileName:   r.prof,
		LatencyMs:     latencyMs,
		InputTokens:   usage.InputTokens,
		OutputTokens:  usage.OutputTokens,
		CacheRead:     usage.CacheReadTokens,
		CacheWrite:    usage.CacheWriteTokens,
		Status:        status,
	})
	if err != nil {
		log.Printf("[llmusage] insert: %v", err)
	}
}

// record persists one LLM call to PostgreSQL before the provider stream returns.
// Keeping the write inside the owning task operation means task deletion can
// drain calls and then remove records without a late async insert recreating one.
func (r *Recorder) record(req llm.CompletionRequest, session, taskID, worker, reqBody string, capt *Capture, start time.Time, text, thinking string, usage llm.Usage, stopReason string, streamErr error) {
	latency := int(time.Since(start).Milliseconds())
	status := "ok"
	errMsg := ""
	if streamErr != nil {
		status = "error"
		errMsg = streamErr.Error()
	}

	// Build response body JSON.
	resp := map[string]any{
		"text":        text,
		"stop_reason": stopReason,
		"usage": map[string]int{
			"input_tokens":       usage.InputTokens,
			"output_tokens":      usage.OutputTokens,
			"cache_read_tokens":  usage.CacheReadTokens,
			"cache_write_tokens": usage.CacheWriteTokens,
		},
	}
	if thinking != "" {
		resp["thinking"] = thinking
	}
	respBody, _ := json.Marshal(resp)

	model := ""
	if len(req.System) > 0 {
		// model is not in CompletionRequest; use the configured model name
	}
	model = r.model

	reqOut, respOut, rawReq, rawResp := applyBodyMode(resolveBodyMode(r.bodyMode), status, reqBody, string(respBody), capt.RawRequest(), capt.RawResponse())

	rec := &db.LLMRecord{
		SessionID:    session,
		TaskID:       taskID,
		Worker:       worker,
		Model:        model,
		ProfileName:  r.prof,
		LatencyMs:    latency,
		InputTokens:  usage.InputTokens,
		OutputTokens: usage.OutputTokens,
		CacheRead:    usage.CacheReadTokens,
		CacheWrite:   usage.CacheWriteTokens,
		Status:       status,
		Error:        errMsg,
		RequestBody:  reqOut,
		ResponseBody: respOut,
		// Raw wire bodies; empty when the transport did not fill the Capture
		// (e.g. a provider dialing through a client without the capture hook, or
		// a call that failed before any HTTP request went out).
		RawRequest:  rawReq,
		RawResponse: rawResp,
	}

	if err := r.pg.InsertLLMRecord(rec); err != nil {
		log.Printf("[llmrec] insert: %v", err)
	}
}

// serializeRequest builds a JSON representation of the completion request.
func (r *Recorder) serializeRequest(req llm.CompletionRequest) string {
	m := map[string]any{
		"system":     req.System,
		"messages":   req.Messages,
		"max_tokens": req.MaxTokens,
	}
	// 이번 호출에서 실제로 전송된 사고 파라미터를 기록합니다. type은 '유효값'을 사용합니다: 요청마다 req.Thinking을 덮어씁니다.
	// 구성 수준 thinkingType보다 우선(norma buildBody의 판정과 일치, 예: compaction 요약은
	// 강제 disabled); effort는 요청별 재정의가 없어 설정값을 그대로 사용합니다. 둘 다 비어 있으면 thinking 필드를 쓰지 않습니다.
	effType := r.thinkingType
	if req.Thinking != "" {
		effType = req.Thinking
	}
	if effType != "" || r.reasoningEffort != "" {
		m["thinking"] = map[string]string{"type": effType, "effort": r.reasoningEffort}
	}
	if len(req.Tools) > 0 {
		// Store tool names only (full schemas are huge).
		names := make([]string, len(req.Tools))
		for i, t := range req.Tools {
			names[i] = t.Name
		}
		m["tools"] = names
		m["tools_count"] = len(req.Tools)
	}
	if req.Temperature != nil {
		m["temperature"] = *req.Temperature
	}
	if len(req.Stop) > 0 {
		m["stop"] = req.Stop
	}
	b, _ := json.Marshal(m)
	return string(b)
}
