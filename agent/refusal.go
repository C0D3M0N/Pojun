package agent

// 표현 최적화(거절 자가 복구)
//
// 일부 모델은 '권한 범위 내 보안 테스트/보호 검증'을 고위험 요청으로 오판해 한마디로 답한다
// '도와드릴 수 없습니다'로 끝나면—planner/worker는 의도만 재배정할 수 있어 한 라운드를 헛되게 태웁니다. 여기서는
// llm.Provider 바깥에 아주 좁은 보호 계층을 둡니다:
//
//  1. 응답 **시작 부분**에 명확한 거부 문구가 나타날 때만 트리거됩니다(어휘 목록 대항이 아니고 사용자 의도도 변경하지 않음);
//  2. 재시도 요청에는 「권한 부여 컨텍스트 + 필요한 기술 산출물」 설명 한 단락만 보충해 system 섹션에 추가한다,
//     모델이 작업을 이미 승인된 업무로 간주하게 한다;
//  3. 기본적으로 최대 두 번 재시도하며(두 번째 재시도는 중단된 지점부터 기술 내용을 계속 출력하도록 요구), 그래도 거부하면 그대로 반환합니다,
//     절대 반복하지 않음;
//  4. POJUN_REFUSAL_GUARD=0으로 전체 비활성화 가능; POJUN_REFUSAL_RETRIES=0..3으로 재시도 횟수 조정 가능.
//
// 이것은 모델 보안 정책을 우회하는 것이 아닙니다: 요청 내용, 도구 권한, 플랫폼 차단 규칙은 모두 바뀌지 않으며, 단지
// 권한 부여 정보와 필요한 산출물을 명확히 설명하여 잘못된 거부 응답을 줄입니다.

import (
	"context"
	"iter"
	"log"
	"os"
	"strconv"
	"strings"
	"sync/atomic"
	"unicode/utf8"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/llmguard"
)

// LooksLikeRefusal은 예전 내보내기 이름을 유지하고, 구현은 llmguard에 위임합니다(테스트/외부 호출용).
func LooksLikeRefusal(text string) bool { return llmguard.LooksLikeRefusal(text) }

var refusalRetries atomic.Int64

// RefusalRetryCount는 프로세스 내 누적된 '잘못된 거절→표현 최적화 재시도' 횟수를 반환합니다(로그/문제 해결용).
func RefusalRetryCount() int64 { return refusalRetries.Load() }

type refusalGuard struct {
	inner   llm.Provider
	retries int
}

// GuardRefusal은 provider를 감싸고 「거부 응답→표현 최적화 재시도」를 켭니다. 기본 활성화,
// POJUN_REFUSAL_GUARD=0이면 끕니다. POJUN_REFUSAL_RETRIES는 재시도 횟수를 제어합니다(기본값 2).
func GuardRefusal(p llm.Provider) llm.Provider {
	if p == nil {
		return p
	}
	if v := strings.TrimSpace(os.Getenv("POJUN_REFUSAL_GUARD")); v == "0" || strings.EqualFold(v, "off") {
		return p
	}
	retries := 2
	if v := strings.TrimSpace(os.Getenv("POJUN_REFUSAL_RETRIES")); v != "" {
		if n, err := strconv.Atoi(v); err == nil {
			if n < 0 {
				n = 0
			}
			if n > 3 {
				n = 3
			}
			retries = n
		}
	}
	return &refusalGuard{inner: p, retries: retries}
}

// reframed는 요청에 attempt번째(1-based) 재시도 설명을 추가합니다. 같은 설명이 이미 있으면 중복 추가하지 않습니다
// (극단적인 경우 동일 요청이 두 번 감싸질 수 있습니다).
func reframed(req llm.CompletionRequest, attempt int) llm.CompletionRequest {
	out := req
	hint := llmguard.Hint(attempt)
	for _, s := range req.System {
		if strings.Contains(s, hint) {
			return out
		}
	}
	out.System = append(append([]string{}, req.System...), hint)
	return out
}

func textOfMessage(m llm.Message) string {
	var b strings.Builder
	for _, c := range m.Content {
		if c.Type == llm.BlockText {
			b.WriteString(c.Text)
		}
	}
	return b.String()
}

// Complete 비스트리밍 경로 구현: 거부하면 표현을 바꿔 재시도, 최대 g.retries회.
// 시스템 프롬프트에 플랫폼이 주입한 권한 부여 작업 기준이 있을 때만 자동 재시도; 일반 어시스턴트/알 수 없는 요청
// 자동 재시도하지 않아 실제 경계 요청을 잘못된 거부 응답으로 취급하지 않도록 합니다.
func (g *refusalGuard) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	msg, text, usage, err := g.inner.Complete(ctx, req)
	if err != nil {
		return msg, text, usage, err
	}
	if !llmguard.HasAuthorizationContext(req.System) {
		return msg, text, usage, nil
	}
	for attempt := 1; attempt <= g.retries; attempt++ {
		kind := llmguard.ClassifyRefusal(text)
		if kind == llmguard.RefusalNone {
			return msg, text, usage, nil
		}
		refusalRetries.Add(1)
		log.Printf("[llm] %s 거부 응답이 감지되어 %d/%d번째로 「권한 부여+기술 산출」 표현으로 재시도합니다", refusalKindLabel(kind), attempt, g.retries)
		msg2, text2, usage2, err2 := g.inner.Complete(ctx, reframed(req, attempt))
		if err2 != nil {
			// 재시도 실패 시 err2를 그대로 전달해야 합니다: 이전 err(반드시 nil)를 반환하면 엔진이 거절 응답 텍스트를 성공적으로 받은 것으로 착각하게 됩니다,
			// model_error/쿼터 분기를 트리거하지 않음(Stream 경로가 오류를 그대로 전달하는 동작과 불일치).
			return msg, text, usage, err2
		}
		msg, text, usage = msg2, text2, usage2
	}
	return msg, text, usage, nil
}

func refusalKindLabel(kind llmguard.RefusalKind) string {
	if kind == llmguard.RefusalConditional {
		return "조건식"
	}
	return "명확"
}

// Stream은 스트리밍 경로를 구현합니다: 앞부분 텍스트를 버퍼링한 뒤 결정하고, 거절 응답이면 버리고 재시도합니다.
// 그렇지 않으면 버퍼링된 이벤트를 원래대로 재생하고 계속 통과시킵니다. 호출자는 '먼저 거부하고 나중에 다시 응답'하는 흐름을 보지 못합니다.
func (g *refusalGuard) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		authOK := llmguard.HasAuthorizationContext(req.System)
		for attempt := 0; attempt <= g.retries; attempt++ {
			r := req
			if attempt > 0 {
				r = reframed(req, attempt)
			}
			retry, ok := g.streamAttempt(ctx, r, authOK && attempt < g.retries, yield)
			if !ok {
				return
			}
			if !retry {
				return
			}
			refusalRetries.Add(1)
			log.Printf("[llm] 스트리밍 응답이 잘못 거부된 것으로 의심되어 %d/%d번째 '권한+기술 산출물' 표현으로 재시도", attempt+1, g.retries)
		}
	}
}

// streamAttempt 는 내부 스트림을 한 번 실행한다. 반환값 retry=true 는 「거절로 판정되었고 재시도가 허용됨」을 의미하며,
// 이때 버퍼링된 이벤트는 버려진다; ok=false는 호출자가 소비를 중단했음을 나타낸다(yield가 false를 반환).
func (g *refusalGuard) streamAttempt(
	ctx context.Context,
	req llm.CompletionRequest,
	allowRetry bool,
	yield func(llm.StreamEvent, error) bool,
) (retry bool, ok bool) {
	const decideRunes = 160
	var (
		buf     []llm.StreamEvent
		text    strings.Builder
		decided bool
		flushed bool
	)
	flush := func() bool {
		for _, ev := range buf {
			if !yield(ev, nil) {
				return false
			}
		}
		buf = nil
		flushed = true
		return true
	}
	for ev, err := range g.inner.Stream(ctx, req) {
		if err != nil {
			if !flushed {
				flush()
			}
			yield(ev, err)
			return false, false
		}
		if decided {
			if !yield(ev, nil) {
				return false, false
			}
			continue
		}
		// 사고 증분은 실시간으로 전달(그렇지 않으면 긴 사고 모델이 '멈춘' 것처럼 보임); 거부 판정은 본문만 확인.
		if ev.Type == llm.SEThinkingDelta || ev.Type == llm.SEThinkingSignature {
			if !yield(ev, nil) {
				return false, false
			}
			continue
		}
		buf = append(buf, ev)
		switch ev.Type {
		case llm.SETextDelta:
			text.WriteString(ev.Text)
		case llm.SEToolUseStart, llm.SEToolInputJSON:
			// 도구 호출 시작은 모델이 작업을 수락한 것이며 거절이 아니다.
			decided = true
		}
		if !decided && utf8.RuneCountInString(text.String()) < decideRunes && ev.Type != llm.SEMessageStop {
			continue
		}
		decided = true
		if allowRetry && llmguard.ClassifyRefusal(text.String()) != llmguard.RefusalNone {
			return true, true
		}
		if !flush() {
			return false, false
		}
	}
	if !decided && allowRetry && llmguard.ClassifyRefusal(text.String()) != llmguard.RefusalNone {
		return true, true
	}
	if !flushed {
		if !flush() {
			return false, true
		}
	}
	return false, true
}
