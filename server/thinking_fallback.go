package server

import (
	"strings"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/agent"
)

// thinking 거부 오류 식별 및 자동 다운그레이드.
//
// ## 이 함정이 왜 별도 파일로 다룰 가치가 있는가
//
// MiniMax-M3.1 같은 **adaptive thinking을 강제하는** 모델은 곧바로 거부합니다
// thinking.type="disabled"(및 reasoning.effort=none):
//
//	400 {"error":{"type":"server_error","message":"Upstream request failed:
//	 [bad_request_error] invalid params, model \"MiniMax-M3.1-Flash\" requires
//	 adaptive thinking; thinking.type=\"disabled\" (including reasoning.effort=none)
//	 is not allowed (2013)"}}
//
// 이 함정은 POJUN에서 **이미 세 번 밟았습니다**: 판정 경로(server/intercept.go),
// 압축 경로(agent/compaction.go), 우회 요약 경로(sidequestion/context.go) —
// 세 곳 모두 각각 thinking 파라미터를 하드코딩했으니 각각 한 번씩 수정해야 하지만, 새 코드에 한 곳이라도 더 들어가면
// thinking, 그러면 네 번째로 재발한다.
//
// 실측 비용이 만만치 않다: 운영에서 구성 전환(LongCat → minimax-m3.1) 후 두 시간 동안,
// 판정 실패 787회, 압축 실패 130회, **전부 동일한 400**입니다. 판정 경로는 실패할 때마다
// 모두 「실패 정책에 따라 처리」 경로를 타서 787회의 도구 호출이 조용히 통과되었습니다—
// 이 관문의 판정은 그 두 시간 동안 완전히 무효였습니다.
//
// ## 왜 여기서 최후의 안전장치를 두는가
//
// llmpool의 shouldFailover는 400을 명확히 「전환하지 않음」으로 판단합니다——
// "a malformed or over-long request fails identically everywhere"。
// 이 판단은 '요청 자체에 문제가 있음'에는 맞지만, thinking 거부는 **파라미터 구성 문제**입니다,
// 요청 문제가 아니다: thinking 필드를 제거하면 같은 요청이 성공한다.
//
// 그래서 작업 측 LLM 호출의 통합 진입점(taskLLMRuntime.Stream / Complete)에서 한 번 처리합니다
// 「감지 → provider 교체 → 그대로 재시도」, 이런 오류는 스스로 복구될 수 있어, 각각에 요구할 필요 없이
// 호출자들은 thinking을 쓰지 않도록 기억해야 합니다.
//
// ## 다운그레이드 시 요청을 수정하는 대신 provider를 바꿔야 하는 이유
//
// thinking 파라미터는 **provider 설정 계층**에서 주입됩니다(llm.Config.ThinkingType,
// agent/provider.go의 NewProvider 참고), **llm.CompletionRequest에는 없다**.
// 요청의 req.Thinking은 항상 비어 있습니다(이는 「이번 호출에서 profile 설정을 재정의」하는 데 쓰는
// 요청 수준 스위치이며, profile 수준의 thinking_type과는 다릅니다).
//
// 그래서 첫 번째 구현(req.Thinking 변경)은 **전혀 트리거되지 않는다**——조건
// requestHasThinking(req)는 항상 false이다. 실측: profile의 thinking_type을
// disabled로 설정한 후, 2013 오류는 예상대로 23회 발생했고 다운그레이드 로그는 0회였습니다.
//
// 올바른 강등은 **thinking.type을 발행하지 않는 provider를 재생성하는 것**입니다(agent.Config
// .SuppressThinking), 이것을 사용해 같은 호출에서 재시도합니다.

// thinkingRejectedMarkers는 업스트림이 thinking 파라미터를 거부할 때의 특징 문자열입니다.
//
// 소문자로 매칭합니다. 게이트웨이마다 대소문자가 일치하지 않기 때문입니다(실측에서 "requires adaptive
// thinking" 및 "thinking.type=\"disabled\" is not allowed" 두 가지 형태,
// 또한 2013 오류 코드는 모델 자체가 아니라 게이트웨이에서 발생합니다).
var thinkingRejectedMarkers = []string{
	"requires adaptive thinking",
	"thinking.type=\"disabled\"",
	"thinking.type='disabled'",
	"is not allowed (2013)",
	"2013)", // 폴백: 일부 게이트웨이는 오류 코드만 반환한다.
}

// isThinkingRejected는 err가 「모델이 thinking 파라미터를 거부」한 유형의 오류인지 보고합니다.
//
// 오류 텍스트에서만 시그니처 문자열을 찾고 HTTP 상태 코드는 보지 않습니다: 업스트림이 400을 포장해
// server_error로 전달되어 표준 라이브러리의 statusOf로는 400을 반드시 얻을 수 있는 것은 아닙니다,
// 그리고 텍스트 특징은 실측한 세 번의 문제 상황에서 모두 일관되게 나타났습니다.
func isThinkingRejected(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	for _, m := range thinkingRejectedMarkers {
		if strings.Contains(msg, m) {
			return true
		}
	}
	return false
}

// providerSendsThinking은 provider 설정이 thinking.type을 전송하는지 보고함.
//
// 판정 근거는 **설정**(agent.Config.ThinkingType)이며 요청이 아닙니다—요청에는
// 이 매개변수는 항상 없습니다(파일 헤더 주석 참조).
func providerSendsThinking(cfg agent.Config) bool {
	if cfg.SuppressThinking {
		return false
	}
	return cfg.ThinkingType != ""
}

// ensure llm 참조를 유지한다(강등된 provider도 여전히 llm.Provider이다).
var _ llm.Provider = (llm.Provider)(nil)
