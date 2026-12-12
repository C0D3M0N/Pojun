// Package agent wires real LLM-driven planner and work agents (on top of the
// agent-core SDK) 이중 SQLite 그래프로. docs/POJUN-아키텍처 설계.md 참조
// §4.3 (planner) and §4.4 (work agent).
//
// Provider configuration is read from the environment so the system runs with
// any Anthropic- or OpenAI-format endpoint. If no key is configured, FromEnv
// returns ok=false and the exploration engine stays idle (an LLM is required).
package agent

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/compaction"
	"github.com/Autumn-27/norma/llm"
	acperm "github.com/Autumn-27/norma/permission"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/llmrec"
)

// Config describes the LLM backend resolved from the environment.
type Config struct {
	Format  llm.Format
	BaseURL string
	APIKey  string
	Model   string
	// Proxy routes all LLM requests through the given proxy URL (http/https/socks5,
	// optionally with user:pass@ credentials). Empty means direct — it does NOT
	// fall back to the standard *_PROXY environment variables.
	Proxy string
	// RatePerSecond / RatePerMinute cap the shared request rate across ALL agents
	// using the provider (0 = that window unlimited).
	RatePerSecond float64
	RatePerMinute float64
	// ContextWindowK is the model's context window in K tokens (user-configured),
	// used to size compaction thresholds. 0 = default; see CompactionWindow.
	ContextWindowK int
	// ThinkingType은 사고 '스위치' 필드(thinking.type)를 독립적으로 제어합니다:
	//   "" = 전송 안 함(기본값, 해당 필드를 지원하지 않는 모델과 호환); "disabled" = 명시적으로 끄기;
	//   "enabled" = 켜짐. ReasoningEffort와 완전히 분리됨—일부 인터페이스에는 thinking 필드가 없고,
	//   강도 파라미터만으로 사고를 활성화할 수 있으므로 둘은 각각 따로 설정할 수 있습니다.
	ThinkingType string
	// SuppressThinking은 thinking.type 필드를 강제로【전송하지 않음】(ThinkingType 덮어씀).
	//
	// 왜 필요한가: thinking 매개변수는 **provider 구성 계층**에서 주입됩니다(NewProvider 참조),
	// llm.CompletionRequest에 없음——따라서 「2013을 받으면 thinking을 제거하고 재시도」는 불가
	// 요청을 수정하는 방식으로는 thinking이 없는 provider만 재구성할 수 있다.
	//
	// 2013의 의미: 모델은 **강제 adaptive thinking**입니다(MiniMax-M3.1 등),
	// 명시적으로 사고를 끄면 업스트림에서 바로 거부됨:
	//   400 "requires adaptive thinking; thinking.type=\"disabled\" ... is not allowed (2013)"
	// 해당 필드를 빼면 모델이 자체 기본값(즉, 사고 활성화)을 따르게 되어 요청이 성공합니다.
	//
	// 이 스위치는 **일회성 다운그레이드 재시도**에만 사용됩니다—profile의 영구 설정은 변경하지 않습니다 (그건 ...에 속합니다
	// 사용자의 선택), 단지 이번 호출을 다른 방식으로 보내게 할 뿐이다.
	SuppressThinking bool
	// ReasoningEffort는 사고 '강도' 필드를 별도로 제어합니다:
	//   "" = 전송 안 함(기본); "low"/"medium"/"high"/"xhigh"/"max" = 해당 강도.
	//   OpenAI는 최상위 reasoning_effort로 매핑; Anthropic은 output_config.effort로 매핑됩니다.
	ReasoningEffort string
	// Stream은 해당 profile이 스트리밍(SSE) 인터페이스를 사용할지 제어합니다. true(기본값)= 스트리밍; false = 실제·
	// 비스트리밍(stream:false 전송, 전체 JSON을 한 번에 수신, Provider.Complete 경유). 비스트리밍은 우회할 수 있음
	// 일부 게이트웨이의 조악한 SSE 구현(빈 프레임, thinking 필드 프레임 누락), 대가는 실행 중 실시간 진행/실시간을 잃는 것
	// token 집계. agentcore.Options.NonStreaming = !Stream에 매핑됩니다.
	Stream bool
	// MaxTokens는 한 번의 응답에 대한 출력 상한(token)입니다. 0 = 해당 필드를 보내지 않고 서버 기본값을 따릅니다
	// (히스토리 동작). ContextWindowK와 다름: 후자는 모델 전체 용량으로, 로컬에서 압축 임계값을 계산하는 데만 쓰입니다,
	// 요청에 나타나지 않음; 이 값은 매 요청마다 전송됨. agentcore.Options.MaxTokens에 매핑됨.
	MaxTokens int
	// MaxTokensField는 MaxTokens에 어떤 요청 필드명을 사용할지 선택, format=openai에만 적용:
	//   "" = max_tokens(기본값); "max_completion_tokens" = 새 필드.
	// OpenAI 추론 모델(o 시리즈/GPT-5)은 후자만 인식하며, max_tokens를 받으면 바로 오류를 보고합니다
	// unsupported_parameter; 대부분의 호환 게이트웨이는 전자만 인식하므로 자동 추론하지 않고 사용자가 엔드포인트에 따라 선택하도록 합니다.
	MaxTokensField string
	// SessionHeaderKey, 비어 있지 않으면 매 LLM 요청에 사용자 정의 HTTP 헤더를 붙이고, 헤더 이름은 해당 값,
	// 헤더 값은 【현재 세션의 session id】입니다(chat 세션=conv-<id>, worker=exp<x>-worker-i<intent>)
	// 등, WorkerSessionID 참조). 일부 게이트웨이에서 session-id 헤더 기반 프롬프트 캐시/스티키 라우팅에 사용됩니다.
	// 빈 값 = 전송하지 않음. 값은 transcript.WithSessionID가 요청 context에 붙이고, RoundTripper가
	// 읽어서 채우므로, 같은 공유 provider도 세션에 따라 다른 헤더 값을 보낼 수 있다.
	SessionHeaderKey string
	// UserAgent, 비어 있지 않으면 이를 사용해 각 LLM 요청의 User-Agent 헤더를 교체합니다. 기본값 빈 값 = 유지
	// SDK/Go의 "Go-http-client/1.1"(기존 동작). 일부 게이트웨이/WAF는 기본값을 바로 차단합니다.
	// Go UA, 브라우저 UA 하나만 채우면 통과; quotaAwareTransport가 일괄 주입하고 덮어씁니다
	// 연결 재시도와 빈 응답 재시도에서 보낸 모든 요청.
	UserAgent string
	// Retry는 이 구성이 파싱된 후의 재시도 파라미터입니다(profile 재정의 → 전역 정책 → 내장 기본값, ...에 의해
	// server 측 파싱). 세 계층의 의미는 RetryConfig 참고; 0 값 = 내장 기본값을 완전히 따름.
	Retry RetryConfig
	// Vision은 해당 profile을 파싱한 뒤의 이미지 입력 기능입니다: true=요청에서 image 블록 유지, false=
	// 요청 전에 이미지를 텍스트 플레이스홀더로 바꿉니다. llmpresets가 「사용자 3상태 > 탐지 캐시 > 프리셋 >
	// 모델명 휴리스틱 > 기본 꺼짐」 계산; 0값 false = 기존 동작(순수 텍스트, 바이트 단위 불변).
	Vision bool
}

// RetryConfig는 하나의 LLM 설정을 따라가는 재시도 매개변수입니다. 각 계층의 '횟수'는 통일된 의미:
// 0 = 내장 기본 횟수 사용; 음수 = 해당 계층 재시도 끔; >0 = 해당 값 사용. 각 계층의 '간격':
// 0 = 해당 계층의 원래 지수 백오프 사용; >0 = 이 고정 간격으로 변경.
type RetryConfig struct {
	// ConnectAttempts/ConnectInterval: SDK 연결 재시도(연결 재설정/시간 초과/429/5xx, 스트림 시작 전),
	// llm.Config.MaxRetries / RetryInterval에 직접 매핑된다. 기본 3회, 0.5s부터 지수 증가(최대 8s).
	ConnectAttempts int
	ConnectInterval time.Duration
	// EmptyAttempts/EmptyInterval: SDK 빈 응답 재시도(완료되었지만 content block 없음, openai만
	// 형식), llm.Config.EmptyResponseRetries / EmptyResponseInterval에 매핑됩니다.
	// 기본 2회, 동일한 지수 그래디언트.
	EmptyAttempts int
	EmptyInterval time.Duration
	// StreamAttempts/StreamInterval: 동일 provider 안전 창 재시도 — 이 프로젝트가 SDK 위에 추가한 것
	// 한 계층은 '호출자에게 아직 어떤 출력도 전달하지 않았을 때'만 끊김/과부하/스트림 내 429를 재생합니다. SDK는 이를 볼 수 없고,
	// server/task_llm.go에서 소비됩니다. 기본 2회, 0.5s부터 지수(최대 4s).
	StreamAttempts int
	StreamInterval time.Duration
}

// compaction window resolution bounds (in K tokens). Below the floor the
// threshold math (window − summary reserve − buffer) would go non-positive and
// compaction would fire every turn; above the cap it would never fire.
const (
	// defaultWindowK = 1000(1M): 이 플랫폼에서 자주 쓰는 모델은 minimax-m3.1-flash-free이며,
	// 원래 컨텍스트는 1M(모델 자체 보고 1000000)입니다. 이전에는 200K(Claude 기본값) 기준으로 계산했는데,
	// 그래서 압축이 한도에 훨씬 못 미친 상태에서 트리거됩니다——그런데 압축 자체가 LLM을 추가로 호출해야 하는 무거운 작업이며,
	// 예산을 낭비하고 흐름을 느리게 만듭니다. 1M로 설정하면 임계값이 ~174K에서 ~930K로 올라갑니다.
	//
	// 상한 maxWindowK는 이미 1000입니다(사용자가 백만 컨텍스트를 꽉 채워 쓰라고 명확히 요구),
	// 임계값 계산은 1M에서 안전하다: effectiveWindow = 1M − 20K = 980K,
	// buffer 50K, 자동 압축 임계값 930K.
	defaultWindowK = 1000
	minWindowK     = 32   // floor so effectiveWindow stays comfortably positive
	maxWindowK     = 1000 // cap at 1M tokens (user request)
)

// defaultWindowKForModel은 모델 이름별로 압축 창의 보수적 기본값을 제공합니다. 사용자가 명시적으로 설정한
// ContextWindowK이 항상 우선(내부 버전 v0.12.0에서 하위 적용: 모델별 압축 창 해석).
func defaultWindowKForModel(model string) int {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case m == "":
		return defaultWindowK
	case strings.Contains(m, "minimax"):
		return 1000 // M3.1 네이티브 1M, 압축 임계값 ~930K는 사용자가 명시적으로 요구한 것
	case strings.Contains(m, "deepseek"):
		if strings.Contains(m, "v4") {
			// Flash 등급은 1M로 표기되지만 agentic 긴 컨텍스트에서 주의력/지시 따르기가 현저히
			// 퇴화하고 업스트림이 120s 타임아웃(524)에 더 쉽게 빠진다. 압축 창을 256K로 상한을 두어
			// AutoCompact는 ~23만 token에서 개입하며, flash가 아닌 V4는 여전히 1M 기준이다.
			if strings.Contains(m, "flash") {
				return 256
			}
			return 1000 // DeepSeek V4 비-flash 프리셋 표기 1M
		}
		return 128
	case strings.Contains(m, "claude"):
		return 200
	case strings.Contains(m, "gemini"):
		return 1000 // Gemini 1.5/2.x는 대개 1M
	case strings.Contains(m, "gpt-4o"), strings.Contains(m, "gpt-4-turbo"), strings.Contains(m, "gpt-4-"):
		return 128
	case strings.Contains(m, "gpt-4.1"), strings.Contains(m, "gpt-5"):
		return 400
	case strings.Contains(m, "gpt"), strings.Contains(m, "o1"), strings.Contains(m, "o3"), strings.Contains(m, "o4"):
		return 200
	default:
		return defaultWindowK
	}
}

// isDeepSeekV4Flash는 DeepSeek V4 Flash 프리셋(agentic 장문 컨텍스트 열화 등급)을 식별합니다.
func isDeepSeekV4Flash(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	return strings.Contains(m, "deepseek") && strings.Contains(m, "v4") && strings.Contains(m, "flash")
}

// CompactionWindow returns the model context window in TOKENS for compaction
// thresholds, resolved from the user-configured size (ContextWindowK). 0/unset →
// a conservative per-model default (see defaultWindowKForModel); otherwise
// clamped to [32K, 1M] so compaction stays effective.
func (c Config) CompactionWindow() int {
	k := c.ContextWindowK
	if k <= 0 {
		k = defaultWindowKForModel(c.Model)
	}
	// DeepSeek V4 Flash: 구성에 1M을 명시적으로 적었더라도(프리셋이 자동으로 채우는 일반 경로),
	// agent 측도 256K로 상한을 둔다. 이유는 모델의 하드 상한이 아니라 1M 윈도에서 AutoCompact
	// ~93만 token에 이르러야 트리거되며, 단일 의도 실측에서 수십만 token, 업스트림 120s까지 도달할 수 있다
	// 타임아웃(524)이 빈발하면 추론 품질이 오히려 떨어집니다. 더 긴 컨텍스트가 필요하면 비 flash 모델로 바꾸세요.
	if k > 256 && isDeepSeekV4Flash(c.Model) {
		k = 256
	}
	if k < minWindowK {
		k = minWindowK
	}
	if k > maxWindowK {
		k = maxWindowK
	}
	return k * 1000
}

// compactionConfig builds the agent-core compaction config for a context window
// in tokens. agentcore.NewSession wires the summarizer (same provider) when this
// is set on Options.Compaction.
func compactionConfig(windowTokens int) *compaction.Config {
	if windowTokens <= 0 {
		windowTokens = defaultWindowK * 1000
	}
	return &compaction.Config{ContextWindow: windowTokens}
}

// FromEnv resolves the LLM provider config:
//
//	POJUN_LLM_PROVIDER = anthropic|openai (default: inferred from keys)
//	POJUN_LLM_MODEL    = model id        (default: per provider)
//	POJUN_LLM_BASE_URL = endpoint        (optional)
//	POJUN_LLM_PROXY    = proxy URL        (optional; http/https/socks5)
//	ANTHROPIC_API_KEY / OPENAI_API_KEY         = credentials
func FromEnv() (Config, bool) {
	prov := os.Getenv("POJUN_LLM_PROVIDER")
	anthKey := os.Getenv("ANTHROPIC_API_KEY")
	oaiKey := os.Getenv("OPENAI_API_KEY")

	if prov == "" {
		switch {
		case anthKey != "":
			prov = "anthropic"
		case oaiKey != "":
			prov = "openai"
		default:
			return Config{}, false
		}
	}

	c := Config{
		BaseURL: os.Getenv("POJUN_LLM_BASE_URL"),
		Model:   os.Getenv("POJUN_LLM_MODEL"),
		Proxy:   strings.TrimSpace(os.Getenv("POJUN_LLM_PROXY")),
		// 기본값은 스트리밍; POJUN_LLM_STREAM=false/0/off로 명시적으로 끄면 비스트리밍으로 동작합니다.
		Stream: !isFalsy(os.Getenv("POJUN_LLM_STREAM")),
	}
	switch prov {
	case "openai":
		c.Format = llm.FormatOpenAI
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		c.APIKey = oaiKey
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		c.APIKey = anthKey
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	if c.APIKey == "" {
		return Config{}, false
	}
	return c, true
}

// ConfigFrom builds a Config from UI-provided strings (provider defaults to
// anthropic; model defaults per provider). Inputs are trimmed and the base URL
// is normalized to the API base the provider expects (the provider appends the
// endpoint path itself), so a full endpoint URL is tolerated.
func ConfigFrom(provider, model, baseURL, apiKey, proxy string) Config {
	c := Config{
		Model:   strings.TrimSpace(model),
		BaseURL: strings.TrimRight(strings.TrimSpace(baseURL), "/"),
		APIKey:  strings.TrimSpace(apiKey),
		Proxy:   strings.TrimSpace(proxy),
		Stream:  true, // 기본은 스트리밍; 호출자가 profile에 따라 재정의
	}
	switch strings.TrimSpace(provider) {
	case "openai":
		c.Format = llm.FormatOpenAI
		// provider appends "/chat/completions"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/chat/completions"), "/")
		if c.Model == "" {
			c.Model = "gpt-4o"
		}
	case "openai-responses":
		c.Format = llm.FormatOpenAIResponses
		// provider appends "/responses"; tolerate a full endpoint URL.
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/responses"), "/")
		if c.Model == "" {
			c.Model = "gpt-5"
		}
	default:
		c.Format = llm.FormatAnthropic
		// provider appends "/v1/messages".
		c.BaseURL = strings.TrimRight(strings.TrimSuffix(c.BaseURL, "/v1/messages"), "/")
		if c.Model == "" {
			c.Model = "claude-opus-4-8"
		}
	}
	return c
}

// isFalsy reports whether an env-var string explicitly requests "off". Empty or
// unrecognized → false (so an unset var keeps the streaming default).
func isFalsy(s string) bool {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// Provider returns the short provider name ("anthropic"/"openai").
func (c Config) Provider() string {
	switch c.Format {
	case llm.FormatOpenAI:
		return "openai"
	case llm.FormatOpenAIResponses:
		return "openai-responses"
	}
	return "anthropic"
}

// NewProvider builds an llm.Provider from the config. When a rate is set, the
// limiter lives on the single provider instance — so planner + all workers +
// main agent (which share this provider) are bounded by one shared rate limit.
func (c Config) NewProvider() (llm.Provider, error) {
	client, err := quotaAwareHTTPClient(c.Proxy, c.SessionHeaderKey, c.UserAgent)
	if err != nil {
		return nil, err
	}
	lc := llm.Config{
		Format:     c.Format,
		BaseURL:    c.BaseURL,
		APIKey:     c.APIKey,
		Model:      c.Model,
		HTTPClient: client,
	}
	// 사고 스위치와 강도 두 필드는 각각 그대로 전달됩니다(비어 있음 = 해당 필드 미전송). 둘은 분리됩니다:
	// thinking.type만 보내거나, effort만 보내거나, 둘 다 보내거나, 둘 다 보내지 않을 수 있습니다.
	//
	// SuppressThinking 시 thinking.type을 보내지 않습니다(폴백 재시도용, 해당 필드 주석 참고).
	if !c.SuppressThinking {
		lc.ThinkingType = c.ThinkingType
	}
	lc.ReasoningEffort = c.ReasoningEffort
	// 출력 상한 필드명 선택(비어 있음 = max_tokens 사용). 상한의 '값'은 여기에 없습니다: 매 라운드 ...에 따라
	// agentcore.Options.MaxTokens로 전달되고, provider는 이를 어느 키에 넣을지만 결정합니다.
	lc.MaxTokensField = c.MaxTokensField
	// 재시도 파라미터는 SDK와 동일 의미(횟수 0=기본/음수=끔, 간격 0=지수 백오프/>0=고정), 그대로 전달.
	lc.MaxRetries = c.Retry.ConnectAttempts
	lc.RetryInterval = c.Retry.ConnectInterval
	lc.EmptyResponseRetries = c.Retry.EmptyAttempts
	lc.EmptyResponseInterval = c.Retry.EmptyInterval
	if c.RatePerSecond > 0 || c.RatePerMinute > 0 {
		lc.RateLimit = &llm.RateLimit{PerSecond: c.RatePerSecond, PerMinute: c.RatePerMinute}
	}
	prov, err := llm.NewProvider(lc)
	if err != nil {
		return nil, err
	}
	// 오거부 자가 치유: 래핑 후에는 「재시도 요청의 권한 부여 설명」만 변경하고 의도와 도구 권한은 변경하지 않습니다.
	prov = GuardRefusal(prov)
	// 시각 가드는 최외곽에 둡니다: 지원하지 않는 모델은 절대 이미지를 받지 못하고, 지원하는 모델은 단일 턴에 수량이 제한됩니다.
	// server는 llmrec 외에 한 번 더 감싸며(멱등), 감사 기록이 제거된 요청을 볼 수 있게 함.
	prov = VisionGuard(prov, c.Vision)
	// 스트림 유휴 워치독(v0.4.96, 내부 버전 v0.9.50): LLM 게이트웨이 간헐적 스트림 끊김 — 180s 동안 이벤트 없음
	// 능동적으로 연결을 끊고, 오류를 재시도 가능한 일시적 장애로 버블링하여 task_llm 재시도 계층이 재생을 맡는다.
	prov = WithStreamIdleWatchdog(prov, defaultStreamIdleTimeout)
	return prov, nil
}

// IsQuotaExhaustedMessage deliberately recognizes only explicit balance,
// billing, credit, or quota-exhaustion signals. Generic 429/rate-limit text,
// authentication failures, network errors, and server failures are excluded.
var nonFailoverHTTPStatus = regexp.MustCompile(`(?:status(?:\s+code)?|http(?:\s+status)?)\s*[=:]?\s*(?:401|403|5\d\d)\b`)
var transientQuotaLimit = regexp.MustCompile(`(?i)(?:\b(?:rpm|tpm|rpd|qps)\b|quota[_\s-]*metric|rate[_\s-]*limit|too many requests|(?:requests?|tokens?)\s+(?:per|/)\s*(?:second|minute)|(?:per|/)\s*(?:second|minute)\s+(?:requests?|tokens?)|generate[_\s-]*requests[_\s-]*per[_\s-]*(?:minute|second)|tokens?[_\s-]*per[_\s-]*(?:minute|second))`)

func IsQuotaExhaustedMessage(message string) bool {
	message = strings.ToLower(message)
	// Authentication/authorization and provider-side 5xx failures never rotate,
	// even when a gateway happens to echo a quota-looking phrase in the body.
	if nonFailoverHTTPStatus.MatchString(message) {
		return false
	}
	// Provider APIs frequently describe an ordinary rate limit as "quota
	// exceeded", especially Google-style responses containing a quota metric.
	// These limits recover with time and must stay on the current provider.
	if transientQuotaLimit.MatchString(message) {
		return false
	}
	markers := []string{
		"insufficient_quota", "quota_exceeded", "quota exceeded", "quota exhausted",
		"exceeded your current quota", "billing_hard_limit_reached",
		"billing hard limit", "billing_not_active", "credit balance", "insufficient credit",
		"insufficient balance", "balance is too low", "payment required", "status 402",
		"잔액 부족", "할당량 부족", "할당량이 모두 소진되었습니다", "요금 미납",
		"余额不足", "额度不足", "配额已用尽", "配额不足", "欠费", "请充值", "账户余额",
	}
	for _, marker := range markers {
		if strings.Contains(message, marker) {
			return true
		}
	}
	// gRPC RESOURCE_EXHAUSTED is overloaded for both account quota and ordinary
	// request-rate limiting. Preserve it as an explicit exhaustion signal only
	// when the same error does not identify a transient rate limit.
	return strings.Contains(message, "resource_exhausted") &&
		!strings.Contains(message, "rate limit") &&
		!strings.Contains(message, "too many requests")
}

// quotaAwareTransport preserves Norma's normal retry behavior except for a 429
// whose body explicitly says the account quota/balance is exhausted. Norma's
// retry loop treats every 429 as transient; normalizing only that response to
// 402 lets a task router fail over immediately while retaining the original
// response body for provider-specific classification and audit logs.
type quotaAwareTransport struct {
	base http.RoundTripper
	// sessionHeaderKey, when non-empty, is the HTTP header name each request
	// carries; its value is the session id read from the request context. Empty
	// disables it. See Config.SessionHeaderKey.
	sessionHeaderKey string
	// userAgent, when non-empty, replaces the request's User-Agent header. Empty
	// keeps the SDK/Go default. See Config.UserAgent.
	userAgent string
}

func (t quotaAwareTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	// User-Agent override: net/http has already filled in Go-http-client/1.1 by
	// the time RoundTrip runs, so a plain Set is enough to replace it. Applying it
	// here (not at request construction) also covers the SDK's connect/empty
	// retries, which build their own requests.
	if t.userAgent != "" {
		req.Header.Set("User-Agent", t.userAgent)
	}
	// Custom session-id header: name is user-configured, value is THIS run's
	// session id (norma stashes it on the context via transcript.WithSessionID).
	// Stable across a session's turns and distinct across sessions — exactly what
	// a session-keyed prompt cache wants. Skipped when no session id is present.
	if t.sessionHeaderKey != "" {
		if sid := transcript.SessionIDFrom(req.Context()); sid != "" {
			req.Header.Set(t.sessionHeaderKey, sid)
		}
	}
	// When LLM recording is on, the Recorder puts a Capture on the context so the
	// raw wire bodies can be persisted. This is the only layer that still sees
	// them: norma builds the request body internally and decodes the SSE response
	// before either reaches the recorder.
	capt := llmrec.CaptureFrom(req.Context())
	capt.SetRequest(requestBodySnapshot(req))

	resp, err := t.base.RoundTrip(req)
	if err != nil || resp == nil {
		return resp, err
	}
	// Tee rather than read: a 200 is an SSE stream that must keep streaming. The
	// 429 branch below reads through this wrapper, so its body lands in the
	// capture before being replaced.
	resp.Body = capt.TeeResponse(resp.StatusCode, resp.Body)

	if resp.StatusCode != http.StatusTooManyRequests {
		return resp, nil
	}
	body, readErr := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	if readErr != nil {
		return resp, nil
	}
	if IsQuotaExhaustedMessage(string(body)) {
		resp.StatusCode = http.StatusPaymentRequired
		resp.Status = "402 Payment Required"
	}
	return resp, nil
}

// requestBodySnapshot copies an outgoing request body without consuming it.
// norma builds every model request from a *bytes.Reader, so net/http populates
// GetBody and the copy has no effect on what gets sent.
func requestBodySnapshot(req *http.Request) string {
	if req.GetBody == nil {
		return ""
	}
	rc, err := req.GetBody()
	if err != nil {
		return ""
	}
	defer rc.Close()
	b, err := io.ReadAll(rc)
	if err != nil {
		return ""
	}
	return string(b)
}

func quotaAwareHTTPClient(proxy, sessionHeaderKey, userAgent string) (*http.Client, error) {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	proxy = strings.TrimSpace(proxy)
	if proxy == "" {
		transport.Proxy = nil // 비우면=직접 연결, HTTP_PROXY/HTTPS_PROXY 환경 변수로 대체하지 않음
	} else {
		proxyURL, err := url.Parse(proxy)
		if err != nil {
			return nil, fmt.Errorf("llm: invalid proxy %q: %w", proxy, err)
		}
		switch proxyURL.Scheme {
		case "http", "https", "socks5":
		case "":
			return nil, fmt.Errorf("llm: proxy %q missing scheme (use http://, https:// or socks5://)", proxy)
		default:
			return nil, fmt.Errorf("llm: unsupported proxy scheme %q (use http, https or socks5)", proxyURL.Scheme)
		}
		transport.Proxy = http.ProxyURL(proxyURL)
	}
	return &http.Client{Transport: quotaAwareTransport{base: transport, sessionHeaderKey: strings.TrimSpace(sessionHeaderKey), userAgent: sanitizeUserAgent(userAgent)}}, nil
}

// sanitizeUserAgent makes any user-supplied UA safe to send as a single HTTP
// header value: trim the ends and turn control characters (CR/LF above all)
// into spaces. The save path already rejects CR/LF, but a profile edited
// directly in the DB must not be able to break every model request.
func sanitizeUserAgent(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	return strings.Map(func(r rune) rune {
		if r == '\t' || r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// logTestConnection prints the raw HTTP status code(s) and response body of a
// connection test to the server log, so "테스트 클릭" leaves a diagnosable trail of
// exactly what the gateway returned — 401 bodies, quota text, empty frames — not
// just the collapsed ok/err the UI shows. Bodies are clipped to keep a chatty
// SSE stream from flooding the log.
func logTestConnection(c Config, capt *llmrec.Capture) {
	attempts := capt.Attempts()
	if len(attempts) == 0 {
		log.Printf("[llm-test] %s / %s @ %s — HTTP 요청이 전혀 전송되지 않음(설정 파싱 또는 연결 수립 즉시 실패)",
			c.Provider(), c.Model, c.BaseURL)
		return
	}
	for i, a := range attempts {
		log.Printf("[llm-test] %s / %s @ %s — 시도 %d/%d HTTP %d\n응답 본문: %s",
			c.Provider(), c.Model, c.BaseURL, i+1, len(attempts), a.Status, clipBody(a.Body))
	}
}

// clipBody trims a wire body for logging. 4K is plenty to show an error JSON or
// the head of an SSE stream while bounding a runaway response.
func clipBody(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "(비어 있음)"
	}
	const max = 4096
	if len(s) > max {
		return s[:max] + fmt.Sprintf("…(잘림, 총 %d 바이트)", len(s))
	}
	return s
}

// TestConnection makes a minimal real completion to verify the provider/model/
// endpoint/key actually work. Returns the round-trip latency and the model's
// reply text.
func TestConnection(ctx context.Context, c Config) (time.Duration, string, error) {
	prov, err := c.NewProvider()
	if err != nil {
		return 0, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// 원시 wire 메시지를 캡처: 연결 테스트에서 가장 봐야 하는 것은 게이트웨이가 실제로 무엇을 반환했는지(상태 코드+응답 본문)입니다,
	// 그러나 norma가 응답을 StreamEvent로 디코딩한 뒤에는 이것들이 사라진다. quotaAwareTransport는 다음 경우에
	// context에서 이 Capture를 찾아 각 HTTP 시도의 상태 코드와 body를 채운다.
	ctx, capt := llmrec.NewCapture(ctx)
	defer logTestConnection(c, capt)
	// 연결 테스트는 단일 발송 경로이며 agentcore의 세션 루프를 거치지 않으므로, 아무도 context에 연결하지 않습니다.
	// session id. SessionHeaderKey가 설정된 엔드포인트(예: opencode zen은 강제 요구
	// x-opencode-session 헤더, 없으면 바로 400 MissingSessionID), 이 때문에 "대화는 정상,
	// 테스트를 클릭했는데 400"이 나오는 괴리. 여기에 일회성 무작위 session id를 덧붙여 테스트와 실제 대화가 같은 경로를 타도록
	// 하나의 헤더 전송 로직; SessionHeaderKey가 구성되지 않은 엔드포인트는 이를 읽지 않으며, 부작용이 없습니다.
	ctx = transcript.WithSessionID(ctx, "conntest-"+transcript.NewSessionID())
	start := time.Now()
	// MaxTokens를 충분히 주세요: 추론 모델(예: deepseek-v4-pro)은 답하기 전에 먼저 긴 내용을 생성합니다.
	// 생각(실측상 "ping" 한 마디에도 ~2900 token을 태움). 32만 주면 모델은 계속 "생각 단계"에 갇힙니다
	// 출력 상한(finish=length)에 부딪혀 잘리며, 연결 테스트는 여전히 통과(err=nil)로 간주되지만 표시는
	// '중단됨/length/resume'는 엉망이다. 예산을 충분히 줘서 OK를 깔끔하게 끝까지 내뱉게 하라(finish=stop).
	// EscalateMaxTokens는 false 유지: 잘림으로 한도를 올려 재시도하지 않아 resume 루프의 헛된 소모를 방지.
	reply, err := agentcore.Run(ctx, agentcore.Options{
		Provider:       prov,
		SystemPrompt:   []string{"당신은 연결 테스트입니다. 두 문자 OK만 직접 출력하세요. 생각하지 말고, 설명하지 말고, 다른 것은 출력하지 마세요."},
		PermissionMode: acperm.ModeBypass,
		MaxTurns:       1,
		MaxTokens:      8192,
		NonStreaming:   !c.Stream, // 해당 profile의 실제 송수신 모드로 연결 테스트를 수행
	}, "ping")
	lat := time.Since(start)
	if err != nil {
		return lat, "", err
	}
	// err==nil로는 부족하다: 요청은 통했지만 모델이 한 글자도 내놓지 않는 경우가 실제로 있다(사고가 예산을 태우고,
	// 본문이 보안 정책에 의해 삼켜지고, 호환 레이어가 content를 잃어버림). 이런 구성은 세션에서 "응답하지 않음"이 되고,
	// 테스트는 성공으로 보고합니다—바로 이 항목에서 없애야 할 격차입니다. 보이는 본문이 없으면 일률적으로 실패로 판정합니다.
	reply = strings.TrimSpace(reply)
	if reply == "" {
		return lat, "", fmt.Errorf("모델 응답 내용 없음(요청은 통과했지만 텍스트가 반환되지 않음)")
	}
	return lat, reply, nil
}
