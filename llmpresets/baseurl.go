package llmpresets

import (
	"net/url"
	"regexp"
	"strings"
)

// LLM 주소와 모델 파라미터에 대한 결정론적 지식.
//
// 사용자 지정 중계소에서 가장 흔한 두 가지 구성 오류:
//  1. Base URL에 버전 접미사 누락/중복(예: DashScope 호환 모드는 /v1 누락, Anthropic 게이트웨이는 /v1 초과);
//  2. 프로토콜(OpenAI/Anthropic)과 주소가 일치하지 않음.
// 여기서는 "확실하면 수정하고, 확실하지 않으면 제안"만 하며 임의 게이트웨이의 경로를 추측하지 않습니다—확신할 수 없는
// /api/llm/probe에 맡겨 실측하며, 주소 형태만 보고 억지로 바꾸지 않습니다.

const (
	FormatOpenAI          = "openai"
	FormatAnthropic       = "anthropic"
	FormatOpenAIResponses = "openai-responses"
)

var versionSegmentRE = regexp.MustCompile(`(?i)^v\d+[a-z0-9.]*$`)

// URLNormalization은 한 번의 Base URL 정규화 결론입니다.
// Confident=false일 때 호출자는 제안만 표시해야 하며, 사용자 입력을 직접 수정해서는 안 됩니다.
type URLNormalization struct {
	Normalized string
	Changed    bool
	Confident  bool
	Note       string
}

// endpointSuffixes는 'SDK가 직접 붙이는' 전체 엔드포인트 접미사입니다. 사용자가 공급업체 문서에서 그대로 복사한
// 흔히 전체 URL(.../chat/completions)이라 SDK 경로를 붙이면 404가 됨.
var endpointSuffixes = []string{
	"/chat/completions",
	"/responses",
	"/v1/messages",
	"/messages",
	"/models",
}

// NormalizeBaseURL은 프로토콜에 따라 사용자가 입력한 Base URL을 'SDK가 엔드포인트를 붙이기 전' 형태로 수렴합니다.
func NormalizeBaseURL(format, raw string) URLNormalization {
	in := strings.TrimSpace(raw)
	out := URLNormalization{Normalized: in}
	if in == "" {
		return out
	}
	format = normalizeFormat(format)
	u, err := url.Parse(in)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		out.Note = "주소가 올바른 http(s) URL이 아닙니다"
		return out
	}
	var notes []string
	// query/fragment는 SDK가 경로를 조합하는 데 의미가 없습니다(웹페이지에서 ?가 붙은 주소를 복사할 때 흔함).
	if u.RawQuery != "" || u.Fragment != "" {
		u.RawQuery, u.Fragment = "", ""
		notes = append(notes, "쿼리 매개변수/프래그먼트 제거됨")
	}
	path := strings.TrimRight(u.Path, "/")
	originalPath := path
	for {
		trimmed := false
		for _, suffix := range endpointSuffixes {
			if strings.HasSuffix(path, suffix) {
				path = strings.TrimSuffix(path, suffix)
				path = strings.TrimRight(path, "/")
				trimmed = true
				break
			}
		}
		if !trimmed {
			break
		}
	}
	if path != originalPath {
		notes = append(notes, "전체 엔드포인트 접미사 제거됨")
		out.Confident = true // 전체 엔드포인트 URL에서 접미사를 제거하면 모호하지 않습니다
	}

	switch format {
	case FormatOpenAI, FormatOpenAIResponses:
		lower := strings.ToLower(path)
		switch {
		case path == "":
			if known := knownOpenAIPath(u.Hostname()); known != "" {
				path = known
				notes = append(notes, "일반 게이트웨이 기준으로 보완됨 "+known)
			} else {
				path = "/v1"
				notes = append(notes, "/v1 보완 완료")
			}
			out.Confident = true
		case strings.HasSuffix(lower, "/compatible-mode"):
			path += "/v1"
			notes = append(notes, "/v1 보완 완료")
			out.Confident = true
		case strings.HasSuffix(lower, "/openai") && !versionedPath(path):
			path += "/v1"
			notes = append(notes, "/v1 보완 완료")
			out.Confident = true
		case versionedPath(path):
			// /v1, /v1beta, /api/v1, /api/paas/v4 같은 형태: 유지
		default:
			// 비표준 경로는 추측하지 않음: 흔한 표기만 안내하고 프로브 인터페이스에서 검증합니다.
			out.Note = "이 주소에는 버전 접미사가 없을 수 있습니다(보통 <base>/v1). 「연결 테스트」를 클릭하면 자동으로 감지합니다"
			return out
		}
	default: // anthropic
		if strings.HasSuffix(strings.ToLower(path), "/v1") {
			path = strings.TrimSuffix(path, "/v1")
			path = strings.TrimRight(path, "/")
			notes = append(notes, "불필요한 /v1을 제거했습니다(Anthropic 클라이언트가 /v1/messages를 직접 붙입니다)")
			out.Confident = true
		}
	}

	u.Path = path
	out.Normalized = strings.TrimRight(u.String(), "/")
	out.Changed = out.Normalized != in
	if out.Note == "" && len(notes) > 0 {
		out.Note = strings.Join(notes, "；")
	}
	return out
}

// BaseCandidates는 프로토콜에 해당하는 주소 후보를 반환한다(첫 번째는 정규화 결과). 연결성 프로브에 사용된다.
func BaseCandidates(format, raw string) []string {
	format = normalizeFormat(format)
	norm := NormalizeBaseURL(format, raw)
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		s = strings.TrimRight(strings.TrimSpace(s), "/")
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	add(norm.Normalized)
	if norm.Normalized == "" {
		return out
	}
	switch format {
	case FormatOpenAI, FormatOpenAIResponses:
		if !versionedPath(pathOf(norm.Normalized)) {
			add(norm.Normalized + "/v1")
		}
	default:
		if !strings.HasSuffix(strings.ToLower(pathOf(norm.Normalized)), "/v1") {
			add(norm.Normalized + "/v1")
		}
	}
	return out
}

// ProtocolHint는 주소/모델명에 따라 프로토콜 제안을 제공합니다; 빈 문자열은 강한 신호가 없음을 의미합니다.
//
// 제안만 수행하고 **자동 전환하지 않는다**: 게이트웨이의 경로 접미사와 실제로 허용하는 프로토콜이 항상 일치하지는 않는다
// (맞춤형 리버스 프록시에서 흔함), 프로토콜 변경은 요청 헤더와 요청 본문 형태도 함께 바꾸므로 사용자 확인이 필요함.
func ProtocolHint(format, baseURL, model string) (suggested, reason string) {
	format = normalizeFormat(format)
	u, err := url.Parse(strings.TrimSpace(baseURL))
	path := ""
	host := ""
	if err == nil {
		path = strings.ToLower(strings.TrimRight(u.Path, "/"))
		host = strings.ToLower(u.Hostname())
	}
	switch {
	case strings.Contains(path, "/compatible-mode") && format != FormatOpenAI:
		return FormatOpenAI, "이 주소는 OpenAI 호환 모드 엔드포인트입니다"
	case strings.HasSuffix(path, "/anthropic") && format != FormatAnthropic:
		return FormatAnthropic, "이 주소는 /anthropic로 끝나며, 일반적으로 Anthropic 프로토콜을 사용합니다"
	case host == "api.anthropic.com" && format != FormatAnthropic:
		return FormatAnthropic, "Anthropic 공식 주소입니다"
	case strings.Contains(host, "dashscope.aliyuncs.com") && format != FormatOpenAI:
		return FormatOpenAI, "바이롄 호환 모드는 OpenAI 프로토콜을 사용합니다"
	}
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.HasPrefix(m, "claude") && format != FormatAnthropic:
		return FormatAnthropic, "모델 이름이 claude로 시작함"
	case (strings.HasPrefix(m, "gpt-") || strings.HasPrefix(m, "o1") ||
		strings.HasPrefix(m, "o3") || strings.HasPrefix(m, "o4")) && format == FormatAnthropic:
		return FormatOpenAI, "이 모델은 보통 OpenAI 프로토콜을 사용합니다"
	}
	return "", ""
}

// ModelDefaults는 모델 매개변수의 결정적 기본값입니다. 확정할 수 있는 필드만 반환합니다.
type ModelDefaults struct {
	ContextK        int
	MaxOutputK      int
	Reasoning       bool
	MaxTokens       int
	MaxTokensField  string
	ThinkingType    string
	ReasoningEffort string
	// Vision이 이미지 입력을 지원하는지 여부; VisionSource는 결론 출처를 설명합니다
	// (profile/preset/name/default, ResolveVision 참조).
	Vision       bool
	VisionSource string
	Source       string // preset | meta | none
}

// LookupModelDefaults는 먼저 사전 설정 모델 항목(공급사 권장 필드명/매개변수 포함)을 정확히 매칭하고,
// 그다음 메타데이터 테이블로 폴백하여 안전한 기본값을 제공합니다. 호출자는 결과를 **빈 값**에만 채워야 하며 사용자가 수정한 값을 덮어쓰지 않아야 합니다.
func LookupModelDefaults(model, format string) ModelDefaults {
	id := strings.ToLower(strings.TrimSpace(model))
	format = normalizeFormat(format)
	out := ModelDefaults{}
	if id == "" {
		out.Source = SourceNone
		out.VisionSource = VisionSourceDefault
		return out
	}
	out.Vision, out.VisionSource = ResolveVision(id, "")
	// context/reasoning의 출처는 LookupMeta의 기존 의미(meta가 preset보다 우선)를 유지합니다.
	e, source := LookupMeta(id)
	out.ContextK, out.MaxOutputK, out.Reasoning, out.Source = e.ContextK, e.MaxOutput, e.Reasoning, source
	// 사전 설정 모델 항목의 "필수/권장 요청 파라미터"가 우선합니다(context가 meta에서 왔더라도).
	for _, p := range All() {
		for _, m := range p.Models {
			if strings.ToLower(m.ID) != id {
				continue
			}
			if out.ContextK == 0 {
				out.ContextK = m.ContextK
			}
			out.Reasoning = out.Reasoning || m.Reasoning
			out.MaxTokens = m.MaxTokens
			out.MaxTokensField = m.MaxTokensField
			out.ThinkingType = m.ThinkingType
			out.ReasoningEffort = m.ReasoningEffort
			if out.MaxTokens == 0 && out.MaxOutputK > 0 {
				out.MaxTokens = cappedOutput(out.MaxOutputK)
			}
			return out
		}
	}
	if source == SourceNone {
		return out
	}
	if format == FormatOpenAI && isOpenAIReasoningModel(id) {
		out.MaxTokensField = "max_completion_tokens"
	}
	if format == FormatAnthropic && strings.HasPrefix(id, "claude") {
		out.MaxTokens = 8192
	}
	if out.MaxTokens == 0 && out.MaxOutputK > 0 {
		out.MaxTokens = cappedOutput(out.MaxOutputK)
	}
	return out
}

// cappedOutput은 '메타데이터의 출력 상한(K)'을 보수적인 max_tokens로 압축합니다.
//
// 왜 그냥 1000을 곱해 전부 주지 않는가: 많은 게이트웨이가 max_tokens에 자체 상한을 두거나(또는 그에 맞춰 예약
// 할당량), 모델에 충분한 물리적 상한을 주면 요청이 바로 400이 된다. 8192는 각 제공사가 모두 받아들이는 흔한 값이다.
func cappedOutput(maxOutputK int) int {
	n := maxOutputK * 1000
	if n > 8192 {
		n = 8192
	}
	if n < 1024 {
		return 0
	}
	return n
}

func normalizeFormat(format string) string {
	switch strings.ToLower(strings.TrimSpace(format)) {
	case FormatOpenAI, FormatOpenAIResponses:
		return strings.ToLower(strings.TrimSpace(format))
	}
	return FormatAnthropic
}

func versionedPath(path string) bool {
	path = strings.ToLower(strings.TrimRight(path, "/"))
	if strings.Contains(path, "/api/v") || strings.Contains(path, "/compatible-mode/v1") {
		return true
	}
	seg := path
	if i := strings.LastIndex(seg, "/"); i >= 0 {
		seg = seg[i+1:]
	}
	return versionSegmentRE.MatchString(seg)
}

func pathOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.TrimRight(u.Path, "/")
}

func isOpenAIReasoningModel(id string) bool {
	switch {
	case strings.HasPrefix(id, "gpt-5"),
		strings.HasPrefix(id, "o1"),
		strings.HasPrefix(id, "o3"),
		strings.HasPrefix(id, "o4"):
		return true
	}
	return false
}

func knownOpenAIPath(host string) string {
	host = strings.ToLower(host)
	switch {
	case strings.Contains(host, "dashscope.aliyuncs.com"):
		return "/compatible-mode/v1"
	case host == "openrouter.ai":
		return "/api/v1"
	case strings.Contains(host, "siliconflow.cn"):
		return "/v1"
	case host == "api.moonshot.cn":
		return "/v1"
	case strings.Contains(host, "bigmodel.cn"):
		return "/api/paas/v4"
	case strings.Contains(host, "localhost") || strings.HasPrefix(host, "127.0.0.1"):
		return "/v1"
	}
	return ""
}
