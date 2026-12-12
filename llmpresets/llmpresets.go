// Package llmpresets는 LLM 구성의 '벤더 지식 계층'입니다: 내장 벤더 프리셋 + 모델 메타데이터
// (context window / 추론 지원 여부) 판단 근거. 프리셋과 코드는 분리(JSON 내장 컴파일,
// 런타임에 data 캐시로 덮어쓸 수 있음), 모델 목록은 가져오기 실패 시의 대체 후보일 뿐 필수 의존성은 아닙니다.
package llmpresets

import (
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"log"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed presets.json
var presetsJSON []byte

//go:embed meta.json
var metaJSON []byte

// ModelEntry는 프리셋의 추천 모델 항목입니다.
type ModelEntry struct {
	ID        string `json:"id"`
	ContextK  int    `json:"context_k"`
	Reasoning bool   `json:"reasoning,omitempty"`
	// 모델 수준 파라미터 오버라이드(v0.4.96, 내부 버전 v0.9.64 대비): 모델 선택 시 프리셋 수준보다 우선한다.
	MaxTokens       int    `json:"max_tokens,omitempty"`
	MaxTokensField  string `json:"max_tokens_field,omitempty"`
	ThinkingType    string `json:"thinking_type,omitempty"`
	ReasoningEffort string `json:"reasoning_effort,omitempty"`
	UserAgent       string `json:"user_agent,omitempty"`
	// Vision 해당 모델이 이미지 입력을 받는지 여부: nil=알 수 없음(모델명 기반 휴리스틱), true/false=
	// 명시적 결론(이름 휴리스틱보다 우선, 명시적 false는 같은 이름의 다른 모달리티 모델에 사용).
	Vision *bool `json:"vision,omitempty"`
}

// Preset은 하나의 벤더 프리셋입니다: 새로 만들기 마법사 첫 단계에서 선택하는 카드입니다.
type Preset struct {
	ID       string       `json:"id"`
	Name     string       `json:"name"`
	Category string       `json:"category"` // official | aggregate | relay | local | custom
	Format   string       `json:"format"`   // openai | anthropic | openai-responses
	BaseURL  string       `json:"base_url"` // 비어 있음=사용자 직접 입력(사용자 지정 중계)
	AuthNote string       `json:"auth_note"`
	Note     string       `json:"note"`
	Models   []ModelEntry `json:"models"`
	// 차별화된 profile 파라미터 프리셋(v0.4.93): 프리셋을 선택하면 바로 적용되어 사용자는 「Key만 입력하면 사용 가능」
	// 더 이상 고급 설정에 들어갈 필요 없습니다. 빈 문자열=프리셋 없음(사용자 직접 입력).
	SessionHeaderKey string `json:"session_header_key,omitempty"` // 예: opencode-go의 x-opencode-session
	UserAgent        string `json:"user_agent,omitempty"`         // 클라이언트별 허용 게이트웨이용
	MaxTokensField   string `json:"max_tokens_field,omitempty"`   // openai 형식의 상한 필드명 프리셋
	MaxTokens        int    `json:"max_tokens,omitempty"`         // 출력 상한 사전 입력(Anthropic 프로토콜 필수)
	ThinkingType     string `json:"thinking_type,omitempty"`      // 사고 토글 미리 채움(GLM 등 사고를 강제하는 모델)
	ReasoningEffort  string `json:"reasoning_effort,omitempty"`   // 사고 강도 사전 입력
	// QuotaTemplate는 할당량 카드의 내장 템플릿 ID(llmquota 패키지), 비어 있으면=base_url에 따라 자동 인식.
	// 같은 host에 플랜 쿼터와 잔액이 모두 있을 수 있으며(즈푸), 여기서는 기본 추천만 제시하고 사용자는 계속 수정할 수 있습니다.
	QuotaTemplate string `json:"quota_template,omitempty"`
}

// 시각 능력 출처(UI에 “이 결론이 어떻게 도출됐는지” 표시).
const (
	VisionSourceProfile = "profile" // 사용자가 LLM 구성에서 지원/미지원을 명시적으로 선택했다
	VisionSourceProbe   = "probe"   // 현재 설정 지문 기준으로 실측한 결론
	VisionSourcePreset  = "preset"  // 사전 설정 모델 항목의 명시적 표시
	VisionSourceName    = "name"    // 모델명 휴리스틱
	VisionSourceDefault = "default" // 어느 쪽도 아님 → 지원 안 함 (보수적)
)

// visionNameRules는 보수적인 모델명 휴리스틱으로, '공인 멀티모달' 계열만 포함합니다. 놓치는 판정(사용자
// 설정에서 강제로 켜거나 「테스트 비전」으로 확인할 수 있습니다), 텍스트 전용 모델을 비전 모델로 취급하지도 마세요 —
// 그러면 이미지가 포함된 모든 요청이 매번 400을 받게 됩니다.
var visionNameRules = []string{
	"-vl", "vl-", "vision", "multimodal",
	"claude-3", "claude-4", "claude-5",
	"claude-opus", "claude-sonnet", "claude-haiku",
	"gpt-4o", "gpt-4.1", "gpt-5", "gpt-4-turbo", "gpt-4-vision",
	"gemini-", "grok-4",
	"llama-4", "gemma-3", "pixtral", "llava", "internvl", "minicpm-v",
	"qwen-vl", "qwen2-vl", "qwen2.5-vl", "qwen3-vl",
	"glm-4v", "glm-4.1v", "glm-4.5v",
	"deepseek-vl", "kimi-vl", "yi-vl", "phi-3.5-vision", "phi-4-multimodal",
	"nova-pro", "nova-lite",
}

// visionNameExclusions는 이름이 위 규칙에 매칭되지만 이미 평문으로 알려진 모델입니다.
var visionNameExclusions = []string{"o1-mini", "o3-mini"}

// VisionFromName reports whether the model name implies image input.
// known=false means the name says nothing; callers then default to off.
func VisionFromName(model string) (supported, known bool) {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false, false
	}
	for _, ex := range visionNameExclusions {
		if strings.Contains(m, ex) {
			return false, true
		}
	}
	for _, rule := range visionNameRules {
		if strings.Contains(m, rule) {
			return true, true
		}
	}
	// o1/o3/o4 전체 모델은 이미지를 지원합니다(mini는 이미 제외 목록에 있음).
	for _, p := range []string{"o1", "o3", "o4"} {
		if m == p || strings.HasPrefix(m, p+"-") {
			return true, true
		}
	}
	return false, false
}

// ResolveVision turns the profile's tri-state mode + preset/name knowledge into
// the effective capability. mode: "" auto, "on"/"off" forced (the DB stores the
// canonical three values; legacy true/false spellings are tolerated).
func ResolveVision(model, mode string) (supported bool, source string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "on", "true", "yes", "1":
		return true, VisionSourceProfile
	case "off", "false", "no", "0":
		return false, VisionSourceProfile
	}
	id := strings.ToLower(strings.TrimSpace(model))
	if id != "" {
		for _, p := range All() {
			for _, m := range p.Models {
				if strings.ToLower(m.ID) == id && m.Vision != nil {
					return *m.Vision, VisionSourcePreset
				}
			}
		}
	}
	if v, known := VisionFromName(model); known {
		return v, VisionSourceName
	}
	return false, VisionSourceDefault
}

// VisionSignature fingerprints the settings that determine image capability.
// Stored probe results carry this value; a save that changes format, base URL
// or model invalidates them so the next save re-probes once, while an unchanged
// save never spends another image request. The API key is deliberately not part
// of it (rotating a key does not change what the endpoint can do).
func VisionSignature(format, baseURL, model string) string {
	raw := strings.ToLower(strings.TrimSpace(format)) + "|" +
		strings.ToLower(strings.TrimSuffix(strings.TrimSpace(baseURL), "/")) + "|" +
		strings.ToLower(strings.TrimSpace(model))
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:12])
}

// ResolveVisionStored resolves vision capability with a persisted probe result.
// Precedence: user override → probe result whose signature matches the current
// config → preset/model-name inference (ResolveVision). Callers pass the
// profile's current signature from VisionSignature.
func ResolveVisionStored(model, mode, probe, probeSig, sig string) (supported bool, source string) {
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "on", "true", "yes", "1":
		return true, VisionSourceProfile
	case "off", "false", "no", "0":
		return false, VisionSourceProfile
	}
	if sig != "" && probeSig == sig {
		switch strings.ToLower(strings.TrimSpace(probe)) {
		case "on":
			return true, VisionSourceProbe
		case "off":
			return false, VisionSourceProbe
		}
	}
	return ResolveVision(model, mode)
}

// MetaEntry는 한 모델의 추론 메타데이터입니다.
type MetaEntry struct {
	ContextK  int  `json:"context_k"`
	MaxOutput int  `json:"max_output,omitempty"` // 단위 K; 0=알 수 없음
	Reasoning bool `json:"reasoning,omitempty"`
}

// MetaSource는 추론 결과의 출처를 설명합니다: meta=메타데이터 테이블 적중; preset=벤더 사전 설정 모델 항목
// 히트; none=미히트(프런트엔드는 사용자가 context를 직접 입력하게 해야 함).
const (
	SourceMeta   = "meta"
	SourcePreset = "preset"
	SourceNone   = "none"
)

func All() []Preset {
	var out []Preset
	if err := json.Unmarshal(presetsJSON, &out); err != nil {
		log.Printf("[llmpresets] 내장 프리셋 파싱 실패(빌드 산출물 이상): %v", err)
		return nil
	}
	return out
}

func Get(id string) (Preset, bool) {
	for _, p := range All() {
		if p.ID == id {
			return p, true
		}
	}
	return Preset{}, false
}

// runtimeMeta는 온라인 새로고침 캐시의 메모리 뷰입니다: model id(소문자) → 항목.
// 새로 고침 실패 시 내장 스냅샷을 조용히 계속 사용합니다 — 메타데이터는 context 추론의 정확도에만 영향을 주고 기능에는 영향을 주지 않습니다.
var (
	metaMu       sync.RWMutex
	runtimeMeta  map[string]MetaEntry
	metaCacheTTL = 7 * 24 * time.Hour
)

// InitCache는 서비스 시작 시 호출됨: data 캐시를 로드하고(만료되지 않았으면 사용), 만료되면 백그라운드에서 가져옴
// models.dev/api.json 새로 고침 후 디스크에 기록합니다. dataDir가 비어 있으면 캐시를 건너뜁니다(순수 내장 스냅샷).
func InitCache(dataDir string) {
	if dataDir == "" {
		return
	}
	path := filepath.Join(dataDir, "llm-meta-cache.json")
	if b, err := os.ReadFile(path); err == nil {
		var snap struct {
			UpdatedAt time.Time            `json:"updated_at"`
			Models    map[string]MetaEntry `json:"models"`
		}
		if json.Unmarshal(b, &snap) == nil && len(snap.Models) > 0 &&
			time.Since(snap.UpdatedAt) < metaCacheTTL {
			metaMu.Lock()
			runtimeMeta = snap.Models
			metaMu.Unlock()
			return // 캐시가 아직 최신이면 새로고침하지 않음
		}
	}
	go refreshCache(dataDir, path)
}

// refreshCache는 models.dev 전체 모델 데이터를 가져와 id→항목으로 평탄화하여 저장.
// 모든 실패는 조용히 반환됨(내장 스냅샷 폴백)하며 서비스를 방해하지 않음.
func refreshCache(dataDir, path string) {
	body, err := fetchModelsDev()
	if err != nil {
		return
	}
	models := parseModelsDev(body)
	if len(models) == 0 {
		return
	}
	metaMu.Lock()
	runtimeMeta = models
	metaMu.Unlock()
	snap := struct {
		UpdatedAt time.Time            `json:"updated_at"`
		Models    map[string]MetaEntry `json:"models"`
	}{UpdatedAt: time.Now().UTC(), Models: models}
	if b, err := json.Marshal(snap); err == nil {
		_ = os.WriteFile(path, b, 0o600)
	}
}

// LookupMeta는 모델 메타데이터를 추론: 정확히 일치(대소문자 구분 없음) → 최장 접두사 일치
// ("claude-opus-4-8-20261101"이 "claude-opus-4-8"에 매칭됨; 벤더 접두사 포함
// "anthropic/claude-opus-4-5"가 bare id에 매칭됨) → 사전 설정 모델 항목 → 미매칭.
func LookupMeta(model string) (MetaEntry, string) {
	id := strings.ToLower(strings.TrimSpace(model))
	if id == "" {
		return MetaEntry{}, SourceNone
	}
	metaMu.RLock()
	if runtimeMeta != nil {
		if e, ok := lookupIn(runtimeMeta, id); ok {
			metaMu.RUnlock()
			return e, SourceMeta
		}
	}
	metaMu.RUnlock()
	if e, ok := lookupIn(embeddedMeta(), id); ok {
		return e, SourceMeta
	}
	// 프리셋 모델 항목 폴백(최장 접두사 우선, lookupIn과 동일 판정)
	bestID, bestLen := "", 0
	for _, p := range All() {
		for _, m := range p.Models {
			mid := strings.ToLower(m.ID)
			if id == mid || (strings.HasPrefix(id, mid) && boundaryOK(id, len(mid)) && len(mid) > bestLen) {
				bestID, bestLen = mid, len(mid)
			}
		}
	}
	if bestID != "" {
		for _, p := range All() {
			for _, m := range p.Models {
				if strings.ToLower(m.ID) == bestID {
					return MetaEntry{ContextK: m.ContextK, Reasoning: m.Reasoning}, SourcePreset
				}
			}
		}
	}
	return MetaEntry{}, SourceNone
}

// lookupIn은 메타데이터 테이블에서 id를 조회한다: 정확히 → 벤더 접두사 제거 후 조회 → 가장 긴 접두사 일치.
func lookupIn(m map[string]MetaEntry, id string) (MetaEntry, bool) {
	if m == nil {
		return MetaEntry{}, false
	}
	if e, ok := m[id]; ok {
		return e, true
	}
	// id에 벤더 접두사가 붙어 있는데 표에는 순수 id만 있음: "/" 뒤쪽 절반을 가져와 다시 조회한다
	if i := strings.LastIndex(id, "/"); i >= 0 && i+1 < len(id) {
		if e, ok := m[id[i+1:]]; ok {
			return e, true
		}
		if e, ok := lookupPrefix(m, id[i+1:]); ok {
			return e, true
		}
	}
	return lookupPrefix(m, id)
}

// lookupPrefix 최장 접두사 일치: 사용자가 날짜 접미사/버전 꼬리가 붙은 완전한 id를 입력하면 짧은 키에 일치합니다.
// 경계 요구 사항: 접두사 뒤 첫 문자는 - : / 또는 숫자여야 합니다("gpt-4o"가 "gpt-4omni"를 잘못 삼키는 것을 방지),
// 같은 길이일 때는 map 히트를 기준으로 합니다(최장 우선이 이미 의미상 가장 구체적인 항목이 승리하도록 보장합니다).
func lookupPrefix(m map[string]MetaEntry, id string) (MetaEntry, bool) {
	bestKey := ""
	for k := range m {
		if len(k) <= len(bestKey) || !strings.HasPrefix(id, k) || !boundaryOK(id, len(k)) {
			continue
		}
		bestKey = k
	}
	if bestKey == "" {
		return MetaEntry{}, false
	}
	return m[bestKey], true
}

func boundaryOK(id string, at int) bool {
	if at >= len(id) {
		return false // 순수 접두사 일치는 정확 분기로 처리되므로 여기로 오면 안 된다
	}
	switch c := id[at]; {
	case c == '-' || c == ':' || c == '/':
		return true
	case c >= '0' && c <= '9':
		return true
	}
	return false
}

func embeddedMeta() map[string]MetaEntry {
	var snap struct {
		Models map[string]MetaEntry `json:"models"`
	}
	if err := json.Unmarshal(metaJSON, &snap); err != nil {
		log.Printf("[llmpresets] 내장 메타데이터 파싱 실패(컴파일 산출물 이상): %v", err)
		return nil
	}
	return snap.Models
}
