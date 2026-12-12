package notify

import (
	"context"
	"errors"
	"sort"
	"strconv"
	"strings"
)

// Channel은 알림 채널 어댑터입니다. 구현은 반드시 **무상태**여야 합니다: 같은 인스턴스가 여러 채널에서
// 동시성 재사용을 설정하고, 자격 증명은 항상 cfg 매개변수로 전달합니다.
type Channel interface {
	// Kind는 채널 유형 식별자를 반환하며, 레지스트리의 키와 일치해야 합니다.
	Kind() string
	// Validate는 설정 저장 시 호출되어 필수 필드와 형식을 검증한다. 반환된 오류는 ...에 직접 표시된다
	// 설정자이므로 문구는 '어떤 필드가 빠졌는지'를 알려야 하며, 두루뭉술한 '설정 무효'여서는 안 됩니다.
	Validate(cfg map[string]any) error
	// Send는 메시지를 한 번 전달하고 **실제 전달된 항목 수**와 오류를 반환.
	//
	// 왜 개수를 반환하는가: 플랫폼마다 메시지 길이 상한이 있어, 요약 메시지가 전체 묶음을 담지 못하면 잘립니다.
	// 호출자가 전체 배치를 무조건 전달됨으로 표시하면 잘려 나간 항목들은 사라집니다—메시지에서 보이지 않고,
	// 전달 기록에도 성공으로 표시되어, 취약점이 전혀 발송되지 않았음을 어디서도 발견할 수 없습니다. kept를 반환한 후,
	// 호출자는 처음 kept개만 표시하고 나머지는 다음 배치로 남겨 둡니다.
	//
	// 오류를 반환하면 전달 실패를 의미하며, 그중 *PermanentError는 재시도하지 않아야 함을 나타냅니다.
	// 실패 시 kept는 의미가 없으며 호출자는 이를 무시해야 합니다.
	Send(ctx context.Context, cfg map[string]any, m Message) (int, error)
	// DefaultRatePerMin은 해당 채널의 공식 권장 분당 전송 상한을 반환하며, 새 채널 인스턴스의
	// 때의 기본 속도 제한 값입니다. 0을 반환하면 알려진 제한이 없음을 나타냅니다.
	DefaultRatePerMin() int
	// SecretKeys는 해당 채널 구성에서 자격 증명에 속한 키 이름을 반환. API 응답 시 이 키들의 값은 마스킹됨,
	// 업데이트 시 마스킹된 값을 받으면 DB의 원래 값을 유지합니다. 어떤 필드가 자격 증명인지는 구현만 알고 있습니다.
	// (WeCom의 전체 Webhook 주소가 곧 자격 증명이고, DingTalk은 그중 secret만 해당합니다),
	// 따라서 이 지식은 채널이 제공해야 하며, 상위 계층이 추측해서는 안 됩니다.
	SecretKeys() []string
	// DestinationKeys는 해당 채널 설정에서 「메시지를 어디로 보낼지」를 결정하는 키 이름을 반환합니다.
	//
	// SecretKeys와 마찬가지로 보안 관련 항목: 대상 주소와 자격 증명은 두 세트의 독립 필드,
	// 「주소만 바꾸고 자격 증명은 그대로 유지」를 허용하면, 채널 설정을 바꿀 수 있는 사람은 누구나 저장소의 실제 자격 증명을
	// 자신이 제어하는 서버로 보내면 채널 설정의 마스킹이 완전히 무의미해짐.
	// 자세한 내용은 PrepareConfigUpdate를 참조하세요.
	DestinationKeys() []string
}

// registry는 채널 레지스트리입니다. 의도적으로 init() 자동 등록 대신 명시적 리터럴을 사용합니다: 이렇게 하면 '어떤 채널이 있는지'
// 한곳에서 전부 볼 수 있고, 새 채널 추가 시 누락이 런타임 부작용이 아니라 컴파일 시점에 드러납니다.
var registry = map[string]Channel{
	KindDingTalk: dingTalkChannel{},
	KindFeishu:   feishuChannel{},
	KindWeCom:    weComChannel{},
	KindWebhook:  webhookChannel{},
	KindTelegram: telegramChannel{},
	KindEmail:    emailChannel{},
}

// Get은 유형별 채널 구현을 가져옵니다.
func Get(kind string) (Channel, bool) {
	c, ok := registry[kind]
	return c, ok
}

// ValidKind는 kind가 지원되는 채널 유형인지 보고합니다.
func ValidKind(kind string) bool {
	_, ok := registry[kind]
	return ok
}

// Kinds는 지원되는 모든 채널 유형을 사전순으로 반환합니다(UI 드롭다운에서 안정적으로 표시하기 위함).
func Kinds() []string {
	out := make([]string, 0, len(registry))
	for k := range registry {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// PermanentError는 재시도하지 않아야 할 전달 실패를 표시합니다: 자격 증명 오류, 대상 거부, 잘못된 요청 본문 등.
// 재시도는 일시적 장애(네트워크 지터, 속도 제한, 상대 5xx)에만 의미가 있습니다. 영구 실패에는 반복적인 백오프 재시도
// 성공하지도 못하면서 실제 오류를 재시도 로그 속에 묻어버립니다.
type PermanentError struct{ Err error }

func (e *PermanentError) Error() string { return e.Err.Error() }
func (e *PermanentError) Unwrap() error { return e.Err }

// Permanent는 err를 영구 실패로 표시함. err가 nil이면 nil을 반환하고,
// `return Permanent(someCheck())`처럼 간단히 쓸 수 있습니다.
func Permanent(err error) error {
	if err == nil {
		return nil
	}
	return &PermanentError{Err: err}
}

// IsPermanent는 err 체인에 영구 실패 표시가 있는지 보고합니다.
func IsPermanent(err error) bool {
	var pe *PermanentError
	return errors.As(err, &pe)
}

// ---- 구성 읽기 helper ----
//
// 채널 설정은 데이터베이스의 JSONB 컬럼에서 오고, encoding/json 역직렬화 후 map[string]any가 되며,
// 숫자는 항상 float64이고 배열은 []any입니다. 아래 helper들은 이 변환 계층을 통일하고 사용자 입력을 관대하게 처리합니다.
// UI에서 비워 둬서 생기는 타입 불일치(예: 포트를 문자열로 입력).

// cfgString은 문자열 설정 항목을 가져오며, 앞뒤 공백은 무조건 제거합니다——웹 폼에서 복사해 붙여넣으면 쉽게 따라붙습니다.
func cfgString(cfg map[string]any, key string) string {
	v, ok := cfg[key]
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok {
		return ""
	}
	return strings.TrimSpace(s)
}

// cfgInt는 정수 설정 항목을 가져오며, float64(JSON 기본)와 문자열 두 출처를 모두 지원한다.
func cfgInt(cfg map[string]any, key string) int {
	switch v := cfg[key].(type) {
	case float64:
		return int(v)
	case int:
		return v
	case string:
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil {
			return 0
		}
		return n
	default:
		return 0
	}
}

// cfgBool은 불리언 구성 항목을 읽으며 문자열 "true"/"1"과 호환됩니다.
func cfgBool(cfg map[string]any, key string) bool {
	switch v := cfg[key].(type) {
	case bool:
		return v
	case string:
		s := strings.ToLower(strings.TrimSpace(v))
		return s == "true" || s == "1" || s == "yes"
	default:
		return false
	}
}

// cfgStrings는 문자열 배열 구성 항목을 가져오며, 공백을 자동으로 잘라내고 빈 문자열을 버립니다.
func cfgStrings(cfg map[string]any, key string) []string {
	raw, ok := cfg[key].([]any)
	if !ok {
		// 단일 문자열도 허용하여 값이 하나뿐일 때 폼 제출을 편리하게 합니다.
		if s := cfgString(cfg, key); s != "" {
			return []string{s}
		}
		return nil
	}
	out := make([]string, 0, len(raw))
	for _, v := range raw {
		s, ok := v.(string)
		if !ok {
			continue
		}
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// cfgMap은 문자열 매핑 설정 항목(예: 사용자 정의 HTTP 헤더)을 가져오며, 키와 값 모두 공백을 제거하고 빈 키는 버립니다.
func cfgMap(cfg map[string]any, key string) map[string]string {
	raw, ok := cfg[key].(map[string]any)
	if !ok {
		return nil
	}
	out := make(map[string]string, len(raw))
	for k, v := range raw {
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		s, ok := v.(string)
		if !ok {
			continue
		}
		out[k] = s
	}
	return out
}
