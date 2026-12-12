// Package llmquota는 각 LLM 공급자의 할당량/잔액을 조회해 구성 카드에 표시합니다.
//
// 설계 경계:
//   - 읽기 전용 표시: 라우팅에 참여하지 않고 요청을 변경하지 않으며, 조회 실패는 카드 문구에만 영향을 줍니다;
//   - 엔드포인트/응답 형태는 CC Switch의 실측 구현(v4.x)에서 나왔으며, 대부분 문서화되지 않은 라우트입니다,
//     파싱은 항상 윈도우별로 방어적으로 처리하며, 형태를 인식하지 못하면 명확히 오류를 내고, 절대 빈 카드를 렌더링하지 않는다;
//   - 오류 정보에는 상태 코드/분류만 유지하고, 업스트림 body는 반환하지 않습니다(계정 정보가 포함될 수 있음);
//   - 토큰은 스냅샷에 남지 않고 로그에도 들어가지 않으며, 호출자가 vault에서 꺼낸 뒤 메모리에서만 사용합니다.
package llmquota

import (
	"context"
	"time"
)

// Window는 할당량 창(5시간 / 주 / 월 …). Utilization은 사용 백분율
// (0–100), 카드는 CC Switch 기준에 따라 '잔여 = 100 - utilization'을 표시합니다.
type Window struct {
	Key           string     `json:"key"`
	Label         string     `json:"label"`
	Utilization   float64    `json:"utilization"`
	ResetsAt      *time.Time `json:"resets_at,omitempty"`
	UsedValueUSD  *float64   `json:"used_value_usd,omitempty"`
	LimitValueUSD *float64   `json:"limit_value_usd,omitempty"`
}

// Balance는 계정 잔액입니다(DeepSeek/OpenRouter/NewAPI 등 사용량 기반 과금 공급자).
type Balance struct {
	Remaining *float64 `json:"remaining,omitempty"`
	Used      *float64 `json:"used,omitempty"`
	Total     *float64 `json:"total,omitempty"`
	Unit      string   `json:"unit,omitempty"`
}

// Snapshot은 성공한 쿼리 한 번의 마스킹 결과로, JSONB로 그대로 DB에 저장하고 원본 그대로 프런트엔드에 내려준다.
type Snapshot struct {
	Plan    string   `json:"plan,omitempty"`
	Windows []Window `json:"windows,omitempty"`
	Balance *Balance `json:"balance,omitempty"`
}

// Profile은 식별 및 조회에 필요한 구성 뷰입니다(실제 Key 이외의 개인정보 필드는 포함하지 않습니다).
type Profile struct {
	ID       int64
	Name     string
	PresetID string
	BaseURL  string
	Model    string
	Proxy    string
}

// Credentials는 런타임 자격 증명: APIKey는 profile 자체에서; Token/AccountID는 다음에서
// 할당량 설정의 선택적 재정의(OAuth / NewAPI).
type Credentials struct {
	APIKey    string
	Token     string
	AccountID string
	Proxy     string
}

// Meta는 템플릿을 설명하며, 프런트엔드 드롭다운과 관리 인터페이스에서 사용됩니다.
type Meta struct {
	ID                 string `json:"id"`
	Label              string `json:"label"`
	NeedsCredential    bool   `json:"needs_credential"`
	CredentialLabel    string `json:"credential_label,omitempty"`
	NeedsAccountID     bool   `json:"needs_account_id"`
	AccountIDLabel     string `json:"account_id_label,omitempty"`
	AutoDetect         bool   `json:"auto_detect"`
	ShowBalance        bool   `json:"show_balance"`
	UsesProfileAPIKey  bool   `json:"uses_profile_api_key"`
	CredentialRequired bool   `json:"credential_required"`
}

// Template은 할당량 조회 구현입니다.
type Template struct {
	Meta
	Detect func(Profile) bool
	Query  func(ctx context.Context, p Profile, c Credentials) (Snapshot, error)
}

var registry []*Template

func register(t *Template) { registry = append(registry, t) }

// List는 모든 템플릿의 메타데이터를 반환합니다(고정 순서, 프런트엔드 드롭다운 안정).
func List() []Meta {
	out := make([]Meta, 0, len(registry))
	for _, t := range registry {
		out = append(out, t.Meta)
	}
	return out
}

// Find는 템플릿 ID로 조회하며, 비어 있거나 알 수 없으면 nil을 반환합니다.
func Find(id string) *Template {
	for _, t := range registry {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// Detect는 preset/base_url에 따라 템플릿을 자동 식별한다; 식별하지 못하면 빈 문자열을 반환한다.
func Detect(p Profile) string {
	if id := presetTemplate(p.PresetID); id != "" && Find(id) != nil {
		return id
	}
	for _, t := range registry {
		if t.AutoDetect && t.Detect != nil && t.Detect(p) {
			return t.ID
		}
	}
	return ""
}

// WindowLabel은 일반 창 키에 중국어 이름을 부여한다(프론트엔드에서도 덮어쓸 수 있음).
func WindowLabel(key string) string {
	switch key {
	case "five_hour", "rolling", "session":
		return "5시간"
	case "weekly", "weekly_limit", "seven_day":
		return "매주"
	case "monthly", "30_day":
		return "매월"
	case "seven_day_opus":
		return "매주 Opus"
	case "seven_day_sonnet":
		return "매주 Sonnet"
	case "seven_day_fable":
		return "매주 Fable"
	default:
		return key
	}
}
