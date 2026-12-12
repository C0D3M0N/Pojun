// Package llmquota 查询各家 LLM 供应商的额度/余额，供配置卡片展示。
//
// 设计边界：
//   - 只读展示：不参与路由、不改变请求，查询失败只影响卡片文案；
//   - 端点/响应形态来自 CC Switch 的实测实现（v4.x），多为未文档化路由，
//     解析一律逐窗口防御，形态不认识就明确报错，绝不渲染空卡；
//   - 错误信息只保留状态码/分类，不回传上游 body（可能含账号信息）；
//   - 令牌不落快照、不进日志，由调用方从 vault 取出后只在内存中使用。
package llmquota

import (
	"context"
	"time"
)

// Window 是一个额度窗口（5 小时 / 周 / 月 …）。Utilization 是已用百分比
// （0–100），卡片按 CC Switch 的口径展示「剩余 = 100 - utilization」。
type Window struct {
	Key           string     `json:"key"`
	Label         string     `json:"label"`
	Utilization   float64    `json:"utilization"`
	ResetsAt      *time.Time `json:"resets_at,omitempty"`
	UsedValueUSD  *float64   `json:"used_value_usd,omitempty"`
	LimitValueUSD *float64   `json:"limit_value_usd,omitempty"`
}

// Balance 是账户余额（DeepSeek/OpenRouter/NewAPI 等按量付费供应商）。
type Balance struct {
	Remaining *float64 `json:"remaining,omitempty"`
	Used      *float64 `json:"used,omitempty"`
	Total     *float64 `json:"total,omitempty"`
	Unit      string   `json:"unit,omitempty"`
}

// Snapshot 是一次成功查询的脱敏结果，直接作为 JSONB 存库并原样下发前端。
type Snapshot struct {
	Plan    string   `json:"plan,omitempty"`
	Windows []Window `json:"windows,omitempty"`
	Balance *Balance `json:"balance,omitempty"`
}

// Profile 是识别与查询所需的配置视图（不含真实 Key 之外的隐私字段）。
type Profile struct {
	ID       int64
	Name     string
	PresetID string
	BaseURL  string
	Model    string
	Proxy    string
}

// Credentials 是运行时凭据：APIKey 来自 profile 本身；Token/AccountID 来自
// 额度设置里的可选覆盖（OAuth / NewAPI）。
type Credentials struct {
	APIKey    string
	Token     string
	AccountID string
	Proxy     string
}

// Meta 描述一个模板，供前端下拉与管理接口使用。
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

// Template 是一个额度查询实现。
type Template struct {
	Meta
	Detect func(Profile) bool
	Query  func(ctx context.Context, p Profile, c Credentials) (Snapshot, error)
}

var registry []*Template

func register(t *Template) { registry = append(registry, t) }

// List 返回全部模板的元数据（固定顺序，前端下拉稳定）。
func List() []Meta {
	out := make([]Meta, 0, len(registry))
	for _, t := range registry {
		out = append(out, t.Meta)
	}
	return out
}

// Find 按模板 ID 查找，空/未知返回 nil。
func Find(id string) *Template {
	for _, t := range registry {
		if t.ID == id {
			return t
		}
	}
	return nil
}

// Detect 按 preset/base_url 自动识别模板；识别不到返回空串。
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

// WindowLabel 给通用窗口键一个中文名（前端也可覆盖）。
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
