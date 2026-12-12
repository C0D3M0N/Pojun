package llmquota

import (
	"context"
	"fmt"
	"net/http"
	"sort"
	"strings"
)

func init() {
	register(&Template{
		Meta: Meta{ID: "claude_oauth", Label: "Claude 구독(OAuth)", NeedsCredential: true,
			CredentialLabel: "OAuth 액세스 토큰", CredentialRequired: true},
		Query: queryClaudeOAuth,
	})
	register(&Template{
		Meta: Meta{ID: "codex_oauth", Label: "ChatGPT Codex 구독(OAuth)", NeedsCredential: true,
			CredentialLabel: "OAuth 액세스 토큰", NeedsAccountID: true, AccountIDLabel: "ChatGPT 계정 ID",
			CredentialRequired: true},
		Query: queryCodexOAuth,
	})
}

// claude의 알려진 창 순서가 곧 표시 순서다; 알 수 없는 창은 반환 순서대로 뒤에 배치된다.
var claudeTiers = []struct{ key, label string }{
	{"five_hour", "5시간"},
	{"seven_day", "매주"},
	{"seven_day_opus", "매주 Opus"},
	{"seven_day_sonnet", "매주 Sonnet"},
	{"seven_day_fable", "매주 Fable"},
}

func queryClaudeOAuth(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return Snapshot{}, errOf("config", "Claude 구독 할당량에는 OAuth 액세스 토큰이 필요합니다")
	}
	status, body, err := getJSON(ctx, "https://api.anthropic.com/api/oauth/usage", map[string]string{
		"Authorization":  "Bearer " + token,
		"anthropic-beta": "oauth-2025-04-20",
		"Accept":         "application/json",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Claude OAuth 토큰이 만료되었거나 유효하지 않습니다")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	byKey := map[string]Window{}
	add := func(key string, util float64, resets any) {
		if util < 0 || util > 100 {
			return
		}
		w := Window{Key: key, Label: WindowLabel(key), Utilization: util, ResetsAt: parseTime(resets)}
		byKey[key] = w
	}
	known := map[string]bool{"extra_usage": true, "limits": true}
	for _, t := range claudeTiers {
		known[t.key] = true
		if item := obj(body[t.key]); item != nil {
			if util, ok := numField(item, "utilization"); ok {
				add(t.key, util, item["resets_at"])
			}
		}
	}
	for key, raw := range body {
		if known[key] {
			continue
		}
		if item := obj(raw); item != nil {
			if util, ok := numField(item, "utilization"); ok {
				add(key, util, item["resets_at"])
			}
		}
	}
	// 신형 모델 전용 주간 한도: limits[] kind=weekly_scoped, group=weekly, surface 하위 한도 없음.
	scoped := map[string]bool{}
	for _, raw := range arr(body["limits"]) {
		item := obj(raw)
		if strField(item, "kind") != "weekly_scoped" || strField(item, "group") != "weekly" {
			continue
		}
		scope := obj(item["scope"])
		if scope == nil || scope["surface"] != nil {
			continue
		}
		model := strings.ToLower(strField(obj(scope["model"]), "display_name"))
		key := map[string]string{"fable": "seven_day_fable", "opus": "seven_day_opus", "sonnet": "seven_day_sonnet"}[strings.TrimSpace(model)]
		if key == "" || scoped[key] {
			continue
		}
		percent, ok := numField(item, "percent")
		if !ok {
			continue
		}
		scoped[key] = true
		add(key, clampPercent(percent), item["resets_at"])
	}
	windows := make([]Window, 0, len(byKey))
	for _, t := range claudeTiers {
		if w, ok := byKey[t.key]; ok {
			windows = append(windows, w)
			delete(byKey, t.key)
		}
	}
	rest := make([]string, 0, len(byKey))
	for key := range byKey {
		rest = append(rest, key)
	}
	sort.Strings(rest)
	for _, key := range rest {
		windows = append(windows, byKey[key])
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Claude 할당량 응답 형식을 인식할 수 없습니다")
	}
	return Snapshot{Windows: windows}, nil
}

func queryCodexOAuth(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		return Snapshot{}, errOf("config", "Codex 구독 할당량에는 OAuth 액세스 토큰이 필요합니다")
	}
	headers := map[string]string{
		"Authorization": "Bearer " + token,
		"User-Agent":    "codex-cli",
		"Accept":        "application/json",
	}
	if id := strings.TrimSpace(c.AccountID); id != "" {
		headers["ChatGPT-Account-Id"] = id
	}
	status, body, err := getJSON(ctx, "https://chatgpt.com/backend-api/wham/usage", headers, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusUnauthorized || status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Codex OAuth 토큰이 만료되었거나 유효하지 않습니다")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	rate := obj(body["rate_limit"])
	if rate == nil {
		return Snapshot{}, errOf("shape", "Codex 할당량 응답 형식을 인식할 수 없습니다")
	}
	windows := []Window{}
	for _, key := range []string{"primary_window", "secondary_window"} {
		item := obj(rate[key])
		if item == nil {
			continue
		}
		used, ok := numField(item, "used_percent")
		if !ok {
			continue
		}
		name := "window"
		if secs, ok := numField(item, "limit_window_seconds"); ok {
			name = windowName(int64(secs))
		}
		w := Window{Key: name, Label: WindowLabel(name), Utilization: clampPercent(used)}
		if used > 0 {
			w.ResetsAt = timeField(item, "reset_at")
		}
		windows = append(windows, w)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Codex 할당량 응답에 표시할 수 있는 창이 없습니다")
	}
	return Snapshot{Windows: windows}, nil
}

func windowName(secs int64) string {
	switch secs {
	case 18000:
		return "five_hour"
	case 604800:
		return "weekly"
	case 2592000:
		return "monthly"
	}
	if secs <= 0 {
		return "window"
	}
	if hours := secs / 3600; hours >= 24 {
		return fmt.Sprintf("%d_day", hours/24)
	} else {
		return fmt.Sprintf("%d_hour", hours)
	}
}
