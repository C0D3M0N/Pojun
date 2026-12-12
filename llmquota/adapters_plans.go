package llmquota

import (
	"context"
	"fmt"
	"net/http"
	"strings"
)

func init() {
	register(&Template{
		Meta:   Meta{ID: "opencode_go", Label: "OpenCode Go(구독 할당량)", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectOpenCodeGo,
		Query:  queryOpenCodeGo,
	})
	register(&Template{
		Meta:   Meta{ID: "kimi", Label: "Kimi For Coding", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectKimi,
		Query:  queryKimi,
	})
	register(&Template{
		Meta:   Meta{ID: "zhipu", Label: "Zhipu GLM(요금제 할당량)", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectZhipu,
		Query:  queryZhipu,
	})
	register(&Template{
		Meta:   Meta{ID: "minimax", Label: "MiniMax 코딩 요금제", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectMiniMax,
		Query:  queryMiniMax,
	})
	register(&Template{
		Meta:   Meta{ID: "ollama_cloud", Label: "Ollama Cloud", AutoDetect: true, UsesProfileAPIKey: true},
		Detect: detectOllamaCloud,
		Query:  queryOllamaCloud,
	})
}

// bearer는 할당량 설정의 재정의 토큰을 우선 사용하고, 그렇지 않으면 profile 자체의 Key를 사용합니다.
func bearer(c Credentials) string {
	if strings.TrimSpace(c.Token) != "" {
		return strings.TrimSpace(c.Token)
	}
	return strings.TrimSpace(c.APIKey)
}

func queryOpenCodeGo(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://opencode.ai/zen/go/v1/usage",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusForbidden {
		return Snapshot{}, errOf("no_plan", "API Key는 유효하지만 OpenCode Go 구독이 없습니다")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	usage := obj(body["usage"])
	windows := []Window{}
	for _, w := range []struct{ key, label string }{
		{"rolling", "5시간 롤링"},
		{"weekly", "매주"},
		{"monthly", "매월"},
	} {
		item := obj(usage[w.key])
		if item == nil {
			continue
		}
		percent, ok := numField(item, "percent")
		if !ok {
			continue
		}
		win := Window{Key: w.key, Label: w.label, Utilization: clampPercent(percent)}
		// 0%일 때 업스트림은 「now+윈도」 자리표시자 값을 제공하므로 카운트다운을 표시하면 오해할 수 있습니다.
		if percent > 0 {
			win.ResetsAt = timeField(item, "resetsAt")
		}
		windows = append(windows, win)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "OpenCode Go 할당량 응답 형식을 인식할 수 없습니다")
	}
	return Snapshot{Windows: windows}, nil
}

func queryKimi(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	base := "https://api.kimi.com/coding/v1"
	if hostIn(hostOf(p.BaseURL), "api.kimi.ai") {
		base = "https://api.kimi.ai/coding/v1"
	}
	status, body, err := getJSON(ctx, base+"/usages",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	var fiveHour, weekly *Window
	for _, raw := range arr(body["limits"]) {
		item := obj(raw)
		detail := obj(item["detail"])
		if detail == nil {
			continue
		}
		limit, ok1 := numField(detail, "limit")
		remaining, ok2 := numField(detail, "remaining")
		if !ok1 || !ok2 || limit <= 0 {
			continue
		}
		w := Window{Key: "five_hour", Label: WindowLabel("five_hour"),
			Utilization: clampPercent((limit - remaining) / limit * 100)}
		w.ResetsAt = timeField(detail, "resetTime")
		fiveHour = &w
		break
	}
	if usage := obj(body["usage"]); usage != nil {
		limit, ok1 := numField(usage, "limit")
		remaining, ok2 := numField(usage, "remaining")
		if ok1 && ok2 && limit > 0 {
			w := Window{Key: "weekly", Label: WindowLabel("weekly"),
				Utilization: clampPercent((limit - remaining) / limit * 100)}
			w.ResetsAt = timeField(usage, "resetTime")
			weekly = &w
		}
	}
	if usages := obj(body["usages"]); usages != nil {
		if fiveHour == nil {
			if e := obj(usages["limit_5h"]); e != nil {
				if ratio, ok := numField(e, "used_ratio"); ok {
					fiveHour = &Window{Key: "five_hour", Label: WindowLabel("five_hour"),
						Utilization: clampPercent(ratio * 100), ResetsAt: timeField(e, "reset_time")}
				}
			}
		}
		if weekly == nil {
			if e := obj(usages["limit_7d"]); e != nil {
				if ratio, ok := numField(e, "used_ratio"); ok {
					weekly = &Window{Key: "weekly", Label: WindowLabel("weekly"),
						Utilization: clampPercent(ratio * 100), ResetsAt: timeField(e, "reset_time")}
				}
			}
		}
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Kimi 할당량 응답 형식 인식 불가")
	}
	return Snapshot{Windows: windows}, nil
}

func zhipuBase(p Profile) string {
	if hostIn(hostOf(p.BaseURL), "bigmodel.cn") {
		return "https://open.bigmodel.cn"
	}
	return "https://api.z.ai"
}

func queryZhipu(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	url := zhipuBase(p) + "/api/monitor/usage/quota/limit"
	status, body, err := getJSON(ctx, url, map[string]string{
		// Zhipu는 Bearer 접두사를 추가하지 않음(실측).
		"Authorization":   bearer(c),
		"Content-Type":    "application/json",
		"Accept-Language": "en-US,en",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	data := obj(body["data"])
	if data == nil {
		data = body
	}
	var fiveHour, weekly *Window
	var unclassified []Window
	for _, raw := range arr(data["limits"]) {
		item := obj(raw)
		typ := strings.ToUpper(strField(item, "type"))
		if typ != "TOKENS_LIMIT" && typ != "CREDIT_LIMIT" {
			continue
		}
		percentage, ok := numField(item, "percentage")
		if !ok {
			continue
		}
		w := Window{Utilization: clampPercent(percentage), ResetsAt: timeField(item, "nextResetTime")}
		unit, _ := numField(item, "unit")
		switch {
		case unit == 3 && fiveHour == nil:
			w.Key, w.Label = "five_hour", WindowLabel("five_hour")
			fiveHour = &w
		case unit == 6 && weekly == nil:
			w.Key, w.Label = "weekly", WindowLabel("weekly")
			weekly = &w
		default:
			unclassified = append(unclassified, w)
		}
	}
	for _, w := range unclassified {
		if fiveHour == nil {
			w.Key, w.Label = "five_hour", WindowLabel("five_hour")
			fiveHour = &w
		} else if weekly == nil {
			w.Key, w.Label = "weekly", WindowLabel("weekly")
			weekly = &w
		}
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		// 종량제 계정에는 Coding Plan이 없습니다: 동일 Key로 잔액을 조회할 수 있으므로 잔액 템플릿에 맡깁니다.
		return Snapshot{}, errOf("no_plan", "이 Zhipu 계정에는 요금제 할당량이 없습니다(종량제 결제는 잔액 템플릿으로 변경 가능)")
	}
	return Snapshot{Windows: windows}, nil
}

func queryMiniMax(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	domain := "api.minimax.io"
	if hostIn(hostOf(p.BaseURL), "api.minimaxi.com", "api.minimax.cn") {
		domain = "api.minimaxi.com"
	}
	url := "https://" + domain + "/v1/api/openplatform/coding_plan/remains"
	status, body, err := getJSON(ctx, url, map[string]string{
		"Authorization": "Bearer " + bearer(c),
		"Content-Type":  "application/json",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if br := obj(body["base_resp"]); br != nil {
		if code, ok := numField(br, "status_code"); ok && code != 0 {
			return Snapshot{}, errOf("http", fmt.Sprintf("MiniMax가 비즈니스 오류를 반환했습니다(code %d)", int(code)))
		}
	}
	var fiveHour, weekly *Window
	for _, raw := range arr(body["model_remains"]) {
		item := obj(raw)
		if strField(item, "model_name") != "general" {
			continue
		}
		if remain, ok := numField(item, "current_interval_remaining_percent"); ok {
			w := Window{Key: "five_hour", Label: WindowLabel("five_hour"),
				Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "end_time")}
			fiveHour = &w
		}
		if st, ok := numField(item, "current_weekly_status"); ok && (st == 1 || st == 2) {
			if remain, ok := numField(item, "current_weekly_remaining_percent"); ok {
				w := Window{Key: "weekly", Label: WindowLabel("weekly"),
					Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "weekly_end_time")}
				weekly = &w
			}
		}
		break
	}
	windows := []Window{}
	if fiveHour != nil {
		windows = append(windows, *fiveHour)
	}
	if weekly != nil {
		windows = append(windows, *weekly)
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("no_plan", "이 MiniMax 계정에는 코딩 플랜 할당량이 없습니다")
	}
	return Snapshot{Windows: windows}, nil
}

func queryOllamaCloud(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://ollama.com/api/balance",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status == http.StatusForbidden {
		return Snapshot{}, errOf("auth", "Ollama Cloud 계정이 정지되었습니다")
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	included := obj(body["included"])
	if included == nil {
		return Snapshot{}, errOf("shape", "Ollama Cloud 할당량 응답 형태를 인식할 수 없음")
	}
	if balance, ok := numField(included, "balance_usd"); ok {
		if allowance, ok := numField(included, "allowance_usd"); ok {
			if allowance > 0 {
				used := allowance - balance
				if used < 0 {
					used = 0
				}
				if used > allowance {
					used = allowance
				}
				w := Window{Key: "monthly", Label: WindowLabel("monthly"),
					Utilization: clampPercent(used / allowance * 100)}
				if period := obj(included["period"]); period != nil {
					w.ResetsAt = timeField(period, "until")
				}
				return Snapshot{Windows: []Window{w}}, nil
			}
			return Snapshot{}, errOf("no_plan", "Ollama Cloud는 종량제 계정이며 요금제 할당량이 없습니다")
		}
	}
	windows := []Window{}
	for _, w := range []struct{ key, label string }{
		{"session", "5시간"},
		{"weekly", "매주"},
	} {
		item := obj(included[w.key])
		if item == nil {
			continue
		}
		if remain, ok := numField(item, "remaining_percent"); ok {
			windows = append(windows, Window{Key: w.key, Label: w.label,
				Utilization: clampPercent(100 - remain), ResetsAt: timeField(item, "resets_at")})
		}
	}
	if len(windows) == 0 {
		return Snapshot{}, errOf("shape", "Ollama Cloud 할당량 응답 형태를 인식할 수 없음")
	}
	return Snapshot{Windows: windows}, nil
}

func clampPercent(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return v
}
