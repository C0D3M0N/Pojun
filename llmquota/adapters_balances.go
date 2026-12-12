package llmquota

import (
	"context"
	"fmt"
	"net/url"
	"strings"
)

func init() {
	register(&Template{
		Meta:   Meta{ID: "deepseek", Label: "DeepSeek 잔액", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectDeepSeek,
		Query:  queryDeepSeekBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "siliconflow", Label: "SiliconFlow 잔액", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectSiliconFlow,
		Query:  querySiliconFlowBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "openrouter", Label: "OpenRouter 잔액", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectOpenRouter,
		Query:  queryOpenRouterBalance,
	})
	register(&Template{
		Meta:   Meta{ID: "stepfun", Label: "StepFun 잔액", AutoDetect: true, UsesProfileAPIKey: true, ShowBalance: true},
		Detect: detectStepFun,
		Query:  queryStepFunBalance,
	})
	register(&Template{
		Meta:  Meta{ID: "zhipu_balance", Label: "Zhipu GLM 잔액(종량제)", AutoDetect: false, UsesProfileAPIKey: true, ShowBalance: true},
		Query: queryZhipuBalance,
	})
	register(&Template{
		Meta: Meta{ID: "newapi", Label: "New API 중계소", NeedsCredential: true, CredentialLabel: "액세스 토큰(Access Token)",
			NeedsAccountID: true, AccountIDLabel: "사용자 ID", ShowBalance: true, CredentialRequired: true},
		Query: queryNewAPI,
	})
	register(&Template{
		Meta:  Meta{ID: "sub2api", Label: "Sub2API 중계소", AutoDetect: false, UsesProfileAPIKey: true, ShowBalance: true},
		Query: querySub2API,
	})
}

func queryDeepSeekBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://api.deepseek.com/user/balance",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	infos := arr(body["balance_infos"])
	if len(infos) == 0 {
		return Snapshot{}, errOf("shape", "DeepSeek 잔액 응답 형식을 인식할 수 없음")
	}
	info := obj(infos[0])
	total, ok := numField(info, "total_balance")
	if !ok {
		return Snapshot{}, errOf("shape", "DeepSeek 잔액 응답에 total_balance가 없습니다")
	}
	unit := strField(info, "currency")
	if unit == "" {
		unit = "USD"
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(total), Unit: unit}}, nil
}

func querySiliconFlowBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	domain := "api.siliconflow.cn"
	if hostIn(hostOf(p.BaseURL), "siliconflow.com") {
		domain = "api.siliconflow.com"
	}
	status, body, err := getJSON(ctx, "https://"+domain+"/v1/user/info",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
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
	total, ok := numField(data, "totalBalance")
	if !ok {
		total, ok = numField(data, "balance")
	}
	if !ok {
		return Snapshot{}, errOf("shape", "실리콘플로우 잔액 응답 형식 인식 불가")
	}
	unit := "CNY"
	if domain == "api.siliconflow.com" {
		unit = "USD"
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(total), Unit: unit}}, nil
}

func queryOpenRouterBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://openrouter.ai/api/v1/credits",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	data := obj(body["data"])
	credits, ok1 := numField(data, "total_credits")
	used, ok2 := numField(data, "total_usage")
	if !ok1 || !ok2 {
		return Snapshot{}, errOf("shape", "OpenRouter 잔액 응답 형식을 인식할 수 없습니다")
	}
	remaining := credits - used
	return Snapshot{Balance: &Balance{Remaining: ptr(remaining), Used: ptr(used), Total: ptr(credits), Unit: "USD"}}, nil
}

func queryStepFunBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	status, body, err := getJSON(ctx, "https://api.stepfun.com/v1/accounts",
		map[string]string{"Authorization": "Bearer " + bearer(c)}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	balance, ok := numField(body, "balance")
	if !ok {
		return Snapshot{}, errOf("shape", "스텝펀 잔액 응답 형식을 인식할 수 없습니다")
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(balance), Unit: "CNY"}}, nil
}

func queryZhipuBalance(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	isCN := hostIn(hostOf(p.BaseURL), "bigmodel.cn")
	host := "https://api.z.ai"
	unit := "USD"
	if isCN {
		host = "https://open.bigmodel.cn"
		unit = "CNY"
	}
	status, body, err := getJSON(ctx, host+"/api/biz/account/query-customer-account-report",
		map[string]string{"Authorization": bearer(c), "Accept-Language": "en-US,en"}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if success, ok := body["success"].(bool); ok && !success {
		return Snapshot{}, errOf("http", "Zhipu 잔액 API가 실패를 반환했습니다")
	}
	data := obj(body["data"])
	if data == nil {
		data = body
	}
	avail, ok := numField(data, "availableBalance")
	if !ok {
		avail, ok = numField(data, "balance")
	}
	if !ok {
		return Snapshot{}, errOf("shape", "Zhipu 잔액 응답 형식을 인식할 수 없음")
	}
	return Snapshot{Balance: &Balance{Remaining: ptr(avail), Unit: unit}}, nil
}

// serviceBase는 profile의 추론 base를 중계소 서비스 루트로 정규화합니다:
// 끝 슬래시와 /v1을 제거합니다(NewAPI/Sub2API 관리 인터페이스는 모두 루트 경로 아래에 있음).
func serviceBase(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return "", fmt.Errorf("중계소 주소가 유효하지 않습니다")
	}
	if u.User != nil {
		return "", fmt.Errorf("중계 서버 주소에는 계정 정보를 포함할 수 없습니다")
	}
	u.Path = strings.TrimSuffix(strings.TrimRight(u.Path, "/"), "/v1")
	u.RawQuery, u.Fragment = "", ""
	return strings.TrimRight(u.String(), "/"), nil
}

func queryNewAPI(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	token := strings.TrimSpace(c.Token)
	if token == "" {
		token = strings.TrimSpace(c.APIKey)
	}
	if token == "" {
		return Snapshot{}, errOf("config", "New API에는 액세스 토큰이 필요합니다")
	}
	base, err := serviceBase(p.BaseURL)
	if err != nil {
		return Snapshot{}, errOf("config", err.Error())
	}
	if strings.TrimSpace(c.AccountID) == "" {
		return Snapshot{}, errOf("config", "New API에는 사용자 ID가 필요합니다")
	}
	status, body, err := getJSON(ctx, base+"/api/user/self", map[string]string{
		"Authorization": "Bearer " + token,
		"New-Api-User":  strings.TrimSpace(c.AccountID),
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if success, ok := body["success"].(bool); ok && !success {
		return Snapshot{}, errOf("http", "New API 응답 실패(토큰 또는 사용자 ID가 올바르지 않음)")
	}
	data := obj(body["data"])
	quota, ok1 := numField(data, "quota")
	used, _ := numField(data, "used_quota")
	if !ok1 {
		return Snapshot{}, errOf("shape", "New API 잔액 응답 형식을 인식할 수 없습니다")
	}
	const perUSD = 500000.0
	remaining := quota / perUSD
	usedUSD := used / perUSD
	plan := strField(data, "group")
	return Snapshot{Plan: plan, Balance: &Balance{
		Remaining: ptr(remaining), Used: ptr(usedUSD), Total: ptr(remaining + usedUSD), Unit: "USD",
	}}, nil
}

func querySub2API(ctx context.Context, p Profile, c Credentials) (Snapshot, error) {
	base, err := serviceBase(p.BaseURL)
	if err != nil {
		return Snapshot{}, errOf("config", err.Error())
	}
	status, body, err := getJSON(ctx, base+"/v1/usage", map[string]string{
		"Authorization": "Bearer " + bearer(c),
		"User-Agent":    "pojun/1.0",
	}, c.Proxy)
	if err != nil {
		return Snapshot{}, err
	}
	if status != 0 {
		return Snapshot{}, statusError(status)
	}
	if valid, ok := body["isValid"].(bool); ok && !valid {
		return Snapshot{}, errOf("auth", "Sub2API가 반환한 자격 증명이 유효하지 않습니다")
	}
	snap := Snapshot{Plan: strField(body, "planName")}
	unit := strField(body, "unit")
	if unit == "" {
		unit = strField(obj(body["quota"]), "unit")
	}
	if unit == "" {
		unit = "USD"
	}
	remaining, hasRemaining := numField(body, "remaining")
	used, hasUsed := numField(body, "used")
	total, hasTotal := numField(body, "total")
	if quota := obj(body["quota"]); quota != nil {
		if limit, ok := numField(quota, "limit"); ok && limit > 0 {
			hasTotal, total = true, limit
			if u, ok := numField(quota, "used"); ok {
				hasUsed, used = true, u
			}
			if !hasRemaining {
				hasRemaining, remaining = true, limit-used
			}
		}
	}
	if !hasRemaining && !hasTotal {
		return Snapshot{}, errOf("shape", "Sub2API 잔액 응답 형식을 인식할 수 없습니다")
	}
	b := &Balance{Unit: unit}
	if hasRemaining {
		b.Remaining = ptr(remaining)
	}
	if hasUsed {
		b.Used = ptr(used)
	}
	if hasTotal {
		b.Total = ptr(total)
	}
	snap.Balance = b
	if snap.Plan == "" && snap.Balance == nil {
		return Snapshot{}, errOf("shape", "Sub2API에 표시할 수 있는 잔액이 없습니다")
	}
	return snap, nil
}
