package llmquota

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func withServer(t *testing.T, status int, body string, check func(*http.Request)) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if check != nil {
			check(r)
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	old := testEndpointOverride
	testEndpointOverride = srv.URL
	t.Cleanup(func() { testEndpointOverride = old })
}

func query(t *testing.T, id string, p Profile, c Credentials) (Snapshot, error) {
	t.Helper()
	tpl := Find(id)
	if tpl == nil {
		t.Fatalf("template %q not registered", id)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	return tpl.Query(ctx, p, c)
}

func windowsByKey(s Snapshot) map[string]Window {
	m := map[string]Window{}
	for _, w := range s.Windows {
		m[w.Key] = w
	}
	return m
}

func TestOpenCodeGoWindows(t *testing.T) {
	withServer(t, 200, `{"usage":{"rolling":{"status":"ok","percent":38,"resetsAt":"2026-12-01T10:00:00Z"},"weekly":{"percent":70,"resetsAt":"2026-12-04T00:00:00Z"},"monthly":{"percent":0,"resetsAt":"2026-12-20T00:00:00Z"}}}`, func(r *http.Request) {
		if got := r.Header.Get("Authorization"); got != "Bearer k" {
			t.Fatalf("authorization=%q", got)
		}
	})
	snap, err := query(t, "opencode_go", Profile{BaseURL: "https://opencode.ai/zen/go"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if len(w) != 3 || w["rolling"].Utilization != 38 || w["weekly"].Utilization != 70 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	if w["rolling"].ResetsAt == nil {
		t.Fatal("rolling reset missing")
	}
	// 0% 창에서는 재설정 카운트다운을 표시하지 않음(업스트림이 준 값은 자리 표시자임).
	if w["monthly"].ResetsAt != nil {
		t.Fatal("0% window must not expose placeholder reset")
	}
}

func TestKimiWindowsFromLegacyAndRatio(t *testing.T) {
	withServer(t, 200, `{"limits":[{"detail":{"limit":100,"remaining":60,"resetTime":"2026-12-01T10:00:00Z"}}],"usage":{"limit":200,"remaining":150,"resetTime":"2026-12-05T00:00:00Z"},"usages":{"limit_5h":{"used_ratio":0.5}}}`, nil)
	snap, err := query(t, "kimi", Profile{BaseURL: "https://api.kimi.com/coding/v1"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if len(w) != 2 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	if w["five_hour"].Utilization != 40 { // 기존 카운트 필드를 우선하고 ratio는 무시합니다
		t.Fatalf("five_hour=%+v", w["five_hour"])
	}
	if w["weekly"].Utilization != 25 {
		t.Fatalf("weekly=%+v", w["weekly"])
	}
}

func TestKimiRatioOnly(t *testing.T) {
	withServer(t, 200, `{"usages":{"limit_5h":{"used_ratio":0.3,"reset_time":"2026-12-01T10:00:00Z"},"limit_7d":{"used_ratio":0.8,"reset_time":"2026-12-05T00:00:00Z"}}}`, nil)
	snap, err := query(t, "kimi", Profile{BaseURL: "https://api.kimi.ai/coding/v1"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if w["five_hour"].Utilization != 30 || w["weekly"].Utilization != 80 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
}

func TestZhipuUnitMappingAndRawAuth(t *testing.T) {
	withServer(t, 200, `{"data":{"limits":[{"type":"TOKENS_LIMIT","unit":6,"percentage":55,"nextResetTime":1893456000000},{"type":"TOKENS_LIMIT","unit":3,"percentage":12,"nextResetTime":1893400000000},{"type":"CREDIT_LIMIT","unit":3,"percentage":99}]}}`, func(r *http.Request) {
		if got := r.Header.Get("Authorization"); strings.HasPrefix(got, "Bearer ") || got != "k" {
			t.Fatalf("zhipu must send raw key, got %q", got)
		}
	})
	snap, err := query(t, "zhipu", Profile{BaseURL: "https://open.bigmodel.cn/api/paas/v4"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if w["five_hour"].Utilization != 12 || w["weekly"].Utilization != 55 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	if w["five_hour"].ResetsAt == nil || w["weekly"].ResetsAt == nil {
		t.Fatal("reset times missing")
	}
}

func TestMiniMaxWeeklyStatusThreeHidden(t *testing.T) {
	withServer(t, 200, `{"base_resp":{"status_code":0},"model_remains":[{"model_name":"general","current_interval_remaining_percent":62,"end_time":1893456000000,"current_weekly_status":3,"current_weekly_remaining_percent":100}]}`, nil)
	snap, err := query(t, "minimax", Profile{BaseURL: "https://api.minimax.io/anthropic"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Windows) != 1 || snap.Windows[0].Key != "five_hour" || snap.Windows[0].Utilization != 38 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
}

func TestMiniMaxBusinessError(t *testing.T) {
	withServer(t, 200, `{"base_resp":{"status_code":1004,"status_msg":"no permission"}}`, nil)
	_, err := query(t, "minimax", Profile{BaseURL: "https://api.minimax.io"}, Credentials{APIKey: "k"})
	if err == nil || !strings.Contains(err.Error(), "1004") {
		t.Fatalf("want business error, got %v", err)
	}
}

func TestOllamaMonthlyAndPayg(t *testing.T) {
	withServer(t, 200, `{"included":{"balance_usd":8,"allowance_usd":20,"period":{"until":"2026-12-31T00:00:00Z"}}}`, nil)
	snap, err := query(t, "ollama_cloud", Profile{BaseURL: "https://ollama.com/v1"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.Windows) != 1 || snap.Windows[0].Utilization != 60 || snap.Windows[0].ResetsAt == nil {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	withServer(t, 200, `{"included":{"balance_usd":0,"allowance_usd":0}}`, nil)
	_, err = query(t, "ollama_cloud", Profile{BaseURL: "https://ollama.com"}, Credentials{APIKey: "k"})
	if err == nil {
		t.Fatal("pay-as-you-go account must report no plan")
	}
}

func TestBalanceAdapters(t *testing.T) {
	cases := []struct {
		id    string
		body  string
		rem   float64
		unit  string
		base  string
		extra func(*testing.T, Snapshot)
	}{
		{"deepseek", `{"balance_infos":[{"currency":"CNY","total_balance":"12.34"}]}`, 12.34, "CNY", "https://api.deepseek.com/v1", nil},
		{"siliconflow", `{"code":200,"data":{"totalBalance":"5.5"}}`, 5.5, "CNY", "https://api.siliconflow.cn/v1", nil},
		{"openrouter", `{"data":{"total_credits":20,"total_usage":7.5}}`, 12.5, "USD", "https://openrouter.ai/api/v1", func(t *testing.T, s Snapshot) {
			if s.Balance.Used == nil || *s.Balance.Used != 7.5 {
				t.Fatalf("used=%v", s.Balance.Used)
			}
		}},
		{"stepfun", `{"balance":3.25}`, 3.25, "CNY", "https://api.stepfun.com/v1", nil},
		{"zhipu_balance", `{"success":true,"data":{"availableBalance":9.9}}`, 9.9, "CNY", "https://open.bigmodel.cn/api/paas/v4", nil},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			withServer(t, 200, c.body, nil)
			snap, err := query(t, c.id, Profile{BaseURL: c.base}, Credentials{APIKey: "k"})
			if err != nil {
				t.Fatal(err)
			}
			if snap.Balance == nil || snap.Balance.Remaining == nil || *snap.Balance.Remaining != c.rem || snap.Balance.Unit != c.unit {
				t.Fatalf("balance=%+v", snap.Balance)
			}
			if c.extra != nil {
				c.extra(t, snap)
			}
		})
	}
}

func TestNewAPIBalanceAndValidation(t *testing.T) {
	withServer(t, 200, `{"success":true,"data":{"quota":500000,"used_quota":250000,"group":"default"}}`, func(r *http.Request) {
		if r.Header.Get("New-Api-User") != "42" || r.Header.Get("Authorization") != "Bearer at" {
			t.Fatalf("headers=%v", r.Header)
		}
	})
	snap, err := query(t, "newapi", Profile{BaseURL: "https://relay.example.com/v1"},
		Credentials{Token: "at", AccountID: "42"})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Balance.Remaining == nil || *snap.Balance.Remaining != 1 || *snap.Balance.Used != 0.5 {
		t.Fatalf("balance=%+v", snap.Balance)
	}
	// 계정 ID 누락: 로컬에서 바로 실패하고 요청을 보내지 않습니다.
	if _, err := query(t, "newapi", Profile{BaseURL: "https://relay.example.com"}, Credentials{Token: "at"}); err == nil {
		t.Fatal("missing account id must fail")
	}
	// userinfo가 포함된 주소는 반드시 거부해야 한다.
	if _, err := query(t, "newapi", Profile{BaseURL: "https://u:p@relay.example.com"}, Credentials{Token: "at", AccountID: "1"}); err == nil {
		t.Fatal("userinfo base url must fail")
	}
}

func TestSub2APIUsage(t *testing.T) {
	withServer(t, 200, `{"isValid":true,"planName":"pro","remaining":3,"used":7,"total":10,"unit":"USD"}`, nil)
	snap, err := query(t, "sub2api", Profile{BaseURL: "https://sub.example.com/v1"}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	if snap.Plan != "pro" || *snap.Balance.Remaining != 3 || *snap.Balance.Total != 10 {
		t.Fatalf("snap=%+v", snap)
	}
}

func TestClaudeOAuthWindowsAndScoped(t *testing.T) {
	withServer(t, 200, `{"five_hour":{"utilization":13,"resets_at":"2026-12-01T10:00:00Z"},"seven_day":{"utilization":25},"limits":[{"kind":"weekly_scoped","group":"weekly","scope":{"model":{"display_name":"Opus"}},"percent":8,"resets_at":"2026-12-05T00:00:00Z"},{"kind":"weekly_scoped","group":"weekly","scope":{"model":{"display_name":"Sonnet"},"surface":"cli"},"percent":99}]}`, func(r *http.Request) {
		if r.Header.Get("anthropic-beta") != "oauth-2025-04-20" {
			t.Fatalf("beta header missing")
		}
	})
	snap, err := query(t, "claude_oauth", Profile{}, Credentials{Token: "oat"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if len(w) != 3 || w["five_hour"].Utilization != 13 || w["seven_day"].Utilization != 25 || w["seven_day_opus"].Utilization != 8 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	if _, ok := w["seven_day_sonnet"]; ok {
		t.Fatal("surface-scoped limit must be ignored")
	}
}

func TestCodexOAuthWindows(t *testing.T) {
	withServer(t, 200, `{"rate_limit":{"primary_window":{"used_percent":42.5,"limit_window_seconds":18000,"reset_at":1893456000},"secondary_window":{"used_percent":10,"limit_window_seconds":604800,"reset_at":1893456000}}}`, func(r *http.Request) {
		if r.Header.Get("ChatGPT-Account-Id") != "acc" || r.Header.Get("User-Agent") != "codex-cli" {
			t.Fatalf("headers=%v", r.Header)
		}
	})
	snap, err := query(t, "codex_oauth", Profile{}, Credentials{Token: "t", AccountID: "acc"})
	if err != nil {
		t.Fatal(err)
	}
	w := windowsByKey(snap)
	if w["five_hour"].Utilization != 42.5 || w["weekly"].Utilization != 10 {
		t.Fatalf("windows=%+v", snap.Windows)
	}
	if w["five_hour"].ResetsAt == nil {
		t.Fatal("reset missing")
	}
}

func TestErrorsAreSanitized(t *testing.T) {
	withServer(t, 500, `{"error":"SECRET-ACCOUNT-123"}`, nil)
	_, err := query(t, "opencode_go", Profile{}, Credentials{APIKey: "k"})
	if err == nil || strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaked upstream body: %v", err)
	}
	withServer(t, 401, `{"error":"bad key sk-123"}`, nil)
	_, err = query(t, "opencode_go", Profile{}, Credentials{APIKey: "k"})
	if e, ok := err.(*Error); !ok || e.Kind != "auth" {
		t.Fatalf("want auth error, got %v", err)
	}
	withServer(t, 200, `not-json`, nil)
	_, err = query(t, "opencode_go", Profile{}, Credentials{APIKey: "k"})
	if e, ok := err.(*Error); !ok || e.Kind != "shape" {
		t.Fatalf("want shape error, got %v", err)
	}
}

func TestOpenCodeForbiddenMeansNoSubscription(t *testing.T) {
	withServer(t, 403, `{}`, nil)
	_, err := query(t, "opencode_go", Profile{}, Credentials{APIKey: "k"})
	if e, ok := err.(*Error); !ok || e.Kind != "no_plan" {
		t.Fatalf("want no_plan, got %v", err)
	}
}

func TestDetect(t *testing.T) {
	cases := []struct {
		p    Profile
		want string
	}{
		{Profile{PresetID: "opencode-go", BaseURL: "https://opencode.ai/zen/go"}, "opencode_go"},
		{Profile{BaseURL: "https://opencode.ai/zen/v1"}, ""},
		{Profile{BaseURL: "https://api.kimi.com/coding/v1"}, "kimi"},
		{Profile{BaseURL: "https://open.bigmodel.cn/api/paas/v4"}, "zhipu"},
		{Profile{BaseURL: "https://api.z.ai/api/paas/v4"}, "zhipu"},
		{Profile{BaseURL: "https://api.minimax.io/anthropic"}, "minimax"},
		{Profile{BaseURL: "http://localhost:11434/v1"}, ""},
		{Profile{BaseURL: "https://ollama.com/v1"}, "ollama_cloud"},
		{Profile{BaseURL: "https://api.deepseek.com/v1"}, "deepseek"},
		{Profile{BaseURL: "https://api.siliconflow.cn/v1"}, "siliconflow"},
		{Profile{BaseURL: "https://openrouter.ai/api/v1"}, "openrouter"},
		{Profile{BaseURL: "https://api.stepfun.com/v1"}, "stepfun"},
		{Profile{BaseURL: "https://evil.api.z.ai.example.com/v1"}, ""},
	}
	for _, c := range cases {
		if got := Detect(c.p); got != c.want {
			t.Fatalf("%s -> %q want %q", c.p.BaseURL, got, c.want)
		}
	}
}

func TestListMetadataStable(t *testing.T) {
	metas := List()
	seen := map[string]bool{}
	for _, m := range metas {
		if m.ID == "" || m.Label == "" || seen[m.ID] {
			t.Fatalf("bad meta %+v", m)
		}
		seen[m.ID] = true
	}
	for _, id := range []string{"opencode_go", "kimi", "zhipu", "minimax", "ollama_cloud",
		"deepseek", "siliconflow", "openrouter", "stepfun", "zhipu_balance", "newapi", "sub2api",
		"claude_oauth", "codex_oauth"} {
		if !seen[id] {
			t.Fatalf("template %s not registered", id)
		}
	}
}

func TestSnapshotJSONShape(t *testing.T) {
	withServer(t, 200, `{"usage":{"rolling":{"percent":10}}}`, nil)
	snap, err := query(t, "opencode_go", Profile{}, Credentials{APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), `"windows"`) {
		t.Fatalf("json=%s", raw)
	}
}
