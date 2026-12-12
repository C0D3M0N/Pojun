package server

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// TestLLMURLHintHandler는 읽기 전용 힌트 엔드포인트를 검증합니다: 정규화 + 프로토콜 제안 + 대체 주소.
func TestLLMURLHintHandler(t *testing.T) {
	s := &Server{m: &Manager{}}
	post := func(body map[string]any) map[string]any {
		raw, _ := json.Marshal(body)
		rr := httptest.NewRecorder()
		s.llmURLHint(rr, httptest.NewRequest(http.MethodPost, "/api/llm/url-hint", bytes.NewReader(raw)))
		if rr.Code != http.StatusOK {
			t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
		}
		var out map[string]any
		if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	out := post(map[string]any{
		"format": "openai", "base_url": "https://dashscope.aliyuncs.com/compatible-mode",
	})
	if out["normalized"] != "https://dashscope.aliyuncs.com/compatible-mode/v1" || out["changed"] != true || out["confident"] != true {
		t.Fatalf("normalize response=%+v", out)
	}
	// 프로토콜 권장: Anthropic 프로토콜 + compatible-mode 주소 → OpenAI를 권장하고 해당 주소를 제시합니다.
	out = post(map[string]any{
		"format": "anthropic", "base_url": "https://dashscope.aliyuncs.com/compatible-mode/v1", "model": "deepseek-v4",
	})
	if out["suggested_format"] != "openai" || out["suggested_base_url"] == "" {
		t.Fatalf("protocol hint response=%+v", out)
	}
	// 이미 올바른 주소: changed=false, 입력은 그대로 반환(기본 동작은 변화 없음).
	out = post(map[string]any{"format": "openai", "base_url": "https://api.openai.com/v1"})
	if out["changed"] != false || out["normalized"] != "https://api.openai.com/v1" {
		t.Fatalf("idempotent response=%+v", out)
	}
}

func TestFetchModelsAt(t *testing.T) {
	var gotAuth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		if r.URL.Path != "/v1/models" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(`{"data":[{"id":"m1"},{"id":"m2"}]}`))
	}))
	defer srv.Close()

	models, code, errMsg, reachable := fetchModelsAt(context.Background(), "openai", srv.URL+"/v1", "sk-test", "", "")
	if len(models) != 2 || code != 200 || errMsg != "" || !reachable {
		t.Fatalf("models=%v code=%d err=%q reachable=%v", models, code, errMsg, reachable)
	}
	if gotAuth != "Bearer sk-test" {
		t.Fatalf("auth=%q", gotAuth)
	}

	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "nope", http.StatusInternalServerError)
	}))
	defer bad.Close()
	models, code, errMsg, reachable = fetchModelsAt(context.Background(), "openai", bad.URL, "k", "", "")
	if len(models) != 0 || code != 500 || errMsg == "" || !reachable {
		t.Fatalf("bad models=%v code=%d err=%q reachable=%v", models, code, errMsg, reachable)
	}

	// 네트워크 연결 불가: reachable=false, 오류는 HTTP 계층이 아닌 전송 계층입니다.
	dead := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	deadURL := dead.URL
	dead.Close()
	_, _, errMsg, reachable = fetchModelsAt(context.Background(), "openai", deadURL, "k", "", "")
	if reachable || errMsg == "" {
		t.Fatalf("network failure should be unreachable: reachable=%v err=%q", reachable, errMsg)
	}
}

// TestLLMProbeLocal은 로컬 httptest로 모델 목록 단계를 커버하고, 실제 추론 단계는 주입점을 사용합니다.
// 대체, 검증: 후보 순서, 성공 조합, 프로토콜 제안 및 오류 민감정보 제거; 전 과정 네트워크 미사용.
func TestLLMProbeLocal(t *testing.T) {
	const key = "sk-probe-secret"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			if r.Header.Get("Authorization") != "Bearer "+key {
				// Anthropic 후보는 x-api-key를 사용하지만, 여기서는 의도적으로 거부해 '대체 프로토콜' 경로를 강제로 타게 합니다.
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"data":[{"id":"gpt-4o"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()

	oldChat := llmProbeChat
	t.Cleanup(func() { llmProbeChat = oldChat })
	var chatCalls []string
	llmProbeChat = func(ctx context.Context, cfg agent.Config) (time.Duration, string, error) {
		chatCalls = append(chatCalls, cfg.Provider()+"|"+cfg.BaseURL)
		if cfg.Provider() == "openai" {
			return 12 * time.Millisecond, "OK", nil
		}
		return 0, "", context.DeadlineExceeded
	}

	s := &Server{m: &Manager{}}
	body, _ := json.Marshal(map[string]any{
		"provider": "anthropic", "model": "gpt-4o", "base_url": srv.URL,
		"api_key": key, "streaming": false,
	})
	rr := httptest.NewRecorder()
	s.llmProbe(rr, httptest.NewRequest(http.MethodPost, "/api/llm/probe", bytes.NewReader(body)))
	if rr.Code != http.StatusOK {
		t.Fatalf("status=%d body=%s", rr.Code, rr.Body.String())
	}
	var out struct {
		OK   bool `json:"ok"`
		Best struct {
			Provider string `json:"provider"`
			BaseURL  string `json:"base_url"`
			Reply    string `json:"reply"`
		} `json:"best"`
		Attempts []struct {
			Provider string `json:"provider"`
			Stage    string `json:"stage"`
			OK       bool   `json:"ok"`
			Error    string `json:"error"`
		} `json:"attempts"`
		Suggestion *struct {
			Provider string `json:"provider"`
			BaseURL  string `json:"base_url"`
		} `json:"suggestion"`
		Normalized string `json:"normalized"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Best.Provider != "openai" || !strings.HasSuffix(out.Best.BaseURL, "/v1") || out.Best.Reply != "OK" {
		t.Fatalf("probe result=%+v attempts=%+v", out, out.Attempts)
	}
	if out.Suggestion == nil || out.Suggestion.Provider != "openai" {
		t.Fatalf("suggestion missing (probe found a better protocol): %+v", out.Suggestion)
	}
	if len(chatCalls) == 0 || !strings.HasPrefix(chatCalls[len(chatCalls)-1], "openai|") {
		t.Fatalf("chat stage should end on openai combo: %v", chatCalls)
	}
	// 오류 마스킹: key는 어떤 attempt의 오류에도 나타나면 안 됩니다.
	for _, a := range out.Attempts {
		if strings.Contains(a.Error, key) {
			t.Fatalf("API key leaked in probe error: %+v", a)
		}
	}
	if strings.Contains(rr.Body.String(), key) {
		t.Fatalf("API key should not appear in probe response body")
	}
}

func TestLLMProbeNoModelUsesModelsStage(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/models" {
			_, _ = w.Write([]byte(`{"data":[{"id":"m1"}]}`))
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	oldChat := llmProbeChat
	t.Cleanup(func() { llmProbeChat = oldChat })
	llmProbeChat = func(ctx context.Context, cfg agent.Config) (time.Duration, string, error) {
		t.Fatal("没填模型名时不应发起真实推理")
		return 0, "", nil
	}
	s := &Server{m: &Manager{}}
	body, _ := json.Marshal(map[string]any{"provider": "openai", "base_url": srv.URL, "api_key": "k"})
	rr := httptest.NewRecorder()
	s.llmProbe(rr, httptest.NewRequest(http.MethodPost, "/api/llm/probe", bytes.NewReader(body)))
	var out struct {
		OK   bool `json:"ok"`
		Best struct {
			BaseURL string `json:"base_url"`
		} `json:"best"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if !out.OK || out.Best.BaseURL == "" {
		t.Fatalf("models-only probe should succeed: %s", rr.Body.String())
	}
}

// TestLLMProbeFailurePaths는 전부 실패할 때 ok=false인지 검증하고 항목별 결과를 제공합니다(프런트엔드는 이를 바탕으로 안내).
func TestLLMProbeFailurePaths(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "denied", http.StatusForbidden)
	}))
	defer srv.Close()
	oldChat := llmProbeChat
	t.Cleanup(func() { llmProbeChat = oldChat })
	llmProbeChat = func(ctx context.Context, cfg agent.Config) (time.Duration, string, error) {
		return 0, "", context.DeadlineExceeded
	}
	s := &Server{m: &Manager{}}
	body, _ := json.Marshal(map[string]any{
		"provider": "openai", "model": "m", "base_url": srv.URL, "api_key": "k",
	})
	rr := httptest.NewRecorder()
	s.llmProbe(rr, httptest.NewRequest(http.MethodPost, "/api/llm/probe", bytes.NewReader(body)))
	var out struct {
		OK       bool             `json:"ok"`
		Attempts []map[string]any `json:"attempts"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out.OK {
		t.Fatalf("all-failing probe must not report ok: %s", rr.Body.String())
	}
	if len(out.Attempts) == 0 {
		t.Fatalf("expected per-attempt details: %s", rr.Body.String())
	}
}

// TestPGSaveProfileNormalizesBaseURLAndDefaults가 저장 시 주소 정규화와 신규 생성을 검증한다
// 기본값을 보완하며, 업데이트 경로는 기존 값을 덮어쓰지 않습니다.
func TestPGSaveProfileNormalizesBaseURLAndDefaults(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	if act, _ := d.ActiveProfile(); act != nil {
		t.Skip("shared DB has an active profile — skipping minimal-server save test")
	}
	s := &Server{m: &Manager{pg: d}}
	save := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rr := httptest.NewRecorder()
		s.pgSaveProfile(rr, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", bytes.NewReader(raw)))
		return rr
	}
	name := "t-url-normalize-" + time.Now().Format("150405.000000000")
	rr := save(map[string]any{
		"name": name, "format": "openai", "model": "gpt-5", "api_key": "sk-test",
		"base_url": "https://api.openai.com/v1/chat/completions",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("create status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID         int64  `json:"id"`
		BaseURL    string `json:"base_url"`
		Normalized bool   `json:"normalized"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode: %v body=%s", err, rr.Body.String())
	}
	t.Cleanup(func() { _ = d.DeleteProfile(created.ID) })
	if !created.Normalized || created.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("save did not report normalization: %+v", created)
	}
	p, err := d.ProfileByID(created.ID)
	if err != nil || p == nil {
		t.Fatalf("profile: %v %v", p, err)
	}
	if p.BaseURL != "https://api.openai.com/v1" {
		t.Fatalf("stored base_url=%q", p.BaseURL)
	}
	if p.ContextWindowK != 400 || p.MaxTokens != 8192 || p.MaxTokensField != "max_completion_tokens" {
		t.Fatalf("new profile defaults not filled: cw=%d max=%d field=%q", p.ContextWindowK, p.MaxTokens, p.MaxTokensField)
	}

	// 업데이트: 명시적 값은 그대로 유지해야 함(기본값으로 덮어쓰지 않음).
	rr = save(map[string]any{
		"id": created.ID, "name": name, "format": "openai", "model": "gpt-5",
		"base_url": "https://api.openai.com/v1", "context_window_k": 128,
		"max_tokens": 1024, "max_tokens_field": "",
	})
	if rr.Code != http.StatusOK {
		t.Fatalf("update status=%d body=%s", rr.Code, rr.Body.String())
	}
	p, err = d.ProfileByID(created.ID)
	if err != nil || p == nil {
		t.Fatalf("profile after update: %v %v", p, err)
	}
	if p.ContextWindowK != 128 || p.MaxTokens != 1024 || p.MaxTokensField != "" {
		t.Fatalf("update overwrote explicit values: cw=%d max=%d field=%q", p.ContextWindowK, p.MaxTokens, p.MaxTokensField)
	}
}
