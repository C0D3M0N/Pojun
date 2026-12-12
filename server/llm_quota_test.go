package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vault"
)

func quotaTestServer(t *testing.T) (*Server, *db.DB) {
	t.Helper()
	dsn := os.Getenv("POJUN_PG_DSN")
	if dsn == "" {
		t.Skip("POJUN_PG_DSN 未设置")
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	t.Cleanup(func() { pg.Close() })
	if err := pg.EnsureLLMQuotaTable(); err != nil {
		t.Fatal(err)
	}
	dir := tempDir(t)
	vs, err := vault.Open(filepath.Join(dir, "keys"), filepath.Join(dir, "data"), pg)
	if err != nil {
		t.Fatal(err)
	}
	return &Server{m: &Manager{pg: pg}, vault: vs}, pg
}

func newQuotaProfile(t *testing.T, pg *db.DB, name, base string) int64 {
	t.Helper()
	p := &db.LLMProfile{Name: name, Format: "openai", BaseURL: base, Model: "m", APIKey: "sk-quota", Streaming: true, Priority: 99}
	id, err := pg.SaveProfile(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = pg.DeleteProfile(id) })
	return id
}

func TestLLMQuotaRefreshAndViews(t *testing.T) {
	s, pg := quotaTestServer(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasSuffix(r.URL.Path, "/v1/usage") {
			t.Errorf("unexpected path %s", r.URL.Path)
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"isValid":true,"planName":"pro","remaining":3.5,"used":6.5,"total":10,"unit":"USD"}`))
	}))
	defer srv.Close()

	now := time.Now()
	if _, err := pg.Exec(`INSERT INTO llm_usage(ts,task_id,profile_name,model,input_tokens,output_tokens,status)
VALUES($1,'[test]','quota-view-profile','deepseek-v4.1-flash',1000,500,'ok'),
      ($2,'[test]','quota-view-profile','deepseek-v4.1-flash',2000,1000,'ok')`,
		now.Add(-2*time.Hour), now.Add(-6*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = pg.Exec(`DELETE FROM llm_usage WHERE task_id='[test]'`) })

	id := newQuotaProfile(t, pg, "quota-view-profile", srv.URL+"/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{
		ProfileID: id, Template: "sub2api", Enabled: true, IntervalMinutes: 30,
	}); err != nil {
		t.Fatal(err)
	}

	view, err := s.refreshLLMQuota(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	if view.Status != llmQuotaStatusOK || view.Snapshot == nil {
		t.Fatalf("view=%+v", view)
	}
	var snap struct {
		Balance struct {
			Remaining float64 `json:"remaining"`
			Unit      string  `json:"unit"`
		} `json:"balance"`
	}
	if err := json.Unmarshal(view.Snapshot, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.Balance.Remaining != 3.5 || snap.Balance.Unit != "USD" {
		t.Fatalf("snapshot=%s", view.Snapshot)
	}

	views, err := s.buildLLMQuotaViews()
	if err != nil {
		t.Fatal(err)
	}
	var got *llmQuotaView
	for i := range views {
		if views[i].ProfileID == id {
			got = &views[i]
		}
	}
	if got == nil {
		t.Fatal("view missing")
	}
	if !got.Enabled || got.Template != "sub2api" || got.Status != llmQuotaStatusOK {
		t.Fatalf("view=%+v", got)
	}
	// 5h 창은 첫 번째 항목만 계산하고(1000+500), 7d는 두 항목을 계산합니다(3000+1500).
	if got.Local.Tokens != 1500 || got.Local7d.Tokens != 4500 || got.Local7d.Calls != 2 {
		t.Fatalf("local=%+v local7d=%+v", got.Local, got.Local7d)
	}
	if got.Local.CostKnown != true || got.Local7d.CostUSD <= 0 {
		t.Fatalf("cost estimate missing: %+v", got.Local7d)
	}
}

func TestLLMQuotaFailureKeepsSnapshot(t *testing.T) {
	s, pg := quotaTestServer(t)
	ok := true
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		_, _ = w.Write([]byte(`{"isValid":true,"remaining":2,"total":5,"unit":"USD"}`))
	}))
	defer srv.Close()
	id := newQuotaProfile(t, pg, "quota-keep-profile", srv.URL+"/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{ProfileID: id, Template: "sub2api", Enabled: true, IntervalMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.refreshLLMQuota(context.Background(), id); err != nil {
		t.Fatal(err)
	}
	ok = false
	if _, err := s.refreshLLMQuota(context.Background(), id); err == nil {
		t.Fatal("expected auth failure")
	}
	views, _ := s.buildLLMQuotaViews()
	for _, v := range views {
		if v.ProfileID != id {
			continue
		}
		if v.Status != llmQuotaStatusError || v.Snapshot == nil || v.Error == "" {
			t.Fatalf("failure must keep last snapshot: %+v", v)
		}
		if v.FetchedAt == nil {
			t.Fatal("fetched_at lost")
		}
		return
	}
	t.Fatal("view missing")
}

func TestSaveLLMQuotaCredentialLifecycle(t *testing.T) {
	s, pg := quotaTestServer(t)
	id := newQuotaProfile(t, pg, "quota-save-profile", "https://relay.example.com/v1")
	body := `{"template":"newapi","enabled":true,"interval_minutes":15,"account_id":"42","credential":"access-token-1234"}`
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles/1/quota", strings.NewReader(body))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	s.saveLLMQuota(rec, req)
	if rec.Code != 200 {
		t.Fatalf("save status=%d body=%s", rec.Code, rec.Body.String())
	}
	cfg, err := pg.GetLLMQuotaConfig(id)
	if err != nil || cfg == nil {
		t.Fatalf("cfg=%+v err=%v", cfg, err)
	}
	if cfg.Template != "newapi" || !cfg.Enabled || cfg.IntervalMinutes != 15 || cfg.AccountID != "42" {
		t.Fatalf("cfg=%+v", cfg)
	}
	if cfg.CredentialID == 0 || cfg.CredentialHint != "…1234" {
		t.Fatalf("credential not stored: %+v", cfg)
	}
	// 평문은 설정/뷰에 나타나면 안 된다.
	if strings.Contains(cfg.CredentialHint, "access-token") {
		t.Fatal("hint leaked token")
	}
	// 토큰 비우기.
	req = httptest.NewRequest(http.MethodPost, "/api/llm/profiles/1/quota", strings.NewReader(`{"clear_credential":true}`))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec = httptest.NewRecorder()
	s.saveLLMQuota(rec, req)
	if rec.Code != 200 {
		t.Fatalf("clear status=%d body=%s", rec.Code, rec.Body.String())
	}
	cfg, _ = pg.GetLLMQuotaConfig(id)
	if cfg.CredentialID != 0 || cfg.CredentialHint != "" {
		t.Fatalf("credential not cleared: %+v", cfg)
	}
	// 알 수 없는 템플릿은 거부합니다.
	req = httptest.NewRequest(http.MethodPost, "/api/llm/profiles/1/quota", strings.NewReader(`{"template":"nope"}`))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec = httptest.NewRecorder()
	s.saveLLMQuota(rec, req)
	if rec.Code != 400 {
		t.Fatalf("unknown template status=%d", rec.Code)
	}
}

func TestSaveLLMQuotaTemplateChangeClearsSnapshot(t *testing.T) {
	s, pg := quotaTestServer(t)
	id := newQuotaProfile(t, pg, "quota-template-change", "https://relay.example.com/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{ProfileID: id, Template: "sub2api", Enabled: true, IntervalMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	_ = pg.SetLLMQuotaResult(id, llmQuotaStatusOK, "", json.RawMessage(`{"balance":{"remaining":1}}`))
	body := `{"template":"newapi"}`
	req := httptest.NewRequest(http.MethodPost, "/api/llm/profiles/1/quota", strings.NewReader(body))
	req.SetPathValue("id", strconv.FormatInt(id, 10))
	rec := httptest.NewRecorder()
	s.saveLLMQuota(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	cfg, _ := pg.GetLLMQuotaConfig(id)
	if cfg.Snapshot != nil {
		t.Fatalf("snapshot must be cleared on template change: %s", cfg.Snapshot)
	}
	if !cfg.Enabled || cfg.IntervalMinutes != 30 {
		t.Fatalf("settings must survive template change: %+v", cfg)
	}
}

func TestLLMQuotaProfileDeleteCascade(t *testing.T) {
	_, pg := quotaTestServer(t)
	id := newQuotaProfile(t, pg, "quota-cascade-profile", "https://relay.example.com/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{ProfileID: id, Enabled: true, IntervalMinutes: 5}); err != nil {
		t.Fatal(err)
	}
	if err := pg.DeleteProfile(id); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pg.QueryRow(`SELECT COUNT(*) FROM llm_profile_quotas WHERE profile_id=$1`, id).Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("quota row survived profile delete: %d", n)
	}
}

func TestDueLLMQuotasHonorsInterval(t *testing.T) {
	_, pg := quotaTestServer(t)
	id := newQuotaProfile(t, pg, "quota-due-profile", "https://relay.example.com/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{ProfileID: id, Enabled: true, IntervalMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	due, err := pg.DueLLMQuotas(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range due {
		if c.ProfileID == id {
			found = true
		}
	}
	if !found {
		t.Fatal("never-fetched row must be due")
	}
	_ = pg.SetLLMQuotaResult(id, llmQuotaStatusOK, "", nil)
	due, _ = pg.DueLLMQuotas(time.Now())
	for _, c := range due {
		if c.ProfileID == id {
			t.Fatal("fresh row must not be due")
		}
	}
	if _, err := pg.Exec(`UPDATE llm_profile_quotas SET interval_minutes=0 WHERE profile_id=$1`, id); err != nil {
		t.Fatal(err)
	}
	due, _ = pg.DueLLMQuotas(time.Now())
	for _, c := range due {
		if c.ProfileID == id {
			t.Fatal("manual-only row must never be due")
		}
	}
}

func TestRefreshLLMQuotaSingleflight(t *testing.T) {
	s, pg := quotaTestServer(t)
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		time.Sleep(150 * time.Millisecond)
		_, _ = w.Write([]byte(`{"isValid":true,"remaining":1,"total":2,"unit":"USD"}`))
	}))
	defer srv.Close()
	id := newQuotaProfile(t, pg, "quota-singleflight", srv.URL+"/v1")
	if err := pg.SaveLLMQuotaConfig(&db.LLMQuotaConfig{ProfileID: id, Template: "sub2api", Enabled: true, IntervalMinutes: 30}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for i := 0; i < 5; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := s.refreshLLMQuotaOnce(context.Background(), id); err != nil {
				t.Errorf("refresh: %v", err)
			}
		}()
	}
	wg.Wait()
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("singleflight hits=%d want 1", got)
	}
}
