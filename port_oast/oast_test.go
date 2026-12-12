package port_oast

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// memStore는 Store 인터페이스의 메모리 구현: 패키지 내 테스트가 PostgreSQL 없이 전체 의미론을 실행하도록 함
// (token 발행, 콜백 기록, poll 의미, 속도 제한, finding 연동).
type memStore struct {
	mu           sync.Mutex
	tokens       map[string]db.OASTToken
	ints         map[string][]db.OASTInteraction
	nextID       int64
	findingLinks map[int64]int64
}

func newMemStore() *memStore {
	return &memStore{
		tokens:       map[string]db.OASTToken{},
		ints:         map[string][]db.OASTInteraction{},
		findingLinks: map[int64]int64{},
	}
}

func (s *memStore) EnsureOASTTables() error { return nil }

func (s *memStore) InsertOASTToken(token string, taskID int64, label string, expiresAt time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, dup := s.tokens[token]; dup {
		return errors.New("duplicate token")
	}
	s.tokens[token] = db.OASTToken{Token: token, TaskID: taskID, Label: label, CreatedAt: time.Now(), ExpiresAt: expiresAt}
	return nil
}

func (s *memStore) LookupOASTToken(token string) (db.OASTToken, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	t, ok := s.tokens[token]
	return t, ok, nil
}

func (s *memStore) InsertOASTInteraction(in db.OASTInteraction) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	in.ID = s.nextID
	s.ints[in.Token] = append(s.ints[in.Token], in)
	return in.ID, nil
}

func (s *memStore) ListOASTInteractions(token string, afterID int64, limit int) ([]db.OASTInteraction, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if limit < 1 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	var out []db.OASTInteraction
	for _, it := range s.ints[token] {
		if it.ID > afterID {
			out = append(out, it)
		}
		if len(out) >= limit {
			break
		}
	}
	return out, nil
}

func (s *memStore) MarkOASTInteractionFinding(id, findingID int64) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.findingLinks[id] = findingID
	for i := range s.ints {
		for j := range s.ints[i] {
			if s.ints[i][j].ID == id {
				s.ints[i][j].FindingID = findingID
			}
		}
	}
	return nil
}

func openTestOAST(t *testing.T, cfg Config) (*OAST, *memStore) {
	t.Helper()
	store := newMemStore()
	if cfg.ListenAddr == "" {
		cfg.ListenAddr = "127.0.0.1:0"
	}
	o, err := Open(store, cfg)
	if err != nil {
		t.Fatalf("open OAST: %v", err)
	}
	t.Cleanup(func() { _ = o.Close() })
	return o, store
}

// TestRandomTokenFormat: token 추측 불가능성(200개 모두 서로 다름, 엄격한 형식) + 잘못된 형식 거부.
func TestRandomTokenFormat(t *testing.T) {
	seen := map[string]bool{}
	for range 200 {
		token, err := randomToken()
		if err != nil {
			t.Fatal(err)
		}
		if !validToken(token) {
			t.Fatalf("invalid token %q", token)
		}
		if seen[token] {
			t.Fatalf("duplicate token %q", token)
		}
		seen[token] = true
	}
	for _, bad := range []string{"", "short", "AAAAAAAAAAAA", "abcdefghijk1", "abc12345678"} {
		if validToken(bad) {
			t.Fatalf("accepted malformed token %q", bad)
		}
	}
}

func TestTokenFromRequest(t *testing.T) {
	token, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name   string
		target string
		host   string
		want   string
	}{
		{"path", "http://example.test/t/" + token + "/cb", "example.test", token},
		{"path query", "http://example.test/t/" + token + "?x=1", "example.test", token},
		{"host label", "http://example.test/", token + ".oast.example.test", token},
		{"host with port", "http://example.test/", token + ".oast.example.test:8080", token},
		{"root path", "http://example.test/", "example.test", ""},
		{"unknown path", "http://example.test/hello", "example.test", ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodGet, tc.target, nil)
			r.Host = tc.host
			if got := tokenFromRequest(r); got != tc.want {
				t.Fatalf("tokenFromRequest=%q want %q", got, tc.want)
			}
		})
	}
}

func TestValidateConfigRejectsNonLoopback(t *testing.T) {
	cfg := Config{ListenAddr: "0.0.0.0:0"}
	if err := validateConfig(&cfg); err == nil {
		t.Fatal("expected a non-loopback bind to be rejected")
	}
	for _, bind := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		cfg = Config{ListenAddr: bind}
		if err := validateConfig(&cfg); err != nil {
			t.Fatalf("bind %s: %v", bind, err)
		}
	}
	if err := validateConfig(&Config{ListenAddr: "127.0.0.1:0", ExternalBase: "ftp://example.test"}); err == nil {
		t.Fatal("expected a non-http external base to be rejected")
	}
	if err := validateConfig(&Config{ListenAddr: "127.0.0.1:0", Zone: "not-a-zone"}); err == nil {
		t.Fatal("expected an invalid zone to be rejected")
	}
}

func TestRateLimiter(t *testing.T) {
	l := newRateLimiter(3, 2)
	now := time.Unix(100, 0)
	if !l.allow("a", now) || !l.allow("a", now) {
		t.Fatal("per-token budget should allow two")
	}
	if l.allow("a", now) {
		t.Fatal("per-token budget should reject the third")
	}
	if !l.allow("b", now) {
		t.Fatal("global budget should still allow another token")
	}
	if l.allow("c", now) {
		t.Fatal("global budget should reject the fourth request")
	}
	if !l.allow("a", now.Add(time.Second)) {
		t.Fatal("a new second should reset the budget")
	}
}

// TestListenerRecordsKnownToken: 발행→콜백→poll 전체 플로우 + after_id 증분 의미 +
// 교차 작업 폴링 거부.
func TestListenerRecordsKnownToken(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	tok, err := o.Mint(42, "ssrf payload", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(tok.CallbackURL, "http://127.0.0.1:") {
		t.Fatalf("unexpected callback URL %q", tok.CallbackURL)
	}

	req, err := http.NewRequest(http.MethodPost, tok.CallbackURL+"/collect?x=1", strings.NewReader("hello callback"))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("User-Agent", "oast-test")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || string(body) != "ok\n" {
		t.Fatalf("status=%d body=%q", resp.StatusCode, body)
	}

	items, err := o.Poll(42, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("interactions=%d", len(items))
	}
	got := items[0]
	if got.Proto != "http" || got.Method != http.MethodPost || got.TaskID != 42 || got.Body != "hello callback" {
		t.Fatalf("unexpected interaction: %+v", got)
	}
	if !strings.HasPrefix(got.Path, "/t/"+tok.Token) || !strings.Contains(got.Path, "x=1") {
		t.Fatalf("path=%q", got.Path)
	}
	if got.UserAgent != "oast-test" {
		t.Fatalf("user agent=%q", got.UserAgent)
	}
	if got.Received.IsZero() {
		t.Fatal("received_at should be set")
	}

	// after_id 반복 폴링은 신규 항목만 가져옵니다.
	more, err := o.Poll(42, tok.Token, got.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(more) != 0 {
		t.Fatalf("expected no new interactions, got %d", len(more))
	}

	// 교차 작업 폴링 거부.
	if _, err := o.Poll(99, tok.Token, 0, 10); err == nil {
		t.Fatal("expected cross-task polling to be rejected")
	}
}

func TestListenerIgnoresUnknownAndExpiredTokens(t *testing.T) {
	o, store := openTestOAST(t, Config{})
	unknown, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	expired, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertOASTToken(expired, 7, "expired", time.Now().Add(-time.Minute)); err != nil {
		t.Fatal(err)
	}

	for _, token := range []string{unknown, expired} {
		resp, err := http.Get("http://" + o.Addr() + "/t/" + token)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("token %s: status=%d", token, resp.StatusCode)
		}
	}
	for _, token := range []string{unknown, expired} {
		items, err := store.ListOASTInteractions(token, 0, 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(items) != 0 {
			t.Fatalf("token %s recorded %d interactions", token, len(items))
		}
	}
}

func TestListenerCapsBody(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	tok, err := o.Mint(1, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	big := strings.Repeat("A", MaxBodyBytes+4096)
	resp, err := http.Post(tok.CallbackURL, "text/plain", strings.NewReader(big))
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	items, err := o.Poll(1, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 {
		t.Fatalf("interactions=%d", len(items))
	}
	if len(items[0].Body) != MaxBodyBytes {
		t.Fatalf("body len=%d want %d", len(items[0].Body), MaxBodyBytes)
	}
}

func TestHostStyleCallback(t *testing.T) {
	o, _ := openTestOAST(t, Config{Zone: "oast.example.test"})
	tok, err := o.Mint(1, "", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok.CallbackHost != tok.Token+".oast.example.test" {
		t.Fatalf("callback host=%q", tok.CallbackHost)
	}

	req, err := http.NewRequest(http.MethodGet, "http://"+o.Addr()+"/", nil)
	if err != nil {
		t.Fatal(err)
	}
	req.Host = tok.CallbackHost
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	items, err := o.Poll(1, tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Host != tok.CallbackHost {
		t.Fatalf("unexpected interactions: %+v", items)
	}
}

func TestExternalBaseBuildsPublicCallbackURL(t *testing.T) {
	o, _ := openTestOAST(t, Config{ExternalBase: "https://oast.example.com", Zone: "oast.example.com"})
	tok, err := o.Mint(1, "label", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if tok.CallbackURL != "https://oast.example.com/t/"+tok.Token {
		t.Fatalf("callback url=%q", tok.CallbackURL)
	}
	if tok.CallbackHost != tok.Token+".oast.example.com" {
		t.Fatalf("callback host=%q", tok.CallbackHost)
	}
	if o.ExternalBase() != "https://oast.example.com" {
		t.Fatalf("external base=%q", o.ExternalBase())
	}
}

// TestToolsMintAndPoll: 두 도구의 읽기 전용 플래그 + 민팅→콜백→폴링 엔드투엔드(taskID는
// TaskIDResolver 주입, agent의 RunInfo 모의).
func TestToolsMintAndPoll(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	taskIDOf := func(ctx context.Context) int64 {
		v, _ := ctx.Value(taskIDKey{}).(int64)
		return v
	}
	ctx := context.WithValue(context.Background(), taskIDKey{}, int64(11))

	var mint, poll actool.CoreTool
	for _, tool := range o.Tools(taskIDOf) {
		switch tool.Name() {
		case "oast_token":
			mint = tool
		case "oast_poll":
			poll = tool
		}
	}
	if mint == nil || poll == nil {
		t.Fatal("expected oast_token and oast_poll to be registered")
	}
	if mint.IsReadOnly(nil) {
		t.Fatal("oast_token should not be read-only")
	}
	if !poll.IsReadOnly(nil) {
		t.Fatal("oast_poll should be read-only")
	}
	if !mint.IsConcurrencySafe(nil) || !poll.IsConcurrencySafe(nil) {
		t.Fatal("oast tools should be concurrency-safe")
	}

	res, err := mint.Call(ctx, json.RawMessage(`{"label":"blind ssrf"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("mint failed: %s", res.Flatten())
	}
	var tok Token
	if err := json.Unmarshal([]byte(res.Flatten()), &tok); err != nil {
		t.Fatalf("decode mint result: %v (%s)", err, res.Flatten())
	}

	resp, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	res, err = poll.Call(ctx, json.RawMessage(`{"token":"`+tok.Token+`"}`), nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.IsError {
		t.Fatalf("poll failed: %s", res.Flatten())
	}
	var out struct {
		Count        int   `json:"count"`
		NextAfterID  int64 `json:"next_after_id"`
		Interactions []struct {
			ID        int64  `json:"id"`
			TaskID    int64  `json:"task_id"`
			FindingID int64  `json:"finding_id"`
			Method    string `json:"method"`
		} `json:"interactions"`
	}
	if err := json.Unmarshal([]byte(res.Flatten()), &out); err != nil {
		t.Fatalf("decode poll result: %v (%s)", err, res.Flatten())
	}
	if out.Count != 1 || len(out.Interactions) != 1 || out.NextAfterID != out.Interactions[0].ID {
		t.Fatalf("unexpected poll result: %s", res.Flatten())
	}
	if out.Interactions[0].TaskID != 11 {
		t.Fatalf("interaction should carry task id 11: %s", res.Flatten())
	}

	// 활성화되지 않은 경우(nil 수신자) 도구는 panic 대신 조치 가능한 오류를 반환합니다.
	zero := (&OAST{}).Tools(nil)
	if _, err := zero[0].Call(ctx, json.RawMessage(`{}`), nil); err != nil {
		t.Fatal(err)
	}
}

type taskIDKey struct{}

// TestCallbackHookCreatesFindingDraft: 콜백 적중 시 훅이 트리거되고 finding_id를 다시 기록합니다.
func TestCallbackHookCreatesFindingDraft(t *testing.T) {
	o, store := openTestOAST(t, Config{})
	var hooked db.OASTInteraction
	var hookErr error
	o.SetCallbackHook(func(it db.OASTInteraction) (int64, error) {
		hooked = it
		return 501, hookErr
	})

	tok, err := o.Mint(7, "blind sqli", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.Get(tok.CallbackURL + "?probe=1")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()

	if hooked.Token != tok.Token || hooked.ID == 0 {
		t.Fatalf("hook did not receive the interaction: %+v", hooked)
	}
	items, err := store.ListOASTInteractions(tok.Token, 0, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].FindingID != 501 {
		t.Fatalf("finding id not linked back: %+v", items)
	}

	// 훅 오류: 증거는 그대로 있으며, 연동 실패는 리스닝에 영향을 주지 않습니다.
	hookErr = errors.New("finding store down")
	resp2, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp2.Body.Close()
	items, _ = store.ListOASTInteractions(tok.Token, 0, 10)
	if len(items) != 2 {
		t.Fatalf("evidence should survive a hook error, interactions=%d", len(items))
	}

	// 훅을 nil로 설정: 이후 콜백은 더 이상 트리거되지 않습니다.
	o.SetCallbackHook(nil)
	before := len(hooked.Body)
	_ = before
	resp3, err := http.Get(tok.CallbackURL)
	if err != nil {
		t.Fatal(err)
	}
	resp3.Body.Close()
	items, _ = store.ListOASTInteractions(tok.Token, 0, 10)
	if len(items) != 3 {
		t.Fatalf("interactions=%d", len(items))
	}
}

func TestCloseIsIdempotent(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
	if err := o.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestPollRejectsMalformedToken: 잘못된/알 수 없는 token의 폴링 의미.
func TestPollRejectsMalformedToken(t *testing.T) {
	o, _ := openTestOAST(t, Config{})
	if _, err := o.Poll(0, "not-a-token", 0, 10); err == nil {
		t.Fatal("expected malformed token to be rejected")
	}
	unknown, err := randomToken()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := o.Poll(0, unknown, 0, 10); err == nil {
		t.Fatal("expected unknown token to be rejected")
	}
}
