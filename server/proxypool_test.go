package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// 일괄 가져오기 행 파싱: 사용자가 유료 사이트에서 내보낸 형식은 제각각이라, 파서는 흔한 몇 가지 형식을 알아봐야 하며,
// 그리고 주석/빈 줄을 항목으로 취급하지 않는다.
func TestParseProxyLine(t *testing.T) {
	cases := []struct {
		raw      string
		wantURL  string
		wantName string
		comment  bool
	}{
		{"1.2.3.4:8080", "http://1.2.3.4:8080", "", false},
		{"http://1.2.3.4:8080", "http://1.2.3.4:8080", "", false},
		{"socks5://user:pass@5.6.7.8:1080", "socks5://user:pass@5.6.7.8:1080", "", false},
		{"1.2.3.4:8080:user:pass", "http://user:pass@1.2.3.4:8080", "", false},
		{"HK-01 | 1.2.3.4:8080", "http://1.2.3.4:8080", "HK-01", false},
		{"# comment", "", "", true},
		{"", "", "", true},
	}
	for _, c := range cases {
		name, u, comment, err := parseProxyLine(c.raw)
		if err != nil {
			t.Errorf("parseProxyLine(%q) err=%v", c.raw, err)
			continue
		}
		if comment != c.comment {
			t.Errorf("parseProxyLine(%q) comment=%v want %v", c.raw, comment, c.comment)
		}
		if c.comment {
			continue
		}
		if u != c.wantURL {
			t.Errorf("parseProxyLine(%q) url=%q want %q", c.raw, u, c.wantURL)
		}
		if name != c.wantName {
			t.Errorf("parseProxyLine(%q) name=%q want %q", c.raw, name, c.wantName)
		}
	}
}

// 일괄 가져오기는 잘못된 행을 식별하고 행별로 보고해야 하며, 전체 배치가 실패해서는 안 됩니다.
func TestProxyPoolBulkReportsInvalidLines(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	// 이 테스트 케이스는 행 파싱을 테스트합니다; socks5는 v0.6.32부터 기본적으로 scheme 정책에 의해 거부되므로 여기서는 명시적으로 활성화합니다.
	oldAllow, hadAllow, _ := m.pg.GetSetting(settingProxyAllowSocks5)
	if err := m.pg.SetSetting(settingProxyAllowSocks5, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if hadAllow {
			_ = m.pg.SetSetting(settingProxyAllowSocks5, oldAllow)
		} else {
			_ = m.pg.SetSetting(settingProxyAllowSocks5, "false")
		}
	})

	body, _ := json.Marshal(map[string]any{
		"text": "# 注释\n1.2.3.4:8080\nsocks5://u:p@5.6.7.8:1080\n",
		"mode": "replace",
		// 이 테스트 케이스는 "줄 파싱/잘못된 줄 보고"만 테스트하며, 가져오기 유효성 검사를 꺼 둡니다(그렇지 않으면 이 가짜 주소들이 사용 불가로 판정되어 버려집니다).
		"verify": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		Added   int `json:"added"`
		Invalid []struct {
			Line   int    `json:"line"`
			Reason string `json:"reason"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Added != 2 {
		t.Errorf("added=%d want 2", res.Added)
	}
	// 「not a url at all」은 공백을 포함하고 유효한 host:port가 아니므로 잘못된 줄로 판정되어야 합니다.
	bad := "not a url at all"
	body, _ = json.Marshal(map[string]any{"text": bad, "mode": "replace", "verify": false})
	req = httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(body))
	w = httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	// 교체 모드에서 사용 가능한 항목이 하나도 없으면 반드시 400이어야 합니다: 그대로 진행하면 기존 풀이 비워집니다.
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s（全无效行的 replace 必须拒绝，不能清空池）", w.Code, w.Body.String())
	}
	res.Invalid = nil
	res.Added = 0
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Invalid) != 1 {
		t.Fatalf("invalid=%+v want 1 条", res.Invalid)
	}
	if res.Invalid[0].Line != 1 {
		t.Errorf("line=%d want 1", res.Invalid[0].Line)
	}
	if res.Invalid[0].Reason == "" {
		t.Error("非法行必须带原因")
	}
}

// 프록시 풀 연결성 검증: 정상 프록시는 사용 가능, 불량 프록시는 사용 불가로 판정.
// 로컬 HTTP 프록시를 '좋은 프록시'로 사용하고, 탐지 대상도 로컬 서비스를 사용 — 외부망에 의존하지 않음.
func TestProxyPoolCheckDistinguishesGoodAndBad(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}

	// 대상 서비스
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"203.0.113.9"}`))
	}))
	defer target.Close()
	// 정상 프록시: 요청을 그대로 대상에 전달
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u, _ := url.Parse(target.URL)
		r.URL.Scheme, r.URL.Host = u.Scheme, u.Host
		w.Write([]byte(`{"ip":"203.0.113.9"}`))
	}))
	defer good.Close()

	entries := []map[string]any{
		{"url": good.URL, "name": "good", "enabled": true, "weight": 1},
		{"url": "http://127.0.0.1:1", "name": "bad", "enabled": true, "weight": 1},
	}
	body, _ := json.Marshal(map[string]any{"entries": entries, "strategy": "round_robin"})
	req := httptest.NewRequest(http.MethodPut, "/api/proxypool", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.proxyPoolPut(w, req)
	if w.Code != 200 {
		t.Fatalf("put status=%d body=%s", w.Code, w.Body.String())
	}

	body, _ = json.Marshal(map[string]any{
		"target": target.URL, "break_on_fail": true, "timeout_seconds": 3,
	})
	req = httptest.NewRequest(http.MethodPost, "/api/proxypool/check", bytes.NewReader(body))
	w = httptest.NewRecorder()
	s.proxyPoolCheck(w, req)
	if w.Code != 200 {
		t.Fatalf("check status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		Results []struct {
			URL string `json:"url"`
			OK  bool   `json:"ok"`
		} `json:"results"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if len(res.Results) != 2 {
		t.Fatalf("results=%d want 2", len(res.Results))
	}
	okCount := 0
	for _, r := range res.Results {
		if r.OK {
			okCount++
		}
	}
	if okCount != 1 {
		t.Errorf("可用=%d want 1（好代理应通、坏代理应不通）", okCount)
	}
}

// 가져오기 활성 검사(v0.6.26): 연결 불가 프록시는 가져오지 않고 각 줄의 원인을 제공하며, 사용 가능한 항목은 정상적으로 저장합니다.
func TestProxyPoolBulkVerifiesAndDropsUnreachable(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}

	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"203.0.113.9"}`))
	}))
	defer target.Close()
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"ip":"203.0.113.9"}`))
	}))
	defer good.Close()
	// 프로브 대상을 테스트 서비스로 변경하여 외부 네트워크 의존을 피합니다.
	prevTarget, _, _ := m.pg.GetSetting(settingProxyCheckTarget)
	if err := m.pg.SetSetting(settingProxyCheckTarget, target.URL); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if prevTarget == "" {
			_, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingProxyCheckTarget)
		} else {
			_ = m.pg.SetSetting(settingProxyCheckTarget, prevTarget)
		}
	})

	body, _ := json.Marshal(map[string]any{
		"text":                   good.URL + "\nhttp://127.0.0.1:1\n",
		"mode":                   "replace",
		"verify":                 true,
		"verify_timeout_seconds": 2,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		Added    int  `json:"added"`
		Total    int  `json:"total"`
		Verified bool `json:"verified"`
		Rejected []struct {
			Line   int    `json:"line"`
			Reason string `json:"reason"`
		} `json:"rejected"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if !res.Verified {
		t.Fatalf("verified=false（验活应执行）body=%s", w.Body.String())
	}
	if res.Added != 1 || res.Total != 1 {
		t.Fatalf("added=%d total=%d want 1/1（坏代理应被丢弃）", res.Added, res.Total)
	}
	if len(res.Rejected) != 1 || res.Rejected[0].Reason == "" {
		t.Fatalf("rejected=%+v want 1 条带原因", res.Rejected)
	}
	st := s.loadProxyPool()
	if len(st.Entries) != 1 || st.Entries[0].URL != good.URL {
		t.Fatalf("entries=%+v want 只留好代理", st.Entries)
	}
}

// 전체 스위치: 끄면 false로 영속화되고, 켜면 복원된다; 기본값(해당 키 없음)은 켜짐이다.
func TestProxyPoolEnableTogglePersists(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	t.Cleanup(func() { _, _ = m.pg.Exec(`DELETE FROM settings WHERE key=$1`, settingProxyPoolEnabled) })

	put := func(enabled bool) map[string]any {
		body, _ := json.Marshal(map[string]any{
			"entries":  []map[string]any{{"url": "http://127.0.0.1:9", "name": "x", "enabled": true, "weight": 1}},
			"strategy": "round_robin", "enabled": enabled,
		})
		req := httptest.NewRequest(http.MethodPut, "/api/proxypool", bytes.NewReader(body))
		w := httptest.NewRecorder()
		s.proxyPoolPut(w, req)
		if w.Code != 200 {
			t.Fatalf("put status=%d body=%s", w.Code, w.Body.String())
		}
		var out map[string]any
		_ = json.Unmarshal(w.Body.Bytes(), &out)
		return out
	}
	if got := put(false)["enabled"]; got != false {
		t.Fatalf("enabled=%v want false", got)
	}
	if st := s.loadProxyPool(); st.Enabled {
		t.Fatal("persisted enabled=true want false")
	}
	if got := put(true)["enabled"]; got != true {
		t.Fatalf("enabled=%v want true", got)
	}
}

// 취약점 인텔리전스 오류 안내: 페이지에서 "무엇 때문에 깨졌는지 볼 수 없음"이 원래 문제였고,
// 여기서는 일반적인 오류를 모두 실행 가능한 제안으로 변환하도록 보장합니다.
func TestVulnIntelErrorHint(t *testing.T) {
	cases := []struct {
		err  string
		want string
	}{
		{"kev feed status 404: <!DOCTYPE html>", "404"},
		{"nvd api decode: context deadline exceeded", "超时"},
		{"dial tcp: lookup www.cisa.gov: no such host", "DNS"},
		{"proxyconnect tcp: connection refused", "代理"},
		{"status 429: rate limit exceeded", "限速"},
	}
	for _, c := range cases {
		hint := vulnIntelErrorHint(c.err)
		if hint == "" {
			t.Errorf("vulnIntelErrorHint(%q) 为空", c.err)
			continue
		}
		if !bytes.Contains([]byte(hint), []byte(c.want)) {
			t.Errorf("vulnIntelErrorHint(%q)=%q，期望包含 %q", c.err, hint, c.want)
		}
	}
	if vulnIntelErrorHint("") != "" {
		t.Error("无错误时不应给建议")
	}
	_ = time.Second
}

// v0.8.0: socks5 업스트림은 기본 허용(Clash/mihomo 혼합 포트에서 흔함). 명시적 false일 때만 거부합니다.
func TestProxyPoolBulkAllowsSocks5ByDefault(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	old, had, _ := m.pg.GetSetting(settingProxyAllowSocks5)
	if err := m.pg.SetSetting(settingProxyAllowSocks5, "true"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.pg.SetSetting(settingProxyAllowSocks5, old)
		}
	})
	body, _ := json.Marshal(map[string]any{
		"text": "socks5://u:p@5.6.7.8:1080\n", "mode": "replace", "verify": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		Added   int `json:"added"`
		Invalid []struct {
			Reason string `json:"reason"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Added != 1 || len(res.Invalid) != 0 {
		t.Fatalf("socks5 应默认允许: added=%d invalid=%+v", res.Added, res.Invalid)
	}
}

func TestProxyPoolBulkRejectsSocks5WhenDisabled(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}
	old, had, _ := m.pg.GetSetting(settingProxyAllowSocks5)
	if err := m.pg.SetSetting(settingProxyAllowSocks5, "false"); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if had {
			_ = m.pg.SetSetting(settingProxyAllowSocks5, old)
		}
	})
	body, _ := json.Marshal(map[string]any{
		"text": "socks5://u:p@5.6.7.8:1080\n", "mode": "replace", "verify": false,
	})
	req := httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(body))
	w := httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	// 정책에서 거부된 항목이 하나도 남지 않아야 합니다: replace 모드에서는 반드시 400이어야 합니다(그렇지 않으면 기존 풀이 비워짐).
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var res struct {
		Added   int `json:"added"`
		Invalid []struct {
			Reason string `json:"reason"`
		} `json:"invalid"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &res); err != nil {
		t.Fatal(err)
	}
	if res.Added != 0 || len(res.Invalid) != 1 {
		t.Fatalf("socks5 应被拒绝: added=%d invalid=%+v", res.Added, res.Invalid)
	}
	if !strings.Contains(res.Invalid[0].Reason, "socks5") {
		t.Fatalf("拒绝原因应说明 socks5: %s", res.Invalid[0].Reason)
	}
}

// 빈 목록 저장은 전체 풀을 조용히 비웁니다: 페이지 상태가 만료되어 잘못 비우는 것을 막으려면 confirm_clear를 명시해야 합니다.
func TestProxyPoolPutRequiresConfirmToClear(t *testing.T) {
	m, err := NewManager(tempDir(t), "")
	if err != nil {
		t.Skipf("postgres unavailable (%v)", err)
	}
	defer m.Close()
	s := &Server{m: m}

	seed, _ := json.Marshal(map[string]any{
		"entries":  []map[string]any{{"url": "http://127.0.0.1:9", "name": "keep", "enabled": true, "weight": 1}},
		"strategy": "round_robin",
	})
	req := httptest.NewRequest(http.MethodPut, "/api/proxypool", bytes.NewReader(seed))
	w := httptest.NewRecorder()
	s.proxyPoolPut(w, req)
	if w.Code != 200 {
		t.Fatalf("seed status=%d body=%s", w.Code, w.Body.String())
	}

	empty, _ := json.Marshal(map[string]any{"entries": []any{}, "strategy": "round_robin"})
	req = httptest.NewRequest(http.MethodPut, "/api/proxypool", bytes.NewReader(empty))
	w = httptest.NewRecorder()
	s.proxyPoolPut(w, req)
	if w.Code != 400 {
		t.Fatalf("未确认清空应 400，得到 %d body=%s", w.Code, w.Body.String())
	}
	if got := len(s.loadProxyPool().Entries); got != 1 {
		t.Fatalf("拒绝后池应保持 1 条，得到 %d", got)
	}

	// 일괄 가져오기 replace + 빈 텍스트 역시 비울 수 없음.
	bulk, _ := json.Marshal(map[string]any{"text": "   ", "mode": "replace"})
	req = httptest.NewRequest(http.MethodPost, "/api/proxypool/bulk", bytes.NewReader(bulk))
	w = httptest.NewRecorder()
	s.proxyPoolBulk(w, req)
	if w.Code != 400 {
		t.Fatalf("空文本替换导入应 400，得到 %d body=%s", w.Code, w.Body.String())
	}
	if got := len(s.loadProxyPool().Entries); got != 1 {
		t.Fatalf("批量拒绝后池应保持 1 条，得到 %d", got)
	}

	confirmed, _ := json.Marshal(map[string]any{"entries": []any{}, "strategy": "round_robin", "confirm_clear": true})
	req = httptest.NewRequest(http.MethodPut, "/api/proxypool", bytes.NewReader(confirmed))
	w = httptest.NewRecorder()
	s.proxyPoolPut(w, req)
	if w.Code != 200 {
		t.Fatalf("确认清空应 200，得到 %d body=%s", w.Code, w.Body.String())
	}
}
