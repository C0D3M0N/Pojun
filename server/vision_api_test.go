package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/llmpresets"
)

// DTO는 설정 페이지에서 보이는 '실제 결론'이다: 삼상태가 모든 것을 압도하고, 프로브 캐시는 지문에 따라 적용되며, 그렇지 않으면 진행한다
// 프리셋/이름 휴리스틱. UI와 요청 측 가드는 동일한 파싱을 읽어야 하며, 그렇지 않으면 '페이지에서는 지원한다고 하지만,
// 요청이 그래프를 벗겨 버렸다”는 분열.
func TestLLMProfileDTOVisionResolution(t *testing.T) {
	sig := llmpresets.VisionSignature("openai", "https://api.example.com/v1", "unknown-model")
	cases := []struct {
		name   string
		p      *db.LLMProfile
		want   bool
		source string
	}{
		{"auto default", &db.LLMProfile{Model: "unknown-model"}, false, llmpresets.VisionSourceDefault},
		{"auto name", &db.LLMProfile{Model: "claude-opus-4-8"}, true, llmpresets.VisionSourceName},
		{"user on", &db.LLMProfile{Model: "unknown-model", VisionMode: "on"}, true, llmpresets.VisionSourceProfile},
		{"user off", &db.LLMProfile{Model: "claude-opus-4-8", VisionMode: "off"}, false, llmpresets.VisionSourceProfile},
		{"probe on", &db.LLMProfile{
			Model: "unknown-model", Format: "openai", BaseURL: "https://api.example.com/v1",
			VisionProbe: "on", VisionProbeSig: sig,
		}, true, llmpresets.VisionSourceProbe},
		{"probe off (stale sig)", &db.LLMProfile{
			Model: "claude-opus-4-8", Format: "openai", BaseURL: "https://api.example.com/v1",
			VisionProbe: "off", VisionProbeSig: sig,
		}, true, llmpresets.VisionSourceName}, // 지문 불일치(모델 상이) → 프로브 무효
		{"user on beats probe off", &db.LLMProfile{
			Model: "unknown-model", Format: "openai", BaseURL: "https://api.example.com/v1",
			VisionMode: "on", VisionProbe: "off", VisionProbeSig: sig,
		}, true, llmpresets.VisionSourceProfile},
	}
	for _, c := range cases {
		dto := llmProfileDTO(c.p)
		if dto.Vision != c.want || dto.VisionSource != c.source {
			t.Fatalf("%s: vision=%v/%s，期望 %v/%s", c.name, dto.Vision, dto.VisionSource, c.want, c.source)
		}
		if dto.VisionMode != c.p.VisionMode {
			t.Fatalf("%s: vision_mode 未回传", c.name)
		}
	}
}

// model-meta가 설정 페이지에 「자동」 단계의 실제 결론을 즉시 표시합니다.
func TestLLMModelMetaVisionFields(t *testing.T) {
	s := &Server{}
	get := func(model string) map[string]any {
		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/llm/model-meta?model="+model, nil)
		s.llmModelMeta(w, req)
		var out map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatalf("%s: %v", model, err)
		}
		return out
	}
	if r := get("claude-opus-4-8"); r["vision"] != true || r["vision_source"] != llmpresets.VisionSourceName {
		t.Fatalf("claude 应识别为视觉模型: %v", r)
	}
	if r := get("deepseek-v4.1-flash"); r["vision"] != false || r["vision_source"] != llmpresets.VisionSourceDefault {
		t.Fatalf("未知纯文本模型应默认关闭: %v", r)
	}
	if r := get("qwen2.5-vl-72b"); r["vision"] != true {
		t.Fatalf("qwen vl 应识别为视觉模型: %v", r)
	}
}

// 자동 탐지는 '자동 모드 + 테스트한 적 없음/지문 변경됨' 구성에만 사용됩니다; 같은 구성은 절대 반복하지 않습니다.
func TestVisionProbeNeeded(t *testing.T) {
	sig := llmpresets.VisionSignature("openai", "https://api.example.com/v1", "m")
	base := &db.LLMProfile{Format: "openai", BaseURL: "https://api.example.com/v1", Model: "m"}
	if !visionProbeNeeded(base) {
		t.Fatal("新配置应需要探测")
	}
	if visionProbeNeeded(&db.LLMProfile{
		Format: "openai", BaseURL: "https://api.example.com/v1", Model: "m",
		VisionProbe: "on", VisionProbeSig: sig,
	}) {
		t.Fatal("同指纹已有结果不应重复探测")
	}
	if visionProbeNeeded(&db.LLMProfile{
		Format: "openai", BaseURL: "https://api.example.com/v1", Model: "m",
		VisionProbe: "off", VisionProbeSig: sig,
	}) {
		t.Fatal("off 结果同样是有效缓存，不应重复探测")
	}
	if !visionProbeNeeded(&db.LLMProfile{
		Format: "openai", BaseURL: "https://api.example.com/v1", Model: "m2",
		VisionProbe: "on", VisionProbeSig: sig,
	}) {
		t.Fatal("模型变了（指纹不匹配）应重新探测")
	}
	if visionProbeNeeded(&db.LLMProfile{Model: "m", VisionMode: "on"}) {
		t.Fatal("用户显式选支持时不应探测")
	}
	if visionProbeNeeded(&db.LLMProfile{Model: "m", VisionMode: "off"}) {
		t.Fatal("用户显式选不支持时不应探测")
	}
	if visionProbeNeeded(nil) {
		t.Fatal("nil 配置不应探测")
	}
}

// 동일 구성 동시 저장: 첫 번째만 프로브 권한을 얻습니다.
func TestBeginVisionProbeDedup(t *testing.T) {
	var m sync.Map
	if !beginVisionProbe(&m, 7) {
		t.Fatal("首次应拿到探测权")
	}
	if beginVisionProbe(&m, 7) {
		t.Fatal("并发第二次必须被去重")
	}
	if !beginVisionProbe(&m, 8) {
		t.Fatal("不同配置互不影响")
	}
	m.Delete(int64(7)) // key type must match the int64 the helper stores
	if !beginVisionProbe(&m, 7) {
		t.Fatal("释放后应可再次探测")
	}
}

// 탐색 요청은 반드시: 일회용 session 헤더를 붙이고(게이트웨이에 없으면 400), 실제 이미지를 포함하며, 그리고 오직
// msg.Text()를 본문으로 사용(Complete의 두 번째 반환값은 stopReason).
func TestProbeVisionConfigSessionHeaderAndReply(t *testing.T) {
	const header = "x-opencode-session"
	var gotHeader, gotBody string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotHeader = r.Header.Get(header)
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		raw, _ := json.Marshal(body)
		gotBody = string(raw)
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"红色"},"finish_reason":"stop"}],"usage":{"prompt_tokens":10,"completion_tokens":2}}`))
	}))
	defer srv.Close()

	cfg := agent.Config{
		Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "vision-test",
		SessionHeaderKey: header,
	}
	out := probeVisionConfig(t.Context(), cfg)
	if out.ErrMsg != "" {
		t.Fatalf("探测失败: %s", out.ErrMsg)
	}
	if !out.OK || !strings.Contains(out.Reply, "红") {
		t.Fatalf("应识别红色，reply=%q ok=%v", out.Reply, out.OK)
	}
	if gotHeader == "" || !strings.HasPrefix(gotHeader, "visionprobe-") {
		t.Fatalf("探测必须带一次性 session 头，得 %q", gotHeader)
	}
	if !strings.Contains(gotBody, "data:image/png;base64,") {
		t.Fatalf("请求体不含图片 data URI: %s", gotBody)
	}
}

// 빈 본문 + finish_reason=stop: stopReason을 답변으로 간주하면 안 되며, 실패로 판정해야 합니다.
func TestProbeVisionConfigDoesNotUseStopReasonAsReply(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":""},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()
	cfg := agent.Config{Format: llm.FormatOpenAI, BaseURL: srv.URL, APIKey: "k", Model: "m"}
	// 빈 응답 재시도를 끄면 테스트가 백오프를 기다릴 필요가 없다.
	cfg.Retry.EmptyAttempts = -1
	out := probeVisionConfig(t.Context(), cfg)
	if out.ErrMsg != "" {
		t.Fatalf("请求本身应成功: %s", out.ErrMsg)
	}
	if out.Reply != "" || out.OK {
		t.Fatalf("空正文不应判通过（stopReason 不是正文）: reply=%q ok=%v", out.Reply, out.OK)
	}
}

// 설정 저장의 하위 호환: 구 클라이언트가 vision_mode를 보내지 않을 때 on/off를 자동으로 재설정하면 안 된다;
// 명시적으로 ""를 보내야 자동 모드로 돌아갑니다.
func TestPGSaveProfilePreservesVisionMode(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	// reapplyActiveProfile에는 완전한 engine이 필요함; 공유 라이브러리에 활성 구성이 남아 있으면 이것을 건너뜀
	// 최소 Server 테스트 케이스(CI 새 라이브러리에는 없음).
	if act, _ := d.ActiveProfile(); act != nil {
		t.Skip("shared DB has an active profile — skipping minimal-server save test")
	}
	s := &Server{m: &Manager{pg: d}}
	save := func(body map[string]any) *httptest.ResponseRecorder {
		raw, _ := json.Marshal(body)
		rr := httptest.NewRecorder()
		s.pgSaveProfile(rr, httptest.NewRequest(http.MethodPost, "/api/llm/profiles", strings.NewReader(string(raw))))
		return rr
	}
	name := "t-vision-save-" + time.Now().Format("150405.000000000")
	rr := save(map[string]any{
		"name": name, "format": "openai", "model": "m", "api_key": "sk-test", "vision_mode": "on",
	})
	if rr.Code != 200 {
		t.Fatalf("create status=%d body=%s", rr.Code, rr.Body.String())
	}
	var created struct {
		ID int64 `json:"id"`
	}
	if err := json.Unmarshal(rr.Body.Bytes(), &created); err != nil || created.ID == 0 {
		t.Fatalf("decode id: %v body=%s", err, rr.Body.String())
	}
	defer func() { _ = d.DeleteProfile(created.ID) }()

	// 기본 vision_mode 업데이트(구 클라이언트) → on 유지.
	rr = save(map[string]any{"id": created.ID, "name": name, "format": "openai", "model": "m2"})
	if rr.Code != 200 {
		t.Fatalf("update status=%d body=%s", rr.Code, rr.Body.String())
	}
	p, err := d.ProfileByID(created.ID)
	if err != nil || p == nil || p.VisionMode != "on" {
		t.Fatalf("omitted vision_mode cleared it: %+v err=%v", p, err)
	}
	// 명시적 "" → 자동으로 복귀.
	rr = save(map[string]any{"id": created.ID, "name": name, "format": "openai", "model": "m2", "vision_mode": ""})
	if rr.Code != 200 {
		t.Fatalf("clear status=%d body=%s", rr.Code, rr.Body.String())
	}
	p, _ = d.ProfileByID(created.ID)
	if p == nil || p.VisionMode != "" {
		t.Fatalf("explicit auto failed: %+v", p)
	}
}

func TestLLMVisionProbeEndpointPersistsResult(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	m := &Manager{pg: d}
	s := &Server{m: m}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("content-type", "application/json")
		_, _ = w.Write([]byte(`{"choices":[{"message":{"content":"red"},"finish_reason":"stop"}]}`))
	}))
	defer srv.Close()

	id, err := d.SaveProfile(&db.LLMProfile{Name: "t-vision-probe", Format: "openai", Model: "vision-test", BaseURL: srv.URL, APIKey: "k"})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = d.DeleteProfile(id) }()

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodPost, "/api/llm/vision-probe", strings.NewReader(`{"profile_id":`+i64s(id)+`}`))
	s.llmVisionProbe(w, req)
	if w.Code != 200 {
		t.Fatalf("status=%d body=%s", w.Code, w.Body.String())
	}
	var out map[string]any
	if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if out["ok"] != true {
		t.Fatalf("应探测成功: %v", out)
	}
	p, err := d.ProfileByID(id)
	if err != nil || p == nil {
		t.Fatalf("重读配置: %v", err)
	}
	wantSig := llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model)
	if p.VisionProbe != "on" || p.VisionProbeSig != wantSig {
		t.Fatalf("探测结果未按指纹落库: probe=%q sig=%q want=%q", p.VisionProbe, p.VisionProbeSig, wantSig)
	}

	// 존재하지 않는 구성 → 404(오류 마스킹, 내부 세부 정보 미노출).
	w2 := httptest.NewRecorder()
	s.llmVisionProbe(w2, httptest.NewRequest(http.MethodPost, "/api/llm/vision-probe", strings.NewReader(`{"profile_id":99999999}`)))
	if w2.Code != 404 {
		t.Fatalf("未知配置应 404，得 %d", w2.Code)
	}
}
