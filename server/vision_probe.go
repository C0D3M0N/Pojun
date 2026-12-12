package server

// 네이티브 비전 기능의 서버 측 조립: 파싱, 탐지, 캐싱, 자동 보충 테스트.
//
// 「테스트 비전」이 필요한 이유: 3상태/프리셋/이름 휴리스틱 모두 오판 가능—일부 게이트웨이는 이미지 지원을 표방하지만,
// 실제로는 400을 반환합니다. 어떤 모델은 이름만으로는 멀티모달을 알 수 없지만 실제로는 지원합니다. 64×64 순수 빨간 PNG 한 장을 보내 색을 묻으면,
// 비용은 무시할 수 있지만, '모델이 이미지를 지원하지 않음'을 작업 중반의 400에서 구성 페이지로 앞당길 수 있습니다.
//
// 자동 탐지: 설정 저장 후 백그라운드에서 한 번 탐지하며, 결과는 구성 지문(format|base_url|model)에 따라 DB에 기록.
// 「비전=자동」이고 「테스트한 적 없음/지문 변경됨」일 때만 요청을 보내며, 같은 구성에서는 token을 다시 쓰지 않습니다;
// 동일 profile의 동시 저장은 id 기준으로 중복 제거. 네트워크/게이트웨이 오류는 DB에 기록하지 않음(‘비전 미지원’의 증거가 아님).
// POJUN_VISION_AUTOPROBE=0로 끌 수 있음(테스트 및 오프라인 환경).

import (
	"bytes"
	"context"
	"image"
	"image/color"
	"image/png"
	"log"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/llmpresets"
)

const (
	visionProbeTimeout = 30 * time.Second
	// visionProbeAutoTimeout은 백그라운드 자동 탐지에 더 넓은 여유를 둔다: 어떤 요청에도 영향을 주지 않는다.
	visionProbeAutoTimeout = 60 * time.Second
	// visionProbeBackfillDelay는 시작 후 기존 구성의 보충 테스트를 위한 시간을 확보합니다: 먼저 서비스가
	// 더 중요한 초기화(LLM 조립, 작업 복구)가 완료됩니다.
	visionProbeBackfillDelay = 20 * time.Second
	// visionProbeBackfillGap 직렬 보충 테스트의 간격으로, 게이트웨이 하나의 속도 제한이 전체 시작을 느리게 만드는 것을 방지합니다.
	visionProbeBackfillGap = 2 * time.Second
)

// visionProbeOutcome is one probe result. ErrMsgNonEmpty means the request
// itself failed (network / gateway / model error): that is NOT evidence of
// missing image support, so callers must not cache it as "off".
type visionProbeOutcome struct {
	OK        bool
	Reply     string
	LatencyMS int64
	ErrMsg    string
}

// profileVision is the single place the running platform turns a stored profile
// into its image-input capability. Keep every caller (config load, DTO, agent
// wiring) on this function: two resolutions drifting apart is how the UI ends up
// claiming "supports images" while the request guard strips them.
func profileVision(p *db.LLMProfile) bool {
	if p == nil {
		return false
	}
	v, _ := llmpresets.ResolveVisionStored(p.Model, p.VisionMode, p.VisionProbe, p.VisionProbeSig,
		llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model))
	return v
}

// profileVisionSource is profileVision's explainability twin: the UI shows where
// the conclusion came from (profile / probe / preset / name / default).
func profileVisionSource(p *db.LLMProfile) (bool, string) {
	if p == nil {
		return false, llmpresets.VisionSourceDefault
	}
	return llmpresets.ResolveVisionStored(p.Model, p.VisionMode, p.VisionProbe, p.VisionProbeSig,
		llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model))
}

// llmVisionProbe handles POST /api/llm/vision-probe {profile_id}: send one small
// red PNG and ask for its colour. Read-only with respect to the profile (aside
// from caching the verdict), authenticated like every other /api route.
func (s *Server) llmVisionProbe(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID int64 `json:"profile_id"`
	}
	if err := decode(r, &body); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if body.ProfileID <= 0 {
		writeErr(w, 400, "profile_id 필수")
		return
	}
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "데이터베이스를 사용할 수 없음")
		return
	}
	cfg, ok := s.loadProfileConfig(body.ProfileID)
	if !ok {
		writeErr(w, 404, "LLM 구성이 없거나 API Key가 누락되었습니다")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), visionProbeTimeout)
	defer cancel()
	out := probeVisionConfig(ctx, cfg)
	if out.ErrMsg != "" {
		writeJSON(w, 200, map[string]any{
			"ok": false, "latency_ms": out.LatencyMS,
			"error": "모델이 이미지 요청을 처리하지 못했습니다:" + out.ErrMsg,
			"hint":  "오류에 image/vision/multimodal이 언급되면 해당 모델 또는 게이트웨이가 이미지 입력을 지원하지 않는다는 뜻입니다. 비전을 '지원 안 함'으로 설정하거나 모델을 변경하세요.",
		})
		return
	}
	// 모델의 유효한 답변을 받은 경우에만 "프로브 성공/실패"로 간주되어 이때 DB에 저장합니다. 네트워크 오류는 저장하지 않으며,
	// 게이트웨이 지터 한 번을 '비전 미지원' 구성으로 고정하지 않도록.
	s.recordVisionProbe(body.ProfileID, out.OK)
	resp := map[string]any{"ok": out.OK, "reply": clipProbeText(out.Reply, 200), "latency_ms": out.LatencyMS}
	if !out.OK {
		resp["error"] = "모델이 내용을 반환했지만 빨간색을 식별하지 못했습니다—이미지를 지원하지 않거나 이미지를 빈 콘텐츠로 간주했을 수 있습니다."
	}
	writeJSON(w, 200, resp)
}

// recordVisionProbe persists a definitive probe result against the profile's
// current configuration fingerprint.
func (s *Server) recordVisionProbe(id int64, ok bool) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return
	}
	sig := llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model)
	s.applyVisionProbeResult(id, probeValue(ok), sig)
}

// applyVisionProbeResult persists a probe verdict and rebuilds the provider/chat
// caches so the new capability takes effect on the next run instead of waiting
// for a restart. Resolution itself stays in profileVision.
func (s *Server) applyVisionProbeResult(id int64, probe, sig string) {
	if s.m == nil || s.m.pg == nil {
		return
	}
	if err := s.m.pg.SetVisionProbe(id, probe, sig); err != nil {
		log.Printf("[llm] 비전 탐지 결과 저장 실패 profile=%d: %v", id, err)
		return
	}
	s.invalidateProfileAgents()
	// 전역 chat agent가 캡처하는 것은 빌드 시점의 cfg.Vision이며, 다시 조립해야 적용된다; 테스트에서는
	// 최소 Server만 구성했을 수 있으며(engine 없음), 이때 재설치를 건너뛰어도 파싱 결과에는 영향이 없습니다.
	if s.engine != nil {
		s.reapplyActiveProfile()
	}
}

// scheduleVisionProbe runs one probe in the background when the saved config is
// new or changed. Idempotent per profile: concurrent saves share one probe.
func (s *Server) scheduleVisionProbe(id int64) {
	if !visionAutoprobeEnabled() || s.m == nil || s.m.pg == nil || id <= 0 {
		return
	}
	if !beginVisionProbe(&s.visionProbing, id) {
		return
	}
	go func() {
		defer s.visionProbing.Delete(id)
		p, err := s.m.pg.ProfileByID(id)
		if err != nil || p == nil {
			return
		}
		if !visionProbeNeeded(p) {
			return
		}
		sig := llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model)
		cfg, ok := s.loadProfileConfig(id)
		if !ok {
			return
		}
		ctx, cancel := context.WithTimeout(context.Background(), visionProbeAutoTimeout)
		defer cancel()
		out := probeVisionConfig(ctx, cfg)
		if out.ErrMsg != "" {
			return // 게이트웨이/네트워크 문제는 '비전 미지원'의 증거가 되지 않는다
		}
		s.applyVisionProbeResult(id, probeValue(out.OK), sig)
	}()
}

// beginVisionProbe is the per-profile concurrency gate. Returns false when a
// probe for this profile is already in flight (the caller must not start one).
func beginVisionProbe(m *sync.Map, id int64) bool {
	_, busy := m.LoadOrStore(id, struct{}{})
	return !busy
}

// probeValue maps a probe verdict onto the stored tri-state value.
func probeValue(ok bool) string {
	if ok {
		return "on"
	}
	return "off"
}

// visionProbeNeeded decides whether one automatic probe is worth a request.
// It is pure so the "never re-probe an unchanged config" rule is testable
// without touching the network:
//   - 사용자가 명시적으로 지원/지원 안 함을 선택함 → never (선택이 이미 결정하므로);
//   - the same configuration already has a recorded result (on OR off) → never;
//   - otherwise (new config, or changed fingerprint) → yes.
func visionProbeNeeded(p *db.LLMProfile) bool {
	if p == nil || p.VisionMode != "" {
		return false
	}
	if p.VisionProbe == "" {
		return true
	}
	return p.VisionProbeSig != llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model)
}

// visionAutoprobeEnabled lets tests and offline environments turn the automatic
// probe off (it costs one tiny image request per changed configuration).
func visionAutoprobeEnabled() bool {
	return strings.TrimSpace(os.Getenv("POJUN_VISION_AUTOPROBE")) != "0"
}

// startVisionProbeBackfill schedules the one-off upgrade sweep: 20s after boot,
// probe every stored profile that was never probed (serially, 2s apart). It is a
// no-op when autoprobe is disabled.
func (s *Server) startVisionProbeBackfill() {
	if s == nil || s.m == nil || s.m.pg == nil || !visionAutoprobeEnabled() {
		return
	}
	s.goBackground(func() {
		t := time.NewTimer(visionProbeBackfillDelay)
		defer t.Stop()
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
		}
		profs, err := s.m.pg.ListProfiles()
		if err != nil {
			log.Printf("[llm] 비전 보조 테스트 설정 읽기 실패: %v", err)
			return
		}
		for _, p := range profs {
			if s.ctx.Err() != nil {
				return
			}
			if !visionProbeNeeded(p) {
				continue
			}
			if !beginVisionProbe(&s.visionProbing, p.ID) {
				continue
			}
			cfg, ok := s.loadProfileConfig(p.ID)
			if !ok {
				s.visionProbing.Delete(p.ID)
				continue // key가 없는 설정은 요청을 보낼 수 없으므로 건너뜀
			}
			sig := llmpresets.VisionSignature(p.Format, p.BaseURL, p.Model)
			ctx, cancel := context.WithTimeout(s.ctx, visionProbeAutoTimeout)
			out := probeVisionConfig(ctx, cfg)
			cancel()
			if out.ErrMsg == "" {
				s.applyVisionProbeResult(p.ID, probeValue(out.OK), sig)
			}
			s.visionProbing.Delete(p.ID)
			select {
			case <-s.ctx.Done():
				return
			case <-time.After(visionProbeBackfillGap):
			}
		}
	})
}

// probeVisionConfig sends one solid-red PNG and asks for its colour. It forces
// Vision=true so the request-side guard cannot strip the image: the point is to
// test what the endpoint can do.
//
// 실제로 겪은 두 가지 함정:
//  1. SessionHeaderKey가 설정된 게이트웨이(예: OpenCode)는 session 헤더가 없으면 바로 400을 반환합니다,
//     그래서 여기에 일회용 session id를 붙여, 프로브가 실제 대화와 동일한 헤더 전송 로직을 타도록 합니다;
//  2. Complete의 두 번째 반환값은 stopReason이며 본문이 아닙니다. msg.Text()만 인정합니다——
//     그렇지 않으면 finish_reason="stop"이 모델의 응답으로 처리되어 '이미지를 보지 않음'을 통과로 오판하게 된다.
func probeVisionConfig(ctx context.Context, cfg agent.Config) visionProbeOutcome {
	cfg.Vision = true
	start := time.Now()
	prov, err := cfg.NewProvider()
	if err != nil {
		return visionProbeOutcome{ErrMsg: "provider 빌드 실패:" + err.Error()}
	}
	pngBytes, err := solidPNG(64, 64, color.RGBA{R: 220, G: 30, B: 30, A: 255})
	if err != nil {
		return visionProbeOutcome{ErrMsg: "테스트 이미지 생성 실패:" + err.Error()}
	}
	ctx = transcript.WithSessionID(ctx, "visionprobe-"+transcript.NewSessionID())
	req := llm.CompletionRequest{
		System: []string{"당신은 엄격한 이미지 인식 테스터로, 사용자 요구에만 답합니다."},
		Messages: []llm.Message{{Role: llm.RoleUser, Content: []llm.ContentBlock{
			llm.TextBlock("이 이미지는 무슨 색입니까? 색 이름만 답하고 설명하지 마세요."),
			llm.ImageBlock("image/png", pngBytes),
		}}},
		MaxTokens: 64,
		Thinking:  "disabled",
	}
	msg, _, _, err := prov.Complete(ctx, req)
	out := visionProbeOutcome{LatencyMS: time.Since(start).Milliseconds()}
	if err != nil {
		out.ErrMsg = err.Error()
		return out
	}
	reply := strings.TrimSpace(msg.Text())
	out.Reply = reply
	low := strings.ToLower(reply)
	out.OK = strings.Contains(reply, "빨강") || strings.Contains(low, "red") || strings.Contains(low, "crimson")
	return out
}

// solidPNG renders a w×h solid-colour PNG (used only by the probe).
func solidPNG(w, h int, c color.RGBA) ([]byte, error) {
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			img.SetRGBA(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func clipProbeText(s string, n int) string {
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}
