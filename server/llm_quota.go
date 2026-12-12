package server

import (
	"context"
	"encoding/json"
	"errors"
	"log"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/llmquota"
	"github.com/chu0119/pojun/pricing"
	"github.com/chu0119/pojun/vault"
)

// LLM 할당량 카드(v0.10.1): 각 profile에는 내장 할당량 템플릿을 하나 구성할 수 있으며, 백그라운드에서 정기적으로 조회하고,
// 카드에 '5시간/주 남은 % + 재설정 카운트다운' 또는 계정 잔액 표시.
//
// CC Switch와 같은 접근 방식: 템플릿은 프리셋/base_url에 따라 자동 식별되고, 기본 비활성화, 선택적 활성화,
// 실패 시 마지막 스냅샷을 유지합니다. 차이점은 내장 템플릿만 지원하며(서버 측에서 사용자 스크립트를 실행하지 않음),
// 토큰은 선택적으로 vault에 저장할 수 있고, 인터페이스는 마스크만 반환합니다.

const (
	llmQuotaStatusDisabled = "disabled"
	llmQuotaStatusOK       = "ok"
	llmQuotaStatusError    = "error"
	llmQuotaDefaultMinutes = 30
	llmQuotaMaxMinutes     = 1440
	llmQuotaTick           = time.Minute
)

type llmQuotaFlight struct {
	done chan struct{}
	view llmQuotaView
	err  error
}

var llmQuotaInflight sync.Map // profileID -> *llmQuotaFlight

// llmQuotaLocalWindow는 로컬 장부(llm_usage)의 최근 5h/7d 소비 추정치입니다.
type llmQuotaLocalWindow struct {
	Calls     int     `json:"calls"`
	Tokens    int64   `json:"tokens"`
	CostUSD   float64 `json:"cost_usd"`
	CostKnown bool    `json:"cost_known"`
}

// llmQuotaView는 GET /api/llm/quotas의 단일 결과이며, 프런트엔드 카드에 바로 공급.
type llmQuotaView struct {
	ProfileID        int64               `json:"profile_id"`
	ProfileName      string              `json:"profile_name"`
	Template         string              `json:"template"` // 적용 중인 템플릿(명시적 또는 자동 식별)
	DetectedTemplate string              `json:"detected_template"`
	TemplateExplicit bool                `json:"template_explicit"`
	Enabled          bool                `json:"enabled"`
	IntervalMinutes  int                 `json:"interval_minutes"`
	AccountID        string              `json:"account_id,omitempty"`
	CredentialHint   string              `json:"credential_hint,omitempty"`
	Status           string              `json:"status"`
	Error            string              `json:"error,omitempty"`
	Snapshot         json.RawMessage     `json:"snapshot,omitempty"`
	FetchedAt        *time.Time          `json:"fetched_at,omitempty"`
	Local            llmQuotaLocalWindow `json:"local_5h"`
	Local7d          llmQuotaLocalWindow `json:"local_7d"`
}

// ensureLLMQuotaSchema는 Manager 시작 시 호출됨; 로그 경고만 하고 시작을 차단하지 않음.
// (할당량은 표시 기능이므로 테이블 생성 실패가 플랫폼 기동을 막아서는 안 됩니다).
func ensureLLMQuotaSchema(pg *db.DB) {
	if err := pg.EnsureLLMQuotaTable(); err != nil {
		log.Printf("[llmquota] create table: %v", err)
	}
}

func profileForQuota(p *db.LLMProfile) llmquota.Profile {
	return llmquota.Profile{ID: p.ID, Name: p.Name, PresetID: p.PresetID, BaseURL: p.BaseURL, Model: p.Model, Proxy: p.Proxy}
}

// effectiveTemplate는 명시적 템플릿(비어 있지 않은 경우) 또는 자동 인식 결과를 반환한다.
func effectiveTemplate(cfg *db.LLMQuotaConfig, p *db.LLMProfile) (string, bool) {
	if cfg != nil && strings.TrimSpace(cfg.Template) != "" {
		return strings.TrimSpace(cfg.Template), true
	}
	return llmquota.Detect(profileForQuota(p)), false
}

// localUsageForProfiles는 최근 5h/7d의 로컬 소비를 집계합니다(profile 이름으로 매칭).
func (s *Server) localUsageForProfiles(now time.Time) (map[string]llmQuotaLocalWindow, map[string]llmQuotaLocalWindow) {
	out5h := map[string]llmQuotaLocalWindow{}
	out7d := map[string]llmQuotaLocalWindow{}
	collect := func(since time.Time, dst map[string]llmQuotaLocalWindow) {
		rows, err := s.m.pg.UsageByProfileModelSince(since)
		if err != nil {
			return
		}
		for _, r := range rows {
			w := dst[r.ProfileName]
			w.Calls += r.Calls
			w.Tokens += r.InputTokens + r.OutputTokens + r.CacheReadTokens + r.CacheWriteTokens
			usd, known := pricing.Estimate(r.Model, r.InputTokens+r.CacheReadTokens+r.CacheWriteTokens, r.OutputTokens)
			if known {
				w.CostUSD += usd
				if w.Calls == r.Calls {
					w.CostKnown = true
				}
			} else {
				w.CostKnown = false
			}
			dst[r.ProfileName] = w
		}
	}
	collect(now.Add(-5*time.Hour), out5h)
	collect(now.Add(-7*24*time.Hour), out7d)
	return out5h, out7d
}

// buildLLMQuotaViews는 페이지에 필요한 모든 profile 뷰를 조립합니다(한 번의 요청으로 카드가 하나씩 새로고침되는 것을 방지).
func (s *Server) buildLLMQuotaViews() ([]llmQuotaView, error) {
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		return nil, err
	}
	configs, err := s.m.pg.ListLLMQuotaConfigs()
	if err != nil {
		return nil, err
	}
	byID := map[int64]*db.LLMQuotaConfig{}
	for _, c := range configs {
		byID[c.ProfileID] = c
	}
	now := time.Now()
	local5h, local7d := s.localUsageForProfiles(now)
	out := make([]llmQuotaView, 0, len(profiles))
	for _, p := range profiles {
		cfg := byID[p.ID]
		tmpl, explicit := effectiveTemplate(cfg, p)
		v := llmQuotaView{
			ProfileID:        p.ID,
			ProfileName:      p.Name,
			Template:         tmpl,
			DetectedTemplate: llmquota.Detect(profileForQuota(p)),
			TemplateExplicit: explicit,
			IntervalMinutes:  llmQuotaDefaultMinutes,
			Status:           llmQuotaStatusDisabled,
			Local:            local5h[p.Name],
			Local7d:          local7d[p.Name],
		}
		if cfg != nil {
			v.Enabled = cfg.Enabled
			v.IntervalMinutes = cfg.IntervalMinutes
			v.AccountID = cfg.AccountID
			v.CredentialHint = cfg.CredentialHint
			v.Status = cfg.Status
			v.Error = cfg.Error
			v.Snapshot = cfg.Snapshot
			v.FetchedAt = cfg.FetchedAt
		}
		if !v.Enabled {
			v.Status = llmQuotaStatusDisabled
		} else if v.Status == "" {
			v.Status = llmQuotaStatusError
			v.Error = "아직 조회하지 않음"
		}
		if v.IntervalMinutes <= 0 {
			v.IntervalMinutes = 0 // 0=수동만
		}
		out = append(out, v)
	}
	return out, nil
}

// errLLMQuotaNoProfile은 「profile이 더 이상 존재하지 않음」과 일반 조회 실패를 구분합니다: HTTP 계층은 이에 따라 404를 반환합니다,
// 200+ok:false가 아니라(일괄 새로고침/자동화는 이를 일반 실패로 보고 계속 재시도한다).
var errLLMQuotaNoProfile = errors.New("설정이 존재하지 않습니다")

// refreshLLMQuota는 profile 하나를 조회해 DB에 저장. 실패 시 마지막 스냅샷 유지(오류만 갱신).
func (s *Server) refreshLLMQuota(ctx context.Context, profileID int64) (llmQuotaView, error) {
	if s.vault == nil {
		return llmQuotaView{}, errors.New("자격 증명 보관소가 초기화되지 않았습니다")
	}
	p, err := s.m.pg.ProfileByID(profileID)
	if err != nil {
		return llmQuotaView{}, err
	}
	if p == nil {
		return llmQuotaView{}, errLLMQuotaNoProfile
	}
	cfg, err := s.m.pg.GetLLMQuotaConfig(profileID)
	if err != nil {
		return llmQuotaView{}, err
	}
	tmplID, explicit := effectiveTemplate(cfg, p)
	fail := func(msg string) (llmQuotaView, error) {
		var snap json.RawMessage
		if cfg != nil {
			snap = cfg.Snapshot
		}
		_ = s.m.pg.SetLLMQuotaResult(profileID, llmQuotaStatusError, msg, snap)
		v := llmQuotaView{ProfileID: p.ID, ProfileName: p.Name, Template: tmplID,
			DetectedTemplate: llmquota.Detect(profileForQuota(p)), TemplateExplicit: explicit,
			Enabled: cfg != nil && cfg.Enabled, Status: llmQuotaStatusError, Error: msg,
			Snapshot: snap}
		if cfg != nil {
			v.IntervalMinutes = cfg.IntervalMinutes
			v.AccountID = cfg.AccountID
			v.CredentialHint = cfg.CredentialHint
			v.FetchedAt = cfg.FetchedAt
		}
		return v, errors.New(msg)
	}
	tmpl := llmquota.Find(tmplID)
	if tmpl == nil {
		return fail("사용 가능한 할당량 조회 템플릿이 없습니다. 수동으로 선택하세요")
	}
	creds := llmquota.Credentials{APIKey: p.APIKey, Proxy: p.Proxy}
	if cfg != nil {
		creds.AccountID = cfg.AccountID
		if cfg.CredentialID > 0 {
			item, verr := s.vault.Get(ctx, cfg.CredentialID, -1)
			if verr != nil || item == nil {
				return fail("할당량 조회 토큰 읽기 실패")
			}
			creds.Token = item.Secret
		}
	}
	if tmpl.NeedsCredential && strings.TrimSpace(creds.Token) == "" {
		return fail("이 템플릿은 액세스 토큰이 필요합니다")
	}
	if !tmpl.UsesProfileAPIKey && !tmpl.NeedsCredential && strings.TrimSpace(creds.APIKey) == "" {
		return fail("이 구성에는 API Key가 없음")
	}
	qctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	snap, qerr := tmpl.Query(qctx, *profileForQuotaPtr(p), creds)
	if qerr != nil {
		msg := qerr.Error()
		if e, ok := qerr.(*llmquota.Error); ok {
			msg = e.Message
		}
		return fail(msg)
	}
	raw, merr := json.Marshal(snap)
	if merr != nil {
		return fail("쿼터 결과 직렬화 실패")
	}
	if err := s.m.pg.SetLLMQuotaResult(profileID, llmQuotaStatusOK, "", raw); err != nil {
		return llmQuotaView{}, err
	}
	fetched := time.Now()
	if cfg != nil && cfg.IntervalMinutes < 0 {
		cfg.IntervalMinutes = 0
	}
	view := llmQuotaView{
		ProfileID: p.ID, ProfileName: p.Name, Template: tmplID,
		DetectedTemplate: llmquota.Detect(profileForQuota(p)), TemplateExplicit: explicit,
		Enabled: true, Status: llmQuotaStatusOK, Snapshot: raw, FetchedAt: &fetched,
		AccountID: creds.AccountID,
	}
	if cfg != nil {
		view.IntervalMinutes = cfg.IntervalMinutes
		view.CredentialHint = cfg.CredentialHint
	}
	return view, nil
}

func profileForQuotaPtr(p *db.LLMProfile) *llmquota.Profile {
	v := profileForQuota(p)
	return &v
}

// refreshLLMQuotaOnce는 singleflight 중복 제거를 수행합니다: 여러 탭/타이머가 동시에 트리거되면 한 번만 조회하고, 나중에 온 것은
// 같은 결과를 기다립니다(곧바로 여전히 '미조회'일 수 있는 캐시를 반환하지 않음).
func (s *Server) refreshLLMQuotaOnce(ctx context.Context, profileID int64) (llmQuotaView, error) {
	flight := &llmQuotaFlight{done: make(chan struct{})}
	if actual, loaded := llmQuotaInflight.LoadOrStore(profileID, flight); loaded {
		other := actual.(*llmQuotaFlight)
		select {
		case <-other.done:
			return other.view, other.err
		case <-ctx.Done():
			return llmQuotaView{}, ctx.Err()
		}
	}
	defer llmQuotaInflight.Delete(profileID)
	flight.view, flight.err = s.refreshLLMQuota(ctx, profileID)
	close(flight.done)
	return flight.view, flight.err
}

// llmQuotaLoop는 매분 만료 구성을 확인합니다; 간격 0=수동만, 절대 자동 조회하지 않음.
func (s *Server) llmQuotaLoop() {
	ticker := time.NewTicker(llmQuotaTick)
	defer ticker.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-ticker.C:
			due, err := s.m.pg.DueLLMQuotas(time.Now())
			if err != nil || len(due) == 0 {
				continue
			}
			sem := make(chan struct{}, 2)
			var wg sync.WaitGroup
			for _, cfg := range due {
				cfg := cfg
				wg.Add(1)
				go func() {
					defer wg.Done()
					sem <- struct{}{}
					defer func() { <-sem }()
					ctx, cancel := context.WithTimeout(s.ctx, 20*time.Second)
					defer cancel()
					if _, err := s.refreshLLMQuotaOnce(ctx, cfg.ProfileID); err != nil {
						log.Printf("[llmquota] profile %d: %v", cfg.ProfileID, err)
					}
				}()
			}
			wg.Wait()
		}
	}
}

// ── HTTP API ────────────────────────────────────────────────

// GET /api/llm/quotas
func (s *Server) listLLMQuotas(w http.ResponseWriter, r *http.Request) {
	views, err := s.buildLLMQuotaViews()
	if err != nil {
		writeInternalError(w, "llm.quotas", err)
		return
	}
	writeJSON(w, 200, map[string]any{"quotas": views, "templates": llmquota.List()})
}

// POST /api/llm/profiles/{id}/quota
func (s *Server) saveLLMQuota(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	p, err := s.m.pg.ProfileByID(id)
	if err != nil {
		writeInternalError(w, "llm.quota.save", err)
		return
	}
	if p == nil {
		writeErr(w, 404, "설정이 존재하지 않습니다")
		return
	}
	var req struct {
		Template        *string `json:"template"`
		Enabled         *bool   `json:"enabled"`
		IntervalMinutes *int    `json:"interval_minutes"`
		AccountID       *string `json:"account_id"`
		Credential      *string `json:"credential"`
		ClearCredential bool    `json:"clear_credential"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	cfg, err := s.m.pg.GetLLMQuotaConfig(id)
	if err != nil {
		writeInternalError(w, "llm.quota.save", err)
		return
	}
	if cfg == nil {
		cfg = &db.LLMQuotaConfig{ProfileID: id, IntervalMinutes: llmQuotaDefaultMinutes}
	}
	oldTemplate := strings.TrimSpace(cfg.Template)
	if req.Template != nil {
		t := strings.TrimSpace(*req.Template)
		if t != "" && llmquota.Find(t) == nil {
			writeErr(w, 400, "알 수 없는 할당량 템플릿")
			return
		}
		cfg.Template = t
	}
	if req.Enabled != nil {
		cfg.Enabled = *req.Enabled
	}
	if req.IntervalMinutes != nil {
		v := *req.IntervalMinutes
		if v < 0 {
			v = 0
		}
		if v > llmQuotaMaxMinutes {
			v = llmQuotaMaxMinutes
		}
		cfg.IntervalMinutes = v
	}
	if req.AccountID != nil {
		cfg.AccountID = strings.TrimSpace(*req.AccountID)
	}
	if req.ClearCredential && cfg.CredentialID > 0 {
		if s.vault != nil {
			_ = s.vault.Delete(r.Context(), cfg.CredentialID, "admin")
		}
		cfg.CredentialID, cfg.CredentialHint = 0, ""
	}
	if req.Credential != nil && strings.TrimSpace(*req.Credential) != "" {
		if s.vault == nil {
			writeErr(w, 500, "자격 증명 보관소가 초기화되지 않았습니다")
			return
		}
		secret := strings.TrimSpace(*req.Credential)
		hint := "…"
		if len(secret) >= 4 {
			hint = "…" + secret[len(secret)-4:]
		}
		meta, _ := json.Marshal(map[string]any{"purpose": "llm-quota", "profile_id": id})
		newID, verr := s.vault.Save(r.Context(), vault.SaveInput{
			TaskID: -1, Kind: "key", Username: "llm-quota:" + strconv.FormatInt(id, 10),
			Secret: secret, Meta: meta,
		}, "admin")
		if verr != nil {
			writeErr(w, 500, "할당량 토큰 저장 실패: "+verr.Error())
			return
		}
		if cfg.CredentialID > 0 {
			_ = s.vault.Delete(r.Context(), cfg.CredentialID, "admin")
		}
		cfg.CredentialID, cfg.CredentialHint = newID, hint
	}
	if cfg.IntervalMinutes <= 0 && req.IntervalMinutes == nil {
		cfg.IntervalMinutes = llmQuotaDefaultMinutes
	}
	if err := s.m.pg.SaveLLMQuotaConfig(cfg); err != nil {
		writeInternalError(w, "llm.quota.save", err)
		return
	}
	// 템플릿이 변경됨: 이전 템플릿의 숫자는 오해를 부르므로 스냅샷을 비우고, enabled/interval은 유지합니다.
	if oldTemplate != cfg.Template {
		_ = s.m.pg.ClearLLMQuotaResult(id)
	}
	writeJSON(w, 200, map[string]any{"ok": true})
	if cfg.Enabled {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			_, _ = s.refreshLLMQuotaOnce(ctx, id)
		}()
	}
}

// POST /api/llm/profiles/{id}/quota/refresh
func (s *Server) refreshLLMQuotaHandler(w http.ResponseWriter, r *http.Request) {
	id, _ := strconv.ParseInt(r.PathValue("id"), 10, 64)
	view, err := s.refreshLLMQuotaOnce(r.Context(), id)
	if errors.Is(err, errLLMQuotaNoProfile) {
		writeErr(w, 404, "설정이 존재하지 않습니다")
		return
	}
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "quota": view})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "quota": view})
}

// POST /api/llm/quotas/refresh —— 모든 활성 항목을 수동 새로고침, 동시성 3, 총 예산 25s.
func (s *Server) refreshAllLLMQuotas(w http.ResponseWriter, r *http.Request) {
	configs, err := s.m.pg.ListLLMQuotaConfigs()
	if err != nil {
		writeInternalError(w, "llm.quotas.refresh", err)
		return
	}
	ids := make([]int64, 0, len(configs))
	for _, c := range configs {
		if c.Enabled {
			ids = append(ids, c.ProfileID)
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	sem := make(chan struct{}, 3)
	var wg sync.WaitGroup
	var mu sync.Mutex
	failed := 0
	for _, id := range ids {
		id := id
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			if _, err := s.refreshLLMQuotaOnce(ctx, id); err != nil {
				mu.Lock()
				failed++
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	views, _ := s.buildLLMQuotaViews()
	writeJSON(w, 200, map[string]any{"ok": true, "refreshed": len(ids) - failed, "failed": failed, "quotas": views})
}
