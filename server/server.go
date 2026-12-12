package server

import (
	"archive/zip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/Autumn-27/norma/llm"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/agent"
	c2native "github.com/chu0119/pojun/c2/native"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/egress"
	"github.com/chu0119/pojun/hostd"
	"github.com/chu0119/pojun/intercept"
	"github.com/chu0119/pojun/listener"
	"github.com/chu0119/pojun/llmpool"
	"github.com/chu0119/pojun/llmpresets"
	"github.com/chu0119/pojun/llmrec"
	"github.com/chu0119/pojun/opsec"
	"github.com/chu0119/pojun/report"
	"github.com/chu0119/pojun/telemetry"
	"github.com/chu0119/pojun/tlsmgr"
	"github.com/chu0119/pojun/traffic"
	"github.com/chu0119/pojun/vault"
)

// BuildVersion is the backend application version, injected from cmd/pojun at
// startup (which in turn gets it from -ldflags "-X main.version=<tag>").
// Defaults to "dev" for local builds. Exposed to the frontend via GET /api/health.
var BuildVersion = "dev"

// Server exposes the POJUN backend over a JSON HTTP API for the shadcn/ui
// frontend.
type Server struct {
	m      *Manager
	engine *Engine
	ctx    context.Context
	// cancel stops the server-owned context derived from the ctx passed to New.
	// Shutdown uses it to quiesce every loop New started.
	cancel context.CancelFunc
	// bg tracks long-lived goroutines started by New. Shutdown joins them before
	// returning, so no server goroutine is still writing under the data dir when
	// tests remove their temp directories.
	bg       sync.WaitGroup
	stopOnce sync.Once

	skillDir string       // root directory for skill subdirectories
	keyDir   string       // directory holding jwt.key (next to the executable)
	dataDir  string       // browsable workspace root
	jwtKey   atomic.Value // HS256 signing key ([]byte); replaceable to revoke sessions
	// revokeCache는 세션 폐기 상태(감사 B1): 센티널 iat + jti 집합의 메모리 캐시,
	// 30s TTL은 settings에서 갱신되며, 처음 사용할 때 지연 초기화됩니다.
	revokeCache     *revocationCache
	revokeCacheOnce sync.Once
	// visionProbing은 같은 구성의 자동 비전 프로빙을 중복 제거합니다: 저장을 연달아 누르거나 여러 탭에서 동시에 저장할 때,
	// 이미지 요청을 한 번만 보냅니다. key=profile id, value는 빈 자리표시자입니다.
	visionProbing sync.Map

	// 문서 미리보기(v0.4.21): Office/PDF 샘플을 이미지로 변환, 단일 worker 직렬(LibreOffice
	// 의 UserInstallation 은 동시 실행할 수 없음), queue 에는 artifact id 만 넣습니다.
	previewOnce    sync.Once
	previewQ       chan int64
	previewStop    chan struct{}
	previewStopped atomic.Bool
	previewWG      sync.WaitGroup
	previewMu      sync.Mutex
	previewIDs     map[int64]bool

	// lm is the process-wide callback listener. It is initialized lazily so an
	// installation that never needs a callback opens no extra socket or goroutine.
	listenOnce sync.Once
	// baseGOMAXPROCS는 프로세스 시작 시 Go 런타임의 P 수입니다(Go 1.25+ 기본값은 cgroup 기준
	// 쿼터 계산). 리소스 적응을 끌 때는 runtime.NumCPU를 강제로 쓰는 대신 해당 값으로 복원한다.
	baseGOMAXPROCS int
	// baseMemLimit는 프로세스 시작 시의 Go 힙 상한입니다(GOMEMLIMIT 환경 변수 포함). 비활성화
	// 리소스 적응 시에는 이를 복원해야 하며, 일괄 MaxInt64로 쓰면 안 됩니다——그러면 사용자의 GOMEMLIMIT을 조용히 잠식합니다.
	baseMemLimit int64
	// listeners는 레드팀 콜백 수신기 관리자(listener 패키지): 리버스 shell/OOB 콜백을 받아냄
	// 그리고 증거를 남깁니다. 포트 바인딩은 권한이 필요 없으며(1024+), hostd를 거치지 않습니다.
	listeners *listener.Manager
	// c2native는 네이티브 C2 관리자(c2/native 패키지): HTTP Beacon 리스너 + 스크립트 임플랜트.
	// 임플란트 등록은 수동 승인이 필요합니다; 초기화되지 않은 경우(PG/vault 없음) 모든 C2 API는 503을 반환합니다,
	// 기본 동작은 전혀 변경되지 않음.
	c2native *c2native.Manager
	// vault는 자격 증명 보관소입니다(SSH 점프 호스트 비밀번호/개인 키 등을 암호화 저장).
	vault *vault.Store
	// egress는 SSH 점프 호스트 관리자입니다: 로컬 SOCKS5 → 점프 호스트를 통해 외부로 나가며, 출구 주소는 곧바로 프록시 풀에 들어갑니다.
	egress *egress.Manager

	// concMu serializes concurrency-cap decisions (admission + reconcile) so a
	// scheduler tick and an HTTP settings change / task creation can't both count
	// free slots off the same snapshot and over-promote past the limit.
	concMu sync.Mutex
	// trafficRetentionMu serializes manual/automatic TTL passes. The traffic store
	// has its own write lock, but status→delete is a read-then-write sequence.
	trafficRetentionMu sync.Mutex

	cfgMu     sync.Mutex
	chatAgent *agent.ChatAgent // conversational runner for the chat page; nil w/o LLM
	// llmProv is the fully-decorated global provider (recorder + failover chain)
	// installed by applyLLM. Task routers use it after an explicit chain is cleared.
	llmProv   llm.Provider
	llmDirect llm.Provider // concrete global provider, before any failover pool
	llmCfg    agent.Config // current LLM config (key not exposed)
	llmOn     bool
	llmProf   string // active LLM profile name (for llmrec tagging)

	// chatBusy guards the per-task main-agent run: the chat handler launches the
	// agent on the server's background ctx (not the request ctx) and returns
	// immediately, so a page reload / proxy timeout can't abort a live run. This
	// map serializes turns per task — one main-agent run at a time per task, so
	// concurrent messages don't corrupt the shared exp<id>-main transcript.
	chatMu   sync.Mutex
	chatBusy map[string]bool
	// chatCancel holds the cancel func for each in-flight conversation run (keyed by
	// convBusyKey), so a manual stop can abort JUST that session's agent run. Set/
	// cleared alongside chatBusy under chatMu. Aborting a run does NOT touch the P3
	// trigger queue — the drain goroutine simply proceeds to the next queued fire.
	chatCancel map[string]context.CancelCauseFunc

	// triggerQ buffers P3 trigger fires PER AGENT. A per-agent "pump" launches runs up
	// 에이전트의 정책에서 파생된 동시성 한도로: serial → limit 1 (+ optional
	// merge); parallel → limit = trigger_max_parallel (0=∞), no merge. triggerActive
	// counts in-flight runs per agent (replaces a boolean drain flag); a run's
	// completion decrements it and re-pumps to fill the freed slot. triggerCfg caches
	// agent의 last-read 전략이므로 pump는 queueMu를 보유한 동안 DB를 조회하지 않는다.
	// Distinct agents always run concurrently. Queue is in-memory (matches chatBusy); a
	// restart drops pending fires — the scheduler re-fires from watermarks next tick.
	queueMu       sync.Mutex
	triggerQ      map[string][]triggeredRun
	triggerActive map[string]int
	triggerCfg    map[string]triggerBehavior

	// profChatAgents caches a per-(agent, profile) ChatAgent (chat page). The agent
	// key is part of the key because a per-(agent, profile) effort override changes
	// the provider parameters. Built lazily; invalidated when any profile/effort is
	// saved or deleted so edits take effect.
	profMu         sync.Mutex
	profChatAgents map[chatAgentKey]*agent.ChatAgent // per-(agent, profile) ChatAgent cache

	// provByProfile caches ONE provider per (LLM profile id, effective reasoning
	// effort) so every agent resolving to the same pair shares a single provider
	// instance — hence one rate limiter. The effort is part of the key because a
	// per-(agent, profile) effort override changes the request parameters; two
	// agents with different overrides must not share one provider. applyLLM also
	// resolves the persisted global-active profile through this cache, so global
	// fallback and task chains do not accidentally double the configured request rate.
	// Cleared on profile/effort edits, then repopulated by active reapply.
	provCacheMu   sync.Mutex
	provByProfile map[provKey]*provEntry
	provCacheGen  uint64

	// llmHealth는 LLM 페일오버(폴링)를 위한 프로세스 전역 회로 차단기 상태입니다.
	// It deliberately lives OUTSIDE the provider caches: rebuilding the chain
	// (saving an unrelated profile, flipping a setting) must not erase what we
	// learned about which backends are out of credit / rate-limited.
	llmHealth *llmpool.Registry

	// Explicit task chains use one task-scoped dynamic provider shared by goals,
	// planner, workers, and the main agent. Bundles are stable; their runtime reads
	// the persisted current profile at every new LLM call.
	taskAgentMu sync.Mutex
	taskAgents  map[string]*taskAgentBundle

	// Cold task archives run through one persistent FIFO worker. The buffered wake
	// channel coalesces enqueue bursts; the database remains the source of truth.
	archiveWake chan struct{}
	archiveWG   sync.WaitGroup
	side        *sideQuestionState

	// 내장 HTTPS 및 인증서 관리: 인증서 관리자, 현재 TLS로 수신 중인지 여부, ACME 취소 핸들.
	tlsMgr         *tlsmgr.Manager
	tlsActive      atomic.Bool
	tlsRuntimeAddr atomic.Value // string: 현재 프로세스가 실제로 수신 대기하는 주소
	tlsAddrSaved   atomic.Bool  // 설정 테이블에 tls_https_addr이 있는지 여부(있으면 -addr보다 우선)
	tlsMu          sync.Mutex
	tlsCancel      context.CancelFunc
}

// provEntry is a cached provider + its config for one LLM profile id.
type provEntry struct {
	prov llm.Provider
	cfg  agent.Config
}

// provKey identifies a cached provider: the profile plus the reasoning effort it
// was built with. The same profile can serve several agents at different efforts
// when (agent, profile) overrides exist.
type provKey struct {
	profileID int64
	effort    string
}

// chatAgentKey identifies a cached ChatAgent. The agent key participates because
// two agents can share a profile but run different effort overrides.
type chatAgentKey struct {
	agentKey  string
	profileID int64
}

// triggeredRun is one queued P3 trigger fire awaiting its turn for an agent.
// taskID + mergeable let the drainer coalesce several event triggers (finding/goal)
// from the SAME task into one conversation before it starts (interval fires don't merge).
type triggeredRun struct {
	agentKey  string
	title     string
	message   string // 이벤트 본문(트리거 문구 + 도구/입력 인자/반환 등); 작업 설명/목표 헤더는 포함하지 않습니다.
	taskID    int64  // source task for finding/goal triggers; 0 for interval/none
	taskDesc  string // 작업 설명(작업 수준, 같은 작업에서는 동일); 병합 시 한 번만 렌더링
	taskGoal  string // 작업 목표(작업 수준, 동일 작업에서 동일); 병합 시 한 번만 렌더링
	mergeable bool   // true for finding/goal event triggers (merge by taskID)
}

func New(ctx context.Context, m *Manager, skillDir string, dataDir string, keyDir string) *Server {
	// Server owns a cancelable child of the caller's context so Shutdown can stop
	// every loop New starts even when the caller passed context.Background().
	ctx, cancel := context.WithCancel(ctx)
	telemetry.Init(ctx) // OTLP는 명시적 OTEL_TRACES_EXPORTER=otlp/endpoint일 때만 활성화됩니다
	key, err := loadOrCreateJWTKey(keyDir, dataDir)
	if err != nil {
		log.Fatalf("[auth] JWT key: %v", err)
	}
	s := &Server{m: m, engine: NewEngine(m), ctx: ctx, cancel: cancel, skillDir: skillDir, keyDir: keyDir, dataDir: dataDir, chatBusy: map[string]bool{},
		chatCancel: map[string]context.CancelCauseFunc{}, triggerQ: map[string][]triggeredRun{},
		triggerActive: map[string]int{}, triggerCfg: map[string]triggerBehavior{},
		profChatAgents: map[chatAgentKey]*agent.ChatAgent{},
		provByProfile:  map[provKey]*provEntry{}, llmHealth: newLLMHealthRegistry(m.pg),
		taskAgents: map[string]*taskAgentBundle{}, archiveWake: make(chan struct{}, 1)}
	s.jwtKey.Store(key)
	// 설정 페이지에서 리소스 적응을 켜면 GOMAXPROCS/GOMEMLIMIT가 수정될 수 있습니다. 먼저 프로세스를 기록하세요
	// 시작 값(Go 1.25+는 기본적으로 cgroup 할당량 기준으로 계산), 종료 시에만 원래대로 복원할 수 있습니다.
	s.captureBaseRuntime()
	// 인증서 관리자는 라우트 등록보다 먼저여야 합니다: 설정 페이지와 리스닝 모두 이에 의존합니다. 실패는 기록만 하고 시작을 막지 않습니다.
	s.initTLS()
	llmpresets.InitCache(dataDir) // 벤더 모델 메타데이터 캐시(7일 TTL, 실패 시 조용히 내장 스냅샷 사용)
	// OPSEC ID 환경 디렉터리(.curlrc/_curlrc, CURL_HOME 폴백): 실패 시 로그만 기록,
	// 신원 주입의 나머지 두 계층(guard 명령 재작성/HTTP transport)은 그것에 의존하지 않습니다.
	if err := opsec.EnsureIdentityHome(filepath.Join(dataDir, "identity")); err != nil {
		log.Printf("[opsec] 신원 환경 디렉터리 초기화 실패: %v", err)
	}
	s.listeners = listener.NewManager()
	agent.SetListenerManager(s.listeners)
	// 대역 외 콜백 탐지(OAST): manager 시작 시 config에 따라 활성화됩니다(loopback에만 바인딩),
	// 여기서 인스턴스를 agent 도구 계층에 주입합니다; nil(미활성화/시작 실패)일 때 oast_token/
	// oast_poll 호출이 미활성화 오류를 반환합니다.
	agent.SetOAST(m.OAST())
	s.egress = egress.NewManager()
	if m.pg != nil {
		if vs, verr := vault.Open(keyDir, dataDir, m.pg); verr != nil {
			log.Printf("[vault] 초기화 실패(자격 증명 볼트 사용 불가): %v", verr)
		} else {
			s.vault = vs
		}
		// 네이티브 C2(스크립트 임플란트): PG(리스너/세션/작업)와 vault(bootstrap
		// secret 암호화 저장). 하나라도 사용 불가면 nil을 유지합니다—모든 C2 API/도구는 '미활성'을 반환하며,
		// 설정하지 않으면 포트, goroutine 또는 동작 변화가 전혀 발생하지 않습니다.
		if s.vault != nil {
			s.c2native = c2native.New(m.pg, s.c2SecretResolver)
			agent.SetNativeC2Store(s)
			agent.SetPayloadLabStore(s)
			// 지난 실행의 리스너를 복구하고(error 상태도 재시도), 하트비트 만료 점검을 시작한다.
			s.goBackground(func() { s.c2native.ResumeRunning(s.ctx) })
		}
	}
	agent.SetConnectBackResolver(func(port int) agent.ConnectBack {
		cb := s.ResolveConnectBack(port)
		return agent.ConnectBack{Mode: cb.Mode, LHOST: cb.LHOST, LPORT: cb.LPORT, Via: cb.Via}
	})
	s.initSideQuestions()
	// 감사 B2: 미초기화 인스턴스가 일회성 setup token(data/setup-token, 0600)을 생성해 삽입
	// 시작 로그——공인망 배포 후, 관리자가 /setup을 완료하기 전에는 미인증자가 /api/auth/init을 선점할 수 없습니다.
	if m.pg != nil {
		if hash, _, gerr := m.pg.GetSetting(authPassKey); gerr == nil && hash == "" {
			if tok, tpath, terr := ensureSetupToken(dataDir); terr == nil {
				log.Printf("[auth] 관리자 비밀번호가 초기화되지 않았습니다: setup token=%s (파일 %s, 0600; 최초 /api/auth/init 시 요청 헤더 X-Setup-Token 필요)", tok, tpath)
			}
		}
	}
	// 서킷 브레이커 임계값/쿨다운은 실패 경로의 핫 파라미터이므로, 시작 시 전역 재시도 정책을 Registry에 한 번 푸시한다;
	// 이후 정책을 저장할 때마다 다시 한 번 푸시합니다(saveLLMRetryPolicy).
	s.applyRetryPolicy()
	// Every task uses a stable task router. An empty explicit chain is resolved by
	// that router through Agent bindings and then the global provider, so adding a
	// first chain to a running task takes effect on its very next LLM call.
	s.engine.SetAuthoritativeAgentResolver(func(t *Task) (*agent.Planner, *agent.Worker) {
		if !s.taskRuntimeAvailable(t, "planner", "worker") {
			return nil, nil
		}
		b := s.agentsForTask(t)
		return b.pl, b.wk
	})
	// Global readiness (Ready()/llm_configured): a global active LLM provider is
	// installed. Task-level runnability is separate (ReadyFor → the resolver above).
	s.engine.SetReadiness(func() bool {
		s.cfgMu.Lock()
		defer s.cfgMu.Unlock()
		return s.llmOn
	})
	// DB에 저장된 프롬프트 템플릿을 에이전트에 연결합니다(새 버전 방안 §3.3 / §5a). With no
	// override row, agents keep their built-in defaults — behavior is unchanged.
	if m.pg != nil {
		agent.PromptOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil {
				return "", false
			}
			t, err := m.pg.CurrentPrompt(a.ID)
			if err != nil || t == "" {
				return "", false
			}
			return t, true
		}
		// Wire DB-stored wrap-up (settlement) prompts. Empty column → built-in default.
		agent.WrapupOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupPrompt == "" {
				return "", false
			}
			return a.WrapupPrompt, true
		}
		// Wire DB-stored wrap-up turn budgets. 0 / missing → built-in per-agent default.
		agent.WrapupMaxTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.WrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.WrapupMaxTurns, true
		}
		// Wire DB-stored TASK-TIMEOUT wrap-up prompt/turns (worker/planner). Empty/0 → default.
		agent.WrapupTaskTimeoutOverride = func(key string) (string, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupPrompt == "" {
				return "", false
			}
			return a.TaskTimeoutWrapupPrompt, true
		}
		agent.WrapupTaskTimeoutTurnsOverride = func(key string) (int, bool) {
			a, err := m.pg.GetAgentByKey(key)
			if err != nil || a == nil || a.TaskTimeoutWrapupMaxTurns <= 0 {
				return 0, false
			}
			return a.TaskTimeoutWrapupMaxTurns, true
		}
		wireAgentAugment(m.pg, s.skillDir, s.hostTools)        // 표시되는 skills/MCP + 트래픽/오케스트레이션 host 도구를 agent 도구 세트에 결합합니다.
		agent.SetCweSkillIndex(BuildCweSkillIndex(s.skillDir)) // CWE→방법론 skill 연동(취약점 인텔리전스 도구가 related_skills 출력)
		// 지식베이스: 검색/채택 도구가 같은 store를 공유; 콘텐츠 팩은 id+version으로 멱등 시딩.
		// 단일 패키지 손상은 로그만 기록하고 시작을 막지 않습니다(skills 디렉터리는 사용자가 직접 확장할 수 있습니다).
		agent.SetKBStore(m.pg.KB())
		if seeded, skipped, errs := m.pg.SeedKBPacks(s.skillDir); seeded > 0 || skipped > 0 || len(errs) > 0 {
			log.Printf("[kb] 콘텐츠 팩 시딩: 신규 %d, 기존 건너뜀 %d, 실패 %d", seeded, skipped, len(errs))
			for _, err := range errs {
				log.Printf("[kb] 콘텐츠 패키지 실패: %v", err)
			}
		}
		// 기존 행(v2 이전 가져오기/동기화)은 search_text가 비어 있으면 검색에서 보이지 않습니다. 비동기로 채웁니다.
		s.goBackground(func() {
			n, err := m.pg.KB().BackfillDerived(s.ctx)
			if err != nil {
				log.Printf("[kb] search_text 백필이 중단되었습니다(%d개 완료): %v", n, err)
			}
		})
		domainReg := buildDomainReg(s, m.Assets())
		wireTools(m.pg, domainReg) // 내장 도구 표: agent 기준 필터링 + 설명/schema 덮어쓰기 + 기본값 주입
		seedPrompts(m.pg)          // 내장 agent 기본 프롬프트 본문을 agent_prompts에 시딩한다(비어 있을 때만)
		s.seedOrchestrationTools() // P2 교차 작업 오케스트레이션 도구를 tools 테이블에 seed합니다(agent별 바인딩 가능).
		if err := s.seedFindingRetester(); err != nil {
			log.Printf("[retester] seed: %v", err)
		}
		s.goBackground(func() { s.evidenceStore().RunGC(s.ctx) })
		s.goBackground(s.recoverPendingPreviews)              // 문서 미리보기: 지난번 미완료 큐 복구 (v0.4.23)
		s.goBackground(s.recoverEmptyFindingReports)          // 빈 보고서 점검: 재시작/크래시 후 중단된 보고서를 보완 작성(v0.4.63)
		s.seedPythonInterpreter()                             // 사용자 지정 스크립트 도구: 부팅 시 python 인터프리터 감지 후 DB에 등록(비어 있을 때만)
		s.goBackground(func() { newScheduler(s).Run(s.ctx) }) // P3 트리거 스케줄링(정기/finding/대상 이벤트), 사용자 지정 agent 전용
		// 취약점 IM 푸시 전송 엔진. Scheduler와 병렬이지만 독립적: 푸시 실시간성 요구(3s)
		// 트리거의 비즈니스 리듬과 다르고, 둘의 실패도 서로 얽히지 않습니다——푸시가 막혀도 agent 트리거에 영향을 주면 안 됩니다.
		s.goBackground(func() { newNotifier(s).Run(s.ctx) })
		s.startCleanupWorker(s.ctx)
		s.startTrafficRetentionWorker()
		s.startVisionProbeBackfill()   // 시각 탐지 캐시: 시작 20s 후 기존 구성에 대해 한 번 보충 테스트
		s.goBackground(s.llmQuotaLoop) // LLM 할당량 카드: 만료 구성에 따라 정기 조회(읽기 전용 표시)
		// Verify every enabled MCP at startup (connection + tools/list), recording
		// last_ok/last_error/latency for the UI. Async so it never blocks startup.
		s.goBackground(s.checkMCPHealthOnStartup)
		logSink.SetDB(ctx, m.pg) // restore last 100 log rows and enable async persistence
	}
	// precedence: persisted DB config > env.
	if cfg, ok := s.loadLLMConfig(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] saved LLM config init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from DB: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else if cfg, ok := agent.FromEnv(); ok {
		if err := s.applyLLM(cfg); err != nil {
			log.Printf("[engine] env provider init failed — engine idle: %v", err)
		} else {
			log.Printf("[engine] LLM configured from env: %s / %s", cfg.Provider(), cfg.Model)
		}
	} else {
		log.Printf("[engine] no LLM provider configured — engine idle until set via /api/llm or env")
	}
	// 리소스 적응: DB를 읽은 후 설정에 따라 계획을 생성합니다(기본 비활성 = 탐지만 수행, 아무것도 변경하지 않음
	// 런타임 동작). 복구 작업 런타임 전에 배치하여, 복구된 작업이 최종 plan을 보도록 보장합니다.
	s.applyResourcePlan()
	s.restoreTaskRuntimes()
	s.startPeakValleyScheduler(ctx)
	s.goBackground(s.reconcileConcurrency)
	s.startTaskArchiveWorker()
	// 특권 설치 도우미가 메인 프로그램 버전을 따라가게 하세요: root 소유의 /usr/local/bin에 설치됩니다,
	// 주 서비스는 쓸 수 없고 스스로 교체해야 합니다—여기서는 버전 불일치를 발견하고 알리는 일만 합니다.
	s.StartHostdReconcile()
	s.wireInterceptReviewer() // LLM 폴백 승인: 차단 규칙에 걸리지 않은 명령은 모델이 판단하도록 위임
	// 매시간 한 번 재계산하여 확장/컨테이너 한도 조정을 따라가며, 계획만 재계산하고 시스템 설정은 쓰지 않습니다.
	s.goBackground(func() { s.resourceLoop(ctx) })
	return s
}

// goBackground starts a Server-owned background goroutine tracked by Shutdown.
// Every long-lived loop New starts must go through it (directly or via a helper
// below) so Shutdown can join the loop before the caller removes its data dirs.
func (s *Server) goBackground(fn func()) {
	s.bg.Add(1)
	go func() {
		defer s.bg.Done()
		fn()
	}()
}

// Shutdown stops every background loop started by New and waits for it to
// return. It is idempotent and safe to call after Close.
//
// Tests must call it (t.Cleanup is the natural place) before t.TempDir's
// RemoveAll cleanup runs: without a joined stop, background loops keep writing
// under the server data dir and race the removal ("TempDir RemoveAll cleanup:
// directory not empty"). A graceful production exit may call it too.
func (s *Server) Shutdown() {
	if s == nil {
		return
	}
	s.stopOnce.Do(func() {
		if s.cancel != nil {
			s.cancel()
		}
		if s.engine != nil {
			s.engine.StopAll()
		}
		s.archiveWG.Wait()
		s.stopPreviewWorker()
		s.bg.Wait()
		s.Close()
	})
}

// Close releases process-scoped resources owned by Server. It is safe to call
// repeatedly; listener.Manager.Stop is idempotent.
func (s *Server) Close() {
	if s == nil {
		return
	}
	// 네이티브 C2 리스너: 모든 HTTP beacon을 중지하고 세션을 offline으로 전환합니다(멱등).
	if s.c2native != nil {
		s.c2native.StopAll()
	}
}

// Restored deadline and worker loops must inherit the same context as new tasks,
// including the side-question checkpoint publisher installed during startup.
func (s *Server) restoreTaskRuntimes() {
	m := s.m
	// reload tasks persisted on disk so the task list survives a restart, and
	// restore persisted paused state (so a task paused before restart stays paused).
	for _, t := range m.LoadExisting() {
		lifecycle := t.lifecycleSnapshot()
		// clear stale 'running' intents from a prior crash/restart (no live worker
		// owns them) so they re-claim instead of spinning forever in the UI.
		if n, _ := t.Store.ResetRunningIntents(); n > 0 {
			log.Printf("[engine] task %s 잔여 running 의도 %d개를 open으로 재설정", t.ID, n)
		}
		if lifecycle.Paused || lifecycle.PeakHold {
			s.engine.Pause(t.ID, agent.AbortPausedOnReload)
		}
		// 작업 수준 타임아웃: 미종료·timeout 작업마다 deadline 조정자 기동, planner/worker와 독립
		// loop——비활성 작업도 재시작 후 정해진 시점에 마무리될 수 있다(deadline이 지났으면 즉시 마무리 시퀀스로 간다).
		if !isTerminalStatus(lifecycle.Status) {
			s.engine.startDeadlineCoordinator(s.ctx, t)
		}
	}
	// #99: 재시작 후 실행 중인 작업을 자동 복구합니다(auto_resume_on_restart, 기본 true).
	s.autoResumeRunningTasks()
	// Restore every task that had already been admitted before shutdown. Starting
	// only the active UI task left other non-queued tasks counted as concurrency
	// occupants without live loops, which could permanently block the persistent
	// FIFO. Paused loops remain idle; queued tasks are admitted below as slots allow.
	for _, t := range m.List() {
		lifecycle := t.lifecycleSnapshot()
		if !lifecycle.Queued && !isTerminalStatus(lifecycle.Status) {
			s.engine.Run(s.ctx, t)
		}
	}
}

// agentMaxTurns returns the configured max_turns for an agent key (0 = unlimited,
// also the fallback when no DB or no row).
func (s *Server) agentMaxTurns(key string) int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 0
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 0
	}
	return a.MaxTurns
}

// agentRunSeconds returns the configured wall-clock run budget (seconds) for an
// agent key (0 = unlimited; 1200 fallback when no DB or no row, matching the
// seed default and upstream POJUN-upstream).
//
// 폴백 값은 시드 기본값(1200)을 따르며 3600이 아님: DB를 읽을 수 없을 때 **긴** run으로 폴백
// 모든 인텐트가 함께 느려진다(2026-10-21 실측, 3600s일 때 인텐트 4개가 한 시간을 꽉 채우고,
// 4.1시간 컴퓨팅 시간에 결과 0). 짧은 쪽이 낫습니다.
func (s *Server) agentRunSeconds(key string) int {
	if s == nil || s.m == nil || s.m.pg == nil {
		return 1200
	}
	a, err := s.m.pg.GetAgentByKey(key)
	if err != nil || a == nil {
		return 1200
	}
	return a.RunSecs
}

// loadLLMConfig reads the active LLM profile from PG (llm_profiles).
func (s *Server) loadLLMConfig() (agent.Config, bool) {
	p, err := s.m.pg.ActiveProfile()
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.Vision = profileVision(p)
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	s.cfgMu.Lock()
	s.llmProf = p.Name
	s.cfgMu.Unlock()
	return cfg, true
}

// saveLLMConfig persists the LLM config as the active "default" profile in PG.
func (s *Server) saveLLMConfig(cfg agent.Config) error {
	// cfg.Provider() already returns one of the three valid format strings
	// (anthropic / openai / openai-responses), matching the DB CHECK constraint.
	format := cfg.Provider()
	var id int64
	// 이 legacy 엔드포인트의 요청 본문에는 폴링/송수신/출력 상한 파라미터가 없으므로, DB에 저장된 값을 그대로 반환합니다 —
	// 그렇지 않으면 저장할 때마다 profile의 priority, pool_exclude, streaming 및 출력 상한이
	// (max_tokens / max_tokens_field)가 조용히 0 값으로 재설정됩니다.
	var priority int
	var poolExclude bool
	streaming := true // 기존 DB/신규 생성 기본 스트리밍
	var maxTokens int
	var maxTokensField string
	var sessionHeaderKey string
	var userAgent string
	var visionMode string
	var retry db.RetryOverride
	if profs, _ := s.m.pg.ListProfiles(); profs != nil {
		for _, p := range profs {
			if p.Name == "default" {
				id, priority, poolExclude, streaming = p.ID, p.Priority, p.PoolExclude, p.Streaming
				maxTokens, maxTokensField = p.MaxTokens, p.MaxTokensField
				sessionHeaderKey = p.SessionHeaderKey
				userAgent = p.UserAgent
				visionMode = p.VisionMode
				retry = p.Retry
				break
			}
		}
	}
	newID, err := s.m.pg.SaveProfile(&db.LLMProfile{
		ID: id, Name: "default", Format: format, Model: cfg.Model, BaseURL: cfg.BaseURL, Proxy: cfg.Proxy,
		APIKey: cfg.APIKey, RatePerSecond: cfg.RatePerSecond, RatePerMinute: cfg.RatePerMinute,
		ContextWindowK: cfg.ContextWindowK, ThinkingType: cfg.ThinkingType, ReasoningEffort: cfg.ReasoningEffort, IsDefault: true,
		Priority: priority, PoolExclude: poolExclude, Streaming: streaming,
		MaxTokens: maxTokens, MaxTokensField: maxTokensField, SessionHeaderKey: sessionHeaderKey,
		UserAgent: userAgent, VisionMode: visionMode,
		Retry: retry,
	})
	if err != nil {
		return err
	}
	if err := s.m.pg.SetActiveProfile(newID); err != nil {
		return err
	}
	// legacy 엔드포인트도 자동 비전 탐지를 트리거합니다(비전이 여전히 '자동' 모드일 때만).
	s.scheduleVisionProbe(newID)
	return nil
}

// reapplyActiveProfile hot-reloads the engine from the active DB profile so that
// saving or activating a profile takes effect without a restart. Best-effort:
// logs on failure and leaves the running engine untouched.
func (s *Server) reapplyActiveProfile() {
	cfg, ok := s.loadLLMConfig()
	if !ok {
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		log.Printf("[engine] reapply active profile failed: %v", err)
		return
	}
	log.Printf("[engine] LLM reapplied from active profile: %s / %s", cfg.Provider(), cfg.Model)
}

// webSearchFor gates the global web-search opts (backend/key) by an agent's own
// web_search flag: the backend/key come from the global config, each agent decides on/off.
func (s *Server) webSearchFor(key string) agent.WebSearchOpts {
	o := s.m.WebSearchOpts()
	if a, err := s.m.pg.GetAgentByKey(key); err != nil || a == nil || !a.WebSearch {
		o.Enabled = false
	}
	return o
}

// nonStreamingResolver returns a resolver capturing a profile's streaming choice.
// The agents read it per run; a profile change rebuilds the agents (applyLLM),
// so the captured value is always the one in effect for this build.
func nonStreamingResolver(cfg agent.Config) func() bool {
	nonStreaming := !cfg.Stream
	return func() bool { return nonStreaming }
}

// maxTokensResolver mirrors nonStreamingResolver for the per-reply output cap.
func maxTokensResolver(cfg agent.Config) func() int {
	maxTokens := cfg.MaxTokens
	return func() int { return maxTokens }
}

// applyLLM (re)builds the planner/worker/main-agent from cfg and installs them on
// the running engine as the GLOBAL active pair. Safe to call at runtime (UI configures LLM).
func (s *Server) applyLLM(cfg agent.Config) error {
	var prov llm.Provider
	// A persisted active profile must use the same cached provider as task chains
	// and Agent bindings, otherwise each path owns a separate rate limiter.
	if active, _ := s.m.pg.ActiveProfile(); active != nil {
		if activeCfg, ok := s.loadProfileConfig(active.ID); ok && activeCfg == cfg {
			prov, _, _ = s.providerForProfile(active.ID)
		}
	}
	if prov == nil {
		var err error
		prov, err = cfg.NewProvider()
		if err != nil {
			return err
		}
		// Non-persisted/env configs do not have a profile cache key.
		s.cfgMu.Lock()
		profName := s.llmProf
		s.cfgMu.Unlock()
		prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, profName, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled, s.m.LLMRecordBodyMode)
		prov = bindSideProvider(prov, cfg, 0, profName, "")
	}
	s.cfgMu.Lock()
	s.llmDirect = prov
	s.cfgMu.Unlock()
	// LLM 폴링(기본 꺼짐): 활성 구성을 페일오버 체인에 넣어 현재 구성이 사용 불가능하면 자동으로 다음 구성으로 전환합니다.
	// 「전역 활성화 구성 사용」 경로에만 영향을 줍니다——agent 바인딩 / 작업 pin은 providerForProfile을 사용합니다,
	// 기본적으로 여전히 해당 구성을 독점합니다(poolForBinding 참고). 닫히거나 대안이 없으면 원래 provider를 반환하며 동작은 변하지 않습니다.
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		prov = s.poolForActive(act.ID, prov, cfg)
	}
	// No global planner/worker pair: every task runs on its own task-routed pair
	// (agentsForTask), resolved through the engine's authoritative resolver. Global
	// readiness (Ready()/llm_configured) is reported from s.llmOn, set below.

	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	win := cfg.CompactionWindow()
	// chat stays the GLOBAL fallback since one ChatAgent serves many agent keys — its
	// per-agent binding is resolved at Chat time (runConversationSync →
	// chatAgentForProfile). The main-agent has no global instance: each task builds its
	// own via agentsForTask (task-routed), so nothing is constructed for it here.
	s.cfgMu.Lock()
	// chat agent serves MANY custom agents by key → it holds the GLOBAL opts
	// (backend/key) and gates Enabled per-conversation-agent at Chat time. 대화는 항상 활성 구성을 사용합니다.
	s.chatAgent = agent.NewChatAgent(prov, cfg.Model, s.m.dir, tx, win) // chat page runner
	s.chatAgent.SetVision(func() bool { return cfg.Vision })
	s.chatAgent.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	s.chatAgent.SetWebSearch(s.m.WebSearchOpts())
	s.chatAgent.SetGuard(s.chatGuard())
	s.chatAgent.SetNonStreaming(nonStreamingResolver(cfg))
	s.chatAgent.SetMaxTokens(maxTokensResolver(cfg))
	s.chatAgent.SetNoaEnabled(s.m.NoaCompactionEnabled) // 실험 기능: noa 컨텍스트 압축(run마다 읽음)
	s.llmProv = prov
	s.llmCfg = cfg
	s.llmOn = true
	s.cfgMu.Unlock()
	s.invalidateTaskAgents()

	// wake the active task so a task created while idle starts exploring.
	if t := s.m.ActiveTask(); t != nil {
		t.Notify()
	}
	return nil
}

// loadProfileConfig builds an agent.Config from a specific profile id (with its key).
// ok=false when the profile is missing or has no api key.
func (s *Server) loadProfileConfig(id int64) (agent.Config, bool) {
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return agent.Config{}, false
	}
	return s.profileConfig(p)
}

// profileConfig is loadProfileConfig's profile-in-hand form, so a caller that
// already loaded the row (e.g. per-agent effort resolution) does not query twice.
func (s *Server) profileConfig(p *db.LLMProfile) (agent.Config, bool) {
	if p == nil {
		return agent.Config{}, false
	}
	cfg := agent.ConfigFrom(p.Format, p.Model, p.BaseURL, p.APIKey, p.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = p.RatePerSecond, p.RatePerMinute
	cfg.ContextWindowK = p.ContextWindowK
	cfg.ThinkingType = p.ThinkingType
	cfg.ReasoningEffort = p.ReasoningEffort
	cfg.Stream = p.Streaming
	cfg.MaxTokens, cfg.MaxTokensField = p.MaxTokens, p.MaxTokensField
	cfg.SessionHeaderKey = p.SessionHeaderKey
	cfg.UserAgent = p.UserAgent
	cfg.Vision = profileVision(p)
	s.applyProfileRetry(&cfg, p)
	if cfg.APIKey == "" {
		return cfg, false
	}
	return cfg, true
}

// effectiveProfileForAgent resolves the LLM profile id an agent should run on, by
// precedence: agent binding (agents.llm_profile_id) → pin (task/conversation) → nil
// (caller falls back to the global active profile). A binding to a deleted profile
// can't happen (FK ON DELETE SET NULL); an otherwise-invalid one is dropped downstream
// by loadProfileConfig, letting the caller fall back.
func (s *Server) effectiveProfileForAgent(agentKey string, pinID *int64) *int64 {
	if s.m.pg != nil && agentKey != "" {
		if a, _ := s.m.pg.GetAgentByKey(agentKey); a != nil && a.LLMProfileID != nil {
			return a.LLMProfileID
		}
	}
	return pinID
}

// resolveChatAgent picks the ChatAgent for one conversation: the agent's own
// binding or this conversation's chosen profile first, the global active config
// only as a fallback. Both the send precheck and the background runner MUST use
// this — resolving differently in the two paths is how a conversation that had
// picked a valid profile still got rejected with "LLM 미구성" when no global
// config was active.
func (s *Server) resolveChatAgent(c *db.Conversation) *agent.ChatAgent {
	ca := s.chatAgentRef()
	if eff := s.effectiveProfileForAgent(c.AgentKey, c.LLMProfileID); eff != nil {
		if pa := s.chatAgentForProfile(c.AgentKey, *eff); pa != nil {
			ca = pa
		}
		return ca
	}
	// Global fallback: when this agent has an effort override on the globally
	// active profile, build a per-(agent, profile) chat agent; otherwise the shared
	// global one is correct.
	if act, err := s.m.pg.ActiveProfile(); err == nil && act != nil {
		if _, ok, err := s.m.pg.EffortOverride(c.AgentKey, act.ID); err == nil && ok {
			if pa := s.chatAgentForProfile(c.AgentKey, act.ID); pa != nil {
				ca = pa
			}
		}
	}
	return ca
}

// chatUnavailableReason explains why no ChatAgent could be resolved, so the user
// knows whether to add a config, activate one, or pick one for this conversation
// — rather than a flat "not configured" that hides which of those it is.
func (s *Server) chatUnavailableReason() string {
	if s.m.pg != nil {
		if profiles, err := s.m.pg.ListProfiles(); err == nil && len(profiles) == 0 {
			return "LLM이 아직 구성되지 않았습니다: 시스템 → LLM 구성에서 구성을 추가하세요."
		}
		if active, err := s.m.pg.ActiveProfile(); err == nil && active == nil {
			return "활성화된 LLM 구성이 없습니다: 시스템 → LLM 구성에서 하나를 활성화하거나, 이 대화에서 해당 세션에 사용할 구성을 지정하세요"
		}
	}
	return "LLM이 준비되지 않아 대화할 수 없습니다: 시스템 → LLM 설정에 사용 가능하고 활성화된 설정이 있는지 확인하세요"
}

// providerForProfile returns a cached provider+cfg for a profile id using the
// profile's own reasoning effort. Used by paths with no agent identity (pin,
// interception, side questions, compactor) where a per-agent override must not
// apply. Agent-aware call sites use providerForAgentProfile.
func (s *Server) providerForProfile(id int64) (llm.Provider, agent.Config, bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, agent.Config{}, false
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return nil, agent.Config{}, false
	}
	return s.providerForProfileEffort(p, p.ReasoningEffort, "")
}

// providerForAgentProfile resolves the effort this agent should use on this
// profile (override → profile → unset) and returns the matching cached provider.
// The override is resolved per call so a failover to another profile re-resolves
// against the target profile instead of carrying the previous one's value.
func (s *Server) providerForAgentProfile(agentKey string, id int64) (llm.Provider, agent.Config, bool) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return nil, agent.Config{}, false
	}
	p, err := s.m.pg.ProfileByID(id)
	if err != nil || p == nil {
		return nil, agent.Config{}, false
	}
	effort, _ := s.resolveEffort(agentKey, p)
	return s.providerForProfileEffort(p, effort, agentKey)
}

// providerForProfileEffort builds (or reuses) one provider for an exact
// (profile, effective effort) pair. Sharing is keyed on the pair, so agents with
// identical effective effort still share one rate limiter.
func (s *Server) providerForProfileEffort(p *db.LLMProfile, effort, agentKey string) (llm.Provider, agent.Config, bool) {
	key := provKey{profileID: p.ID, effort: effort}
	s.provCacheMu.Lock()
	if e := s.provByProfile[key]; e != nil {
		s.provCacheMu.Unlock()
		return e.prov, e.cfg, true
	}
	generation := s.provCacheGen
	s.provCacheMu.Unlock()
	cfg, ok := s.profileConfig(p)
	if !ok {
		return nil, agent.Config{}, false
	}
	cfg = applyEffortToConfig(cfg, effort)
	prov, err := cfg.NewProvider()
	if err != nil {
		log.Printf("[engine] build provider for LLM profile %d failed: %v", p.ID, err)
		return nil, agent.Config{}, false
	}
	// Wrap with recorder, tagged with the effective effort so the LLM record shows
	// what was actually sent (the profile value or an agent override).
	prov = llmrec.Wrap(prov, s.m.PG(), cfg.Model, p.Name, cfg.ThinkingType, cfg.ReasoningEffort, s.m.LLMRecordEnabled, s.m.LLMRecordBodyMode)
	// 비주얼 가드를 한 겹 더 감싼다(멱등): 감사 기록이 보는 것이 제거/제한된 후의 요청이 되게 한다, ...이 아니라.
	// base64가 포함된 원본 요청(NewProvider 내부 계층에서 서비스가 호출자에 직접 연결한 경우).
	prov = agent.VisionGuard(prov, cfg.Vision)
	prov = bindSideProvider(prov, cfg, p.ID, p.Name, agentKey)
	s.provCacheMu.Lock()
	if generation != s.provCacheGen {
		s.provCacheMu.Unlock()
		return s.providerForProfileEffort(p, effort, agentKey)
	}
	if e := s.provByProfile[key]; e != nil { // lost the race → keep the winner
		prov, cfg = e.prov, e.cfg
	} else {
		s.provByProfile[key] = &provEntry{prov: prov, cfg: cfg}
		log.Printf("[engine] built provider for LLM profile %d (%s / %s, effort=%q)", p.ID, cfg.Provider(), cfg.Model, cfg.ReasoningEffort)
	}
	s.provCacheMu.Unlock()
	return prov, cfg, true
}

// chatAgentForProfile returns a ChatAgent built for one (agent, LLM profile)
// pair, cached under that pair. Returns nil if the profile is missing or has no
// API key.
func (s *Server) chatAgentForProfile(agentKey string, id int64) *agent.ChatAgent {
	key := chatAgentKey{agentKey: agentKey, profileID: id}
	s.profMu.Lock()
	cached := s.profChatAgents[key]
	s.profMu.Unlock()
	if cached != nil {
		return cached
	}
	prov, cfg, ok := s.providerForAgentProfile(agentKey, id)
	if !ok {
		return nil
	}
	tx := transcript.NewStore(filepath.Join(s.m.dir, "transcripts"))
	ca := agent.NewChatAgent(s.poolForBinding(agentKey, id, prov, cfg), cfg.Model, s.m.dir, tx, cfg.CompactionWindow())
	ca.SetVision(func() bool { return cfg.Vision })
	ca.SetProxy(s.m.ProxyAddr(), s.m.ProxyCACert())
	ca.SetWebSearch(s.m.WebSearchOpts())
	ca.SetGuard(s.chatGuard())
	ca.SetNonStreaming(nonStreamingResolver(cfg))
	ca.SetMaxTokens(maxTokensResolver(cfg))
	ca.SetNoaEnabled(s.m.NoaCompactionEnabled) // 실험 기능: noa 컨텍스트 압축(run마다 읽음)
	s.profMu.Lock()
	if ex := s.profChatAgents[key]; ex != nil { // lost the race → keep the winner
		ca = ex
	} else {
		s.profChatAgents[key] = ca
	}
	s.profMu.Unlock()
	return ca
}

// invalidateProfileAgents drops the per-profile ChatAgent + provider caches so a profile
// save/activate/delete — or an agent's binding change — rebuilds pinned tasks' agents
// (and re-resolves each agent's bound model) on their next round.
func (s *Server) invalidateProfileAgents() {
	s.profMu.Lock()
	s.profChatAgents = map[chatAgentKey]*agent.ChatAgent{}
	s.profMu.Unlock()
	s.provCacheMu.Lock()
	s.provCacheGen++
	s.provByProfile = map[provKey]*provEntry{}
	s.provCacheMu.Unlock()
	s.invalidateTaskAgents()
}

func (s *Server) chatAgentRef() *agent.ChatAgent {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	return s.chatAgent
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	s.registerSideRoutes(mux)

	// Auth routes — exempt from JWT check (handled in requireAuth)
	mux.HandleFunc("GET /api/auth/status", s.authStatus)
	mux.HandleFunc("POST /api/auth/init", s.authInit)
	mux.HandleFunc("POST /api/auth/login", s.authLogin)
	mux.HandleFunc("POST /api/auth/change-password", s.authChangePassword)

	// 세션 관리(감사 B1) — 기본적으로 전역 JWT 인증 + 폐기 검사 사용
	mux.HandleFunc("POST /api/sessions/revoke-all", s.sessionRevokeAll)
	mux.HandleFunc("POST /api/sessions/revoke-current", s.sessionRevokeCurrent)

	mux.HandleFunc("GET /api/health", s.health)
	mux.HandleFunc("GET /api/stats", s.stats)
	mux.HandleFunc("GET /api/logs", s.getLogs)
	mux.HandleFunc("GET /api/logs/history", s.getLogsHistory)
	mux.HandleFunc("GET /api/logs/stream", s.streamLogs)

	// 페이지 원클릭 업데이트. 기본 JWT 인증을 사용합니다(auth.go는 /api/auth/*와
	// /api/health), 따라서 프로그램 자체를 변경하는 이 인터페이스들은 자연히 로그인이 필요합니다.
	mux.HandleFunc("GET /api/update/check", s.updateCheck)
	mux.HandleFunc("POST /api/update/apply", s.updateApply)
	mux.HandleFunc("POST /api/update/rollback", s.updateRollback)
	mux.HandleFunc("POST /api/update/proxy-test", s.updateProxyTest)
	mux.HandleFunc("GET /api/update/stream", s.updateStream)

	mux.HandleFunc("GET /api/tasks", s.listTasks)
	mux.HandleFunc("POST /api/tasks", s.createTask)
	mux.HandleFunc("GET /api/task-categories", s.pgListTaskCategories)
	mux.HandleFunc("POST /api/task-categories", s.pgCreateTaskCategory)
	mux.HandleFunc("PATCH /api/task-categories/{id}", s.pgRenameTaskCategory)
	mux.HandleFunc("DELETE /api/task-categories/{id}", s.pgDeleteTaskCategory)
	mux.HandleFunc("POST /api/tasks/category/batch", s.updateTasksCategoryBatch)
	mux.HandleFunc("GET /api/task-templates", s.pgListTaskTemplates)
	mux.HandleFunc("POST /api/task-templates", s.pgCreateTaskTemplate)
	mux.HandleFunc("PATCH /api/task-templates/{id}", s.pgUpdateTaskTemplate)
	mux.HandleFunc("DELETE /api/task-templates/{id}", s.pgDeleteTaskTemplate)
	mux.HandleFunc("GET /api/tasks/{id}", s.getTask)
	mux.HandleFunc("GET /api/tasks/{id}/egress", s.taskEgress)                     // issue #39: 읽기 전용 이그레스 영수증
	mux.HandleFunc("GET /api/tasks/{id}/program-profile", s.getTaskProgramProfile) // v0.4.112
	mux.HandleFunc("PUT /api/tasks/{id}/program-profile", s.putTaskProgramProfile) // v0.4.112
	mux.HandleFunc("PATCH /api/tasks/{id}", s.updateTaskMetadata)
	mux.HandleFunc("PATCH /api/tasks/{id}/category", s.updateTaskCategory)
	// 작업 수준 자산 차단/허용 규칙
	mux.HandleFunc("GET /api/tasks/{id}/intercept-rules", s.taskInterceptListRules)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules", s.taskInterceptCreateRule)
	mux.HandleFunc("PUT /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/tasks/{id}/intercept-rules/{rid}", s.taskInterceptDeleteRule)
	mux.HandleFunc("POST /api/tasks/{id}/intercept-rules/{rid}/toggle", s.taskInterceptToggleRule)
	mux.HandleFunc("POST /api/tasks/control/batch", s.controlTasksBatch)
	mux.HandleFunc("POST /api/tasks/batch", s.createTasksBatch)
	mux.HandleFunc("GET /api/sidebar-status", s.sidebarStatus)
	mux.HandleFunc("GET /api/tasks/{id}/plan-review", s.planReviewGet)
	mux.HandleFunc("POST /api/tasks/{id}/plan-review", s.planReviewCreate)

	// WebShell 대장(S2): 수동 등록/실행/생존 확인/편집/감사, 전부 기본 JWT 인증 사용.
	mux.HandleFunc("GET /api/webshells", s.listWebshells)
	mux.HandleFunc("POST /api/webshells", s.createWebshell)
	mux.HandleFunc("POST /api/webshells/probe-all", s.probeAllWebshells)
	mux.HandleFunc("PUT /api/webshells/{id}", s.updateWebshell)
	mux.HandleFunc("DELETE /api/webshells/{id}", s.deleteWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/exec", s.execWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/probe", s.probeWebshell)
	mux.HandleFunc("POST /api/webshells/{id}/register-asset", s.registerWebshellAsset)
	mux.HandleFunc("GET /api/webshells/{id}/audit", s.webshellAudit)
	mux.HandleFunc("GET /api/task-archives", s.listTaskArchives)
	mux.HandleFunc("GET /api/task-archives/{id}", s.getTaskArchive)
	mux.HandleFunc("POST /api/tasks/{id}/archive", s.queueTaskArchive)
	mux.HandleFunc("POST /api/tasks/archive/batch", s.queueTaskArchivesBatch)
	mux.HandleFunc("POST /api/task-archives/{id}/restore", s.queueTaskArchiveRestore)
	mux.HandleFunc("POST /api/task-archives/restore/batch", s.restoreTaskArchivesBatch)
	mux.HandleFunc("DELETE /api/task-archives/{id}", s.queueTaskArchiveDelete)
	mux.HandleFunc("POST /api/task-archives/delete/batch", s.deleteTaskArchivesBatch)
	mux.HandleFunc("GET /api/tasks/{id}/coverage", s.taskCoverage)
	mux.HandleFunc("GET /api/tasks/{id}/retest-candidates", s.taskRetestCandidates) // 일괄 재테스트 후보 + 최신 재테스트 상태(v0.4.27)
	mux.HandleFunc("GET /api/tasks/{id}/coverage-graph", s.taskCoverageGraph)
	mux.HandleFunc("GET /api/tasks/{id}/asset-refs", s.taskAssetRefs)
	mux.HandleFunc("POST /api/tasks/{id}/assets", s.attachTaskAssets)
	mux.HandleFunc("DELETE /api/tasks/{id}/assets/{assetID}", s.detachTaskAsset)
	mux.HandleFunc("GET /api/tasks/{id}/intent-assets", s.taskIntentAssets)

	// 워크스페이스 파일 관리자(workDir 대상)
	mux.HandleFunc("GET /api/workspace/list", s.wsList)
	mux.HandleFunc("GET /api/workspace/read", s.wsRead)
	mux.HandleFunc("POST /api/workspace/write", s.wsWrite)
	mux.HandleFunc("POST /api/workspace/mkdir", s.wsMkdir)
	mux.HandleFunc("DELETE /api/workspace/delete", s.wsDelete)
	mux.HandleFunc("GET /api/workspace/download", s.wsDownload)
	mux.HandleFunc("POST /api/workspace/upload", s.wsUpload)
	mux.HandleFunc("GET /api/tasks/{id}/scope", s.taskScopeList)
	mux.HandleFunc("POST /api/tasks/{id}/scope", s.taskScopeAdd)
	mux.HandleFunc("DELETE /api/tasks/{id}/scope/{sid}", s.taskScopeDelete)
	mux.HandleFunc("GET /api/tasks/{id}/goals", s.listGoals)                       // 목표 관리: 이 작업의 모든 목표를 나열합니다
	mux.HandleFunc("POST /api/tasks/{id}/goals", s.addGoal)                        // 목표 관리: 수동으로 목표 추가(작업 부활)
	mux.HandleFunc("PATCH /api/tasks/{id}/goals/{gid}", s.editGoal)                // 타깃 관리: 타깃 수정(작업 부활)
	mux.HandleFunc("DELETE /api/tasks/{id}/goals/{gid}", s.deleteGoal)             // 대상 관리: 대상 하드 삭제(부활 안 함)
	mux.HandleFunc("GET /api/tasks/{id}/constraints", s.listConstraints)           // 제약 관리: 이 작업의 작업 제약을 나열
	mux.HandleFunc("POST /api/tasks/{id}/constraints", s.addConstraint)            // 제약 관리: 제약 추가(planner에 알리지 않음)
	mux.HandleFunc("PATCH /api/tasks/{id}/constraints/{cid}", s.editConstraint)    // 제약 관리: 제약 수정
	mux.HandleFunc("DELETE /api/tasks/{id}/constraints/{cid}", s.deleteConstraint) // 제약 관리: 제약 삭제
	mux.HandleFunc("POST /api/tasks/{id}/control", s.control)
	mux.HandleFunc("POST /api/tasks/{id}/restart", s.restartTask)     // 시간 초과 작업 재시작(issue #110: timeout → running 이어서 실행)
	mux.HandleFunc("POST /api/tasks/{id}/autopilot", s.taskAutopilot) // 원클릭 자율 진행(스위치 + 선택적 복구)
	mux.HandleFunc("PUT /api/tasks/{id}/llm", s.updateTaskLLMProfiles)
	mux.HandleFunc("GET /api/tasks/{id}/llm/resolution", s.taskLLMResolutionHandler)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/control", s.controlIntent)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/messages", s.sendWorkerMessage)
	mux.HandleFunc("POST /api/tasks/{id}/intents/{iid}/rerun", s.rerunIntent)    // blocked/exhausted/stopped 의도 하나를 재실행
	mux.HandleFunc("POST /api/tasks/{id}/intents/rerun-blocked", s.rerunBlocked) // 이 작업의 모든 blocked 의도를 일괄 재실행
	mux.HandleFunc("POST /api/active", s.setActive)

	mux.HandleFunc("GET /api/version", s.version)
	mux.HandleFunc("GET /api/llm", s.getLLM)
	mux.HandleFunc("POST /api/llm", s.setLLM)
	mux.HandleFunc("POST /api/llm/test", s.testLLM)

	// asset system
	mux.HandleFunc("GET /api/assets", s.listAssets)
	mux.HandleFunc("GET /api/assets/counts", s.assetCounts)
	mux.HandleFunc("POST /api/assets", s.insertAssets)
	mux.HandleFunc("DELETE /api/assets", s.deleteAssets)

	// company system
	mux.HandleFunc("GET /api/companies", s.listCompanies)
	mux.HandleFunc("POST /api/companies", s.createCompany)
	mux.HandleFunc("GET /api/companies/{id}", s.getCompany)
	mux.HandleFunc("DELETE /api/companies/{id}", s.deleteCompany)
	mux.HandleFunc("POST /api/companies/{id}/scope", s.addCompanyScope)
	mux.HandleFunc("POST /api/companies/reattribute", s.reattribute)

	mux.HandleFunc("GET /api/exploration/frontier", s.frontier)
	mux.HandleFunc("GET /api/exploration/findings", s.findings)
	mux.HandleFunc("GET /api/exploration/findings/groups", s.findingGroups)
	mux.HandleFunc("GET /api/exploration/findings/asset-tree", s.findingAssetTree)
	mux.HandleFunc("GET /api/exploration/findings/stats", s.findingStats)
	mux.HandleFunc("GET /api/exploration/findings/export", s.findingsExport)
	s.registerFindingTraffic(mux)
	mux.HandleFunc("GET /api/exploration/findings/{id}", s.getFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/lineage", s.findingLineage)
	mux.HandleFunc("POST /api/exploration/findings/{id}/deepen", s.deepenFinding)
	mux.HandleFunc("GET /api/exploration/findings/{id}/retests", s.listFindingRetests)
	mux.HandleFunc("GET /api/exploration/findings/retests/active", s.listActiveFindingRetests)
	mux.HandleFunc("POST /api/exploration/findings/{id}/retests", s.startFindingRetest)
	mux.HandleFunc("PATCH /api/exploration/findings/{id}", s.patchFinding)
	mux.HandleFunc("DELETE /api/exploration/findings/{id}", s.deleteFinding)
	mux.HandleFunc("GET /api/exploration/intents", s.intents)
	mux.HandleFunc("GET /api/exploration/graph", s.explorationGraph)
	mux.HandleFunc("GET /api/exploration/nodes", s.explorationNodes)
	mux.HandleFunc("GET /api/exploration/activity", s.activity)
	mux.HandleFunc("GET /api/exploration/activity/history", s.activityHistory)
	mux.HandleFunc("GET /api/exploration/main-sessions", s.mainSessions)
	mux.HandleFunc("POST /api/exploration/main-session/new", s.newMainSession)
	mux.HandleFunc("GET /api/exploration/activity/stream", s.streamActivity)
	mux.HandleFunc("GET /api/exploration/activity/{seq}", s.activityDetail)
	mux.HandleFunc("GET /api/exploration/tokens", s.tokenStats)
	mux.HandleFunc("GET /api/tokens/daily", s.tokenDailyStats)
	mux.HandleFunc("GET /api/tokens/conversations", s.conversationTokens)
	mux.HandleFunc("GET /api/tokens/usage", s.pgUsageStats)            // 전역 llm_usage 집계(대시보드 신버전 뷰)
	mux.HandleFunc("GET /api/tokens/cost", s.pgUsageCost)              // 비용 추정(내장 참고 가격, ?task=로 단일 작업 확인)
	mux.HandleFunc("POST /api/tasks/{id}/auth-check", s.taskAuthCheck) // 로그인 자격 증명 자체 점검(실제 로그인 요청을 한 번 전송)
	// 작업 수준 다중 역할 자격 증명 풀(#24): 비밀은 DB에만 저장하고; 목록에는 has_* 표시만 반환한다.
	mux.HandleFunc("GET /api/tasks/{id}/credentials", s.pgTaskCredentials)
	mux.HandleFunc("POST /api/tasks/{id}/credentials", s.pgCreateTaskCredential)
	mux.HandleFunc("PUT /api/tasks/{id}/credentials/{cid}", s.pgUpdateTaskCredential)
	mux.HandleFunc("DELETE /api/tasks/{id}/credentials/{cid}", s.pgDeleteTaskCredential)
	mux.HandleFunc("POST /api/tasks/{id}/credentials/{cid}/check", s.pgCheckTaskCredential)
	// 증거 첨부(v0.5.0): 목록 / 단일 파일 다운로드 / 증거 패키지 zip.
	mux.HandleFunc("GET /api/tasks/{id}/artifacts", s.listTaskArtifacts)
	mux.HandleFunc("PATCH /api/tasks/{id}/artifacts/{aid}", s.patchTaskArtifact)    // 귀속 변경(작업 수준 ↔ 취약점)
	mux.HandleFunc("DELETE /api/tasks/{id}/artifacts/{aid}", s.deleteTaskArtifact)  // 첨부 파일 삭제(#50: 할당량 해제)
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/scan", s.scanTaskArtifacts)      // 이력 디렉터리 보충 등록
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/auto-bind", s.autoBindArtifacts) // 지능형 연관(v0.4.42)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/export", s.exportTaskArtifacts)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}", s.serveTaskArtifact)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}/preview/{page}", s.serveArtifactPreview)
	mux.HandleFunc("GET /api/tasks/{id}/artifacts/{aid}/data-preview", s.serveArtifactDataPreview) // 데이터 파일 온라인 보기(v0.4.41)
	mux.HandleFunc("POST /api/tasks/{id}/artifacts/{aid}/preview", s.regenerateArtifactPreview)

	mux.HandleFunc("GET /api/audit", s.getAudit)
	mux.HandleFunc("POST /api/gc", s.gc)
	mux.HandleFunc("GET /api/traffic", s.getTraffic)
	mux.HandleFunc("GET /api/traffic/hosts", s.getTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic", s.deleteTraffic)
	mux.HandleFunc("DELETE /api/traffic/hosts", s.deleteTrafficHosts)
	mux.HandleFunc("DELETE /api/traffic/all", s.deleteAllTraffic)
	mux.HandleFunc("GET /api/traffic/retention", s.getTrafficRetention)
	mux.HandleFunc("POST /api/traffic/retention", s.runTrafficRetentionHandler)
	mux.HandleFunc("GET /api/cleanup/jobs", s.listCleanupJobs)
	mux.HandleFunc("POST /api/cleanup/jobs/{id}/retry", s.retryCleanupJob)
	mux.HandleFunc("GET /api/traffic/exchange", s.getTrafficExchange)
	mux.HandleFunc("GET /api/traffic/blob", s.getTrafficBlob)
	mux.HandleFunc("GET /api/commands", s.pgListCommands)
	mux.HandleFunc("GET /api/commands/stats", s.pgToolStats) // 도구별 호출 횟수 집계
	mux.HandleFunc("GET /api/llm/records", s.pgListLLMRecords)
	mux.HandleFunc("DELETE /api/llm/records", s.pgDeleteLLMRecords)
	mux.HandleFunc("GET /api/llm/records/tasks", s.pgLLMTasks)
	mux.HandleFunc("GET /api/llm/records/by-model", s.pgTokenByModel) // 모델별로 이 작업의 token 사용량을 집계
	mux.HandleFunc("GET /api/llm/records/{id}", s.pgGetLLMRecord)
	// 진단 패키지: GET으로 zip 다운로드(설정/작업/의도/궤적/로그/트래픽/프록시 실행 상태; 트래픽 본문과 자격 증명 미포함)
	mux.HandleFunc("GET /api/diagnostics/export", s.handleDiagnosticsExport)
	mux.HandleFunc("GET /api/settings", s.getSettings)
	mux.HandleFunc("PUT /api/settings", s.putSettings)
	// 리소스 적응: 용량/계획/근거, 자동/수동, 임계값 및 수동 재정의.
	mux.HandleFunc("GET /api/resource", s.resourceGet)
	mux.HandleFunc("PUT /api/resource", s.resourcePut)
	mux.HandleFunc("POST /api/resource/retune", s.resourceRetune)
	// 내장 HTTPS 및 인증서 관리.
	mux.HandleFunc("GET /api/tls/status", s.tlsStatus)
	mux.HandleFunc("PUT /api/tls/settings", s.tlsSaveSettings)
	mux.HandleFunc("POST /api/tls/import", s.tlsImport)
	mux.HandleFunc("POST /api/tls/selfsigned", s.tlsSelfSigned)
	mux.HandleFunc("POST /api/tls/acme", s.tlsACMECreate)
	mux.HandleFunc("POST /api/tls/acme/cancel", s.tlsACMECancel)
	mux.HandleFunc("GET /api/tls/ca.pem", s.tlsCA)
	mux.HandleFunc("POST /api/tls/restart", s.tlsRestart)
	// 취약점 IM 푸시. 채널은 '다중 인스턴스 + 개별 필터 규칙' 리소스이므로 별도 그룹으로 분리
	// REST 인터페이스이며, 평평한 /api/settings 키-값에 넣는 것이 아닙니다.
	mux.HandleFunc("GET /api/notify/meta", s.notifyMeta)
	mux.HandleFunc("GET /api/notify/channels", s.notifyListChannels)
	mux.HandleFunc("POST /api/notify/channels", s.notifyCreateChannel)
	mux.HandleFunc("PATCH /api/notify/channels/{id}", s.notifyUpdateChannel)
	mux.HandleFunc("DELETE /api/notify/channels/{id}", s.notifyDeleteChannel)
	mux.HandleFunc("POST /api/notify/channels/{id}/test", s.notifyTestChannel)
	mux.HandleFunc("GET /api/notify/deliveries", s.notifyListDeliveries)
	mux.HandleFunc("POST /api/notify/deliveries/{id}/retry", s.notifyRetryDelivery)
	mux.HandleFunc("GET /api/vulnintel/status", s.vulnintelStatus)
	mux.HandleFunc("PUT /api/vulnintel/config", s.vulnintelSaveConfig)
	mux.HandleFunc("POST /api/vulnintel/sync", s.vulnintelSyncNow)
	mux.HandleFunc("POST /api/vulnintel/sync/cancel", s.vulnintelSyncCancel)
	mux.HandleFunc("POST /api/vulnintel/probe", s.vulnintelProbe)
	// 지식 베이스(KB v2): 관리 페이지 목록/통계/facets + 검색 품질 요약.
	mux.HandleFunc("GET /api/knowledge", s.kbList)
	mux.HandleFunc("POST /api/knowledge", s.kbCreate)
	mux.HandleFunc("GET /api/knowledge/stats", s.kbStats)
	mux.HandleFunc("GET /api/knowledge/facets", s.kbFacets)
	mux.HandleFunc("GET /api/knowledge/retrieval-stats", s.kbRetrievalStats)
	mux.HandleFunc("PATCH /api/knowledge/{id}", s.kbUpdate)
	mux.HandleFunc("DELETE /api/knowledge/{id}", s.kbDelete)
	mux.HandleFunc("GET /api/proxypool", s.proxyPoolGet)
	mux.HandleFunc("PUT /api/proxypool", s.proxyPoolPut)
	mux.HandleFunc("POST /api/proxypool/bulk", s.proxyPoolBulk)
	mux.HandleFunc("POST /api/proxypool/check", s.proxyPoolCheck)
	mux.HandleFunc("POST /api/proxypool/detect-local", s.proxyPoolDetectLocal)
	mux.HandleFunc("POST /api/proxypool/subscription/fetch", s.proxyPoolSubscriptionFetch)
	mux.HandleFunc("GET /api/proxypool/mihomo", s.proxyPoolMihomoStatus)
	mux.HandleFunc("GET /api/proxypool/mihomo/config", s.proxyPoolMihomoConfig)
	mux.HandleFunc("POST /api/proxypool/mihomo/install", s.proxyPoolMihomoInstall)
	mux.HandleFunc("POST /api/proxypool/mihomo/start", s.proxyPoolMihomoStart)
	mux.HandleFunc("POST /api/proxypool/mihomo/delays", s.proxyPoolMihomoDelays)
	mux.HandleFunc("POST /api/proxypool/mihomo/stop", s.proxyPoolMihomoStop)
	// SSH 점프 호스트 출구: 점프 호스트 등록 → 로컬 SOCKS5 → 진입 주소를 프록시 풀에 추가.
	mux.HandleFunc("GET /api/egress/ssh", s.listSSHProviders)
	mux.HandleFunc("POST /api/egress/ssh", s.createSSHProvider)
	mux.HandleFunc("DELETE /api/egress/ssh/{id}", s.deleteSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/start", s.startSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/stop", s.stopSSHProvider)
	mux.HandleFunc("POST /api/egress/ssh/{id}/use", s.useSSHProvider)
	mux.HandleFunc("POST /api/settings/web-search/test", s.testWebSearch)
	mux.HandleFunc("GET /api/report", s.getReport)
	mux.HandleFunc("GET /api/report/export", s.exportTaskDocx)
	mux.HandleFunc("GET /api/findings/{id}/export", s.exportFindingDocx)
	mux.HandleFunc("GET /api/findings/{id}/regression", s.findingRegression)
	mux.HandleFunc("POST /api/findings/{id}/regression/check", s.checkFindingRegression)
	mux.HandleFunc("GET /api/tools/inventory", s.toolsInventory)
	// 호스트 환경: 점검(원클릭 설치 가능성 포함) + 원클릭 설치(권한 도우미 pojun-hostd 경유)
	mux.HandleFunc("GET /api/hostenv/status", s.hostenvStatus)
	mux.HandleFunc("PUT /api/hostenv/sources", s.hostenvSaveSources)
	mux.HandleFunc("GET /api/c2/config", s.c2ConfigGet)
	mux.HandleFunc("PUT /api/c2/config", s.c2ConfigPut)
	mux.HandleFunc("GET /api/listeners", s.listenerList)
	mux.HandleFunc("POST /api/listeners", s.listenerStart)
	mux.HandleFunc("GET /api/listeners/{name}", s.listenerSessions)
	mux.HandleFunc("POST /api/listeners/{name}/stop", s.listenerStop)
	// 네이티브 C2(스크립트 임플란트): 리스너/페이로드/세션/작업/승인/이벤트. beacon 엔드포인트는 없음
	// 이 라우트 그룹(리스너가 직접 수신하는 포트)에서 여기는 모두 관리자 JWT 인터페이스다.
	mux.HandleFunc("GET /api/c2n/listeners", s.c2ListListeners)
	mux.HandleFunc("POST /api/c2n/listeners", s.c2CreateListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/start", s.c2StartListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/stop", s.c2StopListener)
	mux.HandleFunc("DELETE /api/c2n/listeners/{id}", s.c2DeleteListener)
	mux.HandleFunc("POST /api/c2n/listeners/{id}/payload", s.c2GeneratePayload)
	mux.HandleFunc("GET /api/c2n/sessions", s.c2ListSessions)
	mux.HandleFunc("POST /api/c2n/sessions/{id}/approve", s.c2SessionApprove)
	mux.HandleFunc("GET /api/c2n/sessions/{id}/tasks", s.c2SessionTasks)
	mux.HandleFunc("POST /api/c2n/sessions/{id}/tasks", s.c2SessionTasks)
	mux.HandleFunc("POST /api/c2n/tasks/{id}/approve", s.c2TaskApprove)
	mux.HandleFunc("POST /api/c2n/tasks/{id}/cancel", s.c2TaskCancel)
	mux.HandleFunc("GET /api/c2n/events", s.c2ListEvents)
	// Payload Lab: 템플릿/인코딩/해시/자체 검사; 파일만 생성하고 실행하거나 자동 전송하지 않음.
	mux.HandleFunc("GET /api/payload-lab/templates", s.payloadLabTemplates)
	mux.HandleFunc("POST /api/payload-lab/build", s.payloadLabBuild)
	mux.HandleFunc("GET /api/payload-lab/builds", s.payloadLabBuilds)
	mux.HandleFunc("GET /api/payload-lab/builds/{id}/download", s.payloadLabDownload)
	mux.HandleFunc("POST /api/payload-lab/scan", s.payloadLabScan)
	mux.HandleFunc("POST /api/hostenv/install", s.hostenvInstall)
	mux.HandleFunc("POST /api/hostenv/install-batch", s.hostenvInstallBatch)
	mux.HandleFunc("GET /api/hostenv/jobs/{id}", s.hostenvJob)
	mux.HandleFunc("POST /api/hostenv/jobs/{id}/cancel", s.hostenvCancel)
	mux.HandleFunc("POST /api/hostenv/proxy-check", s.hostenvProxyCheck)
	// AI 환경 복구(issue #104): 전역 hostfix 세션의 멱등 진입점; 메시지 전송 재사용
	// /api/conversations/{id}/messages 기존 경로.
	mux.HandleFunc("GET /api/hostenv/fix", s.hostFixGet)
	mux.HandleFunc("POST /api/hostenv/fix", s.hostFixCreate)
	mux.HandleFunc("GET /api/chat/mentions", s.searchChatMentions)
	mux.HandleFunc("POST /api/chat", s.chat)
	mux.HandleFunc("POST /api/chat/upload", s.chatUpload) // 방식1 파일 업로드: 세션/태스크 작업 디렉터리 uploads/에 저장
	mux.HandleFunc("GET /api/tasks/{id}/chat/status", s.taskChatStatus)
	mux.HandleFunc("POST /api/tasks/{id}/chat/stop", s.stopChat)

	// --- 관리 백엔드 API (PostgreSQL 데이터 소스; 신버전 데이터베이스 및 관리 백엔드 방안) ---
	mux.HandleFunc("DELETE /api/tasks/{id}", s.pgDeleteTask)
	// Agents
	// conversations (chat page)
	mux.HandleFunc("GET /api/conversations", s.pgListConversations)
	mux.HandleFunc("POST /api/conversations", s.pgCreateConversation)
	mux.HandleFunc("POST /api/conversations/delete/batch", s.pgDeleteConversationsBatch)
	mux.HandleFunc("PATCH /api/conversations/{id}", s.pgRenameConversation)
	mux.HandleFunc("PATCH /api/conversations/{id}/profile", s.pgUpdateConversation)
	mux.HandleFunc("DELETE /api/conversations/{id}", s.pgDeleteConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages", s.pgConversationMessages)
	mux.HandleFunc("POST /api/conversations/{id}/messages", s.pgSendConversationMessage)
	mux.HandleFunc("POST /api/conversations/{id}/stop", s.pgStopConversation)
	mux.HandleFunc("GET /api/conversations/{id}/messages/{seq}", s.pgConversationMsgDetail)

	mux.HandleFunc("GET /api/agents", s.pgListAgents)
	mux.HandleFunc("POST /api/agents", s.pgCreateAgent)
	mux.HandleFunc("GET /api/agents/{key}", s.pgGetAgent)
	mux.HandleFunc("PATCH /api/agents/{key}", s.pgUpdateAgent)
	mux.HandleFunc("DELETE /api/agents/{key}", s.pgDeleteAgent)
	mux.HandleFunc("PUT /api/agents/{key}/config", s.pgSaveAgentConfig)
	mux.HandleFunc("PUT /api/agents/{key}/prompt", s.pgSavePrompt)
	mux.HandleFunc("POST /api/agents/{key}/prompt/reset", s.pgResetPrompt)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup", s.pgSaveWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/reset", s.pgResetWrapup)
	mux.HandleFunc("PUT /api/agents/{key}/wrapup/task-timeout", s.pgSaveTaskTimeoutWrapup)
	mux.HandleFunc("POST /api/agents/{key}/wrapup/task-timeout/reset", s.pgResetTaskTimeoutWrapup)
	mux.HandleFunc("GET /api/agents/{key}/triggers", s.pgListTriggers)
	mux.HandleFunc("POST /api/agents/{key}/triggers", s.pgCreateTrigger)
	mux.HandleFunc("PATCH /api/triggers/{id}", s.pgUpdateTrigger)
	mux.HandleFunc("DELETE /api/triggers/{id}", s.pgDeleteTrigger)
	mux.HandleFunc("GET /api/agents/{key}/prompts", s.pgListPromptVersions)
	mux.HandleFunc("GET /api/agents/{key}/variables", s.pgPromptVars)
	mux.HandleFunc("POST /api/agents/{key}/prompt/preview", s.pgPreviewPrompt)
	mux.HandleFunc("GET /api/agents/{key}/prompt/chain", s.pgAgentPromptChain)
	mux.HandleFunc("GET /api/agents/{key}/llm-effort-overrides", s.pgAgentEffortOverrides)
	mux.HandleFunc("PUT /api/agents/{key}/llm-effort-overrides/{profile_id}", s.pgSaveAgentEffortOverride)
	mux.HandleFunc("DELETE /api/agents/{key}/llm-effort-overrides/{profile_id}", s.pgDeleteAgentEffortOverride)
	mux.HandleFunc("GET /api/agents/{key}/llm-prompt-overrides", s.pgAgentPromptOverrides)
	mux.HandleFunc("PUT /api/agents/{key}/llm-prompt-overrides/{profile_id}", s.pgSaveAgentPromptOverride)
	mux.HandleFunc("DELETE /api/agents/{key}/llm-prompt-overrides/{profile_id}", s.pgDeleteAgentPromptOverride)
	mux.HandleFunc("GET /api/agents/{key}/llm-route", s.pgAgentLLMRoute)
	mux.HandleFunc("GET /api/agents/{key}/visibility", s.pgGetAgentVisibility)
	mux.HandleFunc("PUT /api/agents/{key}/visibility", s.pgSetAgentVisibility)
	// 내장 도구 카탈로그(설명/매개변수 기본값은 변경 가능, agent별 바인딩; key와 handler는 코드 계층에 있음)
	mux.HandleFunc("GET /api/tools", s.pgListTools)
	mux.HandleFunc("PUT /api/tools/{key}", s.pgUpdateTool)
	mux.HandleFunc("POST /api/tools/custom", s.pgCreateCustomTool)
	mux.HandleFunc("POST /api/tools/custom/test", s.pgTestCustomTool)
	mux.HandleFunc("PUT /api/tools/custom/{key}", s.pgUpdateCustomTool)
	mux.HandleFunc("DELETE /api/tools/custom/{key}", s.pgDeleteCustomTool)
	mux.HandleFunc("POST /api/settings/python/detect", s.pgDetectPython)
	mux.HandleFunc("POST /api/tools/{key}/reset", s.pgResetTool)
	// MCP CRUD
	mux.HandleFunc("GET /api/mcp", s.pgListMCP)
	mux.HandleFunc("POST /api/mcp", s.pgSaveMCP)
	mux.HandleFunc("DELETE /api/mcp/{id}", s.pgDeleteMCP)
	mux.HandleFunc("GET /api/mcp/{id}/tools", s.pgMCPTools)
	mux.HandleFunc("POST /api/mcp/{id}/refresh", s.pgRefreshMCP)
	// 자산 동기화 — ScopeSentry 데이터 소스
	mux.HandleFunc("GET /api/sync/scopesentry/status", s.syncSSStatus)
	mux.HandleFunc("POST /api/sync/scopesentry/datasource", s.syncSSDatasource)
	mux.HandleFunc("GET /api/sync/scopesentry/projects", s.syncSSProjects)
	mux.HandleFunc("GET /api/sync/scopesentry/tasks", s.syncSSTasks)
	mux.HandleFunc("POST /api/sync/scopesentry/sync", s.syncSSRun)
	// Skill CRUD (파일 시스템)
	mux.HandleFunc("GET /api/skills", s.fsListSkills)
	mux.HandleFunc("POST /api/skills", s.fsCreateSkill)
	mux.HandleFunc("POST /api/skills/upload", s.fsUploadSkill)
	mux.HandleFunc("DELETE /api/skills/{name}", s.fsDeleteSkill)
	mux.HandleFunc("GET /api/skills/missing", s.fsMissingSkills)   // 미스(호출하려 했지만 존재하지 않음)된 skill 이름
	mux.HandleFunc("GET /api/skills/{name}/usage", s.fsSkillUsage) // 단일 skill의 최근 호출
	mux.HandleFunc("PUT /api/skills/{name}/meta", s.fsUpdateSkillMeta)
	mux.HandleFunc("POST /api/skills/{name}/dirs", s.fsCreateDir)
	mux.HandleFunc("GET /api/skills/{name}/files", s.fsListFiles)
	// {file...} captures path segments including slashes (e.g. scripts/extract.py)
	mux.HandleFunc("GET /api/skills/{name}/files/{file...}", s.fsReadFile)
	mux.HandleFunc("PUT /api/skills/{name}/files/{file...}", s.fsWriteFile)
	mux.HandleFunc("DELETE /api/skills/{name}/files/{file...}", s.fsDeletePath)
	// MCP 리소스 측 가시성(더 구체적인 skill 라우트가 우선 매칭됨)
	mux.HandleFunc("GET /api/visibility/{kind}/{id}", s.pgResourceVisibility)
	mux.HandleFunc("POST /api/visibility/toggle", s.pgToggleVisibility)
	// Skill 가시성(이름 기준, 더 구체적이며 위의 와일드카드 라우팅보다 우선)
	mux.HandleFunc("GET /api/visibility/skill/{name}", s.pgSkillVisibility)
	mux.HandleFunc("POST /api/visibility/skill/toggle", s.pgToggleSkillVisibility)
	// LLM 다중 profile
	mux.HandleFunc("GET /api/llm/profiles", s.pgListProfiles)
	mux.HandleFunc("POST /api/llm/profiles", s.pgSaveProfile)
	mux.HandleFunc("POST /api/llm/vision-probe", s.llmVisionProbe)
	mux.HandleFunc("DELETE /api/llm/profiles/{id}", s.pgDeleteProfile)
	mux.HandleFunc("POST /api/llm/profiles/active", s.pgActivateProfile)
	mux.HandleFunc("GET /api/llm/retry-policy", s.pgGetLLMRetryPolicy)
	mux.HandleFunc("POST /api/llm/retry-policy", s.pgSaveLLMRetryPolicy)
	mux.HandleFunc("GET /api/llm/pool", s.pgLLMPoolStatus)
	mux.HandleFunc("POST /api/llm/pool/reset", s.pgLLMPoolReset)
	mux.HandleFunc("POST /api/llm/models", s.pgListModels)
	// LLM 쿼터 카드(v0.11 이식): 공급자 플랜/잔액을 읽기 전용으로 표시하며, 조회 실패는 카드 문구에만 영향을 준다.
	mux.HandleFunc("GET /api/llm/quotas", s.listLLMQuotas)
	mux.HandleFunc("POST /api/llm/quotas/refresh", s.refreshAllLLMQuotas)
	mux.HandleFunc("POST /api/llm/profiles/{id}/quota", s.saveLLMQuota)
	mux.HandleFunc("POST /api/llm/profiles/{id}/quota/refresh", s.refreshLLMQuotaHandler)
	// 벤더 지식 계층(v0.4.91 구성 리팩터링, 읽기 전용 증분): 프리셋 목록 / 모델 메타데이터 추론 / 연결 트리아지
	mux.HandleFunc("GET /api/llm/presets", s.llmPresets)
	mux.HandleFunc("GET /api/llm/model-meta", s.llmModelMeta)
	mux.HandleFunc("POST /api/llm/check", s.llmCheck)
	// Base URL 정규화 안내 및 자동 탐지(저장 전 즉시 안내 / 저장 후 실측하여 다시 기록).
	mux.HandleFunc("POST /api/llm/url-hint", s.llmURLHint)
	mux.HandleFunc("POST /api/llm/probe", s.llmProbe)

	// 차단 규칙 관리
	mux.HandleFunc("GET /api/intercept/rules", s.interceptListRules)
	mux.HandleFunc("POST /api/intercept/rules", s.interceptCreateRule)
	mux.HandleFunc("PUT /api/intercept/rules/{id}", s.interceptUpdateRule)
	mux.HandleFunc("DELETE /api/intercept/rules/{id}", s.interceptDeleteRule)
	mux.HandleFunc("POST /api/intercept/rules/{id}/toggle", s.interceptToggleRule)

	// 자산 차단 규칙 관리(전역 블랙리스트: 도메인/IP/URL/CIDR)
	mux.HandleFunc("GET /api/asset-intercept/rules", s.assetInterceptListRules)
	mux.HandleFunc("POST /api/asset-intercept/rules", s.assetInterceptCreateRule)
	mux.HandleFunc("PUT /api/asset-intercept/rules/{id}", s.assetInterceptUpdateRule)
	mux.HandleFunc("DELETE /api/asset-intercept/rules/{id}", s.assetInterceptDeleteRule)
	mux.HandleFunc("POST /api/asset-intercept/rules/{id}/toggle", s.assetInterceptToggleRule)

	mux.HandleFunc("GET /api/intercept/pending", s.interceptListPending)
	mux.HandleFunc("GET /api/intercept/pending/{id}", s.interceptGetOne)
	mux.HandleFunc("POST /api/intercept/pending/{id}/decide", s.interceptDecide)
	mux.HandleFunc("GET /api/intercept/history", s.interceptHistory)
	mux.HandleFunc("GET /api/intercept/history/{id}", s.interceptDetail)
	mux.HandleFunc("GET /api/intercept/history/{id}/execution", s.interceptExecution)
	mux.HandleFunc("GET /api/intercept/task/{taskID}", s.interceptListTaskItems)
	mux.HandleFunc("GET /api/intercept/tool-config", s.interceptGetToolConfig)
	mux.HandleFunc("PUT /api/intercept/tool-config", s.interceptSetToolConfig)
	mux.HandleFunc("GET /api/intercept/judge", s.interceptGetJudgeConfig)
	mux.HandleFunc("PUT /api/intercept/judge", s.interceptSetJudgeConfig)
	mux.HandleFunc("GET /api/intercept/judge/usage", s.interceptJudgeUsage) // 폴백 승인 누적 token 사용량

	// /api/* goes through CORS + JWT; everything else is served by the embedded
	// frontend (public — auth is enforced client-side and on the API). With the
	// no-embed build the webui handler just 404s (run `next dev` separately).
	api := securityHeaders(limitRequestBody(s.requireAuth(mux)))
	root := http.NewServeMux()
	root.Handle("/api/", api)
	// Register the exact /api path too: otherwise ServeMux answers it with a
	// 301 to /api/ (a cacheable redirect that also turns POST into GET), or the
	// frontend shell swallows it.
	root.Handle("/api", api)
	root.Handle("/", s.webuiHandler())
	return root
}

// --- handlers ---

// health는 **인증되지 않은** 활성 상태 확인 엔드포인트이며, 의도적으로 어떤 신원 정보도 담지 않는다—
// 공인망 배포 시 service 이름과 정확한 버전 번호는 매핑 엔진(FOFA/shodan류)에 가장 쉽게
// body 지문으로 취급하는 내용입니다. 버전 조회는 인증이 필요한 /api/version을 통해 수행됩니다.
func (s *Server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"ok": true, "status": "ok"})
}

// version은 인증된 버전 조회입니다(업데이트 카드가 교체 완료를 폴링하는 데 사용). web_build는 내장 프런트엔드의
// 콘텐츠 다이제스트: 같은 백엔드 버전에서 프런트엔드를 다시 빌드해도 바뀌며, 업데이트 카드와 페이지 자체 점검 모두 이 값을 기준으로 한다.
func (s *Server) version(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"service": "pojun", "version": BuildVersion, "web_build": BuildWeb})
}

func (s *Server) stats(w http.ResponseWriter, r *http.Request) {
	out := map[string]any{}
	out["engine_mode"] = "idle"              // spec enum; overridden below when a task is active
	out["llm_configured"] = s.engine.Ready() // is an LLM provider installed at all
	if tr := s.m.Traffic(); tr != nil {
		c, _ := tr.Count()
		out["traffic"] = c
		out["traffic_enabled"] = true
	}
	if counts, err := s.m.Assets().CountsByType(); err == nil {
		total := 0
		for _, n := range counts {
			total += n
		}
		out["assets"] = total
		out["asset_counts"] = counts
	}

	// resolve the task: explicit ?task=<id> binds to that task (so a detail view
	// never silently follows a globally-changed active task); empty = active.
	taskParam := r.URL.Query().Get("task")
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		if taskParam != "" && taskParam != "active" {
			writeErr(w, 404, "task not found")
			return
		}
		writeJSON(w, 200, out) // no task selected: only global fields
		return
	}
	out["llm_configured"] = s.engine.ReadyFor(t)

	st, _ := t.Store.Stats()
	out["exploration"] = st

	// per-task running state + heartbeat (distinct from "LLM configured").
	intents, _ := t.Store.ListByKind(db.KindIntent, 100000)
	inFlight := 0
	for _, in := range intents {
		if in.State == "running" {
			inFlight++
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 10000)
	goalsMet := 0
	for _, g := range goals {
		if g.State == "met" {
			goalsMet++
		}
	}
	last := s.engine.LastActivity(t.ID)
	paused := s.engine.IsPaused(t.ID)
	activeCalls := s.engine.ActiveLLMCalls(t.ID)
	running := s.engine.ReadyFor(t) && s.engine.Started(t.ID) && !paused
	// A live event-driven engine with no work is healthy idle. Only a persisted
	// running intent without any corresponding LLM call can be considered stalled.
	stalled := running && activeCalls == 0 && inFlight > 0 && last > 0 && time.Now().Unix()-last > 120

	// engine_mode follows the spec enum (exploring|paused|stalled|idle).
	engineMode := "idle"
	switch {
	case paused:
		engineMode = "paused"
	case stalled:
		engineMode = "stalled"
	case running && activeCalls > 0:
		engineMode = "exploring"
	}
	out["engine_mode"] = engineMode

	out["active_task"] = map[string]any{
		"id": t.ID, "description": t.Description, "goal": t.Goal,
		"running":       running,
		"paused":        paused,
		"engine_mode":   engineMode,
		"in_flight":     inFlight,
		"llm_in_flight": activeCalls,
		"last_activity": last,
		"stalled":       stalled,
		"goals_total":   len(goals),
		"goals_met":     goalsMet,
	}
	writeJSON(w, 200, out)
}

func (s *Server) listTasks(w http.ResponseWriter, r *http.Request) {
	active := ""
	if t := s.m.ActiveTask(); t != nil {
		active = t.ID
	}
	list := s.m.List()
	metrics, _ := s.m.PG().TaskListMetricsAll()
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	dtos := make([]TaskDTO, 0, len(list))
	for _, t := range list {
		dto := taskDTO(t, s.resolvedTaskStatus(t))
		applyTaskArchiveBlocker(&dto, archiveBlockers)
		metric := metrics[t.ExpID]
		dto.Tokens = tokenTotalDTO(metric.Tokens)
		// prefer the live in-memory heartbeat (fresher) and fall back to the
		// persisted max activity time (survives restarts) for run-duration display.
		dto.LastActivity = metric.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = metric.Goals.Total
		dto.GoalsMet = metric.Goals.Met
		dto.InFlight = metric.RunningIntents
		dto.OpenIntents = metric.OpenIntents
		dto.Findings = FindingSeverityDTO{
			Critical: metric.Findings.Critical,
			High:     metric.Findings.High,
			Medium:   metric.Findings.Medium,
			Low:      metric.Findings.Low,
		}
		dtos = append(dtos, dto)
	}
	writeJSON(w, 200, map[string]any{"tasks": dtos, "active": active})
}

func (s *Server) resolvedTaskStatus(t *Task) string {
	if t == nil {
		return "created"
	}
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Queued:
		return "queued"
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case t.llmStateSnapshot().FailoverState == "chain_exhausted" && s.engine.Started(t.ID):
		// LLM readiness is an execution dependency, not lifecycle state. Keeping
		// an exhausted task running lets the user edit/reset its chain directly.
		return "running"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	default:
		return "created"
	}
}

func (s *Server) setActive(w http.ResponseWriter, r *http.Request) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if !s.m.SetActive(req.ID) {
		writeErr(w, 404, "task not found")
		return
	}
	// resume the engine for the opened task (idempotent — no-op if already running).
	// 대기 중인 작업: 활성으로만 설정해 조회 가능, 엔진은 시작하지 않음(동시성 상한 유지, reconcile이 보충).
	if t, ok := s.m.Task(req.ID); ok && !t.lifecycleSnapshot().Queued {
		s.engine.Run(s.ctx, t)
	}
	writeJSON(w, 200, map[string]any{"active": req.ID})
}

// taskAutopilot은 단일 작업의 '자율 진행'을 켜고/끕니다.
//
// enabled=true + resume=true는 곧 「원클릭 진행」입니다: 일시 중지/대기 중인 작업이 즉시 복구되고 깨어납니다
// planner; 이미 종료된 작업은 거부합니다(먼저 의도를 다시 실행하거나 새 목표를 추가해 되살려야 함). UI가 하나의 ...을 암시하지 않도록
// 이미 마무리된 작업도 이 버튼으로 수명을 연장할 수 있습니다.
func (s *Server) taskAutopilot(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.m.Task(id)
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Enabled *bool `json:"enabled"`
		Resume  bool  `json:"resume"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Enabled == nil {
		writeErr(w, 400, "enabled는 필수입니다(true|false)")
		return
	}
	ls := t.lifecycleSnapshot()
	if *req.Enabled && req.Resume && isTerminalStatus(ls.Status) {
		writeErr(w, 409, "작업이 종료되었습니다. 의도를 다시 실행하거나 목표를 추가해 복구한 후 자율 진행을 다시 켜세요")
		return
	}
	updated, err := s.m.SetTaskAutopilot(id, *req.Enabled)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	resumed := false
	status := ls.Status
	if updated != nil {
		status = updated.lifecycleSnapshot().Status
		if *req.Enabled {
			if cur := updated.lifecycleSnapshot(); req.Resume && (cur.Paused || cur.Queued) {
				if _, err := s.applyTaskControl(updated, "resume"); err != nil {
					writeErr(w, 409, err.Error())
					return
				}
				resumed = true
				status = updated.lifecycleSnapshot().Status
			}
			updated.Notify() // planner를 깨워 즉시 자율 진행 모드로 계획
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok": true, "autopilot": *req.Enabled, "resumed": resumed, "status": status,
	})
}

// control pauses/resumes a task's autonomous execution (planner + workers).
func (s *Server) control(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	var req struct {
		Action string `json:"action"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" {
		writeErr(w, 400, "action must be pause|resume")
		return
	}
	result, err := s.applyTaskControl(t, req.Action)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// controlIntent pauses, resumes, or cancels one local worker intent. A running
// worker is always stopped before state mutation/cleanup, preventing tool output
// that arrives after the user action from recreating deleted blackboard records.
func (s *Server) controlIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이라 의도를 제어할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)

	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil || iid <= 0 {
		writeErr(w, 400, "bad intent id")
		return
	}
	var req struct {
		Action string `json:"action"`
		Reason string `json:"reason"` // cancel(삭제) 시 필수: 삭제 사유
		Mode   string `json:"mode"`   // cancel 전용: soft(기본, 가짜 삭제) | hard(실제 삭제, 배타적 하위 항목까지 연쇄 제거)
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Action != "pause" && req.Action != "resume" && req.Action != "cancel" {
		writeErr(w, 400, "action must be pause|resume|cancel")
		return
	}

	result, err := s.applyIntentControl(r.Context(), t, iid, req.Action, req.Reason, req.Mode)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, result)
}

// rerunIntent는 성공하지 못한 의도(blocked/exhausted/stopped)를 재실행합니다: 이를 open으로 되돌리고 worker
// 다시 클레임하고 처음부터 다시 실행합니다(그래프에 이미 기록된 fact/finding/asset은 유지); 작업이 이미 종료 상태/일시정지라면 함께 되살립니다.
// 「오류 난 work에서 계속 실행 클릭」에 사용——네트워크/LLM 흔들림으로 blocked 된 후 원클릭 재시도 가능.
func restoreRerunIntent(t *Task, before *db.Node) error {
	if t == nil || before == nil {
		return fmt.Errorf("missing intent rollback snapshot")
	}
	if before.State == "blocked" && before.BlockedReason != "" {
		return t.Store.SetIntentBlockedReason(before.ID, before.BlockedReason)
	}
	return t.Store.SetIntentState(before.ID, before.State)
}

func (s *Server) rerunIntent(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	iid, err := strconv.ParseInt(r.PathValue("iid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "bad intent id")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이어서 의도를 다시 실행할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)
	before, err := t.Store.GetNode(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	reopened, err := t.Store.ReopenIntent(iid)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !reopened {
		writeErr(w, 409, "이 인텐트는 재실행 가능한 상태가 아닙니다(blocked/exhausted/stopped만 재실행 가능)")
		return
	}
	queued, err := s.admitTask(t, "resume")
	if err != nil {
		if rollbackErr := restoreRerunIntent(t, before); rollbackErr != nil {
			err = fmt.Errorf("%w; restore intent %d after admission failure: %v", err, iid, rollbackErr)
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] #%s 의도 #%d 다시 열림(재실행)", t.ID, iid)
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": iid, "queued": queued})
}

// rerunBlocked는 이 작업의 모든 blocked 의도를 일괄 재실행한다(한 번의 네트워크/LLM 단절로 여러 blocked가 발생한 뒤에 적합
// 원클릭 전체 재시도), open으로 되돌려 작업을 부활시킴; 다시 연 항목 수를 반환.
func (s *Server) rerunBlocked(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.engine.beginTaskOperation(t.ID) {
		writeErr(w, 409, "작업이 삭제 중이어서 의도를 다시 실행할 수 없습니다")
		return
	}
	defer s.engine.decInflight(t.ID)
	intents, err := t.Store.ListByKind(db.KindIntent, 1000000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	before := make([]*db.Node, 0)
	for _, intent := range intents {
		if intent.State == "blocked" {
			copy := *intent
			before = append(before, &copy)
		}
	}
	n, err := t.Store.ReopenBlockedIntents()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	queued := false
	if n > 0 {
		queued, err = s.admitTask(t, "resume")
		if err != nil {
			rollbackErrors := make([]string, 0)
			for _, intent := range before {
				if rollbackErr := restoreRerunIntent(t, intent); rollbackErr != nil {
					rollbackErrors = append(rollbackErrors, fmt.Sprintf("intent %d: %v", intent.ID, rollbackErr))
				}
			}
			if len(rollbackErrors) > 0 {
				err = fmt.Errorf("%w; restore blocked intents after admission failure: %s", err, strings.Join(rollbackErrors, "; "))
			}
			writeErr(w, 500, err.Error())
			return
		}
		log.Printf("[task] #%s blocked 인텐트 %d개를 일괄 재개", t.ID, n)
	}
	writeJSON(w, 200, map[string]any{"id": t.ID, "reopened": n, "queued": queued})
}

// getLLM returns the current LLM config (key never exposed).
func (s *Server) getLLM(w http.ResponseWriter, r *http.Request) {
	s.cfgMu.Lock()
	defer s.cfgMu.Unlock()
	writeJSON(w, 200, map[string]any{
		"configured":       s.llmOn,
		"provider":         s.llmCfg.Provider(),
		"model":            s.llmCfg.Model,
		"base_url":         s.llmCfg.BaseURL,
		"proxy":            s.llmCfg.Proxy,
		"key_set":          s.llmCfg.APIKey != "",
		"rate_per_second":  s.llmCfg.RatePerSecond,
		"rate_per_minute":  s.llmCfg.RatePerMinute,
		"context_window_k": s.llmCfg.ContextWindowK,
		"thinking_type":    s.llmCfg.ThinkingType,
		"reasoning_effort": s.llmCfg.ReasoningEffort,
	})
}

// setLLM configures the LLM at runtime. A blank api_key keeps the existing key.
func (s *Server) setLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider        string  `json:"provider"`
		Model           string  `json:"model"`
		BaseURL         string  `json:"base_url"`
		Proxy           string  `json:"proxy"`
		APIKey          string  `json:"api_key"`
		RatePerSecond   float64 `json:"rate_per_second"`
		RatePerMinute   float64 `json:"rate_per_minute"`
		ContextWindowK  int     `json:"context_window_k"`
		ThinkingType    string  `json:"thinking_type"`
		ReasoningEffort string  `json:"reasoning_effort"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	cfg.RatePerSecond, cfg.RatePerMinute = req.RatePerSecond, req.RatePerMinute
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	if k := req.ContextWindowK; k > 0 { // 0 = keep default (200K); cap at 1M
		if k > 1000 {
			k = 1000
		}
		cfg.ContextWindowK = k
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey // keep existing key if not re-entered
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeErr(w, 400, "api_key required")
		return
	}
	// Validate provider construction before persisting it as the active profile.
	if _, err := cfg.NewProvider(); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	if err := s.saveLLMConfig(cfg); err != nil {
		writeErr(w, 500, "persist provider failed: "+err.Error())
		return
	}
	s.invalidateProfileAgents()
	if _, ok := s.loadLLMConfig(); !ok {
		writeErr(w, 500, "saved provider is unavailable")
		return
	}
	if err := s.applyLLM(cfg); err != nil {
		writeErr(w, 400, "provider init failed: "+err.Error())
		return
	}
	log.Printf("[engine] LLM configured via UI: %s / %s", cfg.Provider(), cfg.Model)
	s.getLLM(w, r)
}

// testLLM makes a real minimal completion to verify the config works.
func (s *Server) testLLM(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Provider         string `json:"provider"`
		Model            string `json:"model"`
		BaseURL          string `json:"base_url"`
		Proxy            string `json:"proxy"`
		APIKey           string `json:"api_key"`
		ThinkingType     string `json:"thinking_type"`
		ReasoningEffort  string `json:"reasoning_effort"`
		ProfileID        *int64 `json:"profile_id"`         // 저장된 profile 테스트 시 전달: api_key가 비어 있으면 저장된 key를 사용합니다.
		Streaming        *bool  `json:"streaming"`          // 생략=스트리밍, profile 저장 시와 같은 기본값
		SessionHeaderKey string `json:"session_header_key"` // 비어 있지 않음 = 테스트 시에도 해당 사용자 정의 세션 헤더를 포함하며, 값은 일회성 무작위 session id
		UserAgent        string `json:"user_agent"`         // 비어 있지 않음=테스트 요청도 이 UA를 사용; 비어 있음=해당 profile에 저장된 값/기본값
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfg := agent.ConfigFrom(req.Provider, req.Model, req.BaseURL, req.APIKey, req.Proxy)
	// mirror production: send the SAME thinking params so a provider that rejects the
	// reasoning_effort/thinking field fails the test too (no false "test ok, run 400").
	cfg.ThinkingType = req.ThinkingType
	cfg.ReasoningEffort = req.ReasoningEffort
	// 마찬가지로 송수신 모드도 해당 profile의 선택을 따릅니다. 채널 중 하나만 지원하는 엔드포인트는 여기서 이미 ...
	// 노출한다. 세션에서야 "테스트를 통과한 설정이 전혀 동작하지 않는다"를 발견하는 것이 아니라.
	if req.Streaming != nil {
		cfg.Stream = *req.Streaming
	}
	// 사용자 지정 세션 헤더 이름은 해당 구성에 따른다: 비어 있지 않으면 테스트 요청도 이 헤더를 보낸다(값은 일회성 랜덤 session id,
	// TestConnection 참조). opencode zen 등 x-opencode-session을 강제 요구하는 엔드포인트는 이것이 없으면
	// 바로 400이며 테스트 경로에도 반드시 포함해야 합니다. 그렇지 않으면 '대화는 되지만 테스트는 400'이 됩니다.
	cfg.SessionHeaderKey = req.SessionHeaderKey
	// User-Agent도 해당 설정을 따릅니다: 테스트 요청은 실제 실행과 완전히 일치해야 하며, 그렇지 않으면 발생합니다
	// 「테스트는 통과하지만 작업 실행은 403」——WAF가 기본 UA를 막는 시나리오가 바로 이 필드가 해결하려는 것입니다.
	cfg.UserAgent = req.UserAgent
	// API Key 확인 우선순위: 폼 입력 > 지정 profile에 저장된 key > 전역 설정의 key.
	// 저장된 profile의 key는 브라우저로 다시 전송되지 않으므로, 저장된 설정을 테스트할 때 폼이 비어 있으며 DB에서 가져와야 한다.
	// 세션 헤더 이름/UA도 마찬가지: 폼에 없으면 저장된 profile 값을 기본값으로 사용한다.
	if req.ProfileID != nil && (cfg.APIKey == "" || cfg.SessionHeaderKey == "" || cfg.UserAgent == "") {
		if p, err := s.m.pg.ProfileByID(*req.ProfileID); err == nil && p != nil {
			if cfg.APIKey == "" {
				cfg.APIKey = p.APIKey
			}
			if cfg.SessionHeaderKey == "" {
				cfg.SessionHeaderKey = p.SessionHeaderKey
			}
			if cfg.UserAgent == "" {
				cfg.UserAgent = p.UserAgent
			}
		}
	}
	if cfg.APIKey == "" {
		s.cfgMu.Lock()
		cfg.APIKey = s.llmCfg.APIKey
		s.cfgMu.Unlock()
	}
	if cfg.APIKey == "" {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "API Key가 제공되지 않았습니다"})
		return
	}
	// 재시도 파라미터는 연결 테스트에 【넣지 않음】: 테스트에는 30s 하드 타임아웃이 있어 설정된 재시도 횟수/긴 간격을 더하면
	// 원래 사용 가능한 엔드포인트를 "시간 초과 실패"로 측정하게 만들 뿐입니다. 테스트가 보는 것은 "이 엔드포인트가 통하는지"이며, 재시도 리듬
	// 실행한 뒤의 일입니다.
	lat, reply, err := agent.TestConnection(r.Context(), cfg)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	// 모델의 실제 응답을 반환하여 "테스트 통과"에 근거를 남깁니다: 실제로 말한 것을 볼 수 있고, 단지 HTTP 200만이 아닙니다.
	writeJSON(w, 200, map[string]any{
		"ok": true, "latency_ms": lat.Milliseconds(), "model": cfg.Model, "reply": truncateReply(reply),
	})
}

// truncateReply clips a connection-test reply for display. A model told to answer
// "OK" can still ramble (or think out loud); the UI only needs enough to show it
// really said something. Rune-based so multibyte text never splits mid-character.
func truncateReply(s string) string {
	const max = 200
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "…"
}

// maxTaskTextLen은 작업 설명/목표의 길이를 제한. 둘 다 planner/worker의 프롬프트 접두사에 들어감,
// 작업 목록 API도 그대로 반환되며, 상한이 없으면 1 MiB 설명이 바로 DB에 들어갈 수 있음(로컬 랩 실측
// POST /api/tasks는 201을 반환하고, 이후 매 라운드마다 이 길이만큼 token을 소모).
const maxTaskTextLen = 64 << 10

// validateTaskText는 설명/목표 길이를 검증하며, 필드명은 오류 문구에 사용된다.
func validateTaskText(field, v string) error {
	if len(v) > maxTaskTextLen {
		return fmt.Errorf("%s이(가) 너무 깁니다(최대 %d바이트)", field, maxTaskTextLen)
	}
	return nil
}

type createTaskReq struct {
	Name                 string   `json:"name,omitempty"` // 선택적 작업 이름; 생략/빈 값=이름 없음
	CategoryID           *int64   `json:"category_id,omitempty"`
	Description          string   `json:"description"`
	Goal                 string   `json:"goal"`
	LLMProfileID         *int64   `json:"llm_profile_id,omitempty"`    // 이 작업을 실행할 LLM 구성을 지정합니다; 생략/null=활성 구성을 사용
	LLMProfileIDs        []int64  `json:"llm_profile_ids,omitempty"`   // 정렬된 작업 수준 구성 체인; 첫 항목이 초기에 적용됨
	SourceTaskIDs        []string `json:"source_task_ids,omitempty"`   // 직접적이고 읽기 전용으로 상속된 소스 작업만
	CompanyIDs           []int64  `json:"company_ids,omitempty"`       // 기업 범위를 연결하고 현재 기업 자산의 연결 스냅샷을 생성; 자산을 복사하거나 의도를 강제 생성하지 않음
	TimeoutSeconds       int      `json:"timeout_seconds"`             // 작업 수준 타임아웃(초); 0/생략=시간 제한 없음
	PlanHeartbeatSeconds int      `json:"plan_heartbeat_seconds"`      // planner 하트비트 트리거 간격(초); 0/생략=기본 600(10min); 하한=기본=600, 미만이면 자동으로 600으로 올림
	SeedFirstIntent      *bool    `json:"seed_first_intent,omitempty"` // 생성 시 시드 의도 하나를 바로 내려(내용=설명+목표) worker가 첫 planner 라운드를 기다리지 않고 바로 시작하게 함; 생략/null=기본 비활성, 표준 '먼저 계획 후 실행' 경로. 명시적으로 true를 전달해야 켜짐(CTF에서 보통 work 하나로 해결될 때 시작 전 planner 라운드를 생략 가능).
	CoverageEnabled      *bool    `json:"coverage_enabled,omitempty"`  // 자산 커버리지 기능; 생략/null=기본 켜짐(true). false=커버리지 계산/표시/자동 누적 범위 끄기 + add_task_scope/list_untested_assets 숨기기. company 연결은 영향 없음.
	// InterceptRules 작업 수준 자산 차단/허용 규칙(생성 시 입력, task_intercept_rules에 저장, 전역 테이블에는 넣지 않음).
	InterceptRules []taskInterceptRuleReq `json:"intercept_rules,omitempty"`
	// AuthConfig 작업 수준 대상 로그인 자격 증명(v0.4.8): worker가 먼저 로그인한 후 테스트하며, 생성 후 사용 가능
	// POST /api/tasks/{id}/auth-check는 로그인 자체 점검을 한 번 수행합니다. 비밀번호/TOTP는 DB에만 들어갑니다.
	AuthConfig *db.TaskAuthConfig `json:"auth_config,omitempty"`
}

func (s *Server) createTask(w http.ResponseWriter, r *http.Request) {
	var req createTaskReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := validateTaskText("description", req.Description); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if err := validateTaskText("goal", req.Goal); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if strings.TrimSpace(req.Description) == "" {
		req.Description = "이름 없는 작업"
	}
	if len(req.LLMProfileIDs) == 0 && req.LLMProfileID != nil {
		req.LLMProfileIDs = []int64{*req.LLMProfileID}
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.TimeoutSeconds < 0 {
		req.TimeoutSeconds = 0
	}
	if len(req.SourceTaskIDs) > db.MaxTaskSourceCount {
		writeErr(w, 400, fmt.Sprintf("연관 작업은 최대 %d개까지 선택할 수 있습니다", db.MaxTaskSourceCount))
		return
	}
	sourceIDs := make([]int64, 0, len(req.SourceTaskIDs))
	seenSources := map[int64]bool{}
	for _, raw := range req.SourceTaskIDs {
		id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
		if err != nil || id <= 0 || seenSources[id] {
			writeErr(w, 400, "연관 작업 id가 유효하지 않거나 중복되었습니다")
			return
		}
		if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
			writeErr(w, 400, fmt.Sprintf("연결된 작업 #%d이(가) 없습니다", id))
			return
		}
		seenSources[id] = true
		sourceIDs = append(sourceIDs, id)
	}
	companyIDs, err := db.NormalizeTaskCompanyIDs(req.CompanyIDs)
	if err != nil {
		writeErr(w, 400, fmt.Sprintf("연관 기업이 유효하지 않습니다: 유효 기업은 최대 %d개까지 선택할 수 있습니다", db.MaxTaskCompanyCount))
		return
	}
	req.CompanyIDs = companyIDs
	interceptRules, err := buildTaskInterceptRules(req.InterceptRules)
	if err != nil {
		writeErr(w, 400, "작업 레벨 차단 규칙이 유효하지 않습니다:"+err.Error())
		return
	}
	if req.AuthConfig != nil {
		if err := req.AuthConfig.Normalize(); err != nil {
			writeErr(w, 400, "로그인 구성이 유효하지 않습니다: "+err.Error())
			return
		}
	}
	t, err := s.m.CreateTaskWithOptions(req.Description, req.Goal, db.TaskCreateOptions{
		Name: strings.TrimSpace(req.Name), CategoryID: req.CategoryID,
		SourceTaskIDs: sourceIDs, CompanyIDs: req.CompanyIDs, LLMProfileIDs: req.LLMProfileIDs,
		TimeoutSeconds: req.TimeoutSeconds, PlanHeartbeatSeconds: req.PlanHeartbeatSeconds,
		CoverageEnabled: req.CoverageEnabled,
		InterceptRules:  interceptRules,
		AuthConfig:      req.AuthConfig,
	})
	if err != nil {
		if errors.Is(err, db.ErrTaskCategoryInvalid) || errors.Is(err, db.ErrTaskCategoryNotFound) {
			writeErr(w, 400, "작업 분류가 존재하지 않거나 유효하지 않습니다")
			return
		}
		if errors.Is(err, db.ErrTaskCompanyIDsInvalid) || errors.Is(err, db.ErrTaskCompanyNotFound) {
			writeErr(w, 400, "연관 기업이 존재하지 않거나 유효하지 않습니다")
			return
		}
		writeErr(w, 500, err.Error())
		return
	}
	log.Printf("[task] 새 작업 #%s «%s» 대상: %s", t.ID, req.Description, req.Goal)
	// 피크/비피크 스케줄링: 피크 시간에 생성된 작업은 자동으로 peak_hold로 표시됩니다(비피크까지 대기 후 재시작).
	s.applyPeakHoldToNewTask(t.ID)
	// 공유 빌드 후 프로세스(seed + 시드 의도 + 백그라운드 목표 분해 + engine.Run)로, spawn_task와 같은 구간을 재사용한다.
	// launchTask는 내부적으로 비동기라 UI를 차단하지 않습니다 —— 목표 분해는 백그라운드에서 가시적으로 진행됩니다.
	s.launchTask(t, req.Description+" "+req.Goal, req.SeedFirstIntent != nil && *req.SeedFirstIntent)
	writeJSON(w, 201, taskDTO(t, s.resolvedTaskStatus(t)))
}

func (s *Server) validateTaskProfileIDs(ids []int64) error {
	seen := map[int64]bool{}
	for _, id := range ids {
		if id <= 0 || seen[id] {
			return fmt.Errorf("LLM 설정 id가 유효하지 않거나 중복되었습니다")
		}
		seen[id] = true
		if _, ok := s.loadProfileConfig(id); !ok {
			return fmt.Errorf("LLM 구성 #%d이(가) 없거나 API Key가 설정되지 않았습니다", id)
		}
	}
	return nil
}

func (s *Server) updateTaskLLMProfiles(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	// 모든 수명 주기 상태(종료 상태 포함)에서 체인 변경 가능: 작업 종료 후에도 메인 Agent 대화는 이 체인을 계속 사용,
	// 모델을 사용할 수 없을 때 체인을 교체하지 않으면 완료된 작업의 상호작용까지 함께 잠그는 셈입니다.
	before := t.llmStateSnapshot()
	var req struct {
		LLMProfileIDs      []int64 `json:"llm_profile_ids"`
		ActiveLLMProfileID *int64  `json:"active_llm_profile_id"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if err := s.validateTaskProfileIDs(req.LLMProfileIDs); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	active := int64(0)
	if req.ActiveLLMProfileID != nil {
		active = *req.ActiveLLMProfileID
	}
	reopened, err := s.m.ReplaceTaskLLMProfiles(t.ID, req.LLMProfileIDs, active)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	// Profile edits affect only subsequent LLM calls. Existing in-flight calls
	// retain their provider. Concurrency reconciliation treats ActiveLLMCalls as a
	// live slot and postpones an unavailable task's pause/queue transition until
	// the call returns; a nudge lets an idle running task resume promptly.
	t.Notify()
	go s.reconcileConcurrency()
	llmState := t.llmStateSnapshot()
	result := map[string]any{
		"id": t.ID, "llm_profile_ids": llmState.ProfileIDs,
		"active_llm_profile_id": llmState.ActiveID,
		"llm_failover_state":    llmState.FailoverState, "reopened_intents": reopened,
	}
	if !sameOptionalID(before.ActiveID, llmState.ActiveID) {
		event := s.emitManualTaskLLMSwitch(t, before.ActiveID, llmState.ActiveID)
		result["switch_event"] = activityDTO(event)
	}
	writeJSON(w, 200, result)
}

var (
	reURL    = regexp.MustCompile(`https?://[^\s'"]+`)
	reCIDR   = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}/\d{1,2}\b`)
	reIPPort = regexp.MustCompile(`\b((?:\d{1,3}\.){3}\d{1,3})(?::(\d{1,5}))?`)
	reDomain = regexp.MustCompile(`\b((?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,})(?::(\d{1,5}))?`)
)

// hostToken은 URL에서 꺼낸 host를 호스트명이 아닌 첫 문자에서 자른다. 중국어 작업 설명에서 흔함
// 「https://host（설명）」처럼 전각 괄호가 도메인에 바로 붙고 괄호 안에 글자도 있는 표기 방식; url.Parse
// 전체를 host로 간주하고, 이후 해당 host 기준으로 사이트 자산을 생성한다(내부 버전 v0.10.25 실측).
func hostToken(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	cut := len(h)
	for i, r := range h {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '-' || r == ':' {
			continue
		}
		cut = i
		break
	}
	// 앞뒤의 "." / "-"만 잘라냅니다; ":"는 IPv6에 속하므로 양끝에서 자를 수 없습니다(그렇지 않으면 "::1"이 "1"로 깎입니다).
	return strings.Trim(h[:cut], ".-")
}

// parseTarget extracts a target (scheme, host, port) from free text, supporting
// full URLs, IP[:port] and domain[:port]. ok=false when nothing parseable.
func parseTarget(text string) (scheme, host string, port int, ok bool) {
	text = strings.TrimSpace(text)
	if m := reURL.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Hostname() != "" {
			scheme = strings.ToLower(u.Scheme)
			// 내부판과 동일 기준: 중국어 설명의 전각 괄호가 도메인 뒤에 붙어, 자르지 않으면 가져옵니다.
			// "host(설명" 으로 사이트 자산 생성(내부 버전 v0.10.25 실측).
			host = hostToken(u.Hostname())
			if host == "" {
				return "", "", 0, false
			}
			port = portOr(u.Port(), defaultPort(scheme))
			return scheme, host, port, true
		}
	}
	if m := reIPPort.FindStringSubmatch(text); m != nil {
		host = m[1]
		port = portOr(m[2], 80)
		return schemeForPort(port), host, port, true
	}
	if m := reDomain.FindStringSubmatch(text); m != nil {
		host = strings.ToLower(m[1])
		if m[2] == "" {
			return "https", host, 443, true
		}
		port = portOr(m[2], 443)
		return schemeForPort(port), host, port, true
	}
	return "", "", 0, false
}

func portOr(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		return n
	}
	return d
}
func defaultPort(scheme string) int {
	if scheme == "http" {
		return 80
	}
	return 443
}
func schemeForPort(p int) string {
	if p == 443 || p == 8443 {
		return "https"
	}
	return "http"
}

// llmHost returns the host of the configured LLM endpoint (to keep it out of scope).
func (s *Server) llmHost() string {
	s.cfgMu.Lock()
	base := s.llmCfg.BaseURL
	s.cfgMu.Unlock()
	if base == "" {
		return ""
	}
	if u, err := url.Parse(base); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func (s *Server) seed(t *Task, text string) {
	scheme, host, port, ok := parseTarget(text)
	if !ok {
		log.Printf("[seed] task %s: %q에서 대상 host/IP를 해석하지 못해 사이트를 만들지 않습니다(scope를 수동으로 설정하세요)", t.ID, text)
		return
	}
	// P0-1 guard: never treat the configured LLM gateway as a target.
	if gw := s.llmHost(); gw != "" && host == gw {
		log.Printf("[seed] task %s: 대상 %q은(는) LLM 게이트웨이이므로 침투 대상으로 지정하는 것을 거부", t.ID, host)
		return
	}

	u := scheme + "://" + host
	if !(scheme == "https" && port == 443) && !(scheme == "http" && port == 80) {
		u += ":" + strconv.Itoa(port)
	}
	var rootID int64
	if as := s.m.Assets(); as != nil {
		taskID, _ := strconv.ParseInt(t.ID, 10, 64)
		if net.ParseIP(host) != nil {
			rootID, _ = as.UpsertIP(db.UpsertIPReq{IP: host, TaskID: taskID})
		} else if scheme == "https" || scheme == "http" {
			rootID, _ = as.UpsertHTTPService(db.UpsertHTTPServiceReq{URL: u, TaskID: taskID})
		} else {
			rootID, _ = as.UpsertRootDomain(db.UpsertRootDomainReq{Domain: host, TaskID: taskID})
		}
		if rootID > 0 {
			_ = as.SetTaskAssetSource(taskID, rootID, "task", "작업 설명 또는 대상으로 초기화", nil)
		}
	}
	// anchor the seeded assets to this task's begin root as lineage/provenance
	// (the asset graph is global and shared; anchoring no longer gates reads).
	if rootID > 0 {
		if begin, _ := t.Store.OriginFactID(); begin > 0 {
			_ = t.Store.Anchor(begin, rootID)
		}
	}
	log.Printf("[seed] task %s: 대상 사이트 %s", t.ID, u)
	// 여기서 Notify 하지 않음: 첫 라운드 트리거 여부는 전적으로 engine.Run 의 HasActiveIntent 에 의해 결정됨(시드 의도 작업
	// 첫 라운드 건너뜀). seed는 Run보다 먼저 실행되므로, 여기서 Notify하면 채널에 버퍼링되어 plannerLoop 시작 시
	// 소비되어 Run의 게이팅을 우회함 → 시드 작업이 여전히 첫 라운드를 잘못 트리거합니다.
}

// seedFirstIntent는 열린 의도 1개(summary = 설명+목표)를 작업의
// frontier at creation, so a worker can claim and run it immediately without first
// waiting a planner round. Mirrors a planner top-level intent: it links from the
// origin fact (RelDerivedFrom) so it still traces back to a fact node. Best-effort —
// a failure just falls back to the normal planner-driven flow.
func (s *Server) seedFirstIntent(t *Task) {
	// v0.4.46: 시드 의도는 간단한 작업에만 적용—설명+목표 합계가 ≤200자일 때만 전송합니다.
	// 복잡한 작업(예: 침투 테스트 전체 과정 설명이 보통 1000자 이상)은 planner가 3-5개의 구체적인 항목으로 분해하도록 합니다.
	// 의도이며, 「전체 작업 수행」 시드를 생성하지 않습니다——그렇지 않으면 worker가 받는 것이 전체 작업을 받는 것과 같아집니다.
	combined := strings.TrimSpace(t.Goal + " " + t.Description)
	if len([]rune(combined)) > 200 {
		log.Printf("[seed] task %s: 설명+목표 합계 %d자가 200을 초과하여 시드 의도를 건너뜀(planner가 분해)", t.ID, len([]rune(combined)))
		return
	}
	summary := fmt.Sprintf("작업 목표 완료: %s", t.Goal)
	id, err := t.Store.AddIntent(map[string]any{"summary": summary}, 8, nil, "seed")
	if err != nil {
		log.Printf("[seed] task %s: 시드 의도 전달 실패: %v", t.ID, err)
		return
	}
	if origin, _ := t.Store.OriginFactID(); origin > 0 {
		_ = t.Store.Link(origin, db.RelDerivedFrom, id)
	}
	log.Printf("[seed] task %s: 시드 의도 #%d이(가) 전달되었습니다(짧은 작업)", t.ID, id)
}

func (s *Server) getTask(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	dto := taskDTO(t, s.resolvedTaskStatus(t))
	archiveBlockers, _ := s.m.PG().TaskArchiveBlockers()
	applyTaskArchiveBlocker(&dto, archiveBlockers)
	// 상세 API가 원래 집계 필드(취약점 수/token/인텐트 수/최근 활동)를 채우지 않아 목록 페이지와 맞지 않습니다:
	// 목록에 취약점이 N개 있는데 들어가 보면 상세는 전부 0입니다. 목록에서 계산하는 방식과 똑같이 여기서도 계산합니다(같은 소스, 같은 기준).
	if m, ok, err := s.m.PG().TaskListMetrics(t.ExpID); err == nil && ok {
		dto.Tokens = tokenTotalDTO(m.Tokens)
		dto.LastActivity = m.LastActivity
		if live := s.engine.LastActivity(t.ID); live > dto.LastActivity {
			dto.LastActivity = live
		}
		dto.GoalsTotal = m.Goals.Total
		dto.GoalsMet = m.Goals.Met
		dto.InFlight = m.RunningIntents
		dto.OpenIntents = m.OpenIntents
		dto.Findings = FindingSeverityDTO{
			Critical: m.Findings.Critical,
			High:     m.Findings.High,
			Medium:   m.Findings.Medium,
			Low:      m.Findings.Low,
		}
	}
	writeJSON(w, 200, dto)
}

// taskCoverage returns a task's rough asset test coverage (denominator/tested/backlog).
func (s *Server) taskCoverage(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store가 활성화되지 않았습니다.")
		return
	}
	// 자산 커버리지 기능이 꺼짐 → 단축 반환 {enabled:false}, 프런트엔드는 이에 따라 커버리지 카드/진행률을 숨깁니다.
	if !t.CoverageEnabled {
		writeJSON(w, 200, &db.Coverage{Enabled: false, ByType: []db.CoverageByType{}})
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	cov, err := as.TaskCoverageWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	cov.Enabled = true
	writeJSON(w, 200, cov)
}

// taskRetestCandidates 일괄 재테스트(v0.4.27): 이 작업의 status=pending이며 진행 중인 항목이 없는 것을 반환
// 재검사 취약점 목록(기본 critical/high, severities로 범위 축소/확대 가능) + 모든 취약점의
// 최신 재검사 상태(프론트엔드는 이에 따라 「재검사 완료/미완료」를 표시). 읽기 전용 인터페이스 — 실제 재검사 시작은 여전히
// 단일 POST /findings/{id}/retests(동시성은 프런트엔드에서 직렬 제어, 한 번에 하나의 재테스트 세션만 실행).
func (s *Server) taskRetestCandidates(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	severities := []string{"critical", "high"}
	if raw := strings.TrimSpace(r.URL.Query().Get("severities")); raw != "" {
		severities = nil
		for _, v := range strings.Split(raw, ",") {
			if v = strings.TrimSpace(v); db.ValidSeverity(v) {
				severities = append(severities, v)
			}
		}
	}
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	candidates, err := s.m.pg.RetestCandidates(taskID, severities, limit)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	states, err := s.m.pg.RetestStatesByTask(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	stateList := make([]db.RetestState, 0, len(states))
	for _, st := range states {
		stateList = append(stateList, st)
	}
	writeJSON(w, 200, map[string]any{"candidates": candidates, "retest_states": stateList})
}

// taskCoverageGraph returns the force-directed asset coverage graph for a task:
// all in-scope assets (각 유형) + 연결에 사용되는 루트 도메인/회사 노드, each carrying tested/in_scope.
func (s *Server) taskCoverageGraph(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store가 활성화되지 않았습니다.")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	g, err := as.BuildCoverageGraph(taskID, t.ExpID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, g)
}

// taskAssetRefs returns the intents / facts / findings in this task anchored to a
// given asset id — coverage-graph node drawer의 「관련 의도 / 관련 사실」을 구동합니다.
func (s *Server) taskAssetRefs(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	assetID, _ := strconv.ParseInt(r.URL.Query().Get("asset_id"), 10, 64)
	if assetID <= 0 {
		writeErr(w, 400, "asset_id가 필요합니다")
		return
	}
	refs, err := t.Store.AssetRefsWithSources(assetID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	intents := []CoverageAssetRefDTO{}
	facts := []CoverageAssetRefDTO{}
	findings := []CoverageAssetRefDTO{}
	for _, ref := range refs {
		dto := coverageAssetRefDTO(ref)
		switch ref.Kind {
		case "intent":
			intents = append(intents, dto)
		case "fact":
			facts = append(facts, dto)
		case "finding":
			findings = append(findings, dto)
		}
	}
	writeJSON(w, 200, map[string]any{"intents": intents, "facts": facts, "findings": findings})
}

// taskScopeList returns a task's scope rows (coverage denominator sources).
func (s *Server) taskScopeList(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store가 활성화되지 않았습니다.")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	rows, err := as.ListTaskScopeWithSources(taskID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"scope": rows})
}

func (s *Server) taskScopeAdd(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store가 활성화되지 않았습니다.")
		return
	}
	var body struct {
		Kind   string `json:"kind"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "invalid JSON")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	ts, err := as.AddAgentScope(taskID, body.Kind, body.Value, body.Reason, "manual")
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, ts)
}

func (s *Server) taskScopeDelete(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	as := s.m.Assets()
	if as == nil {
		writeErr(w, 503, "asset store가 활성화되지 않았습니다.")
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	scopeID, err := strconv.ParseInt(r.PathValue("sid"), 10, 64)
	if err != nil {
		writeErr(w, 400, "invalid scope id")
		return
	}
	deleted, err := as.DeleteTaskScope(taskID, scopeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if !deleted {
		writeErr(w, 404, "scope row not found")
		return
	}
	writeJSON(w, 200, map[string]bool{"ok": true})
}

func (s *Server) frontier(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	fr, _ := t.Store.Frontier(atoiDefault(r.URL.Query().Get("limit"), 100))
	writeJSON(w, 200, taskNodeDTOs(fr))
}

func (s *Server) findings(w http.ResponseWriter, r *http.Request) {
	// task 인자 없음 → 전역 '발견' 페이지: 독립 findings 테이블에서 읽음(작업 삭제 후에도 finding 유지).
	// task 파라미터 포함 → 해당 작업만(작업 개요/발견 탭용), exploration_nodes에서 읽음(작업이 있으면 노드도 있음).
	q := r.URL.Query()
	taskParam := q.Get("task")
	if taskParam == "" {
		// page/limit 포함 → 서버 측 페이지네이션 {items,total,...}; 미포함 → 원시 배열(dashboard 요약용,
		// intents 엔드포인트의 호환 정책과 일치합니다). 필터링/정렬은 일괄적으로 SQL로 내려갑니다.
		if q.Get("page") == "" && q.Get("limit") == "" {
			fs, _ := s.m.pg.ListFindings(500)
			assets := s.resolveFindingAssets(fs)
			out := make([]FindingDTO, 0, len(fs))
			for _, f := range fs {
				out = append(out, findingFromDB(f, assets))
			}
			writeJSON(w, 200, out)
			return
		}
		page := findingPaginationParam(q.Get("page"), 1, 0)
		limit := findingPaginationParam(q.Get("limit"), 20, 200)
		fs, total, err := s.m.pg.ListFindingsPage(findingFilterFromQuery(q), page, limit)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			out = append(out, findingFromDB(f, assets))
		}
		writeJSON(w, 200, map[string]any{"items": out, "total": total, "page": page, "page_size": limit})
		return
	}
	t := s.m.ResolveTask(taskParam)
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	f, err := t.Store.ListByKind(db.KindFinding, 200)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	meta, err := s.m.pg.FindingMetaByNodeID(tid)
	if err != nil {
		log.Printf("[findings] task=%s meta: %v", t.ID, err)
	}
	var aidSet []int64
	for _, m := range meta {
		aidSet = append(aidSet, m.AssetIDs...)
	}
	assets := s.resolveAssetIDs(aidSet)
	out := findingDTOsForTask(t, f, meta, assets)

	// Related-task findings are a live, read-only view. Provenance metadata lets
	// the task UI suppress mutation affordances while retaining stable ids.
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		nodes, listErr := source.Store.ListByKind(db.KindFinding, 200)
		if listErr != nil {
			writeErr(w, 500, listErr.Error())
			return
		}
		for _, node := range nodes {
			node.SourceTaskID = source.Task.TaskID
			node.Inherited = true
		}
		sourceMeta, metaErr := s.m.pg.FindingMetaByNodeID(source.Task.TaskID)
		if metaErr != nil {
			log.Printf("[findings] source_task=%d meta: %v", source.Task.TaskID, metaErr)
		}
		var sourceAssetIDs []int64
		for _, item := range sourceMeta {
			sourceAssetIDs = append(sourceAssetIDs, item.AssetIDs...)
		}
		out = append(out, findingDTOsForOwner(
			i64s(source.Task.TaskID),
			source.Task.Description,
			nodes,
			sourceMeta,
			s.resolveAssetIDs(sourceAssetIDs),
		)...)
	}
	writeJSON(w, 200, out)
}

// normFilter maps the frontend's "all" sentinel (and empty) to "" so the DB layer
// treats it as no filter.
func normFilter(v string) string {
	if v == "all" {
		return ""
	}
	return v
}

// resolveFindingAssets loads every asset anchored by the given findings, keyed by
// id, so each finding DTO can render its assets' labels.
func (s *Server) resolveFindingAssets(fs []*db.DBFinding) map[int64]*db.Asset {
	var ids []int64
	for _, f := range fs {
		ids = append(ids, f.AssetIDs...)
	}
	return s.resolveAssetIDs(ids)
}

// resolveAssetIDs de-dupes ids and loads their asset rows into an id→asset map.
func (s *Server) resolveAssetIDs(ids []int64) map[int64]*db.Asset {
	assets := map[int64]*db.Asset{}
	seen := map[int64]bool{}
	var uniq []int64
	for _, id := range ids {
		if id > 0 && !seen[id] {
			seen[id] = true
			uniq = append(uniq, id)
		}
	}
	if len(uniq) == 0 {
		return assets
	}
	list, err := s.m.pg.Assets().GetByIDs(uniq)
	if err != nil {
		log.Printf("[findings] resolve assets: %v", err)
	}
	for _, a := range list {
		assets[a.ID] = a
	}
	return assets
}

// findingStats serves the whole-table aggregates (stat cards + vuln-class filter)
// 페이지네이션된 발견 페이지용.
func (s *Server) findingStats(w http.ResponseWriter, r *http.Request) {
	st, err := s.m.pg.FindingStats()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, st)
}

// getFinding returns one finding by its standalone-table id (DTO finding_id),
// with anchored assets resolved for display.
func (s *Server) getFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	assets := s.resolveAssetIDs(f.AssetIDs)
	dto := findingFromDB(f, assets)
	if contextTaskID := strings.TrimSpace(r.URL.Query().Get("context_task")); contextTaskID != "" {
		contextTask := s.m.ResolveTask(contextTaskID)
		if contextTask == nil {
			writeErr(w, 404, "context task not found")
			return
		}
		sourceTaskID, inherited, allowed := findingProvenanceInTask(contextTask, f.TaskID)
		if !allowed {
			writeErr(w, 404, "finding not available in task context")
			return
		}
		dto.SourceTaskID = sourceTaskID
		dto.Inherited = inherited
	}
	writeJSON(w, 200, dto)
}

// findingsExport는 발견 페이지의 취약점을 내보냅니다.
//
//	scope   = filtered(페이지 필터 유지) | all(전체) | selected(선택한 ids)
//	format = md-single(.md 하나로 통합) | md-zip(취약점 하나당 .md 하나, zip으로 패키징)
//	          | csv | json
//	ids     = 쉼표로 구분된 finding id(scope=selected일 때 필수)
//	필터 매개변수 severity/status/vulnclass/task_id/q/sort는 목록 API와 일치합니다(scope=filtered용).
func (s *Server) findingsExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	scope := q.Get("scope")
	format := q.Get("format")

	var ids []int64
	var filter db.FindingFilter
	switch scope {
	case "selected":
		for _, part := range strings.Split(q.Get("ids"), ",") {
			part = strings.TrimSpace(part)
			if part == "" {
				continue
			}
			id, err := strconv.ParseInt(part, 10, 64)
			if err != nil || id <= 0 {
				writeErr(w, 400, "bad finding id: "+part)
				return
			}
			ids = append(ids, id)
		}
		if len(ids) == 0 {
			writeErr(w, 400, "no findings selected")
			return
		}
	case "all":
		// 빈 filter = 아무 조건도 추가하지 않음.
	case "filtered", "":
		filter = findingFilterFromQuery(q)
	default:
		writeErr(w, 400, "bad scope: "+scope)
		return
	}

	fs, err := s.m.pg.ListFindingsForExport(filter, ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	stage, err := os.MkdirTemp("", "pojun-finding-export-")
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	defer os.RemoveAll(stage)
	if err = s.evidenceStore().StageFindingsExport(r.Context(), fs, stage, format == "md-zip"); err != nil {
		evidenceError(w, err)
		return
	}
	now := time.Now()
	stamp := now.Format("20060102-150405")
	setDownload := func(contentType, filename string) {
		w.Header().Set("Content-Type", contentType)
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	}

	switch format {
	case "md-single":
		setDownload("text/markdown; charset=utf-8", "findings-"+stamp+".md")
		_, _ = w.Write([]byte(report.FindingsMarkdown(fs, now)))
	case "md-zip":
		path := filepath.Join(stage, "findings.zip")
		if err := buildFindingsEvidenceZip(path, fs, stage, now); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(path)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-"+stamp+".zip")
		http.ServeContent(w, r, "findings.zip", now, file)
	case "docx-zip":
		// 일괄 Word 내보내기(v0.4.48): 각 취약점마다 별도 .docx를 생성하고 zip으로 묶습니다.
		for _, f := range fs {
			fCopy := *f
			names := s.reportAssetNames([]*db.DBFinding{&fCopy})
			retests, _ := s.m.pg.ListFindingRetests(fCopy.ID)
			customer := ""
			classification := "내부 자료 · 인가된 측만"
			if fCopy.TaskID != nil && *fCopy.TaskID > 0 {
				if tt := s.m.ResolveTask(strconv.FormatInt(*fCopy.TaskID, 10)); tt != nil {
					customer = s.taskCustomerNames(tt)
				}
			}
			doc := report.BuildFindingDocx(report.FindingDocxInput{
				Finding:        &fCopy,
				GeneratedAt:    now,
				AssetNameMap:   names,
				Retests:        retests,
				Customer:       customer,
				Classification: classification,
				ArtifactImage: func() func(int64) ([]byte, string, bool) {
					if fCopy.TaskID == nil || *fCopy.TaskID <= 0 {
						return nil
					}
					return s.artifactImageResolver(strconv.FormatInt(*fCopy.TaskID, 10), fCopy.ID)
				}(),
			})
			fname := findingDocName(fCopy.ID, fCopy.Name)
			docFile := filepath.Join(stage, fname)
			file, err := os.Create(docFile)
			if err != nil {
				writeErr(w, 500, err.Error())
				return
			}
			if err = doc.Encode(file); err != nil {
				file.Close()
				writeErr(w, 500, err.Error())
				return
			}
			file.Close()
		}
		zipPath := filepath.Join(stage, "findings-word-"+stamp+".zip")
		if err := zipDocxFiles(stage, zipPath); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		file, err := os.Open(zipPath)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		defer file.Close()
		setDownload("application/zip", "findings-word-"+stamp+".zip")
		http.ServeContent(w, r, "findings-word-"+stamp+".zip", now, file)
	case "csv":
		setDownload("text/csv; charset=utf-8", "findings-"+stamp+".csv")
		_, _ = w.Write(report.FindingsCSV(fs))
	case "json":
		assets := s.resolveFindingAssets(fs)
		out := make([]FindingDTO, 0, len(fs))
		for _, f := range fs {
			for i := range f.TrafficBindings {
				f.TrafficBindings[i].Snapshot.ReqHead = ""
				f.TrafficBindings[i].Snapshot.RespHead = ""
			}
			out = append(out, findingFromDB(f, assets))
		}
		setDownload("application/json; charset=utf-8", "findings-"+stamp+".json")
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		_ = enc.Encode(out)
	default:
		writeErr(w, 400, "bad format: "+format)
	}
}

func findingProvenanceInTask(contextTask *Task, findingTaskID *int64) (sourceTaskID string, inherited, allowed bool) {
	if contextTask == nil || findingTaskID == nil {
		return "", false, false
	}
	contextID, err := strconv.ParseInt(contextTask.ID, 10, 64)
	if err != nil {
		return "", false, false
	}
	if *findingTaskID == contextID {
		return "", false, true
	}
	for _, sourceID := range contextTask.lifecycleSnapshot().SourceTaskIDs {
		if sourceID == *findingTaskID {
			return i64s(sourceID), true, true
		}
	}
	return "", false, false
}

// findingLineage returns the exploration sub-DAG from the task root to this
// finding's node — the finding node + all its ancestors + edges among them — so
// the detail page can show "how this finding was reached". Empty {nodes,edges}
// when the finding has no node/task (e.g. the originating task was deleted).
func (s *Server) findingLineage(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	empty := map[string]any{"nodes": []any{}, "edges": []any{}}
	if f.NodeID == nil || f.TaskID == nil {
		writeJSON(w, 200, empty)
		return
	}
	t := s.m.ResolveTask(i64s(*f.TaskID))
	if t == nil {
		writeJSON(w, 200, empty)
		return
	}
	nodes, edges, err := t.Store.FindingLineage(*f.NodeID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// patchFinding partially updates a finding: any subset of {status, severity}.
// The id is the standalone findings-table id (DTO finding_id). Severity edits are
// mirrored onto the originating exploration node so the per-task view stays in
// sync. Returns the updated finding DTO.
func (s *Server) patchFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	var body struct {
		Status    *string `json:"status"`
		Severity  *string `json:"severity"`
		Name      *string `json:"name"`
		VulnClass *string `json:"vulnclass"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if body.Status == nil && body.Severity == nil && body.Name == nil && body.VulnClass == nil {
		writeErr(w, 400, "nothing to update: provide status/severity/name/vulnclass")
		return
	}
	if body.Status != nil {
		if !db.ValidFindingStatus(*body.Status) {
			writeErr(w, 400, "bad status: "+*body.Status)
			return
		}
		// 알림 포함 버전: 상태 업데이트와 「상태 변경 푸시 이벤트」가 동일 트랜잭션에서 DB에 기록됩니다,
		// 상태는 변경됐는데 푸시 이벤트가 유실되는 창을 피합니다. 이벤트 등록 실패는 상태 업데이트에 영향을 주지 않으며,
		// 따라서 로그만 기록하고 호출자에게 오류를 보고하지 않습니다.
		from, found, notified, err := s.m.pg.SetFindingStatusWithNotify(r.Context(), id, *body.Status)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if !found {
			writeErr(w, 404, "finding not found")
			return
		}
		if !notified && from != *body.Status {
			log.Printf("[notify] 상태 변경 이벤트 미등록 finding=%d %s→%s(상태 업데이트됨)", id, from, *body.Status)
		}
	}
	if body.Severity != nil {
		if !db.ValidSeverity(*body.Severity) {
			writeErr(w, 400, "bad severity: "+*body.Severity)
			return
		}
		n, err := s.m.pg.SetFindingSeverity(id, *body.Severity)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.Name != nil {
		n, err := s.m.pg.SetFindingName(id, strings.TrimSpace(*body.Name))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	if body.VulnClass != nil {
		n, err := s.m.pg.SetFindingVulnClass(id, strings.TrimSpace(*body.VulnClass))
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		if n == 0 {
			writeErr(w, 404, "finding not found")
			return
		}
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, findingFromDB(f, s.resolveAssetIDs(f.AssetIDs)))
}

// deleteFinding removes a finding (findings row + originating exploration node).
// id is the standalone findings-table id (DTO finding_id).
func (s *Server) deleteFinding(w http.ResponseWriter, r *http.Request) {
	id := int64(atoiDefault(r.PathValue("id"), 0))
	if id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	n, err := s.m.pg.DeleteFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if n == 0 {
		writeErr(w, 404, "finding not found")
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true, "id": id})
}

func (s *Server) intents(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		// Back-compat: bare list shape when the task can't be resolved.
		writeJSON(w, 200, []any{})
		return
	}
	q := r.URL.Query()
	limit := min(atoiDefault(q.Get("limit"), 300), 500)
	// No paging params → preserve the legacy bare-array response so existing callers
	// (and the poll) keep working unchanged.
	if q.Get("before") == "" && q.Get("page") == "" {
		in, err := t.Store.ListByKind(db.KindIntent, limit)
		if err != nil {
			log.Printf("[intents] task=%s limit=%d: %v", t.ID, limit, err)
			writeErr(w, 500, err.Error())
			return
		}
		writeJSON(w, 200, taskNodeDTOs(in))
		return
	}
	// Paged form: ?before=<id> (or ?page as a marker) → {items, has_more} so the
	// worker session list can reach past the old fixed 300 boundary on scroll. It
	// also includes immutable intent results from directly related tasks; those
	// rows never participate in this task's frontier or claim path.
	before := int64(atoiDefault(q.Get("before"), 0))
	in, hasMore, err := taskIntentHistoryPage(t.Store, before, limit, false, 0)
	if err != nil {
		log.Printf("[intents] task=%s before=%d limit=%d: %v", t.ID, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		items, sourceMore, sourceErr := taskIntentHistoryPage(source.Store, before, limit, true, source.Task.TaskID)
		if sourceErr != nil {
			writeErr(w, 500, sourceErr.Error())
			return
		}
		in = append(in, items...)
		hasMore = hasMore || sourceMore
	}
	sort.Slice(in, func(i, j int) bool { return in[i].ID > in[j].ID })
	if len(in) > limit {
		in = in[:limit]
		hasMore = true
	}
	writeJSON(w, 200, map[string]any{"items": taskNodeDTOs(in), "has_more": hasMore})
}

func inheritedIntentResult(state string) bool {
	switch state {
	case "done", "blocked", "exhausted", "stopped":
		return true
	default:
		return false
	}
}

// inheritedGraphSnapshot exposes immutable source-task history without leaking
// work that is still open or running. Edges are filtered with the nodes so the
// response cannot contain dangling ids that reveal hidden live intent topology.
func inheritedGraphSnapshot(nodes []*db.Node, edges []db.Edge, sourceTaskID int64) ([]*db.Node, []db.Edge) {
	visible := make(map[int64]struct{}, len(nodes))
	filteredNodes := make([]*db.Node, 0, len(nodes))
	for _, node := range nodes {
		if node == nil || (node.Kind == db.KindIntent && !inheritedIntentResult(node.State)) {
			continue
		}
		node.SourceTaskID = sourceTaskID
		node.Inherited = true
		visible[node.ID] = struct{}{}
		filteredNodes = append(filteredNodes, node)
	}
	filteredEdges := make([]db.Edge, 0, len(edges))
	for _, edge := range edges {
		if _, ok := visible[edge.From]; !ok {
			continue
		}
		if _, ok := visible[edge.To]; !ok {
			continue
		}
		filteredEdges = append(filteredEdges, edge)
	}
	return filteredNodes, filteredEdges
}

// taskIntentHistoryPage returns one newest-first page for an exploration.
// A source may have many open/running intents, so keep paging until enough
// historical results are collected instead of leaking its frontier into the UI.
func taskIntentHistoryPage(store *db.ExplorationStore, before int64, limit int, inherited bool, sourceTaskID int64) ([]*db.Node, bool, error) {
	if !inherited {
		return store.ListByKindPage(db.KindIntent, before, limit)
	}
	batch := max(limit, 300)
	cursor := before
	out := make([]*db.Node, 0, limit+1)
	for {
		page, more, err := store.ListByKindPage(db.KindIntent, cursor, batch)
		if err != nil {
			return nil, false, err
		}
		for _, node := range page {
			if !inheritedIntentResult(node.State) {
				continue
			}
			node.SourceTaskID = sourceTaskID
			node.Inherited = true
			out = append(out, node)
			if len(out) > limit {
				return out[:limit], true, nil
			}
		}
		if !more || len(page) == 0 {
			return out, false, nil
		}
		cursor = page[len(page)-1].ID
	}
}

// explorationGraph returns the whole exploration chain (task graph) as nodes+edges.
func (s *Server) explorationGraph(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"nodes": []any{}, "edges": []any{}})
		return
	}
	nodes, err := t.Store.Nodes(2000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	edges, err := t.Store.Edges(5000)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	for _, source := range sources {
		sourceNodes, nodeErr := source.Store.Nodes(2000)
		if nodeErr != nil {
			writeErr(w, 500, nodeErr.Error())
			return
		}
		sourceEdges, edgeErr := source.Store.Edges(5000)
		if edgeErr != nil {
			writeErr(w, 500, edgeErr.Error())
			return
		}
		sourceNodes, sourceEdges = inheritedGraphSnapshot(sourceNodes, sourceEdges, source.Task.TaskID)
		nodes = append(nodes, sourceNodes...)
		edges = append(edges, sourceEdges...)
	}
	writeJSON(w, 200, map[string]any{"nodes": taskNodeDTOs(nodes), "edges": edgeDTOs(edges)})
}

// explorationNodes는 브로드캐스트 보드에 제공합니다: 이 작업 자체의 exploration 노드를 as a로
// paged time series (newest first unless ?order=asc), filterable by kind/state
// and a payload substring. Inherited nodes are deliberately out of scope — the
// board reports what this task is doing right now, and paging across the source
// tasks' stores would make the cursor meaningless.
// Response also carries the edges touching the page plus the neighbour nodes
// they point at, so each row can state where it came from and what it produced.
func (s *Server) explorationNodes(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 1)
	size := atoiDefault(q.Get("size"), 20)
	t := s.m.ResolveTask(q.Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"items": []any{}, "total": 0, "page": page, "size": size,
			"edges": []any{}, "refs": map[string]any{},
		})
		return
	}
	filter := db.NodeFilter{
		Kinds:  csvValues(q.Get("kind")),
		States: csvValues(q.Get("state")),
		Query:  q.Get("q"),
		Asc:    q.Get("order") == "asc",
	}
	nodes, total, err := t.Store.NodesPage(filter, page, size)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	ids := make([]int64, 0, len(nodes))
	onPage := make(map[int64]bool, len(nodes))
	for _, n := range nodes {
		ids = append(ids, n.ID)
		onPage[n.ID] = true
	}
	edges, err := t.Store.EdgesTouching(ids)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	neighbourSet := map[int64]bool{}
	for _, e := range edges {
		if !onPage[e.From] {
			neighbourSet[e.From] = true
		}
		if !onPage[e.To] {
			neighbourSet[e.To] = true
		}
	}
	neighbourIDs := make([]int64, 0, len(neighbourSet))
	for id := range neighbourSet {
		neighbourIDs = append(neighbourIDs, id)
	}
	neighbours, err := t.Store.NodesByIDs(neighbourIDs)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	refs := make(map[string]TaskNodeDTO, len(neighbours))
	for _, n := range neighbours {
		refs[i64s(n.ID)] = taskNodeDTO(n)
	}
	writeJSON(w, 200, map[string]any{
		"items":  taskNodeDTOs(nodes),
		"total":  total,
		"page":   page,
		"size":   size,
		"edges":  edgeDTOs(edges),
		"refs":   refs,
		"assets": s.nodeAnchoredAssets(t, append(ids, neighbourIDs...)),
	})
}

// nodeAnchoredAssets resolves the exploration_anchors of the given nodes into
// display-ready asset labels, keyed by node id. Anchors are provenance decoration
// for the 방송 보드 — a failure here must not cost the caller its page, so errors are
// logged and degrade to "no assets".
func (s *Server) nodeAnchoredAssets(t *Task, nodeIDs []int64) map[string][]FindingAssetDTO {
	out := map[string][]FindingAssetDTO{}
	anchors, err := t.Store.NodeAssets(nodeIDs)
	if err != nil {
		log.Printf("[broadcast] node assets: %v", err)
		return out
	}
	var flat []int64
	for _, ids := range anchors {
		flat = append(flat, ids...)
	}
	assets := s.resolveAssetIDs(flat)
	for nodeID, ids := range anchors {
		if dtos := findingAssetDTOs(ids, assets); len(dtos) > 0 {
			out[i64s(nodeID)] = dtos
		}
	}
	return out
}

// csvValues splits a comma-separated query parameter, dropping empty entries.
func csvValues(s string) []string {
	out := []string{}
	for _, part := range strings.Split(s, ",") {
		if v := strings.TrimSpace(part); v != "" {
			out = append(out, v)
		}
	}
	return out
}

// activity returns the worker execution step log (incremental via ?since=seq).
func (s *Server) activity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "cursor": 0})
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 300)
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	var (
		items  []db.Activity
		cursor int64
		err    error
	)
	if intentPtr != nil {
		items, cursor, err = t.Store.ActivityListWithSources(*intentPtr, since, limit)
	} else {
		items, cursor, err = t.Store.ActivityList(nil, since, limit)
	}
	if err != nil {
		log.Printf("[activity] task=%s since=%d limit=%d intent=%v: %v", t.ID, since, limit, intentPtr, err)
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"items": activityDTOs(items), "cursor": cursor})
}

// parseActivitySession maps a stable session key (main | plan | intent:<ID>) to a
// DB session filter. Goal Agent + Planner both live under worker="planner" (the
// single Plan session); a Worker session is one intent, keyed by its node id.
func parseActivitySession(sess string) (db.ActivitySessionFilter, bool) {
	switch {
	case sess == "" || sess == "main":
		// bare "main" = the current segment; caller resolves MainSeg via the store.
		return db.ActivitySessionFilter{Main: true}, true
	case strings.HasPrefix(sess, "main:"):
		seg, err := strconv.Atoi(strings.TrimPrefix(sess, "main:"))
		if err != nil || seg < 0 {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{Main: true, MainSeg: &seg}, true
	case sess == "plan":
		return db.ActivitySessionFilter{Worker: "planner"}, true
	case strings.HasPrefix(sess, "intent:"):
		id, err := strconv.ParseInt(strings.TrimPrefix(sess, "intent:"), 10, 64)
		if err != nil {
			return db.ActivitySessionFilter{}, false
		}
		return db.ActivitySessionFilter{NodeID: &id}, true
	}
	return db.ActivitySessionFilter{}, false
}

// activitySessionStore resolves a worker session against the current task and
// its direct sources. Planner/main always stay local; inherited intent sessions
// are immutable history and use the source exploration only for reads.
func activitySessionStore(t *Task, filter db.ActivitySessionFilter) (*db.ExplorationStore, int64, error) {
	if filter.NodeID == nil {
		return t.Store, 0, nil
	}
	node, err := t.Store.GetNodeWithSources(*filter.NodeID)
	if err != nil {
		return nil, 0, err
	}
	if node == nil || node.Kind != db.KindIntent {
		return nil, 0, nil
	}
	if !node.Inherited {
		return t.Store, 0, nil
	}
	if !inheritedIntentResult(node.State) {
		return nil, 0, nil
	}
	sources, err := t.Store.DirectSourceStores()
	if err != nil {
		return nil, 0, err
	}
	for _, source := range sources {
		if source.Task.TaskID == node.SourceTaskID {
			return source.Store, source.Task.TaskID, nil
		}
	}
	return nil, 0, nil
}

// activityHistory serves one reverse-paginated page of a session's activity history.
// The latest page (no ?before) opens a session; ?before=<id> pulls the older page on
// scroll-up. snapshot_cursor is the TASK-level max id at query time — the client uses
// it to open the single task SSE at since=snapshot_cursor so history (id<=cursor) and
// the live tail (id>cursor) meet with no gap and no overlap.
func (s *Server) activityHistory(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	q := r.URL.Query()
	sess := q.Get("session")
	filter, ok := parseActivitySession(sess)
	if !ok {
		writeErr(w, 400, "bad session")
		return
	}
	if filter.Main && filter.MainSeg == nil { // bare "main" → the current segment
		seg, err := t.Store.CurrentMainSeg()
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		filter.MainSeg = &seg
	}
	before := int64(atoiDefault(q.Get("before"), 0))
	limit := min(atoiDefault(q.Get("limit"), 200), 500) // cap so one request can't pull an unbounded slice
	store, sourceTaskID, err := activitySessionStore(t, filter)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if store == nil {
		writeErr(w, 404, "session not found")
		return
	}
	// The browser tails only this task's broadcaster. Keep the SSE join cursor
	// local even when the opened worker transcript comes from a related task.
	snapshot, err := t.Store.ActivityMaxID()
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s snapshot: %v", t.ID, sess, err)
		writeErr(w, 500, err.Error())
		return
	}
	var items []db.Activity
	var hasMore bool
	if sourceTaskID > 0 {
		// Source sessions are readable only while the intent remains terminal. The
		// DB query also removes model reasoning/accounting rows from inherited data.
		items, hasMore, err = store.ActivityPageForTerminalIntent(*filter.NodeID, before, limit)
	} else {
		items, hasMore, err = store.ActivityPage(filter, before, limit)
	}
	if err != nil {
		log.Printf("[activity/history] task=%s session=%s before=%d limit=%d: %v", t.ID, sess, before, limit, err)
		writeErr(w, 500, err.Error())
		return
	}
	if sourceTaskID > 0 {
		for i := range items {
			items[i].SourceTaskID = sourceTaskID
			items[i].Inherited = true
		}
	}
	earliest := before
	if len(items) > 0 {
		earliest = items[0].ID
	}
	writeJSON(w, 200, map[string]any{
		"items":           activityDTOs(items),
		"snapshot_cursor": snapshot,
		"earliest_cursor": earliest,
		"has_more":        hasMore,
	})
}

// tokenStats returns per-worker token usage (input/output/cache read/write) for a
// task — main agent, planner, and each work#N.
func (s *Server) tokenStats(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, map[string]any{
			"workers":  []db.TokenUsage{},
			"sessions": []db.SessionTokenUsage{},
			"total":    tokenTotalDTO(db.TokenUsage{}),
		})
		return
	}
	stats, err := t.Store.TokenStatsByWorker()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	sessions, err := t.Store.TokenStatsBySession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	total, err := t.Store.TokenTotal() // whole-task total (all agents)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"workers": stats, "sessions": sessions, "total": tokenTotalDTO(total)})
}

// tokenDailyStats returns global token consumption aggregated by calendar day
// (UTC) across all tasks for the past ?days=N days (default 30).
func (s *Server) tokenDailyStats(w http.ResponseWriter, r *http.Request) {
	days := atoiDefault(r.URL.Query().Get("days"), 30)
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	buckets, err := s.m.pg.TokenDailyAll(days)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if buckets == nil {
		buckets = []db.DailyTokenBucket{}
	}
	writeJSON(w, 200, buckets)
}

// conversationTokens returns per-conversation token summaries so the dashboard can
// merge chat (conversation) usage into its per-profile / daily token stats — which
// otherwise count only task (exploration) usage.
func (s *Server) conversationTokens(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, []any{})
		return
	}
	rows, err := s.m.pg.ConversationTokenSummaries()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, rows)
}

// streamActivity is the live SSE tail: it replays history after ?since=<seq>, then
// pushes each newly appended activity for the task. The seq cursor makes history +
// live join gap-free; on reconnect the client passes its last seq to catch any
// dropped events. Optional ?intent=<id> scopes the stream to one worker session.
// getLogs returns recent backend log lines (Seq > since), newest-last.
func (s *Server) getLogs(w http.ResponseWriter, r *http.Request) {
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 500)
	lines, cursor := logSink.recent(since, limit)
	writeJSON(w, 200, map[string]any{"items": lines, "cursor": cursor})
}

// getLogsHistory returns older log lines from the DB (before a given db_id).
// GET /api/logs/history?before=<db_id>&limit=200
// Returns {items:[LogLine], has_more: bool}.
func (s *Server) getLogsHistory(w http.ResponseWriter, r *http.Request) {
	if s.m.pg == nil {
		writeJSON(w, 200, map[string]any{"items": []any{}, "has_more": false})
		return
	}
	before := int64(atoiDefault(r.URL.Query().Get("before"), 0))
	limit := atoiDefault(r.URL.Query().Get("limit"), 200)
	if limit > 500 {
		limit = 500
	}
	// If no before given, return the most recent DB rows (mirrors ring restore).
	var (
		rows []*db.DBLog
		err  error
	)
	if before <= 0 {
		rows, err = s.m.pg.RecentLogs(limit)
	} else {
		rows, err = s.m.pg.ListLogsBefore(before, limit)
	}
	if err != nil {
		writeErr(w, 500, "db: "+err.Error())
		return
	}
	items := make([]LogLine, 0, len(rows))
	for _, r := range rows {
		items = append(items, LogLine{
			DBID:  r.ID,
			TS:    r.CreatedAt.Format(time.RFC3339),
			Level: r.Level,
			Tag:   r.Tag,
			Text:  r.Text,
		})
	}
	writeJSON(w, 200, map[string]any{"items": items, "has_more": len(rows) == limit})
}

// streamLogs is the live SSE tail of the backend log: replays history after
// ?since=<seq>, then pushes each new line.
func (s *Server) streamLogs(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")

	ch, unsub := logSink.subscribe()
	defer unsub()
	send := func(l LogLine) {
		b, _ := json.Marshal(l)
		fmt.Fprintf(w, "data: %s\n\n", b)
		flusher.Flush()
	}
	lines, cursor := logSink.recent(since, 1000)
	for _, l := range lines {
		send(l)
	}
	if cursor > since {
		since = cursor
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case l, ok := <-ch:
			if !ok {
				return
			}
			if l.Seq <= since {
				continue
			}
			since = l.Seq
			send(l)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

func (s *Server) streamActivity(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, 500, "streaming unsupported")
		return
	}
	var intentPtr *int64
	if iv := r.URL.Query().Get("intent"); iv != "" {
		if n, err := strconv.ParseInt(iv, 10, 64); err == nil {
			intentPtr = &n
		}
	}
	// Cursor precedence: the browser's automatic reconnect sends Last-Event-ID (the
	// last id it received) — trust it over the query so an auto-reconnect resumes
	// exactly where it dropped. A fresh/manual connect has no header and passes
	// since=<snapshot_cursor> from the history page instead.
	since := int64(atoiDefault(r.URL.Query().Get("since"), 0))
	if le := r.Header.Get("Last-Event-ID"); le != "" {
		if n, err := strconv.ParseInt(le, 10, 64); err == nil {
			since = n
		}
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable proxy buffering

	// Subscribe BEFORE replaying history so events in between aren't lost; dedup the
	// overlap by skipping channel events whose id was already replayed.
	ch, unsub := s.engine.Broadcaster().Subscribe(t.ID)
	defer unsub()

	// Emit a standard SSE id: line so the browser echoes it as Last-Event-ID on
	// auto-reconnect (see cursor precedence above).
	sendSSE := func(a db.Activity) {
		b, _ := json.Marshal(activityDTO(a))
		fmt.Fprintf(w, "id: %d\ndata: %s\n\n", a.ID, b)
		flusher.Flush()
	}

	// Compensate the DB backlog after `since` in batches until caught up. This is the
	// gap between the history snapshot and the live tail — NOT the first-page history
	// (that's the /activity/history endpoint). A long task can have far more than one
	// batch, so loop instead of a single fixed read; on a query error log it and close
	// so the client reconnects and retries from its last id (broadcast is lossy — the
	// DB is the source of truth). The Broadcaster keeps buffering live events meanwhile;
	// the id<=since skip below drops any that this replay already covered.
	const replayBatch = 500
	for {
		items, cursor, err := t.Store.ActivityList(intentPtr, since, replayBatch)
		if err != nil {
			log.Printf("[activity/stream] task=%s replay since=%d: %v", t.ID, since, err)
			return
		}
		for _, a := range items {
			sendSSE(a)
		}
		if cursor > since {
			since = cursor
		}
		if len(items) < replayBatch {
			break
		}
	}
	flusher.Flush()

	ctx := r.Context()
	ping := time.NewTicker(20 * time.Second)
	defer ping.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case a, ok := <-ch:
			if !ok {
				return
			}
			if a.ID <= since {
				continue // already replayed
			}
			if intentPtr != nil && (a.NodeID == nil || *a.NodeID != *intentPtr) {
				continue // scoped session: only this intent's steps
			}
			since = a.ID
			sendSSE(a)
		case <-ping.C:
			fmt.Fprint(w, ": ping\n\n")
			flusher.Flush()
		}
	}
}

// activityDetail lazily returns the full detail blob for one step.
func (s *Server) activityDetail(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no task")
		return
	}
	seq, _ := strconv.ParseInt(r.PathValue("seq"), 10, 64)
	d, err := taskActivityDetail(t, seq)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"detail": d})
}

// taskActivityDetail keeps the legacy local-task behavior (including thinking
// rows), while inherited details are restricted to terminal worker intents.
// This prevents a guessed global activity id from exposing source planner/main
// or in-flight transcripts.
func taskActivityDetail(t *Task, seq int64) (string, error) {
	return t.Store.ActivityDetailWithSources(seq)
}

func (s *Server) getTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"enabled": false, "exchanges": []any{}})
		return
	}
	q := r.URL.Query()
	page := atoiDefault(q.Get("page"), 0)
	size := atoiDefault(q.Get("size"), 100)
	ex, matched, _ := tr.Page(traffic.PageQuery{
		Host:    q.Get("host"),
		Method:  q.Get("method"),
		Query:   q.Get("q"),
		Body:    q.Get("body"),
		Path:    q.Get("path"),
		Status:  q.Get("status"),
		RespMin: int64(atoiDefault(q.Get("resp_min"), -1)),
		RespMax: int64(atoiDefault(q.Get("resp_max"), -1)),
		Sort:    q.Get("sort"),
		Order:   q.Get("order"),
	}, page, size)
	count, _ := tr.Count() // global total, for the stat card
	writeJSON(w, 200, map[string]any{
		"enabled":   s.m.TrafficEnabled(), // reflect the capture toggle
		"proxy":     s.m.ProxyAddr(),
		"count":     count,   // total recorded (unfiltered)
		"total":     matched, // rows matching the current filter (for pagination)
		"page":      page,
		"size":      size,
		"exchanges": trafficDTOs(ex),
	})
}

// getTrafficHosts returns distinct recorded hosts with counts, for the page's
// target picker (pick a host → filter the list, then delete it).
func (s *Server) getTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeJSON(w, 200, map[string]any{"hosts": []any{}})
		return
	}
	hosts, err := tr.Hosts()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"hosts": hosts})
}

// deleteTraffic removes recorded traffic for every host containing the query's
// host substring (the page's host filter is substring-based, so what you
// filtered is what gets deleted): index rows + each host's file tree, then
// garbage-collects blobs no remaining exchange references. Empty host → 400.
// Returns the number of exchanges deleted.
func (s *Server) deleteTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	host := strings.TrimSpace(r.URL.Query().Get("host"))
	if host == "" {
		writeErr(w, 400, "missing host")
		return
	}
	n, err := tr.DeleteHost(host)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteTrafficHosts removes traffic for a set of EXACT hosts (JSON body
// {"hosts": [...]}) — the batch path for the page's multi-select delete. Exact
// match, so picking "api.example.com" never sweeps "api.example.com.cn".
// Returns the number of exchanges deleted.
func (s *Server) deleteTrafficHosts(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	var req struct {
		Hosts []string `json:"hosts"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "invalid body")
		return
	}
	hosts := make([]string, 0, len(req.Hosts))
	for _, h := range req.Hosts {
		if h = strings.TrimSpace(h); h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		writeErr(w, 400, "missing hosts")
		return
	}
	n, err := tr.DeleteHostsExact(hosts)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n})
}

// deleteAllTraffic purges every recorded exchange, then compacts the index so
// the space is actually returned to the filesystem — an emptied index is the one
// moment a full rewrite is cheap. Evidence already bound to a finding lives in
// the evidence store and is deliberately left alone. Returns the number of
// exchanges deleted and the bytes of index reclaimed.
func (s *Server) deleteAllTraffic(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	n, reclaimed, err := tr.DeleteAll()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": n, "reclaimed": reclaimed})
}

// getTrafficExchange returns the full raw request/response of one exchange,
// read on demand from the traffic tree (bodies are not in the paged list).
func (s *Server) getTrafficExchange(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" {
		writeErr(w, 400, "missing id")
		return
	}
	req, resp, err := tr.Get(id)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"req": req, "resp": resp})
}

// getTrafficBlob streams one oversized body by its sha256. Bodies past the inline
// threshold are not carried by the exchange endpoint — it returns a preview plus
// an "@blob sha256:<hash>" pointer — so this is how the UI fetches them whole.
// Streamed rather than buffered: these are the bodies too large to hold in memory.
func (s *Server) getTrafficBlob(w http.ResponseWriter, r *http.Request) {
	tr := s.m.Traffic()
	if tr == nil {
		writeErr(w, 404, "traffic disabled")
		return
	}
	hash := strings.TrimSpace(r.URL.Query().Get("hash"))
	if hash == "" {
		writeErr(w, 400, "missing hash")
		return
	}
	f, size, err := tr.Blob(hash)
	if err != nil {
		writeErr(w, 404, err.Error())
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(size, 10))
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", hash+".bin"))
	if _, err := io.Copy(w, f); err != nil {
		log.Printf("[traffic] blob %s 다운로드가 중단되었습니다: %v", hash, err)
	}
}

// getSettings returns the runtime app settings the UI toggles. The Brave API key
// is returned as a boolean presence flag (brave_key_set), never the value itself,
// so the UI can show "configured" without echoing the secret back.
func (s *Server) getSettings(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, s.settingsPayload())
}

func (s *Server) settingsPayload() map[string]any {
	on, backend, braveKey, tavilyKey, proxy := s.m.WebSearch()
	pyStored, _, _ := s.m.pg.GetSetting(settingPythonInterp)
	concOn, concLimit := s.m.ConcurrencyLimit()
	if concLimit == 0 {
		concLimit = defaultConcurrencyLimit // 비활성화 시에도 UI에 합리적인 기본값을 에코합니다.
	}
	af := autoFinishConfigFromPG(s.m.pg)
	apc := autopilotConfigFromPG(s.m.pg)
	ib := intentBudgetFromPG(s.m.pg)
	tb := taskBudgetFromPG(s.m.pg)
	updateProxySaved, updateProxyEffective, updateProxySource := s.updateProxyInfo()
	return map[string]any{
		"traffic_capture":               s.m.TrafficEnabled(),
		"peak_valley_enabled":           s.m.pg.GetBool(settingPeakValleyEnabled, false),
		"peak_start":                    s.peakSettingStr(settingPeakStart, "22:00"),
		"peak_end":                      s.peakSettingStr(settingPeakEnd, "06:00"),
		"peak_timezone":                 s.peakSettingStr(settingPeakTimezone, ""),
		"auto_resume_on_restart":        s.m.pg.GetBool(settingAutoResumeRestart, true),
		"traffic_mode":                  s.m.TrafficMode(),
		"traffic_retention_days":        s.trafficRetentionDays(),
		"traffic_evidence_window_hours": s.trafficEvidenceHours(),
		"traffic_evidence_max_gb":       s.trafficEvidenceMaxGB(),
		"storage_llm_keep_days":         s.llmKeepDays(),
		"storage_llm_max_rows":          s.llmMaxRows(),
		"agent_traffic_binding":         s.m.pg.GetBool(settingAgentTrafficBinding, false),
		"llm_record":                    s.m.LLMRecordEnabled(),
		"llm_record_body_mode":          s.m.LLMRecordBodyMode(),
		"web_search_enabled":            on,
		"web_search_backend":            backend,
		"brave_key_set":                 strings.TrimSpace(braveKey) != "",
		"tavily_key_set":                strings.TrimSpace(tavilyKey) != "",
		"web_search_proxy":              proxy,                                                     // 독립 출구 프록시(http/https/socks5), 비어 있음=직접 연결
		"global_proxy":                  s.m.GlobalProxy(),                                         // 전역 출구 프록시(http/https/socks5), 모든 대상 트래픽이 이를 경유, 비어 있음=직접 연결
		"artifact_max_count":            func() int { c, _ := s.m.pg.ArtifactQuota(); return c }(), // #45/#50 증거 첨부 파일 한도(적용 값)
		"artifact_max_bytes":            func() int64 { _, b := s.m.pg.ArtifactQuota(); return b }(),
		"install_proxy":                 s.installProxy(),            // 설치 에이전트: 호스트 도구 설치 및 프로그램 업데이트 등 유지보수 요청에 사용
		"update_proxy":                  updateProxySaved,            // 업데이트 전용 프록시(비어 있음=환경 변수/설치/전역 설정을 따름)
		"update_proxy_effective":        updateProxyEffective,        // 업데이트 체인에서 현재 실제 사용 중인 프록시(비어 있음=직접 연결)
		"update_proxy_source":           updateProxySource,           // update/env/install/global/direct
		"python_interpreter":            strings.TrimSpace(pyStored), // 사용자/자동 설정 값(비어 있음=런타임 감지 사용)
		"workers":                       s.m.Workers(),               // 동시 작업 에이전트 수(기본값 3); 이후 시작되는 작업에 적용됩니다
		// 콜드 노드 압축의 출력 예산과 wall clock 상한. 0 = 기본값 사용(32768 token / 20분).
		"compaction_max_tokens":      s.m.CompactionTokens(),
		"compaction_timeout_seconds": s.m.CompactionTimeout(),
		"compaction_max_members":     s.m.CompactionMaxMembers(),
		// B10: 압축기가 고정한 LLM 구성 id. 0=플래너를 따름(과거 동작);>0=압축 호출은 항상
		// 지정된 구성에서 실행됩니다(작업 체인 순환에 참여하지 않음). 이후 시작되는 작업/실행 중인 작업의 다음 라운드에 적용됩니다.
		"compactor_profile_id":     s.m.CompactorProfileID(),
		"task_concurrency_enabled": concOn,    // 작업 동시성 상한 스위치(기본값 꺼짐)
		"task_concurrency_limit":   concLimit, // 동시 실행 작업 상한(활성화 후 기본값 5)
		// 작업 자동 종료(v0.5.0): 연속 신규 없음 / 커버리지 기준 충족 / 최대 기획 라운드 수.
		"auto_finish_enabled":      af.Enabled,
		"auto_finish_idle_rounds":  af.IdleRounds,
		"auto_finish_min_rounds":   af.MinRounds,
		"auto_finish_coverage_pct": af.CoveragePct,
		"auto_finish_max_rounds":   af.MaxRounds,
		// 발송 스로틀(v0.4.68): 이번 라운드에 상한 임계값 추가; 직렬 사전 게이트는 기본적으로 꺼짐.
		"intent_queue_limit":   intentQueueLimitFromPG(s.m.pg),
		"intent_requires_gate": intentRequiresGateFromPG(s.m.pg),
		// 자율 진행(v0.4.68): 기본 스위치 / 정체 창 / deadline 연장 상한 / 리필 웨이브.
		"autopilot_default":        apc.Default,
		"autopilot_stall_minutes":  apc.StallMinutes,
		"autopilot_max_extensions": apc.MaxExtensions,
		"autopilot_extend_waves":   autopilotExtendWavesFromPG(s.m.pg),
		// 의도 수준 소프트 예산(v0.4.28): 단일 의도 token이 상한에 도달하면 마무리 알림을 주입(프로세스 종료 없음).
		"intent_budget_enabled":   ib.Enabled,
		"intent_budget_tokens":    ib.Tokens,
		"intent_budget_minutes":   ib.Minutes,                   // v0.4.92: 벽시계 예산(0=끔)
		"playbook_inject_enabled": playbookInjectFromPG(s.m.pg), // v0.4.94 경험 계층
		"variant_intents_enabled": variantIntentsFromPG(s.m.pg),
		"intent_budget_mode":      map[bool]string{true: "hard", false: "soft"}[ib.HardMode],
		// 작업 수준 예산(v0.4.101): 0=무제한; 80% 경고, 100% 마무리.
		"task_budget_tokens":   tb.Tokens,
		"task_budget_usd":      tb.USD,
		"task_budget_minutes":  tb.Minutes,
		"task_budget_warn_pct": tb.WarnPct,
		// 증거 문자 단위 재검증(v0.4.29): off|warn|block, 기본값 warn.
		"finding_evidence_verify":     evidenceVerifyModeFromPG(s.m.pg).String(),
		"tool_output_injection_guard": injectionGuardFromPG(s.m.pg),
		// LLM 폴링(장애 조치). 기본값은 꺼짐; 활성화하면 전역 활성 구성의 agent가 현재 구성 사용 불가 시
		// 자동으로 다음 구성으로 전환한다. bind_fallback은 폴링이 켜져 있을 때만 의미가 있다(기본값 꺼짐).
		"llm_pool_enabled":       s.m.LLMPoolEnabled(),
		"llm_pool_bind_fallback": s.m.LLMPoolBindFallback(),
		// 작업 제약 주입 범위(기본값 모두 켜짐): 이 작업의 allow/deny 제약을 해당 agent의 시스템 프롬프트에 붙입니다.
		"constraints_inject_planner": s.constraintInjectPlanner(),
		"constraints_inject_worker":  s.constraintInjectWorker(),
		// 실험 기능: noa 모델 기반 컨텍스트 압축(기본 꺼짐). 활성화하면 플랫폼에 연결된 네 가지 agent가 noa에 의해
		// 컨텍스트 압축을 담당해 내장 compaction을 대체합니다. run마다 한 번 읽고 이후 시작되는 run에 적용됩니다.
		"noa_compaction": s.m.NoaCompactionEnabled(),
		// 취약점 IM 푸시의 전역 항목. 채널 자체는 독립 리소스이며 /api/notify/*로 관리한다;
		// 여기에는 '모든 채널에 적용되는' 세 항목만 둡니다.
		"notify_enabled":             s.m.pg.GetBool(settingNotifyEnabled, true),
		"notify_public_base_url":     notifyPublicBaseURL(s.m.pg),
		"notify_digest_interval_min": notifyDigestIntervalMin(s.m.pg),
		// 취약점 정보/역연결 구성(net_context 도구가 읽어 agent에게 표시)
		"egress_hint":     egressHint(s.m.pg),
		"egress_port_map": egressPortMap(s.m.pg),
	}
}

// notifyPublicBaseURL은 푸시 콜백에 사용할 외부 주소를 읽습니다.
func notifyPublicBaseURL(pg *db.DB) string {
	v, _, _ := pg.GetSetting(settingNotifyPublicBaseURL)
	return v
}

// notifyDigestIntervalMin은 요약 주기(분)를 읽으며, 잘못되었거나 설정되지 않은 경우 기본값으로 대체됩니다.
// 빈 문자열 대신 기본값을 반환해야 UI가 현재 적용 중인 값을 입력란에 채울 수 있습니다.
func notifyDigestIntervalMin(pg *db.DB) int {
	v, ok, _ := pg.GetSetting(settingNotifyDigestMinutes)
	if !ok {
		return notifyDefaultDigestMinutes
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return notifyDefaultDigestMinutes
	}
	return n
}

// pgDetectPython re-runs interpreter detection, stores + returns it.
func (s *Server) pgDetectPython(w http.ResponseWriter, r *http.Request) {
	p := detectPython()
	if p == "" {
		writeErr(w, 404, "python을 감지하지 못했습니다(python3/python 모두 PATH에 없음)")
		return
	}
	if err := s.m.pg.SetSetting(settingPythonInterp, p); err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"python_interpreter": p})
}

// putSettings applies a settings change. Toggling traffic_capture rebuilds the
// agents (applyLLM) so the new proxy/traffic-tools/prompt state takes hold — when
// off, agents get no proxy config, no traffic tools, and no proxy prompt content.
func (s *Server) putSettings(w http.ResponseWriter, r *http.Request) {
	var req struct {
		TrafficCapture       *bool   `json:"traffic_capture"`
		PeakValleyEnabled    *bool   `json:"peak_valley_enabled"`
		PeakStart            *string `json:"peak_start"`
		PeakEnd              *string `json:"peak_end"`
		PeakTimezone         *string `json:"peak_timezone"`
		AutoResumeRestart    *bool   `json:"auto_resume_on_restart"`
		TrafficMode          *string `json:"traffic_mode"` // off/evidence/full
		TrafficRetentionDays *int    `json:"traffic_retention_days"`
		// 증거 모드의 짧은 윈도와 용량 상한; LLM 감사 보관(0=끔).
		TrafficEvidenceHours *int    `json:"traffic_evidence_window_hours"`
		TrafficEvidenceMaxGB *int    `json:"traffic_evidence_max_gb"`
		StorageLLMKeepDays   *int    `json:"storage_llm_keep_days"`
		StorageLLMMaxRows    *int    `json:"storage_llm_max_rows"`
		AgentTrafficBinding  *bool   `json:"agent_traffic_binding"`
		LLMRecord            *bool   `json:"llm_record"` // LLM 기록 토글(기본 꺼짐); 즉시 적용되며 agent를 다시 빌드할 필요 없음
		LLMRecordBodyMode    *string `json:"llm_record_body_mode"`
		// Web search. WebSearchEnabled/Backend toggle the tool + backend; BraveKey/TavilyKey
		// are optional — omit (null) to leave a stored key untouched, send "" to clear.
		WebSearchEnabled *bool   `json:"web_search_enabled"`
		WebSearchBackend *string `json:"web_search_backend"`
		BraveKey         *string `json:"brave_search_api_key"`
		TavilyKey        *string `json:"tavily_search_api_key"`
		WebSearchProxy   *string `json:"web_search_proxy"`   // 독립 출구 프록시(http/https/socks5)；null=변경 안 함, ""=비우기
		GlobalProxy      *string `json:"global_proxy"`       // 전역 출구 프록시(http/https/socks5); null=변경 안 함, ""=비우기(직접 연결)
		InstallProxy     *string `json:"install_proxy"`      // 설치 에이전트: null=변경 안 함, ""=설정 지우기. agent 재생성을 트리거하지 않음
		UpdateProxy      *string `json:"update_proxy"`       // 전용 프록시 업데이트; null=변경 안 함, ""=지우고 환경 변수/시스템/전역 프록시 상속
		UpdateMirrors    *string `json:"update_mirrors"`     // 이미지 접두사 후보 업데이트(쉼표/줄바꿈 구분); null=변경 안 함, ""=비우고 내장 프로브 테이블만 사용
		PythonInterp     *string `json:"python_interpreter"` // 사용자 정의 스크립트 도구의 python 인터프리터 경로
		Workers          *int    `json:"workers"`            // 동시 작업 에이전트 수(>0); 이후 시작되는 작업에 적용
		// 콜드 노드 압축의 출력 예산과 벽시계 상한. null=변경 안 함, <=0=기본값 복원.
		// agent.Compactor.outTokens 참고: 사고형 모델의 사고 길이는 max_tokens 예산에 따라
		// 선형 팽창, 예산이 작으면 모델이 계속 생각만 하고 본문은 한 글자도 출력하지 못합니다.
		CompactionMaxTokens  *int `json:"compaction_max_tokens"`
		CompactionTimeoutSec *int `json:"compaction_timeout_seconds"`
		CompactionMaxMembers *int `json:"compaction_max_members"`
		// B10: 압축기가 고정한 LLM 설정 id. null=변경 안 함; <=0=비우기(플래너 따라가기로 복원);
		// >0=해당 id 고정. 적용 시점: 실행 중인 작업의 다음 라운드(bundle 재생성)와 이후 새 작업.
		CompactorProfile *int64 `json:"compactor_profile_id"`
		// 작업 동시성 상한: 동시에 '실행 중'인 작업 수 상한. 끄기=무제한; 켜면 새 작업이 초과 시 대기열에 들어가고 빈 자리가 생기면 자동 시작.
		ConcurrencyEnabled *bool `json:"task_concurrency_enabled"`
		ConcurrencyLimit   *int  `json:"task_concurrency_limit"`
		// 작업 자동 마무리(v0.5.0): 연속 N 라운드 신규 0 / 커버리지 임계값 / 최대 계획 라운드 수.
		AutoFinishEnabled    *bool `json:"auto_finish_enabled"`
		AutoFinishIdleRounds *int  `json:"auto_finish_idle_rounds"`
		AutoFinishMinRounds  *int  `json:"auto_finish_min_rounds"`
		AutoFinishCoverage   *int  `json:"auto_finish_coverage_pct"`
		AutoFinishMaxRounds  *int  `json:"auto_finish_max_rounds"`
		// 의도 수준 소프트 예산(v0.4.28): 단일 의도 token 상한, 500k–20M.
		IntentBudgetEnabled *bool   `json:"intent_budget_enabled"`
		IntentBudgetTokens  *int    `json:"intent_budget_tokens"`
		IntentBudgetMinutes *int    `json:"intent_budget_minutes"`   // v0.4.92: 0=끔, 1-240
		PlaybookInject      *bool   `json:"playbook_inject_enabled"` // v0.4.94 경험 계층 스위치
		VariantIntents      *bool   `json:"variant_intents_enabled"`
		IntentBudgetMode    *string `json:"intent_budget_mode"` // soft|hard
		// 작업 수준 예산(v0.4.101): 0/null=무제한; 80% 경고, 100% 마무리.
		TaskBudgetTokens  *int64   `json:"task_budget_tokens"`
		TaskBudgetUSD     *float64 `json:"task_budget_usd"`
		TaskBudgetMinutes *int     `json:"task_budget_minutes"`
		TaskBudgetWarnPct *int     `json:"task_budget_warn_pct"`
		// 증거 첨부 한도(#45/#50): null=변경 안 함; <=0=기본값 복원(300건 / 500MB).
		ArtifactMaxCount *int   `json:"artifact_max_count"`
		ArtifactMaxBytes *int64 `json:"artifact_max_bytes"`
		// 권한 경계 가드와 작업 간 중복 제거(v0.4.63).
		ScopeWriteGuard      *bool `json:"scope_write_guard"`
		ScopeInheritWrites   *bool `json:"scope_inherit_writes"`
		NotifyCrossTaskDedup *bool `json:"notify_cross_task_dedup"`
		// 심층 방어 공백 알림(v0.4.63).
		DepthNudgeEnabled *bool `json:"depth_nudge_enabled"`
		// 자율 진행(v0.4.68): 기본 스위치 / 정체 창 / deadline 연장 상한 / 리필 웨이브.
		AutopilotDefault       *bool `json:"autopilot_default"`
		AutopilotStallMinutes  *int  `json:"autopilot_stall_minutes"`
		AutopilotMaxExtensions *int  `json:"autopilot_max_extensions"`
		AutopilotExtendWaves   *int  `json:"autopilot_extend_waves"`
		// 디스패치 스로틀(v0.4.68).
		IntentQueueLimit   *int  `json:"intent_queue_limit"`
		IntentRequiresGate *bool `json:"intent_requires_gate"`
		// 증거 문자 단위 재검증(v0.4.29): off|warn|block; 도구 출력 주입 경고 스위치.
		EvidenceVerify *string `json:"finding_evidence_verify"`
		InjectionGuard *bool   `json:"tool_output_injection_guard"`
		// LLM 폴링(장애 조치) 스위치 + 「바인딩 구성 실패 시에도 폴백으로 폴링 체인에 복귀」 스위치. 둘 다 필요합니다
		// provider 체인을 재구성해야 적용되며, 아래의 changed → applyLLM 경로를 탑니다.
		LLMPoolEnabled      *bool `json:"llm_pool_enabled"`
		LLMPoolBindFallback *bool `json:"llm_pool_bind_fallback"`
		// 작업 제약 주입 범위 스위치(기본값 모두 켜짐); 즉시 적용(planner/worker가 매 라운드 읽음), agent 재생성 불필요.
		ConstraintsInjectPlanner *bool `json:"constraints_inject_planner"`
		ConstraintsInjectWorker  *bool `json:"constraints_inject_worker"`
		// 실험 기능:noa 컨텍스트 압축 스위치(기본 꺼짐); run마다 읽으며 이후 시작된 run에 적용되고 agent를 재빌드할 필요 없음.
		NoaCompaction *bool `json:"noa_compaction"`
		// 취약점 IM 푸시의 전역 항목입니다. 세 가지 모두 전달 엔진이 매 라운드 한 번씩 읽으므로, 수정하면 즉시 적용됩니다,
		// agent를 다시 빌드하거나 재시작할 필요 없음.
		NotifyEnabled    *bool   `json:"notify_enabled"`
		NotifyBaseURL    *string `json:"notify_public_base_url"`
		NotifyDigestMins *int    `json:"notify_digest_interval_min"`
		// 취약점 정보/역연결: 외부 접근 가능 주소 설명과 포트 매핑 설명(자유 텍스트, net_context
		// 도구가 읽어 agent에 표시). null=변경 안 함, 빈 문자열=비움.
		EgressHint    *string `json:"egress_hint"`
		EgressPortMap *string `json:"egress_port_map"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.ConstraintsInjectPlanner != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectPlanner, *req.ConstraintsInjectPlanner); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ConstraintsInjectWorker != nil {
		if err := s.m.pg.SetBool(settingConstraintsInjectWorker, *req.ConstraintsInjectWorker); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NoaCompaction != nil {
		// 각 run이 읽는 파서는 전환이 이후 시작되는 run에 즉시 적용되며 applyLLM 재구성이 필요 없습니다.
		if err := s.m.SetNoaCompaction(*req.NoaCompaction); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 전역 항목 푸시: 전달 엔진이 매 라운드 다시 읽으므로 즉시 적용되고 재시작이 필요 없습니다.
	if req.EgressHint != nil {
		if err := s.m.pg.SetSetting("egress_hint", strings.TrimSpace(*req.EgressHint)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EgressPortMap != nil {
		if err := s.m.pg.SetSetting("egress_port_map", strings.TrimSpace(*req.EgressPortMap)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyEnabled != nil {
		if err := s.m.pg.SetBool(settingNotifyEnabled, *req.NotifyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyBaseURL != nil {
		// 끝의 슬래시를 일괄 제거: 백링크 연결에는 fmt.Sprintf("%s/function/..."),
		// 끝의 슬래시를 남기면 "//function/..." 같은 이중 슬래시 경로가 생성됩니다.
		base := trimTrailingSlash(strings.TrimSpace(*req.NotifyBaseURL))
		if base != "" && !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
			writeErr(w, 400, "콜백 주소는 http:// 또는 https://로 시작해야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyPublicBaseURL, base); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyDigestMins != nil {
		// 하한 1분: 더 짧은 주기는 실시간 푸시와 같으므로, 그럴 때는 채널을 곧바로 realtime 모드로 바꿔야 함.
		if *req.NotifyDigestMins < 1 || *req.NotifyDigestMins > 24*60 {
			writeErr(w, 400, "집계 주기는 1분에서 1440분 사이여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingNotifyDigestMinutes, strconv.Itoa(*req.NotifyDigestMins)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.Workers != nil {
		if err := s.m.SetWorkers(*req.Workers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.CompactionMaxTokens != nil {
		if err := s.m.SetCompactionTokens(*req.CompactionMaxTokens); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.CompactionTimeoutSec != nil {
		if err := s.m.SetCompactionTimeout(*req.CompactionTimeoutSec); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.CompactionMaxMembers != nil {
		if err := s.m.SetCompactionMaxMembers(*req.CompactionMaxMembers); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	if req.CompactorProfile != nil {
		// 고정된 id는 여기서 존재 여부를 검증하지 않는다: providerForProfile은 pin이 무효가 되면 자연스럽게
		// 폴백 체인(B10 의미)으로 되돌리며, 삭제된 설정을 잘못 가리켜도 압축이 중단되지 않습니다. 프런트엔드 드롭다운에는 유효한 설정만 나열됩니다.
		if err := s.m.SetCompactorProfileID(*req.CompactorProfile); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// bundle은 task별로 캐시되며, 재빌드해야 새 pin이 포함됩니다. 재빌드는 안전합니다(agent는 상태 없는 조립기).
		s.invalidateTaskAgents()
	}
	if req.ConcurrencyEnabled != nil || req.ConcurrencyLimit != nil {
		// 부분 PUT: 주지 않은 필드는 현재 값으로 보완해, 하나만 변경할 때 다른 하나가 초기화되는 것을 방지합니다.
		curOn, curLimit := s.m.ConcurrencyLimit()
		if curLimit == 0 {
			curLimit = defaultConcurrencyLimit
		}
		on, limit := curOn, curLimit
		if req.ConcurrencyEnabled != nil {
			on = *req.ConcurrencyEnabled
		}
		if req.ConcurrencyLimit != nil {
			limit = *req.ConcurrencyLimit
		}
		if err := s.m.SetConcurrency(on, limit); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// 즉시 한 번 조정합니다: 비활성화 시 대기 중인 항목을 모두 통과시키고, 상한을 높이면 빈자리를 채워 시작하며, 다음 tick을 기다릴 필요가 없습니다.
		go s.reconcileConcurrency()
	}
	// 작업 자동 마무리(v0.5.0): 즉시 적용되며, 다음 라운드 planner가 읽습니다.
	if req.AutoFinishEnabled != nil {
		if err := s.m.pg.SetBool(settingAutoFinishEnabled, *req.AutoFinishEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoFinishIdleRounds != nil {
		if *req.AutoFinishIdleRounds < 2 || *req.AutoFinishIdleRounds > 20 {
			writeErr(w, 400, "auto_finish_idle_rounds는 2–20 사이여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingAutoFinishIdleRounds, strconv.Itoa(*req.AutoFinishIdleRounds)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoFinishMinRounds != nil {
		if *req.AutoFinishMinRounds < 1 || *req.AutoFinishMinRounds > 50 {
			writeErr(w, 400, "auto_finish_min_rounds는 1–50 사이여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingAutoFinishMinRounds, strconv.Itoa(*req.AutoFinishMinRounds)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoFinishCoverage != nil {
		if *req.AutoFinishCoverage < 0 || *req.AutoFinishCoverage > 100 {
			writeErr(w, 400, "auto_finish_coverage_pct는 0–100 사이여야 합니다(0=끔)")
			return
		}
		if err := s.m.pg.SetSetting(settingAutoFinishCoverage, strconv.Itoa(*req.AutoFinishCoverage)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutoFinishMaxRounds != nil {
		if *req.AutoFinishMaxRounds < 0 || *req.AutoFinishMaxRounds > 500 {
			writeErr(w, 400, "auto_finish_max_rounds는 0–500 사이여야 합니다(0=무제한)")
			return
		}
		if err := s.m.pg.SetSetting(settingAutoFinishMaxRounds, strconv.Itoa(*req.AutoFinishMaxRounds)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetEnabled != nil {
		if err := s.m.pg.SetBool(settingIntentBudgetEnabled, *req.IntentBudgetEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetTokens != nil {
		if *req.IntentBudgetTokens < 500_000 || *req.IntentBudgetTokens > 20_000_000 {
			writeErr(w, 400, "intent_budget_tokens는 500000–20000000 사이여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetTokens, strconv.Itoa(*req.IntentBudgetTokens)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetMinutes != nil {
		if *req.IntentBudgetMinutes < 0 || *req.IntentBudgetMinutes > 240 {
			writeErr(w, 400, "intent_budget_minutes은(는) 0–240이어야 합니다(0=끄기)")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetMinutes, strconv.Itoa(*req.IntentBudgetMinutes)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PlaybookInject != nil {
		if err := s.m.pg.SetSetting(settingPlaybookInject, strconv.FormatBool(*req.PlaybookInject)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.VariantIntents != nil {
		if err := s.m.pg.SetSetting(settingVariantIntents, strconv.FormatBool(*req.VariantIntents)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	// 작업 수준 예산(v0.4.101): 0=무제한, token 최소 100k, USD 최소 0.01, 분 1-10080.
	if req.TaskBudgetTokens != nil {
		if *req.TaskBudgetTokens != 0 && (*req.TaskBudgetTokens < 100_000 || *req.TaskBudgetTokens > 2_000_000_000) {
			writeErr(w, 400, "task_budget_tokens는 0(제한 없음) 또는 100000–2000000000이어야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetTokens, strconv.FormatInt(*req.TaskBudgetTokens, 10)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetUSD != nil {
		if *req.TaskBudgetUSD < 0 || *req.TaskBudgetUSD > 1_000_000 {
			writeErr(w, 400, "task_budget_usd는 0–1000000 사이여야 합니다(0=무제한)")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetUSD, strconv.FormatFloat(*req.TaskBudgetUSD, 'f', 2, 64)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetMinutes != nil {
		if *req.TaskBudgetMinutes < 0 || *req.TaskBudgetMinutes > 10080 {
			writeErr(w, 400, "task_budget_minutes는 0–10080 범위여야 합니다(0=무제한)")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetMinutes, strconv.Itoa(*req.TaskBudgetMinutes)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TaskBudgetWarnPct != nil {
		if *req.TaskBudgetWarnPct < 50 || *req.TaskBudgetWarnPct > 95 {
			writeErr(w, 400, "task_budget_warn_pct는 50–95여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingTaskBudgetWarnPct, strconv.Itoa(*req.TaskBudgetWarnPct)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentBudgetMode != nil {
		mode := strings.TrimSpace(*req.IntentBudgetMode)
		if mode != "" && mode != "soft" && mode != "hard" {
			writeErr(w, 400, "intent_budget_mode는 soft|hard만 지원합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentBudgetMode, mode); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}

	if req.ArtifactMaxCount != nil {
		if *req.ArtifactMaxCount <= 0 {
			_ = s.m.pg.SetSetting(db.SettingArtifactMaxCount, "")
		} else {
			if err := s.m.pg.SetSetting(db.SettingArtifactMaxCount, strconv.Itoa(*req.ArtifactMaxCount)); err != nil {
				writeErr(w, 500, "저장 실패: "+err.Error())
				return
			}
		}
	}
	if req.ArtifactMaxBytes != nil {
		if *req.ArtifactMaxBytes <= 0 {
			_ = s.m.pg.SetSetting(db.SettingArtifactMaxBytes, "")
		} else {
			if err := s.m.pg.SetSetting(db.SettingArtifactMaxBytes, strconv.FormatInt(*req.ArtifactMaxBytes, 10)); err != nil {
				writeErr(w, 500, "저장 실패: "+err.Error())
				return
			}
		}
	}

	if req.ScopeWriteGuard != nil {
		if err := s.m.pg.SetBool("scope_write_guard", *req.ScopeWriteGuard); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.ScopeInheritWrites != nil {
		if err := s.m.pg.SetBool("scope_inherit_writes", *req.ScopeInheritWrites); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.NotifyCrossTaskDedup != nil {
		if err := s.m.pg.SetBool("notify_cross_task_dedup", *req.NotifyCrossTaskDedup); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.DepthNudgeEnabled != nil {
		if err := s.m.pg.SetBool("depth_nudge_enabled", *req.DepthNudgeEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentQueueLimit != nil {
		if *req.IntentQueueLimit < 0 || *req.IntentQueueLimit > 200 {
			writeErr(w, 400, "intent_queue_limit은 0–200 사이여야 합니다 (0=스로틀 끄기)")
			return
		}
		if err := s.m.pg.SetSetting(settingIntentQueueLimit, strconv.Itoa(*req.IntentQueueLimit)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.IntentRequiresGate != nil {
		if err := s.m.pg.SetBool(settingIntentRequiresGate, *req.IntentRequiresGate); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotDefault != nil {
		if err := s.m.pg.SetBool(settingAutopilotDefault, *req.AutopilotDefault); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotStallMinutes != nil {
		if *req.AutopilotStallMinutes < 3 || *req.AutopilotStallMinutes > 120 {
			writeErr(w, 400, "autopilot_stall_minutes은(는) 3–120 사이여야 합니다")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotStallMinutes, strconv.Itoa(*req.AutopilotStallMinutes)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotMaxExtensions != nil {
		if *req.AutopilotMaxExtensions < 0 || *req.AutopilotMaxExtensions > 10 {
			writeErr(w, 400, "autopilot_max_extensions은(는) 0–10 사이여야 합니다(0=연장 안 함)")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotMaxExtensions, strconv.Itoa(*req.AutopilotMaxExtensions)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.AutopilotExtendWaves != nil {
		if *req.AutopilotExtendWaves < 0 || *req.AutopilotExtendWaves > 10 {
			writeErr(w, 400, "autopilot_extend_waves는 0–10 사이여야 합니다(0=리필 비활성화)")
			return
		}
		if err := s.m.pg.SetSetting(settingAutopilotExtendWaves, strconv.Itoa(*req.AutopilotExtendWaves)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.EvidenceVerify != nil {
		v := strings.ToLower(strings.TrimSpace(*req.EvidenceVerify))
		if v != "off" && v != "warn" && v != "block" {
			writeErr(w, 400, "finding_evidence_verify는 off/warn/block 중 하나여야 합니다.")
			return
		}
		if err := s.m.pg.SetSetting(settingEvidenceVerify, v); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.InjectionGuard != nil {
		if err := s.m.pg.SetBool(settingInjectionGuard, *req.InjectionGuard); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PythonInterp != nil {
		if err := s.m.pg.SetSetting(settingPythonInterp, strings.TrimSpace(*req.PythonInterp)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecord != nil {
		// 레코더가 매 호출마다 해당 플래그를 읽으므로 전환이 즉시 적용되며, applyLLM 재구축이 필요 없습니다.
		if err := s.m.SetLLMRecordEnabled(*req.LLMRecord); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PeakValleyEnabled != nil {
		if err := s.m.pg.SetBool(settingPeakValleyEnabled, *req.PeakValleyEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.PeakStart != nil {
		if _, _, err := parseHHMM(*req.PeakStart); err != nil {
			writeErr(w, 400, "peak_start 형식 오류:"+err.Error())
			return
		}
		_ = s.m.pg.SetSetting(settingPeakStart, strings.TrimSpace(*req.PeakStart))
	}
	if req.PeakEnd != nil {
		if _, _, err := parseHHMM(*req.PeakEnd); err != nil {
			writeErr(w, 400, "peak_end 형식 오류:"+err.Error())
			return
		}
		_ = s.m.pg.SetSetting(settingPeakEnd, strings.TrimSpace(*req.PeakEnd))
	}
	if req.PeakTimezone != nil {
		tz := strings.TrimSpace(*req.PeakTimezone)
		if tz != "" {
			if _, lErr := time.LoadLocation(tz); lErr != nil {
				writeErr(w, 400, "peak_timezone 유효하지 않음:"+lErr.Error())
				return
			}
		}
		_ = s.m.pg.SetSetting(settingPeakTimezone, tz)
	}
	if req.AutoResumeRestart != nil {
		if err := s.m.pg.SetBool(settingAutoResumeRestart, *req.AutoResumeRestart); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.LLMRecordBodyMode != nil {
		if err := s.m.SetLLMRecordBodyMode(*req.LLMRecordBodyMode); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
	}
	changed := false
	if req.LLMPoolEnabled != nil {
		if err := s.m.SetLLMPoolEnabled(*req.LLMPoolEnabled); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true // the provider chain itself changes shape → rebuild
	}
	if req.LLMPoolBindFallback != nil {
		if err := s.m.SetLLMPoolBindFallback(*req.LLMPoolBindFallback); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.LLMPoolEnabled != nil || req.LLMPoolBindFallback != nil {
		// Pinned tasks' planner/worker and per-profile chat agents hold providers
		// built under the OLD switch state — drop them so they pick up the new one.
		s.invalidateProfileAgents()
	}
	if req.AgentTrafficBinding != nil {
		if err := s.m.pg.SetBool(settingAgentTrafficBinding, *req.AgentTrafficBinding); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.TrafficMode != nil {
		if err := s.m.SetTrafficMode(*req.TrafficMode); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		changed = true
	} else if req.TrafficCapture != nil {
		// 구 클라이언트에는 bool만 있습니다: true는 전체로 매핑되고 false는 끕니다.
		if err := s.m.SetTrafficEnabled(*req.TrafficCapture); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if req.TrafficRetentionDays != nil {
		days := *req.TrafficRetentionDays
		if days < 0 || days > maxTrafficRetentionDays {
			writeErr(w, 400, fmt.Sprintf("traffic_retention_days는 0-%d 사이여야 합니다", maxTrafficRetentionDays))
			return
		}
		if err := s.m.pg.SetSetting(settingTrafficRetentionDays, strconv.Itoa(days)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	for _, item := range []struct {
		key   string
		value *int
		max   int
		label string
	}{
		{settingTrafficEvidenceHours, req.TrafficEvidenceHours, maxTrafficEvidenceHours, "traffic_evidence_window_hours"},
		{settingTrafficEvidenceMaxGB, req.TrafficEvidenceMaxGB, maxTrafficEvidenceMaxGB, "traffic_evidence_max_gb"},
		{settingStorageLLMKeepDays, req.StorageLLMKeepDays, maxStorageLLMKeepDays, "storage_llm_keep_days"},
		{settingStorageLLMMaxRows, req.StorageLLMMaxRows, maxStorageLLMMaxRows, "storage_llm_max_rows"},
	} {
		if item.value == nil {
			continue
		}
		if *item.value < 0 || *item.value > item.max {
			writeErr(w, http.StatusBadRequest, fmt.Sprintf("%s은(는) 0-%d 사이여야 합니다(0=끄기)", item.label, item.max))
			return
		}
		if err := s.m.pg.SetSetting(item.key, strconv.Itoa(*item.value)); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
	}
	if req.GlobalProxy != nil {
		if s.proxyLoopsToRecorder(*req.GlobalProxy) {
			writeErr(w, 400, "전역 이그레스 프록시는 레코딩 프록시 자신을 가리킬 수 없습니다(요청 루프가 발생해 502가 표시되거나 트래픽이 녹화되지 않음)")
			return
		}
		// Validation failure (bad scheme/host) is a client error, not a 500.
		if err := s.m.SetGlobalProxy(*req.GlobalProxy); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		changed = true // capture-off egress is baked into agents at build time → rebuild
	}
	if req.InstallProxy != nil {
		raw := strings.TrimSpace(*req.InstallProxy)
		// 어시스턴트 측과 동일한 검증 재사용: http/https/socks5만 허용하며 host:port 필수,
		// 줄바꿈/공백을 차단한다(이 값은 apt의 Acquire 옵션에 이어 붙는다).
		clean, err := hostd.ValidateProxy(raw)
		if err != nil {
			writeErr(w, 400, "에이전트 설치가 유효하지 않음:"+err.Error())
			return
		}
		if err := s.m.pg.SetSetting(settingInstallProxy, clean); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		// 이후 설치 동작에만 영향을 주며 에이전트 동작은 바꾸지 않으므로 applyLLM 재빌드가 필요 없습니다.
	}
	if req.UpdateProxy != nil {
		if err := s.saveUpdateProxy(*req.UpdateProxy); err != nil {
			if errors.Is(err, errUpdateProxyInvalid) {
				writeErr(w, 400, err.Error())
				return
			}
			writeErr(w, 500, err.Error())
			return
		}
		// 업데이트 체인 캐시는 saveUpdateProxy에서 이미 무효화되었습니다; agent는 건드리지 않습니다(대상 트래픽과 무관).
	}
	if req.UpdateMirrors != nil {
		if err := s.saveUpdateMirrors(*req.UpdateMirrors); err != nil {
			writeErr(w, 400, err.Error())
			return
		}
		// 캐시는 saveUpdateMirrors에서 이미 무효화되었습니다; agent는 건드리지 않습니다(대상 트래픽과 무관).
	}
	if req.WebSearchEnabled != nil || req.WebSearchBackend != nil || req.BraveKey != nil || req.TavilyKey != nil || req.WebSearchProxy != nil {
		// Fill unspecified fields from current state so a partial PUT doesn't reset them.
		on, backend, _, _, _ := s.m.WebSearch()
		if req.WebSearchEnabled != nil {
			on = *req.WebSearchEnabled
		}
		if req.WebSearchBackend != nil {
			backend = *req.WebSearchBackend
		}
		if err := s.m.SetWebSearch(on, backend, req.BraveKey, req.TavilyKey, req.WebSearchProxy); err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		changed = true
	}
	if changed {
		// rebuild agents so the new proxy/tools/prompt/web-search take hold (only if LLM configured).
		s.cfgMu.Lock()
		cfg, on := s.llmCfg, s.llmOn
		s.cfgMu.Unlock()
		if on {
			if err := s.applyLLM(cfg); err != nil {
				writeErr(w, 500, err.Error())
				return
			}
		}
	}
	writeJSON(w, 200, s.settingsPayload())
}

// testWebSearch runs a real "test" search with the given (or currently saved)
// backend/proxy/key to verify the config can actually reach a search backend —
// mirroring testLLM. Backend/proxy come from the request (so the form's unsaved
// edits are tested); empty API keys fall back to stored values so the user need
// not retype them. Always 200 with {ok, error?, count?, backend?}.
func (s *Server) testWebSearch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Backend   string `json:"web_search_backend"`
		Proxy     string `json:"web_search_proxy"`
		BraveKey  string `json:"brave_search_api_key"`
		TavilyKey string `json:"tavily_search_api_key"`
	}
	// Empty body is fine — fall back entirely to the saved config below.
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err != io.EOF {
		writeErr(w, 400, err.Error())
		return
	}
	_, backend, storedBraveKey, storedTavilyKey, _ := s.m.WebSearch()
	if strings.TrimSpace(req.Backend) != "" {
		backend = req.Backend
	}
	// Proxy is taken from the form as-is (empty = direct), so testing reflects exactly
	// what's shown — including an intentional "clear proxy to test direct" before saving.
	proxy := strings.TrimSpace(req.Proxy)
	// API keys are secrets the form omits when already saved, so fall back to stored.
	braveKey := storedBraveKey
	if strings.TrimSpace(req.BraveKey) != "" {
		braveKey = req.BraveKey
	}
	tavilyKey := storedTavilyKey
	if strings.TrimSpace(req.TavilyKey) != "" {
		tavilyKey = req.TavilyKey
	}
	cfg := actool.WebSearchConfig{Backend: backend, BraveAPIKey: braveKey, TavilyAPIKey: tavilyKey, Proxy: proxy}
	// Hard cap so a slow/blocked proxy can't hang the request.
	wall := 30 * time.Second
	// deepseek의 자격 증명은 폼에 없고 현재 활성화된 LLM 구성에서 가져옵니다. 또한 매 검색마다 한 번씩 실행됩니다.
	// 모델 추론의 경우 30s 일반 상한이 너무 빡빡해 별도로 완화함. 여기서 설정 사용 가능 여부를 미리 판단하지 않음——이번 테스트
	// 애초에 사용자가 직접 확인하는 수단이며, 실제로 실행되지 않을 때 아래 오류가 예측보다 정보량이 많다.
	probeQuery := "test"
	if strings.TrimSpace(backend) == deepSeekWebSearchBackend {
		cfg.DeepSeekBaseURL, cfg.DeepSeekAPIKey, cfg.DeepSeekModel = s.m.deepSeekSearchCreds()
		wall = 120 * time.Second
		// 검색어는 DeepSeek 측 모델이 스스로 결정하며, "test"는 너무 막연해 검색을 건너뛰고 바로 답하게 만듭니다.
		probeQuery = "DeepSeek company official website"
	}
	ctx, cancel := context.WithTimeout(r.Context(), wall)
	defer cancel()
	results, err := actool.WebSearchProbe(ctx, cfg, probeQuery, 3)
	if err != nil {
		writeJSON(w, 200, map[string]any{"ok": false, "error": err.Error(), "backend": backend})
		return
	}
	if len(results) == 0 {
		writeJSON(w, 200, map[string]any{"ok": false, "error": "검색 결과 0건 (속도 제한 또는 프록시 연결 불가 가능성 있음)", "backend": backend})
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "count": len(results), "backend": backend})
}

// mainSessions lists the task's main-agent conversation segments (newest-first) and
// the current one. The frontend renders these as switchable sessions under 메인 Agent.
func (s *Server) mainSessions(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	list, err := t.Store.ListMainSessions()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	current := 0
	if len(list) > 0 {
		current = list[0].Seq // newest-first
	}
	writeJSON(w, 200, map[string]any{"sessions": list, "current": current})
}

// newMainSession starts a fresh main-agent conversation segment. Only the segment
// counter advances — the task's exploration graph, assets and goal are untouched, so
// the main agent continues over the same task with a clean transcript/context.
func (s *Server) newMainSession(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "작업 삭제 중, 새 세션을 만들 수 없습니다")
		return
	}
	m, err := t.Store.NewMainSession()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": m.Seq, "created_at": rfc3339(m.CreatedAt), "current": m.Seq})
}

func (s *Server) chat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	if s.engine.IsDeleting(t.ID) {
		writeErr(w, 409, "작업을 삭제하는 중이라 새 메시지를 보낼 수 없습니다")
		return
	}
	// 주의: 작업 일시정지(paused)는 메인 Agent 대화를 차단하지 않습니다. 메인 Agent 오케스트레이션 세션은 planner/와 독립적입니다.
	// worker의 일시 중지, 일시 중지 중에도 대화를 계속할 수 있습니다(일시 중지는 진행 중인 해당 라운드만 종료합니다, control() 참조).
	var req struct {
		Message     string           `json:"message"`
		Attachments []chatAttachment `json:"attachments,omitempty"` // 방식 1로 업로드한 파일(경로는 태스크 작업 디렉터리 기준)
		Seg         *int             `json:"seg,omitempty"`         // 대상 메인 세션 세그먼트; 기본값=최신 세그먼트
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	agentMessage, ok := s.prepareChatMentionMessage(w, req.Message)
	if !ok {
		return
	}
	// Admission is serialized with deletion's chat cancellation. Mark every chat
	// turn busy before its first activity/file write, including rule-mode turns.
	// If deletion wins the race, the second barrier check rejects this request.
	s.chatMu.Lock()
	if s.engine.IsDeleting(t.ID) {
		s.chatMu.Unlock()
		writeErr(w, 409, "작업을 삭제하는 중이라 새 메시지를 보낼 수 없습니다")
		return
	}
	if s.chatBusy[t.ID] {
		s.chatMu.Unlock()
		writeErr(w, 409, "메인 Agent가 이전 메시지를 처리 중입니다. 잠시 기다려 주세요")
		return
	}
	ctx, cancel := context.WithCancelCause(s.ctx)
	ctx = intercept.WithReviewContext(ctx, "", intercept.ReviewBackground{Source: intercept.BackgroundUserMessage, Text: req.Message})
	s.chatBusy[t.ID] = true
	s.chatCancel[t.ID] = cancel
	s.chatMu.Unlock()

	// The turn belongs to whichever main-agent segment the user is chatting in (any
	// segment is interactive, like the top-level chat conversations). Stamp every
	// mainagent row with it so this turn's transcript + activity land in that segment.
	// Missing seg (older clients) falls back to the newest segment.
	mainSeg := 0
	if req.Seg != nil && *req.Seg >= 0 {
		mainSeg = *req.Seg
	} else {
		mainSeg, _ = t.Store.CurrentMainSeg()
	}
	segPtr := &mainSeg

	// Persist + broadcast the human turn so the 메인 Agent 오케스트레이션 세션이 페이지에서 유지되도록
	// reloads and updates live: the conversation lives in the activity stream as
	// worker="mainagent" (the per-task activity table, replayed via SSE). With
	// attachments, the activity's Detail carries {text, attachments} so the transcript
	// renders attachment cards.
	humanTurn := userActivityWithAttachments("mainagent", req.Message, req.Attachments)
	humanTurn.MainSeg = segPtr
	s.engine.emitActivity(t, humanTurn)
	var ma *agent.MainAgent
	if s.taskRuntimeAvailable(t, "mainagent") {
		ma = s.agentsForTask(t).main
	}
	if ma != nil {
		// Run the agent on a per-turn cancellable ctx (NOT r.Context()): the turn can
		// take minutes (multi-tool loop), and binding it to the request lifecycle meant
		// a page reload / proxy timeout cancelled it mid-run ("context canceled"). The
		// steps + final answer stream back live via SSE (worker="mainagent"), so the
		// handler returns immediately and the browser never needs to hold the request.
		go func() {
			defer func() {
				s.finishTaskChat(t.ID, cancel)
			}()
			// emit every step (thinking/tool_use/tool_result/text/result) so the main
			// agent session shows its work live, like worker/planner. The final answer
			// is the captured "result" step — no separate reply emit (would duplicate).
			emit := func(rec db.Activity) {
				rec.MainSeg = segPtr
				s.engine.emitActivity(t, rec)
			}
			maTaskID, _ := strconv.ParseInt(t.ID, 10, 64)
			resume := func() { s.reviveTask(t) } // set_goals 새 목표 추가 → 작업을 running으로 되돌림
			// 업로드된 첨부 파일의 【절대 경로】 목록을 agent에게 보내는 메시지에 붙여 넣으면, agent는 이를 바탕으로 Read/Bash로 파일을 엽니다.
			// taskDir = agent의 작업 디렉터리(CWD)이며, chatUpload 기록 및 ensureRunDir과 일치합니다.
			taskDir := filepath.Join(s.m.dir, "tasks", t.ID)
			agentMsg := composeAgentMessage(agentMessage, req.Attachments, taskDir)
			s.engine.BeginLLMCall(t.ID)
			_, err := ma.Chat(ctx, maTaskID, mainSeg, s.m.Assets(), t.Store, t.Goal, agentMsg, emit, t.Notify, resume, t.NotifyGoal, t.NotifyHint)
			s.engine.EndLLMCall(t.ID)
			if err != nil && ctx.Err() == nil {
				s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", IsError: true, Summary: "（메인 Agent 오류: " + err.Error() + "）", MainSeg: segPtr})
			}
		}()
		writeJSON(w, 202, map[string]any{"status": "accepted", "mode": "llm"})
		return
	}
	reply := s.fallbackChat(t, req.Message)
	s.engine.emitActivity(t, db.Activity{Worker: "mainagent", Kind: "text", Summary: reply, MainSeg: segPtr})
	s.finishTaskChat(t.ID, cancel)
	writeJSON(w, 200, map[string]any{"reply": reply, "mode": "rule"})
}

func (s *Server) cancelTaskChat(taskID string, cause error) bool {
	s.chatMu.Lock()
	cancel := s.chatCancel[taskID]
	if cancel != nil {
		cancel(cause)
	}
	s.chatMu.Unlock()
	return cancel != nil
}

func (s *Server) finishTaskChat(taskID string, cancel context.CancelCauseFunc) {
	cancel(agent.AbortChatTurnFinished)
	s.chatMu.Lock()
	delete(s.chatBusy, taskID)
	delete(s.chatCancel, taskID)
	s.chatMu.Unlock()
}

// taskChatStatus reports the authoritative state of the task's main-agent turn.
// Activity timestamps are not a reliable proxy because a tool or LLM call may run
// for minutes without emitting an intermediate frame.
func (s *Server) taskChatStatus(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	s.chatMu.Lock()
	running := s.chatBusy[t.ID]
	s.chatMu.Unlock()
	writeJSON(w, http.StatusOK, map[string]bool{"running": running})
}

// stopChat aborts the in-flight main-agent turn for a task (manual stop button).
// Mirrors pgStopConversation: cancels only the current turn; planner/workers are
// unaffected and continue running. The user can send a new message immediately.
func (s *Server) stopChat(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.PathValue("id"))
	if t == nil {
		writeErr(w, 404, "task not found")
		return
	}
	if !s.cancelTaskChat(t.ID, agent.AbortChatStoppedByUser) {
		writeJSON(w, 200, map[string]any{"status": "idle"})
		return
	}
	writeJSON(w, 200, map[string]any{"status": "stopping"})
}

// fallbackChat은 no-LLM human-steering 핸들러입니다: simple 명령 + 상황 요약.
func (s *Server) fallbackChat(t *Task, msg string) string {
	m := strings.TrimSpace(msg)
	lower := strings.ToLower(m)
	switch {
	case strings.HasPrefix(m, "의도") || strings.HasPrefix(lower, "intent"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "의도"), "intent"))
		_, _ = t.Store.AddIntent(map[string]any{"summary": text}, 9, nil, "human")
		return "우선순위가 높은 의도 1개를 주입했습니다:" + text
	case strings.HasPrefix(m, "안내") || strings.HasPrefix(lower, "hint"):
		text := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(m, "안내"), "hint"))
		_, _ = t.Store.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", nil)
		return "힌트가 기록되어, 플래너가 다음에 읽게 됩니다:" + text
	default:
		assetCounts, _ := s.m.Assets().CountsByType()
		assets := 0
		for _, c := range assetCounts {
			assets += c
		}
		fnd, _ := t.Store.ListByKind(db.KindFinding, 1000)
		fr, _ := t.Store.Frontier(1000)
		return fmt.Sprintf("（규칙 모드, LLM 미구성）현재 상황: 자산 %d, 수령 대기 의도 %d, 확인된 발견 %d.\n사용 가능한 명령: \"의도 ...\"로 의도를 주입하고, \"힌트 ...\"로 플래너에게 힌트를 제공한다.", assets, len(fr), len(fnd))
	}
}

func (s *Server) getReport(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, _ := t.Store.ListByKind(db.KindFinding, 1000) // 순수 취약점(사실은 독립적인 KindFact이며 보고서에 포함되지 않음)
	counts := map[string]int{}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		// 본 작업의 자산만 집계합니다. 전역 카운트를 쓰면 다중 작업 배포 보고서 숫자가 뒤섞입니다.
		// (내부 버전 v0.10.25와 동일한 수정).
		ns, _ := s.m.Assets().QueryByTask(taskID, ty, 100000, 0)
		if len(ns) > 0 {
			counts[ty] = len(ns)
		}
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 1000)
	md := report.Markdown(report.Input{
		Title: t.Description, Goal: t.Goal, GeneratedAt: time.Now(),
		AssetCounts: counts, Findings: findings, Goals: report.GoalLines(goals),
		Coverage: s.reportCoverage(t),
	})
	w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
	w.WriteHeader(200)
	_, _ = w.Write([]byte(md))
}

func (s *Server) getAudit(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeJSON(w, 200, []any{})
		return
	}
	writeJSON(w, 200, map[string]any{"entries": t.Guard.Audit(), "attributions": t.Guard.Attributions()})
}

// gc is a no-op stub (GC not yet implemented in the new asset store).
func (s *Server) gc(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{"removed": 0})
}

// --- utils ---

// securityHeaders가 기존 cors 미들웨어를 대체했습니다: 프런트엔드와 API가 동일 출처에 배포되므로,
// Access-Control-Allow-Origin:*는 여기서 정당한 용도가 전혀 없고, 교차 사이트 읽기만 완화합니다.
// 동시에 공인 배포에 필요한 기본 보안 헤더를 보강합니다.
// maxAPIBody는 인증된 JSON 요청 본문의 기본 상한이다(decode()를 우회해 NewDecoder에 직접 연결하는
// handler도 그것에 덮인다). 감사 B3: 상한 없는 json.Decoder는 전체 body를 메모리에 적재한다,
// 인증된 사용자는 큰 요청 하나만으로 메모리를 터뜨릴 수 있습니다.
const maxAPIBody = 32 << 20

// limitRequestBody는 모든 API 요청 본문에 상한을 설정한다. 더 큰 MaxBytesReader를 자체적으로 가진 두 대상은 예외.
// 파일 업로드 엔드포인트(workspace 512MB / chat 128MB); 기타 파일 업로드(skill 20MB 등)
// 모두 해당 상한보다 낮아 영향 없음.
func limitRequestBody(next http.Handler) http.Handler {
	exempt := map[string]bool{
		"POST /api/workspace/upload": true,
		"POST /api/chat/upload":      true,
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if exempt[r.Method+" "+r.URL.Path] {
			next.ServeHTTP(w, r)
			return
		}
		if r.ContentLength > maxAPIBody {
			writeErr(w, http.StatusRequestEntityTooLarge,
				fmt.Sprintf("요청 본문이 너무 큽니다(최대 %d MB)", maxAPIBody>>(10*3)))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxAPIBody)
		next.ServeHTTP(w, r)
	})
}

func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		// HSTS는 TLS 종료(직접 TLS 또는 리버스 프록시에서 https 선언)와 설정 페이지 활성화 시에만 내려줍니다:
		// 자체 서명 인증서는 기본적으로 꺼져 있습니다. 그렇지 않으면 사용자가 인증서 경고를 건너뛴 후에도 브라우저가 HTTPS를 강제합니다.
		if tlsHSTS.Load() && (r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")) {
			h.Set("Strict-Transport-Security", "max-age=15552000; includeSubDomains")
		}
		if r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/") {
			// 인증 응답과 업무 데이터는 캐시/프록시 로그 스냅샷에 절대 남기지 않음.
			h.Set("Cache-Control", "no-store")
		}
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

// writeInternalError returns a generic 5xx message to the caller and logs the real
// cause server-side: database/driver details must not reach the browser.
func writeInternalError(w http.ResponseWriter, scope string, err error) {
	log.Printf("[api] %s: %v", scope, err)
	writeErr(w, http.StatusInternalServerError, "서버 내부 오류")
}

func atoiDefault(s string, d int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return d
}

// zipDocxFiles는 stage 디렉터리의 .docx 파일을 zip으로 패키징합니다(v0.4.48 일괄 Word 내보내기).
func zipDocxFiles(stage, zipPath string) error {
	zipFile, err := os.Create(zipPath)
	if err != nil {
		return err
	}
	defer zipFile.Close()
	zw := zip.NewWriter(zipFile)
	defer zw.Close()
	entries, err := os.ReadDir(stage)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".docx") {
			continue
		}
		data, err := os.ReadFile(filepath.Join(stage, e.Name()))
		if err != nil {
			continue
		}
		f, err := zw.Create(e.Name())
		if err != nil {
			continue
		}
		_, _ = f.Write(data)
	}
	return nil
}
