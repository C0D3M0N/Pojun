package server

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/config"
	pgdb "github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/egress"
	"github.com/chu0119/pojun/enrich"
	"github.com/chu0119/pojun/guard"
	"github.com/chu0119/pojun/intercept"
	"github.com/chu0119/pojun/mihomo"
	"github.com/chu0119/pojun/port_oast"
	"github.com/chu0119/pojun/resource"
	"github.com/chu0119/pojun/traffic"
	"github.com/chu0119/pojun/vulnintel"
)

// vulnSyncDisabled는 테스트에서 TestMain에서 설정됩니다. 테스트 프로세스에는 실제 인텔리전스 동기화와
// nuclei 템플릿 트리: Manager를 하나 만들 때마다 백그라운드 goroutine이 임시 workspace에
// 약 1.4만 개 파일 / 64MB 규모의 템플릿 트리를 git clone; 테스트 종료 시 정리가 미처 이루어지지 않으면
// %TEMP%에 전체 디렉터리를 남깁니다(실측 한 번의 전체 테스트로 십여 GB가 쌓일 수 있음).
var vulnSyncDisabled bool

// Task is one engagement: a description + goal + its own exploration store,
// sharing the process-wide asset store. ID is the PG task id as a string; ExpID
// is the exploration the task owns.
type Task struct {
	ID           string `json:"id"`
	ExpID        int64  `json:"exploration_id"`
	Name         string `json:"name"` // 선택적 작업 이름; 비어 있음=이름 없음
	CategoryID   *int64 `json:"category_id,omitempty"`
	CategoryName string `json:"category_name,omitempty"`
	PinnedAt     int64  `json:"pinned_at,omitempty"`
	Description  string `json:"description"`
	Goal         string `json:"goal"`
	CreatedAt    int64  `json:"created_at"`
	CompletedAt  int64  `json:"completed_at,omitempty"` // 종료 상태 진입 unix 초;0=미완료
	Paused       bool   `json:"paused"`
	Queued       bool   `json:"queued"` // 동시성 상한으로 보류되어 빈자리를 기다렸다가 자동 시작; true=아직 시작 안 함
	// QueuedAt is an internal Unix-nanosecond ordering key. It is deliberately
	// finer than CreatedAt so several tasks enqueued in the same second retain
	// their real FIFO order.
	QueuedAt           int64   `json:"queued_at,omitempty"`
	QueueMode          string  `json:"queue_mode,omitempty"`
	ParentRef          string  `json:"parent_ref,omitempty"`     // 상위 작업 id(오케스트레이션 spawn 기록)
	LLMProfileID       *int64  `json:"llm_profile_id,omitempty"` // 이 작업의 planner/worker를 실행할 LLM 구성을 지정; nil=전역 활성 구성을 사용
	LLMProfileIDs      []int64 `json:"llm_profile_ids,omitempty"`
	ActiveLLMProfileID *int64  `json:"active_llm_profile_id,omitempty"`
	LLMChainRevision   int64   `json:"-"`
	LLMFailoverState   string  `json:"llm_failover_state,omitempty"`
	LLMFailoverReason  string  `json:"llm_failover_reason,omitempty"`
	SourceTaskIDs      []int64 `json:"source_task_ids,omitempty"`
	CompanyIDs         []int64 `json:"company_ids,omitempty"`
	Status             string  `json:"status"` // persisted lifecycle status (done/failed/timeout은 최종 상태이며, 비어 있거나 그 외 값은 실행 상태에서 유도)
	// 任务级超时(见 docs/任务级超时与收尾设计.md)。DeadlineAt/FirstRunAt 为 unix 秒,0=未设/未运行。
	TimeoutSeconds       int                    `json:"timeout_seconds"`
	PlanHeartbeatSeconds int                    `json:"plan_heartbeat_seconds"` // planner 하트비트 트리거 간격(초)
	CoverageEnabled      bool                   `json:"coverage_enabled"`       // 자산 커버리지 기능 스위치(생성 시 결정, 기본 켜짐)
	FirstRunAt           int64                  `json:"first_run_at,omitempty"`
	DeadlineAt           int64                  `json:"deadline_at,omitempty"`
	Store                *pgdb.ExplorationStore `json:"-"`
	Guard                *guard.Guard           `json:"-"`
	notify               chan struct{}
	lifecycleMu          sync.RWMutex
	llmMu                sync.RWMutex

	// pendingTriggers accumulates the concrete changes (worker done / finding) that
	// fired planning rounds since the last one consumed them. The debounce coalesces
	// a burst into one round, so several may pile up before drainTriggers() clears them.
	trigMu          sync.Mutex
	pendingTriggers []agent.TriggerEvent

	// 자동 마무리(v0.5.0): runRound는 원인만 등록하고, plannerLoop는 이번 라운드 inflight
	// 해제 후 settle을 실행해 settle의 drain이 자신을 기다리지 않도록 합니다. goal_met은 실행 중인 작업이 있을 때
	// 의도 시에도 먼저 보류하고, frontier가 고갈된 후 다음 깨어날 때 바로 마무리합니다.
	settleMu            sync.Mutex
	pendingSettleReason string
	pendingSettleDetail string

	// autopilot은 자율 진행 스위치의 런타임 상태 미러입니다(매번 즉시 확인하며, 스위치를 끄면 다음 계획/실행
	// 그러면 일반 작업 의미로 돌아갑니다). tasks.autopilot에 영속화됩니다.
	autopilot atomic.Bool
}

// AutopilotEnabled reports whether this task is running in autopilot mode.
func (t *Task) AutopilotEnabled() bool { return t != nil && t.autopilot.Load() }

// SetAutopilot flips the runtime mirror (persistence happens in db.SetTaskAutopilot).
func (t *Task) SetAutopilot(on bool) { t.autopilot.Store(on) }

// NotifyAutopilotStall wakes the planner with an autopilot stall trigger.
//
// 의도적으로 **hint를 재사용하지 않음**: hint는 freshDirection(신규 방향)으로 들어가며, auto_finish에서
// ResetTaskProgress를 트리거해 idle 카운트를 0으로 만듭니다—워치독이 한 번 깨어나면 곧 '새로운 진전이 있음'을 선언하는 것과 같습니다,
// 판정하려는 정체 신호를 정확히 지워 버립니다. 이 kind는 깨우기만 하고 방향을 바꾸지 않으며 진행률을 재설정하지 않습니다.
func (t *Task) NotifyAutopilotStall(detail string) {
	if t == nil || strings.TrimSpace(detail) == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "autopilot_stall", Detail: detail})
	t.trigMu.Unlock()
	t.Notify()
}

// requestSettle는 자동 마무리 사유를 등록합니다(여기서 settle을 실행하지 않음). 중복 등록 시 마지막 항목이 기준입니다.
func (t *Task) requestSettle(reason, detail string) {
	if reason == "" {
		return
	}
	t.settleMu.Lock()
	t.pendingSettleReason, t.pendingSettleDetail = reason, detail
	t.settleMu.Unlock()
	// 등록 지점은 반드시 흔적을 남겨야 한다: 「등록됨」과 「소비됨」은 마무리 체인의 두 독립 이벤트이며, 전자가 없을 때
	// 작업이 계속 끝나지 않는 것만 보이고 아무런 단서도 없다.
	log.Printf("[settle] task %s 종료 판정 기준 %s 등록(%s)", t.ID, reason, detail)
}

func (t *Task) peekSettle() (string, string) {
	t.settleMu.Lock()
	defer t.settleMu.Unlock()
	return t.pendingSettleReason, t.pendingSettleDetail
}

func (t *Task) clearSettle() {
	t.settleMu.Lock()
	t.pendingSettleReason, t.pendingSettleDetail = "", ""
	t.settleMu.Unlock()
}

// hasPendingFreshDirection은 아직 소비되지 않은 trigger에 사용자가 새로 추가한 목표/힌트가 있는지 확인합니다.
// 일시 중단 및 마무리 순간에 사용: 사용자가 막 목표를 추가했을 때 먼저 settle한 뒤 목표를 잃으면 안 됩니다.
func (t *Task) hasPendingFreshDirection() bool {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	for _, ev := range t.pendingTriggers {
		switch ev.Kind {
		case "goal", "goal_edited", "goal_deleted", "hint":
			return true
		}
	}
	return false
}

// taskLifecycleState is an internally consistent view of the mutable task
// lifecycle and inherited-scope context. Callers must use lifecycleSnapshot and
// updateLifecycle instead of reading or writing the corresponding Task fields
// directly after the task has been published by Manager.
type taskLifecycleState struct {
	Name          string
	PinnedAt      int64
	Status        string
	Paused        bool
	PeakHold      bool
	Queued        bool
	QueuedAt      int64
	QueueMode     string
	CompletedAt   int64
	FirstRunAt    int64
	DeadlineAt    int64
	SourceTaskIDs []int64
	CompanyIDs    []int64
	CategoryID    *int64
	CategoryName  string
}

func (t *Task) lifecycleSnapshot() taskLifecycleState {
	if t == nil {
		return taskLifecycleState{}
	}
	t.lifecycleMu.RLock()
	defer t.lifecycleMu.RUnlock()
	return t.lifecycleSnapshotLocked()
}

func (t *Task) lifecycleSnapshotLocked() taskLifecycleState {
	return taskLifecycleState{
		Name:          t.Name,
		PinnedAt:      t.PinnedAt,
		Status:        t.Status,
		Paused:        t.Paused,
		Queued:        t.Queued,
		QueuedAt:      t.QueuedAt,
		QueueMode:     t.QueueMode,
		CompletedAt:   t.CompletedAt,
		FirstRunAt:    t.FirstRunAt,
		DeadlineAt:    t.DeadlineAt,
		SourceTaskIDs: append([]int64(nil), t.SourceTaskIDs...),
		CompanyIDs:    append([]int64(nil), t.CompanyIDs...),
		CategoryID:    cloneInt64Ptr(t.CategoryID),
		CategoryName:  t.CategoryName,
	}
}

func (t *Task) updateLifecycle(update func(*taskLifecycleState)) {
	if t == nil || update == nil {
		return
	}
	t.lifecycleMu.Lock()
	state := t.lifecycleSnapshotLocked()
	update(&state)
	t.Name = state.Name
	t.PinnedAt = state.PinnedAt
	t.Status = state.Status
	t.Paused = state.Paused
	t.Queued = state.Queued
	t.QueuedAt = state.QueuedAt
	t.QueueMode = state.QueueMode
	t.CompletedAt = state.CompletedAt
	t.FirstRunAt = state.FirstRunAt
	t.DeadlineAt = state.DeadlineAt
	t.SourceTaskIDs = append(t.SourceTaskIDs[:0], state.SourceTaskIDs...)
	t.CompanyIDs = append(t.CompanyIDs[:0], state.CompanyIDs...)
	t.CategoryID = cloneInt64Ptr(state.CategoryID)
	t.CategoryName = state.CategoryName
	t.lifecycleMu.Unlock()
}

type taskLLMState struct {
	ProfileID      *int64
	ProfileIDs     []int64
	ActiveID       *int64
	ChainRevision  int64
	FailoverState  string
	FailoverReason string
}

func cloneInt64Ptr(value *int64) *int64 {
	if value == nil {
		return nil
	}
	copy := *value
	return &copy
}

func (t *Task) llmStateSnapshot() taskLLMState {
	t.llmMu.RLock()
	defer t.llmMu.RUnlock()
	return taskLLMState{
		ProfileID:      cloneInt64Ptr(t.LLMProfileID),
		ProfileIDs:     append(make([]int64, 0, len(t.LLMProfileIDs)), t.LLMProfileIDs...),
		ActiveID:       cloneInt64Ptr(t.ActiveLLMProfileID),
		ChainRevision:  t.LLMChainRevision,
		FailoverState:  t.LLMFailoverState,
		FailoverReason: t.LLMFailoverReason,
	}
}

func (t *Task) setLLMState(profileID, activeID *int64, profileIDs []int64, revision int64, state, reason string) bool {
	t.llmMu.Lock()
	defer t.llmMu.Unlock()
	if revision < t.LLMChainRevision {
		return false
	}
	t.LLMProfileID = cloneInt64Ptr(profileID)
	t.ActiveLLMProfileID = cloneInt64Ptr(activeID)
	t.LLMProfileIDs = append(t.LLMProfileIDs[:0], profileIDs...)
	t.LLMChainRevision = revision
	t.LLMFailoverState = state
	t.LLMFailoverReason = reason
	return true
}

// DeleteTaskOptions controls cleanup of data stored outside the task's own
// exploration graph. All options default to false for backward compatibility.
type DeleteTaskOptions struct {
	DeleteAssets     bool `json:"delete_assets"`
	DeleteTraffic    bool `json:"delete_traffic"`
	DeleteFiles      bool `json:"delete_files"`
	DeleteFindings   bool `json:"delete_findings"`
	DeleteLLMRecords bool `json:"delete_llm_records"`
}

// DeleteTaskResult makes destructive cleanup auditable to API callers.
type DeleteTaskResult struct {
	Deleted           string `json:"deleted"`
	AssetsDeleted     int64  `json:"assets_deleted"`
	AssetsDetached    int64  `json:"assets_detached"`
	TrafficDeleted    int64  `json:"traffic_deleted"`
	FilesDeleted      bool   `json:"files_deleted"`
	FindingsDeleted   int64  `json:"findings_deleted"`
	LLMRecordsDeleted int64  `json:"llm_records_deleted"`
	// CleanupQueued reports that traffic/LLM/file deletion was moved to the
	// background queue. Those counts above stay zero on purpose.
	CleanupQueued  bool   `json:"cleanup_queued,omitempty"`
	CleanupWarning string `json:"cleanup_warning,omitempty"`
}

// Manager owns the PostgreSQL data source (asset graph + every task's exploration
// graph + config) and the in-memory set of task handles.
type Manager struct {
	dir         string
	pg          *pgdb.DB
	assets      *pgdb.AssetStore
	traffic     *traffic.Traffic       // process-wide recording proxy (may be nil)
	oast        *port_oast.OAST        // 대역 외 콜백 리스너(config oast.enabled=false일 때 nil)
	mihomo      *mihomo.Manager        // 로컬 Clash.Meta 코어(구독 YAML → mixed-port → 프록시 풀 진입점)
	transparent *egress.Transparent    // 투명 프록시 전달: 로컬 SOCKS5 + iptables REDIRECT + DNS 원격 해석(원시 socket 아웃바운드 신원 숨김; config.json egress.transparent)
	enrich      *enrich.Engine         // engine-side asset auto-completion (DNS/HTTP)
	interceptor *intercept.Interceptor // user-configured tool-call interception rules
	vulnintel   *vulnintel.Store       // public CVE/KEV intel store (agent search_vulns reads it)
	nucleiDir   string                 // local nuclei-templates checkout (synced by vulnintel goroutine)
	// 취약점 정보 동기화의 상호 배제와 상태: 정기 루프와 페이지의 「즉시 동기화」가 하나의 잠금을 공유해 같은 시점에
	// 한 라운드만 수행하여 vuln_sync_state 동시 쓰기와 NVD 속도 제한 경합을 피합니다.
	vulnSyncMu        sync.Mutex
	vulnSyncRunning   atomic.Bool
	vulnSyncStartedAt atomic.Int64
	// vulnSyncCancel은 현재 회차의 취소 가능한 ctx의 CancelFunc를 저장합니다(atomic.Value로 한 겹 감쌈);
	// vulnSyncPhase는 현재 단계의 사람이 읽는 설명입니다(상태 페이지에서 "동기화가 어디까지 진행됐는지" 표시).
	// 둘 다 vulnSyncMu를 보유한 그 라운드에서만 쓰며, CancelVulnIntelSync는 읽기 전용입니다.
	vulnSyncCancel atomic.Value // context.CancelFunc
	vulnSyncPhase  atomic.Value // string
	// 최근 고위험 고속 채널의 상호 배제: 주 동기화와【락을 공유하지 않음】— 주 동기화 1회는 최대 30분,
	// 패스트 채널은 그동안 새로 공개된 고위험 항목을 평소처럼 DB에 넣을 수 있어야 합니다(공유 락은 30분까지 끌려갈 수 있음
	// 한 번뿐이면 빠른 채널이 없는 것과 같습니다). 빠른 채널 내부도 상호 배제하여 동일 창을 중복으로 가져오지 않습니다.
	vulnFastLaneMu sync.Mutex
	// 프록시 풀 능동 상태 검사의 켜기/끄기 스위치와 스로틀 상태(proxypool_health_* settings).
	proxyCheckInFlight atomic.Bool
	// proxyCheckMu는 프록시 풀의 '최근 검증' 스냅샷을 보호합니다(페이지 표시용).
	proxyCheckMu   sync.Mutex
	proxyCheckLast map[string]any

	companyMu sync.Mutex // serializes task/company-scope commits with live handle registration
	// taskStateMu preserves commit order between PostgreSQL lifecycle writes and
	// their in-memory mirrors. lifecycleMu makes snapshots race-free, but without
	// this outer write lock an older request could commit first and publish last.
	taskStateMu    sync.Mutex
	mu             sync.RWMutex
	tasks          map[string]*Task
	active         string
	trafficOn      bool   // 트래픽 캡처 활성화 여부(trafficMode != off)
	trafficMode    string // off/evidence/full(settings.traffic_mode; 기존 값은 traffic_capture에서 유도)
	llmRecOn       bool   // LLM 기록 스위치(기본 꺼짐; settings.llm_record)
	llmRecBodyMode string // off|errors|full; 기본값 errors(성공 호출은 메타데이터만 기록)
	// 웹 검색 토글 및 소스(기본값 꺼짐; settings.web_search_*). brave-free에는 braveKey가 필요하고 tavily에는 tavilyKey가 필요합니다.
	// webSearchProxy는 독립 아웃바운드 프록시(http/https/socks5)이며, 트래픽을 기록하는 MITM 프록시와 무관합니다.
	webSearchOn      bool
	webSearchBackend string
	braveKey         string
	tavilyKey        string
	webSearchProxy   string
	// globalProxy is the egress proxy all target traffic routes through
	// (http/https/socks5, optional user:pass). Empty = direct. When traffic
	// capture is on it becomes the MITM's upstream; when capture is off it is
	// injected into agent bash env / WebFetch directly. See ProxyAddr.
	globalProxy string
	// lifeCtx는 Manager 수명 주기를 커버: 녹화 프록시 재시도 루프 등 백그라운드 코루틴이 이를 사용해 종료를 감지.
	lifeCtx    context.Context
	lifeCancel context.CancelFunc
	// recorderDown은 녹화 프록시 시작 실패/비정상 종료를 의미합니다. 이때 도구를 계속 ProxyAddr로 지정할 수 없습니다.
	// (이미 아무도 리슨하지 않아 모든 대상 요청이 connection refused가 됨), ProxyAddr은 폴백
	// 풀/전역으로 하고 원인을 상태 인터페이스에 전달하며, 백그라운드에서 백오프로 재시도해 복구합니다.
	recorderDown atomic.Bool
	recorderErr  atomic.Value // string
}

// RecorderReady reports whether the recording proxy is actually listening.
func (m *Manager) RecorderReady() bool {
	return m != nil && m.traffic != nil && !m.recorderDown.Load()
}

// RecorderError returns the last recorder start/exit error (may be empty).
func (m *Manager) RecorderError() string {
	if m == nil {
		return ""
	}
	v, _ := m.recorderErr.Load().(string)
	return v
}

// RecorderAddr returns the recording proxy URL when a Traffic object exists.
func (m *Manager) RecorderAddr() string {
	if m == nil || m.traffic == nil {
		return ""
	}
	return m.traffic.ProxyAddr()
}

// OAST returns the out-of-band callback listener (nil unless config oast.enabled
// and startup succeeded). Server.New wires it into the agent tool layer.
func (m *Manager) OAST() *port_oast.OAST {
	if m == nil {
		return nil
	}
	return m.oast
}

// chooseRecorderAddr는 설정 포트를 우선 사용한다. 점유된 경우 뒤로 가며 빈 포트를 찾은 후 녹화 프록시를 연다.
// 기존 구현에서 포트가 점유되면(업그레이드 순간 기존 프로세스가 종료되지 않았고, 로컬에 이미 프록시가 8788을 점유) traffic.Open/Start가
// 바로 실패하지만, 도구는 여전히 ProxyAddr을 가리켜 → 모든 대상 요청이 connection refused되고 기록도 없습니다.
func chooseRecorderAddr(raw string) string {
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return raw
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65515 {
		return raw
	}
	if host == "" {
		host = "127.0.0.1"
	}
	for i := 0; i < 20; i++ {
		addr := net.JoinHostPort(host, strconv.Itoa(port+i))
		ln, lerr := net.Listen("tcp", addr)
		if lerr != nil {
			continue
		}
		_ = ln.Close()
		if i > 0 {
			log.Printf("[traffic] 녹화 포트 %s이(가) 사용 중이라 %s로 변경합니다", raw, addr)
		}
		return addr
	}
	log.Printf("[traffic] 녹화 포트 %s 및 이후 19개 포트가 모두 사용 중이지만 원래 포트를 계속 시도합니다", raw)
	return raw
}

// startRecordingProxy는 녹화 프록시를 실행하며 비정상 종료 후 백오프로 재시도합니다. Start는 바인딩 실패 시
// 즉시 오류를 반환하고, 성공 시에는 닫힐 때까지 블록합니다; 따라서 재시도 루프는 오류가 났을 때만 계속되며, 재시도 전에 반드시
// 포트가 해제되었는지 확인(이전 socket TIME_WAIT/잔여 프로세스).
//
// Start가 성공하면 (종료될 때까지) 계속 블로킹되므로 먼저 ready로 설정할 수 없습니다: 먼저 사용 불가로 처리하고,
// 시작 윈도우를 넘겨 살아남은 뒤에야 listeners 준비 완료를 선언하고, 바인딩 실패 시 즉시 재시도.
func (m *Manager) startRecordingProxy(tr *traffic.Traffic) {
	go func() {
		delay := 5 * time.Second
		for {
			if m.lifeCtx.Err() != nil {
				return
			}
			m.recorderDown.Store(true)
			m.recorderErr.Store("")
			log.Printf("[traffic] starting recording proxy on %s", tr.ProxyAddr())
			errCh := make(chan error, 1)
			go func() { errCh <- tr.Start() }()
			var err error
			select {
			case err = <-errCh:
			case <-time.After(300 * time.Millisecond):
				// 시작 윈도우를 넘겼습니다: 리스닝이 준비되었습니다.
				m.recorderDown.Store(false)
				m.recorderErr.Store("")
				delay = 5 * time.Second
				log.Printf("[traffic] recording proxy on %s (set HTTP_PROXY=%s + trust _ca CA)", tr.ProxyAddr(), tr.ProxyAddr())
				err = <-errCh
			}
			if err == nil {
				return // 정상 종료
			}
			m.recorderDown.Store(true)
			m.recorderErr.Store(err.Error())
			log.Printf("[traffic] 녹화 프록시 비정상 중지: %v (도구 이그레스가 풀/전역으로 폴백됨, %s 후 재시도)", err, delay)
			select {
			case <-time.After(delay):
			case <-m.lifeCtx.Done():
				return
			}
			if delay < time.Minute {
				delay *= 2
			}
		}
	}()
}

// Settings keys the UI toggles at runtime.
const (
	settingTrafficCapture = "traffic_capture"
	// 3단계 트래픽 보존: off=캡처 안 함; evidence=캡처하되 증거 관련만 장기 보존(짧은 윈도 + pin);
	// full=정상 보존 기간에 따라 전체 저장. 기존 값은 bool뿐: true→full, false→off.
	settingTrafficMode         = "traffic_mode"
	settingAgentTrafficBinding = "agent_traffic_binding"
	settingWebSearchOn         = "web_search_enabled"
	settingWebSearchBackend    = "web_search_backend"
	settingBraveKey            = "brave_search_api_key"
	settingTavilyKey           = "tavily_search_api_key"
	settingWebSearchProxy      = "web_search_proxy"
	// settingGlobalProxy is the global egress proxy for all target traffic
	// (http/https/socks5). Empty = direct. Distinct from web_search_proxy (which
	// only routes the search backend) and the per-profile LLM proxy.
	settingGlobalProxy = "global_proxy"
	// settingEgressStrict는 「엄격 송신(egress)」 스위치입니다(공개판 기본 꺼짐, UI에서 켤 수 있음):
	// 풀이 구성되었지만 모두 서킷 브레이커/사용 불가이면 직접 연결로 폴백하지 않고 대상 요청을 실패시킵니다 — 프록시가 구성된 경우
	// 실제 IP가 유출되어서는 안 됩니다.
	settingEgressStrict = "egress_strict_proxy"
	// settingEgressDirectFallback은 엄격한 이그레스에서의 「직접 연결하되 계속 기록」 폴백입니다(기본 꺼짐).
	settingEgressDirectFallback = "traffic_direct_record_fallback"
	// settingInstallProxy는 '무언가 설치'에 쓰는 외부 연결 프록시입니다(http/https/socks5, 비어 있음=직접 연결).
	// 호스트 도구 설치 시의 apt / curl / GitHub 다운로드에만 적용되며, agent의 대상 트래픽 프록시와는
	// (settingGlobalProxy), 검색 프록시, LLM 프록시와 완전히 독립적입니다——중국 내 환경에서는 흔히 하나가 필요합니다
	// 네트워크에 나갈 수 있는 프록시만 nuclei 같은 GitHub Release를 통해 배포되는 도구를 설치할 수 있습니다.
	settingInstallProxy = "install_proxy"
	// 취약점 인텔리전스 DB(vulnintel) 동기화 스위치, 기본 켜짐——동기화에 속도 제한, 지연 시작 및 라운드당 상한이 내장됨,
	// agent의 search_vulns/get_vuln이 이를 읽습니다; 비활성화는 동기화만 중지하며 이미 DB에 저장된 데이터는 계속 조회할 수 있습니다.
	settingVulnIntelOn = "vulnintel_enabled"
	// NVD API key(선택): 익명 5 req/30s, key 설정 시 50 req/30s, 최초 백필이 ~10배 빠름.
	settingNvdApiKey         = "nvd_api_key"
	settingWorkers           = "workers"
	settingLLMRecord         = "llm_record"
	settingLLMRecordBodyMode = "llm_record_body_mode"
	// 콜드 노드 압축의 출력 예산과 월클록 상한. 기본값 0 = 코드의 기본값 사용
	// (32768 token / 20분). 이 두 값이 존재하는 이유는 agent.Compactor.outTokens: 참조.
	// 사고형 모델(adaptive thinking 강제)의 사고 길이는 max_tokens 예산에 따라 선형으로 증가하며,
	// 예산을 너무 작게 주면 모델이 계속 생각만 하고 본문은 한 글자도 내놓지 못한다.
	settingCompactionTokens  = "compaction_max_tokens"
	settingCompactionTimeout = "compaction_timeout_seconds"
	// 단일 압축 요청의 멤버 노드 수 상한. 0 = 코드 기본값 사용.
	// 사고형 모델이 마무리할 수 있는지는 **단일 입력 규모**에 달려 있지 예산 크기가 아니다(실측 3 노드 정상,
	// 26 노드가 32768 예산을 모두 소진해도 본문이 나오지 않음), 그래서 초대형 연결 블록은 반드시 분할해야 함.
	settingCompactionMaxMembers = "compaction_max_members"
	// 콜드 노드 압축기가 고정한 LLM 구성 id(B10). 비어 있음/0 = 작업 체인의 planner 구성을 따름;
	// >0 = 압축기의 일회성 Complete 호출이 항상 이 profile에서 실행됩니다(바인딩 의미: 참여하지 않음
	// 작업 체인 순환). 사용자가 긴 세션은 비싼 모델에 맡기고 기계적 압축은 저렴한 모델에 맡길 수 있게 합니다.
	settingCompactorProfileID = "compactor_profile_id"
	// LLM 폴링(장애 조치). 기본 꺼짐——켜면 「전역 활성화 설정」을 따르는 agent가 현재 설정에서
	// 사용 불가(잔액 부족/key 무효/요청 제한/서비스 이상) 시 자동으로 다음 구성으로 전환합니다.
	// settingLLMPoolBindFallback는 폴링이 켜져 있을 때만 의미가 있습니다: 기본은 꺼짐, 즉 agent/작업이 명시적으로
	// 특정 구성에 바인딩되면 그것만 사용하고, 실패하면 실패; 켜면 바인딩된 구성이 실패해도 폴링 체인으로 폴백.
	settingLLMPoolOn           = "llm_pool_enabled"
	settingLLMPoolBindFallback = "llm_pool_bind_fallback"
	// 작업 동시성 상한: 토글 + 상한 수. 기본값은 꺼짐; 켜면 기본 상한 5(defaultConcurrencyLimit 참고).
	settingConcurrencyOn    = "task_concurrency_enabled"
	settingConcurrencyLimit = "task_concurrency_limit"
	// 실험 기능: noa 모델 기반 컨텍스트 압축(norma v0.4.0). 기본값은 꺼짐——켜면 플랫폼에 연결된 네 가지 유형
	// agent(planner/worker/메인 agent/대화)의 컨텍스트 압축은 noa가 인계받아 내장 compaction을 대체합니다.
	// 매 run마다 한 번씩 읽고, 전환은 이후에 시작되는 run에만 영향을 줍니다.
	settingNoaCompaction = "noa_compaction"
	// defaultWebSearchBackend is used when web search is on but no backend was picked.
	defaultWebSearchBackend = "ddgs"
	// deepSeekWebSearchBackend borrows the active LLM profile instead of its own
	// key, so it only works on an anthropic-format profile pointed at DeepSeek.
	deepSeekWebSearchBackend = "deepseek"
	// defaultWorkers is the concurrent work-agent count when the setting is unset.
	defaultWorkers = 3
	// defaultConcurrencyLimit is the simultaneous-running-task cap when the feature
	// is enabled but no explicit limit was saved.
	defaultConcurrencyLimit = 5
)

// ConcurrencyLimit returns whether the simultaneous-running-task cap is enabled and
// its limit (default 5 when enabled but unset). limit is always >=1 when enabled.
func (m *Manager) ConcurrencyLimit() (enabled bool, limit int) {
	on, _, _ := m.pg.GetSetting(settingConcurrencyOn)
	if strings.TrimSpace(on) != "true" {
		return false, 0
	}
	limit = defaultConcurrencyLimit
	if v, ok, _ := m.pg.GetSetting(settingConcurrencyLimit); ok {
		if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 1 {
			limit = n
		}
	}
	return true, limit
}

// SetConcurrency persists the running-task concurrency cap. limit<1 is clamped to 1.
func (m *Manager) SetConcurrency(enabled bool, limit int) error {
	if limit < 1 {
		limit = defaultConcurrencyLimit
	}
	if err := m.pg.SetSetting(settingConcurrencyLimit, strconv.Itoa(limit)); err != nil {
		return err
	}
	return m.pg.SetSetting(settingConcurrencyOn, strconv.FormatBool(enabled))
}

// Workers returns the configured concurrent work-agent count (default 3). Read
// per-task at engine.Run, so a change applies to tasks started afterwards.
//
// 리소스 자동 적응은 '명시적으로 미설정' 단계만 채웁니다: 데이터베이스에 workers가 있으면(구 DB/사용자가 수동 설정)
// 그러면 항상 그것을 기준으로 삼습니다; 설정된 적이 없고 사용자가 자동 튜닝을 명시적으로 켠 경우에만 계획에서 도출된 값을 사용합니다.
// 따라서 리소스 적응형 버전으로 업그레이드해도 기존 배포의 동시성 수가 조용히 바뀌지 않는다.
func (m *Manager) Workers() int {
	v, ok, err := m.pg.GetSetting(settingWorkers)
	if err != nil {
		return defaultWorkers
	}
	if ok {
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil || n <= 0 {
			// 명시적 설정이 손상되면 자동 계획으로 전환하지 않고 기본값으로 되돌립니다—설정이 깨졌다고 해서 그래서는 안 됩니다
			// “자동”으로 전환해야 하며, 그렇지 않으면 사용자가 입력 오류를 더 발견하기 어렵습니다.
			return defaultWorkers
		}
		return n
	}
	if m.pg.GetBool(settingResourceAutoTune, false) {
		if p := resource.PlanNow(); p.Enabled && p.Workers > 0 {
			return p.Workers
		}
	}
	return defaultWorkers
}

// SetWorkers persists the concurrent work-agent count. Values <=0 are rejected.
func (m *Manager) SetWorkers(n int) error {
	if n <= 0 {
		return fmt.Errorf("workers는 반드시 >0이어야 함")
	}
	return m.pg.SetSetting(settingWorkers, strconv.Itoa(n))
}

// CompactionTokens는 콜드 노드 압축의 출력 예산을 반환합니다. 0/미설정 = agent 패키지의 기본값 사용.
func (m *Manager) CompactionTokens() int {
	if m == nil || m.pg == nil {
		return 0
	}
	v, ok, err := m.pg.GetSetting(settingCompactionTokens)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// SetCompactionTokens는 압축 출력 예산을 영구 저장. n<=0은 기본값으로 복원(설정 비움)을 의미.
func (m *Manager) SetCompactionTokens(n int) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("데이터베이스가 준비되지 않았습니다")
	}
	if n <= 0 {
		return m.pg.SetSetting(settingCompactionTokens, "")
	}
	return m.pg.SetSetting(settingCompactionTokens, strconv.Itoa(n))
}

// CompactionTimeout은 백그라운드 압축 1회의 벽시계 상한(초)을 반환합니다. 0/미설정 = agent 패키지 기본값 사용.
func (m *Manager) CompactionTimeout() int {
	if m == nil || m.pg == nil {
		return 0
	}
	v, ok, err := m.pg.GetSetting(settingCompactionTimeout)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// SetCompactionTimeout은 압축의 월클록 상한(초)을 영구 저장합니다. n<=0이면 기본값으로 복원합니다(설정을 비움).
func (m *Manager) SetCompactionTimeout(secs int) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("데이터베이스가 준비되지 않았습니다")
	}
	if secs <= 0 {
		return m.pg.SetSetting(settingCompactionTimeout, "")
	}
	return m.pg.SetSetting(settingCompactionTimeout, strconv.Itoa(secs))
}

// CompactionMaxMembers는 단일 컴팩션 요청의 멤버 노드 수 상한을 반환합니다. 0/미설정 = 기본값 사용.
func (m *Manager) CompactionMaxMembers() int {
	if m == nil || m.pg == nil {
		return 0
	}
	v, ok, err := m.pg.GetSetting(settingCompactionMaxMembers)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// SetCompactionMaxMembers는 단일 압축 요청의 멤버 노드 수 상한을 영구 저장합니다. n<=0 = 기본값 복원.
func (m *Manager) SetCompactionMaxMembers(n int) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("데이터베이스가 준비되지 않았습니다")
	}
	if n <= 0 {
		return m.pg.SetSetting(settingCompactionMaxMembers, "")
	}
	return m.pg.SetSetting(settingCompactionMaxMembers, strconv.Itoa(n))
}

// CompactorProfileID는 압축기가 고정한 LLM profile id를 반환(B10). 0/미설정 = 작업 체인을 따름
// 의 planner 구성(과거 동작).
func (m *Manager) CompactorProfileID() int64 {
	if m == nil || m.pg == nil {
		return 0
	}
	v, ok, err := m.pg.GetSetting(settingCompactorProfileID)
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return 0
	}
	return n
}

// SetCompactorProfileID는 컴팩터가 고정한 profile id를 영속화합니다. id<=0 = planner를 다시 따르도록 복원(설정 비우기).
// 호출자는 이로 인해 트리거되는 agent 재구성을 담당합니다(putSettings는 invalidateTaskAgents를 사용).
func (m *Manager) SetCompactorProfileID(id int64) error {
	if m == nil || m.pg == nil {
		return fmt.Errorf("데이터베이스가 준비되지 않았습니다")
	}
	if id <= 0 {
		return m.pg.SetSetting(settingCompactorProfileID, "")
	}
	return m.pg.SetSetting(settingCompactorProfileID, strconv.FormatInt(id, 10))
}

// Enrich returns the asset auto-completion engine (may be nil if init failed).
func (m *Manager) Enrich() *enrich.Engine { return m.enrich }

// NewManager connects to PostgreSQL and, if proxyAddr is non-empty, starts the
// traffic-recording proxy. PostgreSQL is required (it is the single data source).
func NewManager(dir, proxyAddr string) (*Manager, error) {
	// Resolve the data dir to an ABSOLUTE path up front. Every data path derives
	// from it — notably the MITM CA cert, whose path is injected into worker shells
	// (SSL_CERT_FILE/CURL_CA_BUNDLE) and read by WebFetch. A relative path (the
	// default is "./data" under `go run`) only resolves when the current working
	// directory happens to match, so curl/WebFetch in a different CWD fail to load
	// the CA → TLS to the proxy breaks (curl 000 / EOF). Absolute makes it CWD-proof.
	if abs, err := filepath.Abs(dir); err == nil {
		dir = abs
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	dsn, source, err := pgdb.DSN()
	if err != nil {
		return nil, err
	}
	log.Printf("[pg] 데이터베이스 설정 출처: %s", source)
	pg, err := pgdb.Open(dsn)
	if err != nil {
		return nil, err
	}
	if err := pg.RecoverFindingRetests(); err != nil {
		pg.Close()
		return nil, fmt.Errorf("recover finding retests: %w", err)
	}
	if err := pg.EnsureLLMRecordsTable(); err != nil {
		log.Printf("[llmrec] create table: %v", err)
	}
	if err := pg.EnsureCleanupJobsTable(); err != nil {
		return nil, fmt.Errorf("create cleanup jobs table: %w", err)
	}
	if err := pg.EnsureTaskArtifactsTable(); err != nil {
		return nil, err
	}
	if err := pg.EnsureLLMUsageTable(); err != nil {
		log.Printf("[llmusage] create table: %v", err)
	}
	// LLM 할당량 카드(v0.11 이식): IF NOT EXISTS로 멱등 테이블 생성; 실패 시 경고만 하고 시작을 차단하지 않음.
	ensureLLMQuotaSchema(pg)
	mihomoMgr := mihomo.New(dir)
	m := &Manager{dir: dir, pg: pg, assets: pg.Assets(), tasks: map[string]*Task{}, interceptor: intercept.New(pg), mihomo: mihomoMgr}
	m.lifeCtx, m.lifeCancel = context.WithCancel(context.Background())
	if proxyAddr != "" {
		// 녹화 포트가 사용 중이면 다음 포트로 넘깁니다(업그레이드 순간 이전 프로세스가 아직 종료되지 않았거나, 로컬에 이미 프록시가 8788을 점유한 경우 등).
		// 녹화가 바로 실패한 뒤에도 도구가 빈 프록시를 가리키지 않게 한다.
		proxyAddr = chooseRecorderAddr(proxyAddr)
		tr, err := traffic.Open(filepath.Join(dir, "traffic"), proxyAddr)
		if err != nil {
			log.Printf("[traffic] disabled: %v", err)
		} else {
			err = tr.RecoverHostDeleteStages(func(_ int64, taskID int64) (bool, error) {
				if taskID <= 0 {
					return false, errors.New("아카이브 트래픽 임시 보관 로그에 작업 ID 누락")
				}
				task, taskErr := pg.GetTask(taskID)
				if taskErr != nil {
					return false, taskErr
				}
				// Archived/permanently deleted tasks are hidden from GetTask. A
				// restored task is visible and needs the staged traffic put back.
				return task == nil, nil
			})
			if err != nil {
				_ = tr.Close()
				_ = pg.Close()
				return nil, fmt.Errorf("recover traffic delete staging: %w", err)
			}
		}
		if tr != nil {
			m.traffic = tr
			m.startRecordingProxy(tr)
		}
	}
	// 투명 프록시 전달(아웃바운드 신원 숨김 핵심, config.json egress.transparent):
	// 로컬 SOCKS5가 도구 프록시 트래픽을 받아 처리하고, Linux에서는 iptables REDIRECT가 원시 socket을
	// (nmap 반연결)과 DNS 쿼리도 프록시 체인에 강제로 태움. 트래픽 캡처와 공존: 캡처는 HTTP 담당
	// 트래픽 유사 기록, 투명 프록시는 원시 socket/DNS의 출구 강제를 관리합니다. 시작 실패 fail-closed
	// (m.transparent는 Running이 아닌 핸들을 유지하고, ProxyAddr는 센티널을 반환해 요청을 실패시킵니다).
	tc := config.Load().Egress.Transparent
	if tc.Enabled {
		ec := egress.TransparentConfig{
			Enabled:       true,
			ListenSocks5:  tc.ListenSocks5,
			ListenTCP:     tc.ListenTCP,
			ListenDNS:     tc.ListenDNS,
			Upstream:      tc.Upstream,
			RemoteDNS:     tc.RemoteDNS,
			NetNS:         tc.NetNS,
			ApplyIPTables: tc.ApplyIPTables,
			ExcludeCIDRs:  tc.ExcludeCIDRs,
		}
		if strings.EqualFold(strings.TrimSpace(ec.Upstream), "mihomo") {
			// upstream=mihomo: 현재 mihomo mixed-port를 동적으로 가져옴(커널 재시작으로 포트가 바뀌어도 따라감,
			// 단 시작 시 한 번만 파싱; mihomo가 실행 중이 아니면 fail-closed 유지).
			st := mihomoMgr.Status()
			if !st.Running || st.Port <= 0 {
				log.Printf("[egress] 투명 프록시 upstream=mihomo이지만 mihomo가 실행 중이 아닙니다: 먼저 Clash 커널을 시작하거나 외부 socks5로 전환하세요; 투명 프록시는 fail-closed입니다(대상 요청 실패, 직접 연결하지 않음)")
				ec.Upstream = ""
			} else {
				ec.Upstream = fmt.Sprintf("socks5://127.0.0.1:%d", st.Port)
			}
		}
		m.transparent = egress.NewTransparent(ec)
		if err := m.transparent.Open(); err != nil {
			log.Printf("[egress] 투명 프록시 전달 시작 실패(fail-closed, 직접 연결로 절대 폴백하지 않음): %v", err)
		}
	}
	// Asset auto-completion engine (§5): HTTP probes routed through the recording
	// proxy (via m.ProxyAddr, which honors the traffic-capture toggle).
	// 3단계 트래픽 모드. 기존 설정에는 traffic_capture bool만 존재: false→off, true→full
	// (이전 버전 의미를 유지하고, 공개 버전에서 기본적으로 꺼져 있는 보안 경계를 바꾸지 않음).
	mode := ""
	if v, ok, _ := pg.GetSetting(settingTrafficMode); ok && strings.TrimSpace(v) != "" {
		mode = strings.ToLower(strings.TrimSpace(v))
		if mode != "off" && mode != "evidence" && mode != "full" {
			mode = "off"
		}
	} else {
		if pg.GetBool(settingTrafficCapture, false) {
			mode = "full"
		} else {
			mode = "off"
		}
		_ = pg.SetSetting(settingTrafficMode, mode)
	}
	_ = pg.SetBool(settingTrafficCapture, mode != "off")
	m.trafficMode = mode
	m.trafficOn = mode != "off"
	// LLM 기록 스위치(기본 꺼짐). 기록기는 호출할 때마다 이 플래그를 읽습니다.
	m.llmRecOn = pg.GetBool(settingLLMRecord, false)
	m.llmRecBodyMode = "errors"
	if v, ok, _ := pg.GetSetting(settingLLMRecordBodyMode); ok {
		switch v {
		case "off", "errors", "full":
			m.llmRecBodyMode = v
		}
	}
	// Load persisted web-search config (default: off, ddgs).
	m.webSearchOn = pg.GetBool(settingWebSearchOn, false)
	if v, ok, _ := pg.GetSetting(settingWebSearchBackend); ok && v != "" {
		m.webSearchBackend = v
	} else {
		m.webSearchBackend = defaultWebSearchBackend
	}
	if v, ok, _ := pg.GetSetting(settingBraveKey); ok {
		m.braveKey = v
	}
	if v, ok, _ := pg.GetSetting(settingTavilyKey); ok {
		m.tavilyKey = v
	}
	if v, ok, _ := pg.GetSetting(settingWebSearchProxy); ok {
		m.webSearchProxy = v
	}
	// Global egress proxy (default: direct). When capture is on, feed it to the
	// MITM as its upstream so recorded traffic exits through it; when capture is
	// off, ProxyAddr hands it to agents directly (bash env / WebFetch).
	if v, ok, _ := pg.GetSetting(settingGlobalProxy); ok {
		m.globalProxy = strings.TrimSpace(v)
	}
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(m.globalProxy); err != nil {
			log.Printf("[proxy] 전역 프록시 %q이(가) 유효하지 않아 무시됨: %v", m.globalProxy, err)
		}
		// 엄격 출구(기본 꺼짐; UI 스위치). 풀 전체가 서킷 브레이커일 때 fail-closed, 실제 IP 직접 연결 금지.
		strict := pg.GetBool(settingEgressStrict, false)
		m.traffic.SetStrictEgress(strict)
		m.traffic.SetDirectRecordFallback(pg.GetBool(settingEgressDirectFallback, false))
		// 프록시 풀 복구(upstream 훅은 "풀 우선", 풀이 비어 있지 않으면 위의 단일 프록시를 덮어씁니다).
		// manager의 필드 복구 블록 뒤에 위치하며, capture 상태와 무관합니다(풀은 출구 선택에만 영향을 줍니다).
		if pool := loadProxyPoolState(pg); pool != nil {
			entries := pool.Entries
			if !pg.GetBool(settingProxyAllowSocks5, true) {
				kept := make([]traffic.PoolEntry, 0, len(entries))
				for _, e := range entries {
					if strings.HasPrefix(strings.ToLower(strings.TrimSpace(e.URL)), "socks5://") {
						continue
					}
					kept = append(kept, e)
				}
				entries = kept
			}
			if !pool.Enabled {
				entries = nil // 전체 스위치 꺼짐: 「풀이 비어 있음」과 같은 의미
			}
			if err := m.traffic.SetProxyPool(entries, pool.Strategy); err != nil {
				log.Printf("[proxypool] 풀 복구 실패: %v", err)
			} else if len(entries) > 0 {
				log.Printf("[proxypool] %d개의 업스트림 프록시 복구됨(정책 %s, 풀이 전역 프록시보다 우선)", len(entries), pool.Strategy)
				m.restoreProxyBreaks() // 재시작 후 「알려진 불통」을 유지하여 죽은 프록시가 되살아나지 않도록 합니다
			}
		}
		// 풀이 비어 있거나 모두 서킷 브레이커 상태이면 백그라운드에서 로컬 Clash 혼합 포트를 탐지합니다(시작을 막지 않음).
		go autoDetectLocalProxyForManager(context.Background(), m)
	}
	m.enrich = enrich.New(m.assets, m.ProxyAddr, 4)
	// Reconcile the seeded browser MCP with the persisted capture state, so a
	// restart with capture already on keeps Playwright routed through the proxy.
	m.syncBrowserMCPProxy()
	// 취약점 정보 라이브러리: store는 전역 공유(agent의 search_vulns/get_vuln은 패키지 수준 주입을 통해 읽음).
	// 동기화는 별도 goroutine으로 실행됩니다: 90s 지연 후 시작하여 시작 폭주를 피하고, 기본적으로 6h마다 한 라운드; 스위치를 끄면 단지
	// 동기화를 중지해도 이미 저장된 데이터는 계속 조회할 수 있습니다.
	m.vulnintel = vulnintel.New(m.pg)
	m.nucleiDir = vulnintel.TemplatesDir(m.dir)
	agent.SetVulnIntelStore(m.vulnintel)
	agent.SetNucleiTemplatesDir(m.nucleiDir)
	if pg.GetBool(settingVulnIntelOn, true) && !vulnSyncDisabled {
		go m.runVulnIntelSync()
		// 최근 고위험 고속 채널: 독립 goroutine + 독립 락으로, 메인 동기화의 30분 주기 라운드에 발목 잡히지 않습니다.
		go m.runVulnIntelFastLane()
	} else {
		log.Printf("[vulnintel] 동기화가 꺼져 있습니다(settings.%s=false). agent 도구는 비활성으로 반환됩니다", settingVulnIntelOn)
	}
	// 프록시 풀 능동 헬스 체크: 활성화된 업스트림을 주기적으로 프로브하고, 연결 불가 시 즉시 서킷 브레이크.
	// 간격이 0이면 끔(설정 항목 proxypool_health_minutes).
	m.StartProxyPoolHealthCheck()
	// 대역 외 콜백 탐지(OAST): config oast.enabled=false(기본값)이면 건너뜁니다. 활성화하면 ...만 바인딩
	// loopback(listen_addr 기본값 127.0.0.1:16515), 대상은 운영자가 직접 구축한 터널/포트를 통해
	// 콜백 전달(external_base로 공인 진입점 구성). 시작 실패는 경고만 하고 주 서비스를 차단하지 않습니다:
	// agent의 oast_token/oast_poll을 호출하면 비활성화 상태가 반환됩니다.
	if cfg := config.Load().OAST; cfg.Enabled {
		addr := strings.TrimSpace(cfg.ListenAddr)
		if addr == "" {
			addr = "127.0.0.1:16515"
		}
		o, err := port_oast.Open(m.pg, port_oast.Config{
			ListenAddr:   addr,
			ExternalBase: strings.TrimSpace(cfg.ExternalBase),
			Zone:         strings.TrimSpace(cfg.Zone),
		})
		if err != nil {
			log.Printf("[oast] 시작 실패(agent의 oast_token/oast_poll이 미활성으로 보고됨): %v", err)
		} else {
			m.oast = o
			o.SetCallbackHook(m.oastFindingDraft) // 콜백 적중 → 발견 초안 자동 생성
			ext := o.ExternalBase()
			if ext == "" {
				ext = "미설정(loopback만 접근 가능, 동일 머신에서 검증)"
			}
			log.Printf("[oast] 대역 외 콜백 리스너 준비됨: %s (외부 콜백 주소 %s)", o.Addr(), ext)
		}
	}
	return m, nil
}

// TrafficEnabled reports whether traffic capture is on (default off). When off,
// no proxy/traffic tools/prompt are injected into agents (nothing is recorded).
func (m *Manager) TrafficEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.trafficOn
}

// TrafficMode returns off/evidence/full. Evidence captures normally but the
// retention worker keeps only a short window plus pinned evidence.
func (m *Manager) TrafficMode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.trafficMode == "" {
		return "off"
	}
	return m.trafficMode
}

// SetTrafficEnabled is the legacy two-state API. ON selects full capture (the
// old meaning of the boolean); OFF disables capture.
func (m *Manager) SetTrafficEnabled(on bool) error {
	mode := "off"
	if on {
		mode = "full"
	}
	return m.SetTrafficMode(mode)
}

// SetTrafficMode persists the three-state policy. Callers must rebuild agents
// (applyLLM) afterwards; the browser MCP proxy is synchronized here.
func (m *Manager) SetTrafficMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "off", "evidence", "full":
	default:
		return fmt.Errorf("traffic_mode는 off/evidence/full 중 하나여야 합니다")
	}
	if err := m.pg.SetSetting(settingTrafficMode, mode); err != nil {
		return err
	}
	// Keep the legacy boolean truthful for old clients and older code paths.
	if err := m.pg.SetBool(settingTrafficCapture, mode != "off"); err != nil {
		return err
	}
	m.mu.Lock()
	m.trafficMode = mode
	m.trafficOn = mode != "off"
	m.mu.Unlock()
	// Inject (on) or strip (off) the recording proxy + CA on the browser MCP so
	// Playwright routes through the MITM. Must run after the flag flip above, since
	// ProxyAddr/ProxyCACert honor it. putSettings rebuilds agents next (applyLLM),
	// which re-spawns the MCP with the new args/env.
	m.syncBrowserMCPProxy()
	return nil
}

// LLMRecordEnabled reports whether LLM request/response recording is on
// (기본값 꺼짐; settings.llm_record). 레코더는 호출마다 이를 참조하므로, 그
// toggle takes effect immediately without rebuilding agents.
func (m *Manager) LLMRecordEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.llmRecOn
}

// SetLLMRecordEnabled persists and applies the LLM-record toggle. Effective at
// once — no applyLLM needed, since the recorder reads the flag on every call.
func (m *Manager) SetLLMRecordEnabled(on bool) error {
	if err := m.pg.SetBool(settingLLMRecord, on); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecOn = on
	m.mu.Unlock()
	return nil
}

// LLMRecordBodyMode returns off|errors|full for the LLM trace body policy.
func (m *Manager) LLMRecordBodyMode() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.llmRecBodyMode == "" {
		return "errors"
	}
	return m.llmRecBodyMode
}

// SetLLMRecordBodyMode persists the body policy; the recorder reads it per call.
func (m *Manager) SetLLMRecordBodyMode(mode string) error {
	switch mode {
	case "off", "errors", "full":
	default:
		return fmt.Errorf("llm_record_body_mode는 off / errors / full 중 하나여야 합니다")
	}
	if err := m.pg.SetSetting(settingLLMRecordBodyMode, mode); err != nil {
		return err
	}
	m.mu.Lock()
	m.llmRecBodyMode = mode
	m.mu.Unlock()
	return nil
}

// NoaCompactionEnabled reports whether the experimental noa context-compression
// mechanism is on (기본값 꺼짐; settings.noa_compaction). Read per agent run via the
// injected resolver, so a toggle takes effect on the next run without rebuild.
func (m *Manager) NoaCompactionEnabled() bool {
	return m.pg.GetBool(settingNoaCompaction, false)
}

// SetNoaCompaction persists the noa toggle. Effective on the next agent run —
// the resolver reads it per run, so no rebuild is needed.
func (m *Manager) SetNoaCompaction(on bool) error {
	return m.pg.SetBool(settingNoaCompaction, on)
}

// LLMPoolEnabled는 LLM failover("폴링")가 켜져 있는지 보고합니다(기본값 꺼짐;
// settings.llm_pool_enabled). Read when the provider chain is built (applyLLM),
// so a change requires a rebuild — putSettings does that.
func (m *Manager) LLMPoolEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolOn, false)
}

// SetLLMPoolEnabled persists the failover toggle. Callers rebuild agents
// (applyLLM) afterwards so it takes effect.
func (m *Manager) SetLLMPoolEnabled(on bool) error { return m.pg.SetBool(settingLLMPoolOn, on) }

// LLMPoolBindFallback reports whether an agent/task that is BOUND to a specific
// profile이 실패하면 여전히 chain으로 폴백합니다(기본값 꺼짐: 바인딩 즉
// 독점, 실패는 실패). Only meaningful while LLMPoolEnabled.
func (m *Manager) LLMPoolBindFallback() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingLLMPoolBindFallback, false)
}

// SetLLMPoolBindFallback persists the bound-profile fallback toggle. Callers
// rebuild agents (applyLLM) afterwards.
func (m *Manager) SetLLMPoolBindFallback(on bool) error {
	return m.pg.SetBool(settingLLMPoolBindFallback, on)
}

// WebSearch returns the current web-search config: whether it is enabled, the
// backend ("ddgs" | "brave-free" | "tavily"), the Brave API key, the Tavily API
// key (each empty unless set), and the dedicated egress proxy (empty = direct).
func (m *Manager) WebSearch() (on bool, backend, braveKey, tavilyKey, proxy string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	backend = m.webSearchBackend
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	return m.webSearchOn, backend, m.braveKey, m.tavilyKey, m.webSearchProxy
}

// WebSearchOpts returns the config as the agent-package struct the server pushes
// into each agent. Disabled when off, or when a keyed backend is selected without
// its key (so a half-configured backend never silently drops the tool at session build).
func (m *Manager) WebSearchOpts() agent.WebSearchOpts {
	on, backend, braveKey, tavilyKey, proxy := m.WebSearch()
	if on && backend == "brave-free" && strings.TrimSpace(braveKey) == "" {
		on = false
	}
	if on && backend == "tavily" && strings.TrimSpace(tavilyKey) == "" {
		on = false
	}
	o := agent.WebSearchOpts{Enabled: on, Backend: backend, BraveKey: braveKey, TavilyKey: tavilyKey, Proxy: proxy}
	if backend == deepSeekWebSearchBackend {
		o.DeepSeekBaseURL, o.DeepSeekAPIKey, o.DeepSeekModel = m.deepSeekSearchCreds()
	}
	return o
}

// deepSeekSearchCreds resolves the credentials the "deepseek" search backend
// borrows from the active LLM profile (it has no key of its own). Whether that
// profile can actually drive server-side search — DeepSeek exposes it only on
// the Anthropic-format endpoint — is deliberately NOT validated here: the UI
// states the requirement and the user decides. A profile that can't serve it
// simply fails at search time (or at the settings page's 테스트 button), which is
// the same feedback every other backend gives for a bad key.
func (m *Manager) deepSeekSearchCreds() (baseURL, apiKey, model string) {
	p, err := m.pg.ActiveProfile()
	if err != nil || p == nil {
		return "", "", ""
	}
	return p.BaseURL, p.APIKey, p.Model
}

// WebSearchEnabled reports whether web search is enabled.
func (m *Manager) WebSearchEnabled() bool {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.webSearchOn
}

// VulnintelEnabled reports whether the vulnerability intelligence sync is enabled.
func (m *Manager) VulnintelEnabled() bool {
	if m.pg == nil {
		return false
	}
	return m.pg.GetBool(settingVulnIntelOn, true)
}

// SetVulnintelEnabled persists and applies the vulnintel toggle. Sync goroutine
// checks this flag on each cycle, so the toggle takes effect on the next cycle.
func (m *Manager) SetVulnintelEnabled(on bool) error {
	return m.pg.SetBool(settingVulnIntelOn, on)
}

// ProxyPoolEnabled reports whether the proxy pool is configured and running.
func (m *Manager) ProxyPoolEnabled() bool {
	if m.traffic == nil {
		return false
	}
	return m.traffic.ProxyPoolEnabled()
}

// SetWebSearch persists and applies the web-search settings. braveKey, tavilyKey, and
// proxy are each left untouched when nil (so toggling the switch doesn't wipe a saved
// key/proxy; pass a pointer to "" to clear). Callers must rebuild agents (applyLLM)
// afterwards so the settings take effect.
func (m *Manager) SetWebSearch(on bool, backend string, braveKey, tavilyKey, proxy *string) error {
	backend = strings.TrimSpace(backend)
	if backend == "" {
		backend = defaultWebSearchBackend
	}
	if err := m.pg.SetBool(settingWebSearchOn, on); err != nil {
		return err
	}
	if err := m.pg.SetSetting(settingWebSearchBackend, backend); err != nil {
		return err
	}
	m.mu.Lock()
	m.webSearchOn = on
	m.webSearchBackend = backend
	m.mu.Unlock()
	if braveKey != nil {
		if err := m.pg.SetSetting(settingBraveKey, *braveKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.braveKey = *braveKey
		m.mu.Unlock()
	}
	if tavilyKey != nil {
		if err := m.pg.SetSetting(settingTavilyKey, *tavilyKey); err != nil {
			return err
		}
		m.mu.Lock()
		m.tavilyKey = *tavilyKey
		m.mu.Unlock()
	}
	if proxy != nil {
		p := strings.TrimSpace(*proxy)
		if err := m.pg.SetSetting(settingWebSearchProxy, p); err != nil {
			return err
		}
		m.mu.Lock()
		m.webSearchProxy = p
		m.mu.Unlock()
	}
	return nil
}

// browserMCPName is the seeded Playwright MCP whose proxy args + CA env are kept
// in sync with the traffic-capture toggle.
const browserMCPName = "browser"

// syncBrowserMCPProxy reconciles the seeded browser MCP's proxy args + CA env with
// the current traffic-capture state: capture on → route Playwright through the
// recording proxy (--proxy-server) and trust its MITM CA (NODE_EXTRA_CA_CERTS);
// capture off → strip both. Idempotent, and a no-op if the user deleted/renamed the
// MCP. Must be called WITHOUT m.mu held (ProxyAddr/ProxyCACert take the lock).
func (m *Manager) syncBrowserMCPProxy() {
	servers, err := m.pg.ListMCP()
	if err != nil {
		log.Printf("[mcp] browser 프록시 동기화: MCP 목록 읽기 실패: %v", err)
		return
	}
	var srv *pgdb.MCPServer
	for _, s := range servers {
		if s.Name == browserMCPName {
			srv = s
			break
		}
	}
	if srv == nil {
		return // user removed/renamed it — leave it alone
	}

	proxy := m.ProxyAddr()  // "" when capture off
	cert := m.ProxyCACert() // "" when capture off

	args := stripProxyArgs(decodeStrSlice(srv.Args))
	env := decodeStrMap(srv.Env)
	delete(env, "NODE_EXTRA_CA_CERTS")
	if proxy != "" {
		args = append(args, "--proxy-server", proxy)
		if cert != "" {
			env["NODE_EXTRA_CA_CERTS"] = cert
		}
	}
	srv.Args = encodeJSON(args)
	srv.Env = encodeJSON(env)
	if _, err := m.pg.SaveMCP(srv); err != nil {
		log.Printf("[mcp] browser 프록시 동기화 실패: %v", err)
		return
	}
	if proxy != "" {
		log.Printf("[mcp] browser MCP에 캡처 프록시 %s 연결됨 (CA %s)", proxy, cert)
	} else {
		log.Printf("[mcp] browser MCP 캡처 프록시 설정이 제거됨")
	}
}

// stripProxyArgs removes any --proxy-server/--proxy-bypass flags (both "--flag val"
// and "--flag=val" forms) so they can be re-added cleanly from current state,
// without mutating the input slice.
func stripProxyArgs(args []string) []string {
	out := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--proxy-server" || a == "--proxy-bypass" {
			i++ // skip the following value too
			continue
		}
		if strings.HasPrefix(a, "--proxy-server=") || strings.HasPrefix(a, "--proxy-bypass=") {
			continue
		}
		out = append(out, a)
	}
	return out
}

func decodeStrSlice(raw json.RawMessage) []string {
	var out []string
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func decodeStrMap(raw json.RawMessage) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func encodeJSON(v any) json.RawMessage {
	b, err := json.Marshal(v)
	if err != nil {
		return nil
	}
	return b
}

// HostTools are runtime host-provided tools added to EVERY agent's base list (via
// ToolAugment); the tools table then filters them per-agent binding. Currently the
// traffic tools, gated by the global capture switch: empty when capture is off, so
// no agent gets traffic_search/traffic_get regardless of binding.
func (m *Manager) HostTools() []actool.CoreTool {
	if m.traffic == nil || !m.TrafficEnabled() {
		return nil
	}
	return m.traffic.Tools()
}

func (m *Manager) Assets() *pgdb.AssetStore  { return m.assets }
func (m *Manager) PG() *pgdb.DB              { return m.pg }
func (m *Manager) Traffic() *traffic.Traffic { return m.traffic }

// ProxyAddr returns the egress proxy address agents route target traffic through:
//   - capture ON  → the recording MITM proxy (which itself exits via the global
//     proxy when one is set); agents also get its CA (see ProxyCACert).
//   - capture OFF → the global egress proxy directly (empty CA — real target
//     certs), or "" when no global proxy is set (direct, no recording).
//
// So the global proxy takes effect in both modes: at the MITM's upstream when
// capturing, in the agent's own bash env / WebFetch when not.
func (m *Manager) ProxyAddr() string {
	if m.traffic != nil && m.TrafficEnabled() {
		// 녹화 프록시 시작 실패/비정상 종료 시 도구를 아무도 수신하지 않는 ProxyAddr로 지정하면 안 됩니다
		// (모든 대상 요청이 connection refused 됨): 폴백 풀/전역 출구; 엄격 모드
		// 풀/전역 이그레스가 없을 때만 fail-closed 처리해 실제 IP 유출을 막는다.
		if m.recorderDown.Load() {
			if p := m.traffic.ProxyPoolPick(""); p != "" {
				return p
			}
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			if m.traffic.StrictEgress() {
				return strictEgressBlockProxy
			}
			return ""
		}
		return m.traffic.ProxyAddr()
	}
	// 투명 프록시 전달이 켜지고 캡처가 꺼져 있을 때: 로컬 SOCKS5가 모든 도구 프록시 트래픽을 담당하며,
	// Linux에서 iptables가 동시에 raw socket과 DNS를 강제로 가로챕니다. 활성화했지만 링크가 준비되지 않았을 때
	// fail-closed: sentinel을 반환하여 요청을 실패시키고, 절대 직접 연결로 폴백하지 않습니다(신원 숨김 우선).
	if t := m.transparent; t != nil {
		if t.Running() {
			return t.Socks5URL()
		}
		return strictEgressBlockProxy
	}
	// 캡처 종료 시에도 풀은 여전히 유효: 풀에서 출구 하나를 골라 Agent의 HTTP_PROXY에 직접 주입합니다.
	// 풀이 비었거나 전부 서킷 브레이커 상태이면 빈 문자열을 반환하고, 전역 프록시 또는 직접 연결로 폴백합니다.
	if m.traffic != nil {
		if p := m.traffic.ProxyPoolPick(""); p != "" {
			return p
		}
		if m.traffic.StrictEgress() && m.traffic.ProxyPoolConfigured() {
			// 풀이 구성됐지만 전부 서킷 브레이커가 열렸다면: 전역 프록시가 있을 경우 전역 프록시를 사용합니다(여전히 프록시),
			// 없으면 센티널 주소를 반환해 요청 실패—절대 직접 연결로 폴백하지 않음.
			m.mu.RLock()
			g := m.globalProxy
			m.mu.RUnlock()
			if g != "" {
				return g
			}
			return strictEgressBlockProxy
		}
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// ProxyDisplayAddr returns a read-only proxy address for static previews.
// It never calls ProxyPoolPick, so opening a preview cannot advance round-robin
// or pin a sticky host. Credentials are masked; a pool-only setup returns a
// placeholder because the actual upstream is chosen per run.
func (m *Manager) ProxyDisplayAddr() string {
	if m == nil {
		return ""
	}
	if m.traffic != nil && m.TrafficEnabled() {
		return proxyDisplayAddr(m.traffic.ProxyAddr())
	}
	if m.traffic != nil && m.traffic.ProxyPoolConfigured() {
		return "<런타임 시 프록시 풀에 따라 선택>"
	}
	m.mu.RLock()
	g := m.globalProxy
	m.mu.RUnlock()
	return proxyDisplayAddr(g)
}

// proxyDisplayAddr masks proxy credentials for a read-only view. Invalid values
// are replaced instead of echoed, so a malformed URL cannot leak userinfo.
func proxyDisplayAddr(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	if _, err := traffic.ValidateProxyURL(raw); err != nil {
		return "<이그레스 프록시 구성됨(주소 표시 불가)>"
	}
	return maskProxyURL(raw)
}

// strictEgressBlockProxy는 엄격한 이그레스의 센티널 주소(연결이 반드시 실패함)입니다: 차라리 요청이 실패하더라도,
// 대상 트래픽이 실제 IP에서 직접 나가지 않도록 합니다. 의미는 traffic.strictBlockProxy와 같습니다.
const strictEgressBlockProxy = "http://127.0.0.1:1"

// ProxyCACert returns the CA cert path agents must trust to verify HTTPS through
// the egress proxy. Non-empty ONLY when traffic capture is on (the MITM re-signs
// certs): the global proxy used directly (capture off) is a plain forwarder that
// preserves real target certs, so no custom CA is needed there. Its emptiness is
// also the worker's "recording off" signal (see workerSystem).
func (m *Manager) ProxyCACert() string {
	if m.traffic == nil || !m.TrafficEnabled() {
		return ""
	}
	return m.traffic.CACertPath()
}

// runVulnIntelSync drives the periodic CVE/KEV sync. One pass per cycle; the
// per-run ceiling (vulnintel.Config.MaxRuntime) bounds each pass, the cursor
// resumes where the previous one stopped, so a slow first backfill simply
// finishes over several cycles. The toggle is re-read each cycle so turning it
// off in the UI takes effect without a restart. No shutdown channel: the
// process exit reaps it, same as the traffic proxy goroutine.
func (m *Manager) runVulnIntelSync() {
	time.Sleep(90 * time.Second) // 시작 폭풍 회피(LLM 링크, traffic proxy 시작 기간)
	for {
		if !m.pg.GetBool(settingVulnIntelOn, true) {
			log.Printf("[vulnintel] 동기화가 비활성화되어 대기 상태로 전환합니다 (nuclei 템플릿 트리는 계속 새로고침)")
			// 템플릿 트리와 인텔리전스 동기화를 분리: scan_with_nuclei는 독립 기능이므로 스위치를 꺼도 방치되어서는 안 됩니다.
			// 여전히 같은 락을 잡아, 페이지의 '즉시 동기화'와 git이 동시에 실행되지 않게 합니다.
			if m.vulnSyncMu.TryLock() {
				m.refreshNucleiTemplates(m.vulnIntelProxy())
				m.vulnSyncMu.Unlock()
			}
		} else {
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Minute)
			// TryLock은 페이지 「즉시 동기화」와 동시에 실행되지 않도록 보장합니다: 한 번에 한 라운드만 허용합니다.
			if err := m.runVulnIntelPass(ctx); err != nil {
				log.Printf("[vulnintel] 이번 회차 건너뜀: %v", err)
			}
			cancel()
		}
		time.Sleep(defaultVulnIntelInterval)
	}
}

// GlobalProxy returns the configured global egress proxy URL (empty = direct).
func (m *Manager) GlobalProxy() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.globalProxy
}

// maintenanceProxy는 MAINTENANCE 트래픽의 이그레스 프록시를 확인합니다(CVE/KEV 동기화,
// nuclei 템플릿 트리, 업데이트 가져오기, 호스트 도구 설치): 설치 프록시 → 전역 프록시 → 검색 프록시 → 직접 연결.
// 의미상 설치 에이전트가 가장 적절하다(원래 GitHub에 연결해 무언가를 당겨오도록 구성된 것이다), 오래된 배포에서 이를 구성한 적이 없으면 원래대로
// 전역 프록시로 폴백하며 동작은 동일합니다. Server.maintenanceProxy와 같은 폴백 체인입니다—거기에 있는 것은
// HTTP 측 호출자, 여기에는 백그라운드 동기화 코루틴이 있습니다.
func (m *Manager) maintenanceProxy() string {
	if m == nil || m.pg == nil {
		return ""
	}
	if v, _, _ := m.pg.GetSetting(settingInstallProxy); strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	// 환경 변수 폴백: Docker 형태에는 config.json이 없어 install.sh는 compose를 통해서만 가능하다
	// 전달됩니다. 여기서는 데이터베이스 setting과 동일하게 적용되게 합니다(데이터베이스 우선, 페이지에서 재정의 가능).
	if v := strings.TrimSpace(os.Getenv("POJUN_INSTALL_PROXY")); v != "" {
		return v
	}
	if p := m.GlobalProxy(); p != "" {
		return p
	}
	if v, ok, _ := m.pg.GetSetting(settingWebSearchProxy); ok {
		return strings.TrimSpace(v)
	}
	return ""
}

// SetGlobalProxy validates, persists and applies the global egress proxy
// (http/https/socks5, optional user:pass; empty = direct). It updates the MITM's
// upstream immediately; callers must rebuild agents (applyLLM) afterwards so the
// capture-off path (bash env / WebFetch) picks up the change too.
func (m *Manager) SetGlobalProxy(raw string) error {
	raw = strings.TrimSpace(raw)
	if raw != "" {
		if _, err := traffic.ValidateProxyURL(raw); err != nil {
			return err
		}
	}
	if err := m.pg.SetSetting(settingGlobalProxy, raw); err != nil {
		return err
	}
	m.mu.Lock()
	m.globalProxy = raw
	m.mu.Unlock()
	if m.traffic != nil {
		if err := m.traffic.SetUpstreamProxy(raw); err != nil {
			return err
		}
	}
	// Keep the browser MCP's egress in sync with the new global proxy too.
	m.syncBrowserMCPProxy()
	return nil
}

func (m *Manager) Close() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.lifeCancel != nil {
		m.lifeCancel() // 녹화 프록시 재시도 루프 등 백그라운드 코루틴을 중지합니다
	}
	if m.mihomo != nil {
		_ = m.mihomo.Stop()
	}
	if m.transparent != nil {
		_ = m.transparent.Close()
	}
	if m.traffic != nil {
		m.traffic.Close()
	}
	if m.oast != nil {
		_ = m.oast.Close()
	}
	return m.pg.Close()
}

// isTerminalStatus reports whether a task status is terminal (done/failed/timeout).
// Package-local shim over db.IsTerminal so all server files share one definition.
func isTerminalStatus(status string) bool { return pgdb.IsTerminal(status) }

// unixOrZero returns t's unix seconds, or 0 when the time is nil.
func unixOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.Unix()
}

func unixNanoOrZero(t *time.Time) int64 {
	if t == nil {
		return 0
	}
	return t.UnixNano()
}

func taskFromPG(pt *pgdb.Task, store *pgdb.ExplorationStore, ic *intercept.Interceptor) *Task {
	t := &Task{
		ID: strconv.FormatInt(pt.ID, 10), ExpID: pt.ExplorationID,
		Name:       pt.Name,
		CategoryID: cloneInt64Ptr(pt.CategoryID), CategoryName: pt.CategoryName,
		PinnedAt:    unixOrZero(pt.PinnedAt),
		Description: pt.Description, Goal: pt.Goal, CreatedAt: pt.CreatedAt.Unix(), Paused: pt.Paused, Queued: pt.Queued,
		QueuedAt: unixNanoOrZero(pt.QueuedAt), QueueMode: pt.QueueMode,
		CompletedAt: unixOrZero(pt.CompletedAt), Status: pt.Status, ParentRef: pt.ParentRef,
		LLMProfileID:  pt.LLMProfileID,
		LLMProfileIDs: append([]int64(nil), pt.LLMProfileIDs...), ActiveLLMProfileID: pt.ActiveLLMProfileID,
		LLMChainRevision: pt.LLMChainRevision,
		LLMFailoverState: pt.LLMFailoverState, LLMFailoverReason: pt.LLMFailoverReason,
		SourceTaskIDs:  append([]int64(nil), pt.SourceTaskIDs...),
		CompanyIDs:     append([]int64(nil), pt.CompanyIDs...),
		TimeoutSeconds: pt.TimeoutSeconds, PlanHeartbeatSeconds: pt.PlanHeartbeatSeconds,
		CoverageEnabled: pt.CoverageEnabled,
		FirstRunAt:      unixOrZero(pt.FirstRunAt), DeadlineAt: unixOrZero(pt.DeadlineAt),
		Store: store, Guard: honeypotGuard(ic), notify: make(chan struct{}, 1),
	}
	t.autopilot.Store(pt.Autopilot)
	return t
}

// UpdateTaskMetadata changes list-only task metadata without interrupting any
// planner, main-agent, or worker call.
func (m *Manager) UpdateTaskMetadata(taskID string, patch pgdb.TaskPatch) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, nil
	}
	updated, err := m.pg.UpdateTask(id, patch)
	if err != nil || updated == nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task == nil {
		return nil, nil
	}
	task.updateLifecycle(func(state *taskLifecycleState) {
		state.Name = updated.Name
		state.PinnedAt = unixOrZero(updated.PinnedAt)
	})
	return task, nil
}

// CreateTask creates a task + its exploration and makes it active.
// timeoutSeconds is the task-level wall-clock budget (0 = 시간 제한 없음).
func (m *Manager) CreateTask(description, goal string, llmProfileID *int64, timeoutSeconds, planHeartbeatSeconds int) (*Task, error) {
	var ids []int64
	if llmProfileID != nil {
		ids = []int64{*llmProfileID}
	}
	return m.CreateTaskWithOptions(description, goal, pgdb.TaskCreateOptions{
		LLMProfileIDs: ids, TimeoutSeconds: timeoutSeconds, PlanHeartbeatSeconds: planHeartbeatSeconds,
	})
}

func (m *Manager) CreateTaskWithOptions(description, goal string, opts pgdb.TaskCreateOptions) (*Task, error) {
	if len(opts.CompanyIDs) > 0 {
		m.companyMu.Lock()
		defer m.companyMu.Unlock()
	}
	pt, err := m.pg.CreateTaskWithOptions(description, goal, opts)
	if err != nil {
		return nil, err
	}
	t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
	m.mu.Lock()
	m.tasks[t.ID] = t
	m.active = t.ID
	m.mu.Unlock()
	return t, nil
}

// RenameTaskCategory persists a category name and refreshes every live task DTO
// that references it. taskStateMu keeps this ordered with task reassignment.
func (m *Manager) RenameTaskCategory(id int64, name string) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	category, err := m.pg.RenameTaskCategory(id, name)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// DeleteTaskCategory moves all affected live tasks to the uncategorized bucket.
func (m *Manager) DeleteTaskCategory(id int64) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	deleted, err := m.pg.DeleteTaskCategory(id)
	if err != nil || !deleted {
		return deleted, err
	}
	m.mu.RLock()
	defer m.mu.RUnlock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			if state.CategoryID != nil && *state.CategoryID == id {
				state.CategoryID = nil
				state.CategoryName = ""
			}
		})
	}
	return true, nil
}

// SetTaskCategory updates one live task without interrupting its runtime.
func (m *Manager) SetTaskCategory(taskID string, categoryID *int64) (*pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	id, err := strconv.ParseInt(taskID, 10, 64)
	if err != nil || id <= 0 {
		return nil, pgdb.ErrTaskCategoryTaskNotFound
	}
	category, err := m.pg.SetTaskCategory(id, categoryID)
	if err != nil {
		return nil, err
	}
	m.mu.RLock()
	task := m.tasks[taskID]
	m.mu.RUnlock()
	if task != nil {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = ""
			if category != nil {
				state.CategoryName = category.Name
			}
		})
	}
	return category, nil
}

// SetTasksCategory applies one category change to several tasks at once. The
// database write and the in-memory refresh share taskStateMu, so a concurrent
// single-task update cannot interleave and leave a live DTO stale. The returned
// set holds the ids that were actually moved; callers report the rest as gone.
func (m *Manager) SetTasksCategory(taskIDs []string, categoryID *int64) (map[string]bool, *pgdb.TaskCategory, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	numeric := make([]int64, 0, len(taskIDs))
	for _, taskID := range taskIDs {
		id, err := strconv.ParseInt(taskID, 10, 64)
		if err != nil || id <= 0 {
			return nil, nil, pgdb.ErrTaskCategoryTaskNotFound
		}
		numeric = append(numeric, id)
	}
	updatedIDs, category, err := m.pg.SetTasksCategory(numeric, categoryID)
	if err != nil {
		return nil, nil, err
	}
	categoryName := ""
	if category != nil {
		categoryName = category.Name
	}
	updated := make(map[string]bool, len(updatedIDs))
	m.mu.RLock()
	tasks := make([]*Task, 0, len(updatedIDs))
	for _, id := range updatedIDs {
		taskID := strconv.FormatInt(id, 10)
		updated[taskID] = true
		if task := m.tasks[taskID]; task != nil {
			tasks = append(tasks, task)
		}
	}
	m.mu.RUnlock()
	for _, task := range tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			state.CategoryID = cloneInt64Ptr(categoryID)
			state.CategoryName = categoryName
		})
	}
	return updated, category, nil
}

// DeleteCompanyWithAssets keeps the database cascade and live task handles in
// one manager-level critical section. This closes the gap where a task could
// commit its company scope immediately before registration and miss the
// post-delete in-memory sweep.
func (m *Manager) DeleteCompanyWithAssets(id int64, deleteAssets bool) (int64, error) {
	m.companyMu.Lock()
	defer m.companyMu.Unlock()
	assetsDeleted, err := m.pg.Companies().DeleteCompanyWithAssets(id, deleteAssets)
	if err != nil {
		return 0, err
	}
	m.mu.Lock()
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			companyIDs := make([]int64, 0, len(state.CompanyIDs))
			for _, companyID := range state.CompanyIDs {
				if companyID != id {
					companyIDs = append(companyIDs, companyID)
				}
			}
			state.CompanyIDs = companyIDs
		})
	}
	m.mu.Unlock()
	return assetsDeleted, nil
}

// ReplaceTaskLLMProfiles resets a task's ordered provider chain and mirrors the
// committed state onto the live task handle. Terminal tasks are editable too —
// 해당 메인 Agent 대화는 작업이 끝난 후에도 체인에서 계속 실행됩니다.
func (m *Manager) ReplaceTaskLLMProfiles(id string, profileIDs []int64, activeProfileID int64) (int64, error) {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	if err := m.pg.ReplaceTaskLLMProfiles(n, profileIDs, activeProfileID); err != nil {
		return 0, err
	}
	pt, err := m.pg.GetTask(n)
	if err != nil || pt == nil {
		return 0, err
	}
	m.mu.Lock()
	if task := m.tasks[id]; task != nil {
		task.setLLMState(pt.LLMProfileID, pt.ActiveLLMProfileID, pt.LLMProfileIDs, pt.LLMChainRevision, pt.LLMFailoverState, pt.LLMFailoverReason)
	}
	m.mu.Unlock()
	// 종료 상태 작업은 쿼터 차단 의도를 다시 열지 않습니다: 작업에 더 이상 실행 중인 worker가 없고, 다시 열면 그들을 ...에서
	// blocked를 open으로 이동——거기서는 아무도 실행하지 않고, 더 이상 「재실행 의도」의 재실행 가능 조건도 충족하지 않음,
	// 오히려 죽은 상태가 됩니다. 종료된 작업을 이어서 실행하려면 재실행 의도/새 대상 추가 경로를 써야 하며, 그 경로가 작업을 다시
	// admit은 실행 상태로 복귀.
	if pgdb.IsTerminal(pt.Status) {
		return 0, nil
	}
	if task, ok := m.Task(id); ok {
		reopened, reopenErr := task.Store.ReopenIntentsByBlockedReason(pgdb.IntentBlockedLLMQuota)
		if reopenErr != nil {
			return reopened, reopenErr
		}
		return reopened, nil
	}
	return 0, nil
}

// LoadExisting rebuilds in-memory task handles from the PG task registry.
func (m *Manager) LoadExisting() []*Task {
	pts, err := m.pg.ListTasks()
	if err != nil {
		log.Printf("[manager] reload: %v", err)
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var loaded []*Task
	for _, pt := range pts {
		id := strconv.FormatInt(pt.ID, 10)
		if _, ok := m.tasks[id]; ok {
			continue
		}
		t := taskFromPG(pt, m.pg.Exploration(pt.ExplorationID), m.interceptor)
		m.tasks[id] = t
		loaded = append(loaded, t)
	}
	if m.active == "" {
		var newest *Task
		for _, t := range m.tasks {
			if newest == nil || t.CreatedAt > newest.CreatedAt {
				newest = t
			}
		}
		if newest != nil {
			m.active = newest.ID
		}
	}
	if len(loaded) > 0 {
		log.Printf("[manager] reloaded %d task(s) from PG", len(loaded))
	}
	return loaded
}

// SetTaskPaused persists a task's paused state.
func (m *Manager) SetTaskPaused(id string, paused bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPaused(n, paused); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = paused
		})
	}
	m.mu.Unlock()
	return nil
}

// SetTaskPeakHold persists the system-level peak-valley hold and syncs the
// in-memory lifecycle. Unlike SetTaskPaused, this does NOT trigger Engine
// Pause/Resume — the caller (task_scheduler.go) handles the runtime toggle.
func (m *Manager) SetTaskPeakHold(id string, hold bool) error {
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetPeakHold(n, hold); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.PeakHold = hold
		})
	}
	m.mu.Unlock()
	return nil
}

// SetTaskAutopilot는 단일 작업 자율 진행 스위치를 영속화하고, 런타임 상태 미러와 흔적을 동기화합니다.
func (m *Manager) SetTaskAutopilot(id string, on bool) (*Task, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return nil, err
	}
	if err := m.pg.SetTaskAutopilot(n, on); err != nil {
		return nil, err
	}
	m.mu.Lock()
	t := m.tasks[id]
	m.mu.Unlock()
	if t != nil {
		t.autopilot.Store(on)
	}
	kind, detail := "disabled", "자율 진행이 꺼져 있습니다"
	if on {
		kind, detail = "enabled", "자율 진행 켜짐"
	}
	_ = m.pg.InsertAutopilotEvent(id, kind, detail)
	return t, nil
}

// ApplyTaskAdmission atomically commits the lifecycle fields controlled by the
// concurrency scheduler. Keeping status, paused and queue metadata in one UPDATE
// prevents a failed resume from leaving a task half-revived (for example running
// but still user-paused, or dequeued without an Engine start).
//
// Terminal revival (expectedStatus done/failed/timeout → running) resets
// first_run_at/deadline_at: the old run's wall-clock budget is spent, and the
// revived work (human follow-up intent / new goals) deserves a fresh one.
// Without this, a task revived hours after its deadline makes the deadline
// coordinator settle it again within seconds — silently swallowing the new work.
//
// preservePosition applies only when the row is already queued. A repeated
// admission keeps its FIFO timestamp; a task that was explicitly paused and is
// now re-queued receives a fresh tail position.
func (m *Manager) ApplyTaskAdmission(id, expectedStatus, status string, queued bool, mode string, preservePosition bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if queued {
		if mode != "bootstrap" && mode != "resume" {
			return fmt.Errorf("invalid queue mode %q", mode)
		}
	} else {
		mode = ""
	}

	var queuedAt, completedAt, firstRunAt, deadlineAt sql.NullTime
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
	SET status=$2,
	    completed_at=CASE
	        WHEN $2 IN ('done','failed','timeout') THEN COALESCE(completed_at, now())
	        ELSE NULL
	    END,
	    paused=false,
	    queued=$3,
	    queued_at=CASE
	        WHEN NOT $3 THEN NULL
	        WHEN $5 AND queued THEN COALESCE(queued_at, now())
	        ELSE now()
	    END,
	    queue_mode=CASE
	        WHEN NOT $3 THEN ''
	        WHEN ($5 AND queued AND queue_mode='bootstrap') OR $4='bootstrap' THEN 'bootstrap'
	        ELSE 'resume'
	    END,
	    first_run_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        ELSE first_run_at
	    END,
	    deadline_at=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN NULL
	        WHEN paused_at IS NOT NULL AND deadline_at IS NOT NULL THEN deadline_at + (now() - paused_at)
	        ELSE deadline_at
	    END,
	    paused_at=NULL,
	    autopilot_extensions=CASE
	        WHEN $6 IN ('done','failed','timeout') AND $2 NOT IN ('done','failed','timeout') THEN 0
	        ELSE autopilot_extensions
	    END
	WHERE id=$1 AND deleted_at IS NULL AND status=$6
	RETURNING queued_at, queue_mode, completed_at, first_run_at, deadline_at`, n, status, queued, mode, preservePosition, expectedStatus).
		Scan(&queuedAt, &committedMode, &completedAt, &firstRunAt, &deadlineAt)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s lifecycle changed before admission (expected status %q)", id, expectedStatus)
	}
	if err != nil {
		return err
	}

	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			state.Paused = false
			state.Queued = queued
			state.QueueMode = committedMode
			state.QueuedAt = 0
			if queuedAt.Valid {
				state.QueuedAt = queuedAt.Time.UnixNano()
			}
			state.CompletedAt = 0
			if completedAt.Valid {
				state.CompletedAt = completedAt.Time.Unix()
			}
			state.FirstRunAt = 0
			if firstRunAt.Valid {
				state.FirstRunAt = firstRunAt.Time.Unix()
			}
			state.DeadlineAt = 0
			if deadlineAt.Valid {
				state.DeadlineAt = deadlineAt.Time.Unix()
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// ApplyTaskPause atomically removes a task from the admission queue and records
// the user pause. queue_mode is intentionally retained so resuming a never-run
// bootstrap task still performs goal decomposition, but the next enqueue receives
// a new queued_at timestamp and therefore moves to the FIFO tail.
func (m *Manager) ApplyTaskPause(id string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	var mode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET paused=true, queued=false, queued_at=NULL, paused_at=now()
		WHERE id=$1 AND deleted_at IS NULL AND paused=false
		  AND status NOT IN ('done','failed','timeout')
		RETURNING COALESCE(queue_mode,'')`, n).Scan(&mode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for pause", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Paused = true
			state.Queued = false
			state.QueuedAt = 0
			state.QueueMode = mode
		})
	}
	m.mu.Unlock()
	return nil
}

// EnqueueTask persists the concurrency hold and syncs the in-memory handle.
func (m *Manager) EnqueueTask(id, mode string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if mode != "bootstrap" && mode != "resume" {
		return fmt.Errorf("invalid queue mode %q", mode)
	}
	var queuedAt time.Time
	var committedMode string
	err = m.pg.QueryRow(`UPDATE tasks
		SET queued=true,
		    queued_at=CASE WHEN queued THEN COALESCE(queued_at, now()) ELSE now() END,
		    queue_mode=CASE
		        WHEN queue_mode='bootstrap' OR $2='bootstrap' THEN 'bootstrap'
		        ELSE 'resume'
		    END
		WHERE id=$1 AND deleted_at IS NULL
		RETURNING queued_at, queue_mode`, n, mode).Scan(&queuedAt, &committedMode)
	if errors.Is(err, sql.ErrNoRows) {
		return fmt.Errorf("task %s is unavailable for enqueue", id)
	}
	if err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.QueuedAt = queuedAt.UnixNano()
			state.Queued = true
			state.QueueMode = committedMode
		})
	}
	m.mu.Unlock()
	return nil
}

// DequeueTask removes the concurrency hold. clearMode=false is used when a user
// pauses a queued task so a later resume still knows whether bootstrap is needed.
func (m *Manager) DequeueTask(id string, clearMode bool) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.Dequeue(n, clearMode); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Queued = false
			state.QueuedAt = 0
			if clearMode {
				state.QueueMode = ""
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// TaskStatus returns a task's current in-memory status (empty if unknown).
func (m *Manager) TaskStatus(id string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if t := m.tasks[id]; t != nil {
		return t.lifecycleSnapshot().Status
	}
	return ""
}

// StampTaskFirstRun stamps first_run_at + deadline_at on the first real run (idempotent
// DB에 저장)하고 라이브 핸들의 deadline_at을 미러링합니다. deadline unix를 반환합니다(0 = 무제한).
func (m *Manager) StampTaskFirstRun(id string) (int64, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return 0, err
	}
	m.mu.RLock()
	timeout := 0
	if t := m.tasks[id]; t != nil {
		timeout = t.TimeoutSeconds
	}
	m.mu.RUnlock()
	dl, err := m.pg.StampFirstRun(n, timeout)
	if err != nil {
		return 0, err
	}
	var dlUnix int64
	if dl != nil {
		dlUnix = dl.Unix()
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			if state.FirstRunAt == 0 {
				state.FirstRunAt = time.Now().Unix()
			}
			state.DeadlineAt = dlUnix
		})
	}
	m.mu.Unlock()
	return dlUnix, nil
}

// SetTaskStatusGuarded sets a TERMINAL status only if the task isn't already terminal
// (resolves the completed↔timeout race — first terminal writer wins). Reflects the
// won status on the live handle. won=false means another terminal already stuck.
func (m *Manager) SetTaskStatusGuarded(id, status string) (won bool, err error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err = m.pg.SetTerminalStatusGuarded(n, status)
	if err != nil || !won {
		return won, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			if state.CompletedAt == 0 {
				state.CompletedAt = time.Now().Unix()
			}
		})
	}
	m.mu.Unlock()
	return true, nil
}

// RestartTimeoutTask flips a timeout task back to running (issue #110) and
// mirrors the committed row on the live handle. The DB UPDATE is guarded by
// status='timeout', so concurrent restart requests resolve to a single winner
// (won=false for the losers — no duplicate side effects). The appended
// restartNote keeps the old timeout budget / completed-round history in the task
// description so planner context and the UI both show this is a continuation.
func (m *Manager) RestartTimeoutTask(id, restartNote string) (bool, error) {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return false, err
	}
	won, err := m.pg.RestartTimeoutTask(n, restartNote)
	if err != nil || !won {
		return won, err
	}
	// Re-read the committed row so the in-memory mirror matches the DB exactly
	// (description grew by restartNote; clocks/queue/hold flags all cleared).
	pt, err := m.pg.GetTask(n)
	if err != nil {
		return true, err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil && pt != nil {
		t.Description = pt.Description
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = pt.Status
			state.Paused = pt.Paused
			state.Queued = pt.Queued
			state.QueuedAt = 0
			if pt.QueuedAt != nil {
				state.QueuedAt = pt.QueuedAt.UnixNano()
			}
			state.QueueMode = pt.QueueMode
			state.PeakHold = pt.PeakHold
			state.CompletedAt = 0
			if pt.CompletedAt != nil {
				state.CompletedAt = pt.CompletedAt.Unix()
			}
			state.FirstRunAt = 0
			if pt.FirstRunAt != nil {
				state.FirstRunAt = pt.FirstRunAt.Unix()
			}
			state.DeadlineAt = 0
			if pt.DeadlineAt != nil {
				state.DeadlineAt = pt.DeadlineAt.Unix()
			}
		})
	}
	m.mu.Unlock()
	return true, nil
}

// SetTaskStatus persists a task's lifecycle status (e.g. "done") and reflects it
// on the in-memory handle so the derived DTO status shows it without a reload.
func (m *Manager) SetTaskStatus(id, status string) error {
	m.taskStateMu.Lock()
	defer m.taskStateMu.Unlock()
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return err
	}
	if err := m.pg.SetStatus(n, status); err != nil {
		return err
	}
	m.mu.Lock()
	if t := m.tasks[id]; t != nil {
		t.updateLifecycle(func(state *taskLifecycleState) {
			state.Status = status
			// Mirror the DB's completed_at stamp on the live handle so the DTO shows
			// the finish time without a reload (terminal -> stamp once; else clear).
			if pgdb.IsTerminal(status) {
				if state.CompletedAt == 0 {
					state.CompletedAt = time.Now().Unix()
				}
			} else {
				state.CompletedAt = 0
			}
		})
	}
	m.mu.Unlock()
	return nil
}

// DeleteTask removes a task and optionally its related global data.
//
// Traffic has no task-id column, so related exchanges are resolved by exact
// hosts from the task's asset rows. Files are staged (renamed) before the
// database operation and restored on any database failure, preserving the
// public build's rollback semantics. The slow parts — traffic index deletion,
// LLM audit deletion and removing the staged files — are not done here: the
// PostgreSQL transaction only enqueues durable cleanup_jobs rows, so it commits
// in milliseconds instead of holding asset locks for minutes. The background
// worker drains the queue and resumes it after a restart.
func (m *Manager) DeleteTask(id string, opts DeleteTaskOptions) (DeleteTaskResult, error) {
	result := DeleteTaskResult{Deleted: id}
	n, err := strconv.ParseInt(id, 10, 64)
	if err != nil {
		return result, err
	}
	registered, err := m.pg.GetTask(n)
	if err != nil {
		return result, err
	}
	if registered == nil {
		m.forgetTask(id, n)
		return result, nil
	}

	// 작업 정리는 staging(작업 공간 rename) **이전**에 해야 함: 디렉터리가 옮겨진 뒤
	// KillJobsForTaskDir가 shared/jobs를 읽지 못하면 실행 중인 스캔이 고아 프로세스가 됩니다.
	if n := agent.KillJobsForTaskDir(filepath.Join(m.dir, "tasks", id)); n > 0 {
		log.Printf("[delete] task %s 삭제 전 백그라운드 작업 %d개 정리", id, n)
	}
	var fileStage *taskFileDeleteStage
	if opts.DeleteFiles {
		fileStage, err = stageTaskFiles(m.dir, id, registered.ExplorationID)
		if err != nil {
			return result, err
		}
		result.FilesDeleted = fileStage.deleted
	}

	// cutoff는 삭제 요청 시각입니다. 백그라운드 worker는 cutoff보다 늦지 않은 트래픽만 삭제하며, 삭제 이후의 트래픽은 절대 건드리지 않습니다.
	// 새로 기록된 데이터(동일 host가 이미 다른 새 작업에 속해 있을 수 있다).
	cutoff := time.Now().Unix()
	queued := false
	var prepare func(*sql.Tx, pgdb.TaskDeletePreparation) error
	if opts.DeleteTraffic || opts.DeleteLLMRecords || (fileStage != nil && fileStage.stageDir != "") {
		prepare = func(tx *sql.Tx, p pgdb.TaskDeletePreparation) error {
			if opts.DeleteTraffic && m.traffic != nil && len(p.TrafficHosts) > 0 {
				if err := pgdb.EnqueueCleanupJobTx(tx, n, "traffic", cleanupTrafficPayload{
					TaskID:        n,
					ExplorationID: p.ExplorationID,
					Hosts:         p.TrafficHosts,
					Cutoff:        cutoff,
				}); err != nil {
					return err
				}
				queued = true
			}
			if opts.DeleteLLMRecords {
				if err := pgdb.EnqueueCleanupJobTx(tx, n, "llm", cleanupLLMPayload{TaskID: n}); err != nil {
					return err
				}
				queued = true
			}
			if fileStage != nil && fileStage.stageDir != "" {
				if err := pgdb.EnqueueCleanupJobTx(tx, n, "files", cleanupFilesPayload{StageDir: fileStage.stageDir}); err != nil {
					return err
				}
				queued = true
			}
			return nil
		}
	}

	dbResult, err := m.pg.DeleteTaskCascadePrepared(
		n, opts.DeleteAssets, opts.DeleteFindings, false, prepare,
	)
	if err != nil {
		// PostgreSQL rolled back, so the queue rows never existed. Put the staged
		// workspace/transcripts back: the task must remain usable.
		return result, rollbackTaskDelete(err, nil, fileStage)
	}
	result.AssetsDeleted = dbResult.AssetsDeleted
	result.AssetsDetached = dbResult.AssetsDetached
	result.FindingsDeleted = dbResult.FindingsDeleted
	result.CleanupQueued = queued

	// PostgreSQL is now authoritative. Traffic, LLM audit rows and the staged
	// files belong to cleanup_jobs; a crash resumes them on the next start. Never
	// synchronously RemoveAll a multi-GB task directory in the request path.
	m.forgetTask(id, n)
	return result, nil
}

// taskDeleteCommittedError means PostgreSQL deletion succeeded but purging one
// of the recoverable staging directories failed. The task must stay deleted.
type taskDeleteCommittedError struct{ err error }

func (e *taskDeleteCommittedError) Error() string {
	return "task deletion committed; external cleanup incomplete: " + e.err.Error()
}

func (e *taskDeleteCommittedError) Unwrap() error { return e.err }

func rollbackTaskDelete(cause error, trafficStage *traffic.HostDeleteStage, fileStage *taskFileDeleteStage) error {
	errs := []error{cause}
	// Reverse the preparation order. Both restorations are attempted even if the
	// first one fails, and errors.Join preserves the original PostgreSQL error.
	if trafficStage != nil {
		if err := trafficStage.Rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore traffic after task delete failure: %w", err))
		}
	}
	if fileStage != nil {
		if err := fileStage.rollback(); err != nil {
			errs = append(errs, fmt.Errorf("restore task files after task delete failure: %w", err))
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) forgetTask(id string, numericID int64) {
	m.mu.Lock()
	delete(m.tasks, id)
	for _, task := range m.tasks {
		task.updateLifecycle(func(state *taskLifecycleState) {
			kept := make([]int64, 0, len(state.SourceTaskIDs))
			for _, sourceID := range state.SourceTaskIDs {
				if sourceID != numericID {
					kept = append(kept, sourceID)
				}
			}
			state.SourceTaskIDs = kept
		})
	}
	if m.active == id {
		m.active = ""
		for _, t := range m.tasks {
			m.active = t.ID
			break
		}
	}
	m.mu.Unlock()
}

type stagedTaskPath struct {
	source string
	staged string
}

type taskFileDeleteStage struct {
	stageDir string
	moves    []stagedTaskPath
	deleted  bool
	done     bool
}

// taskFileDeleteJournal makes file staging crash-recoverable. It is written
// before the first rename: if the process dies mid-move, startup can either
// restore the files (task row still exists → PostgreSQL rolled back) or finish
// deleting them (task row gone → PostgreSQL committed).
type taskFileDeleteJournal struct {
	Version       int                   `json:"version"`
	TaskID        string                `json:"task_id"`
	ExplorationID int64                 `json:"exploration_id"`
	Moves         []taskFileJournalMove `json:"moves"`
	CreatedAt     time.Time             `json:"created_at"`
}

type taskFileJournalMove struct {
	Source string `json:"source"`
	Staged string `json:"staged"`
}

const taskFileDeleteJournalName = "journal.json"

// stageTaskFiles atomically renames the task workspace and owned transcripts to
// a same-filesystem staging directory. The trailing dash in the transcript
// prefix is significant: exploration 12 must not match exploration 123.
func stageTaskFiles(dataDir, taskID string, explorationID int64) (*taskFileDeleteStage, error) {
	stage := &taskFileDeleteStage{}
	var targets []string
	taskDir := filepath.Join(dataDir, "tasks", taskID)
	if _, err := os.Lstat(taskDir); err == nil {
		targets = append(targets, taskDir)
	} else if !os.IsNotExist(err) {
		return nil, err
	}

	transcriptDir := filepath.Join(dataDir, "transcripts")
	entries, err := os.ReadDir(transcriptDir)
	if err != nil {
		if !os.IsNotExist(err) {
			return nil, err
		}
		entries = nil
	}
	prefix := fmt.Sprintf("exp%d-", explorationID)
	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || (!entry.IsDir() && !strings.HasSuffix(name, ".jsonl")) {
			continue
		}
		targets = append(targets, filepath.Join(transcriptDir, name))
	}
	if len(targets) == 0 {
		stage.done = true
		return stage, nil
	}

	parent := filepath.Join(dataDir, ".delete-staging")
	if err := os.MkdirAll(parent, 0o700); err != nil {
		return nil, err
	}
	stage.stageDir, err = os.MkdirTemp(parent, "task-"+taskID+"-")
	if err != nil {
		return nil, err
	}
	// Plan every move first, write the journal, then rename. A crash after any
	// rename is recoverable: the journal names both sides of every move.
	planned := make([]taskFileJournalMove, 0, len(targets))
	for i, source := range targets {
		planned = append(planned, taskFileJournalMove{
			Source: source,
			Staged: filepath.Join(stage.stageDir, fmt.Sprintf("%d-%s", i, filepath.Base(source))),
		})
	}
	journal := taskFileDeleteJournal{
		Version: 1, TaskID: taskID, ExplorationID: explorationID,
		CreatedAt: time.Now(), Moves: planned,
	}
	if err := writeTaskFileJournal(filepath.Join(stage.stageDir, taskFileDeleteJournalName), journal); err != nil {
		_ = os.RemoveAll(stage.stageDir)
		return nil, err
	}
	for _, move := range planned {
		if err := os.Rename(move.Source, move.Staged); err != nil {
			cause := fmt.Errorf("stage task file %s: %w", move.Source, err)
			if restoreErr := stage.rollback(); restoreErr != nil {
				return nil, errors.Join(cause, fmt.Errorf("restore partially staged task files: %w", restoreErr))
			}
			return nil, cause
		}
		stage.moves = append(stage.moves, stagedTaskPath{source: move.Source, staged: move.Staged})
	}
	stage.deleted = true
	return stage, nil
}

func writeTaskFileJournal(path string, journal taskFileDeleteJournal) error {
	raw, err := json.Marshal(journal)
	if err != nil {
		return err
	}
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(raw); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

// recoverTaskFileStaging resolves .delete-staging entries left by a process
// exit. The task row is the authority: present → restore (PostgreSQL rolled
// back), absent → finish deletion (PostgreSQL committed).
func recoverTaskFileStaging(dataDir string, taskExists func(string) bool) (int, error) {
	parent := filepath.Join(dataDir, ".delete-staging")
	entries, err := os.ReadDir(parent)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, nil
		}
		return 0, err
	}
	recovered := 0
	var errs []error
	for _, entry := range entries {
		if !entry.IsDir() || !strings.HasPrefix(entry.Name(), "task-") {
			continue
		}
		stageDir := filepath.Join(parent, entry.Name())
		journalPath := filepath.Join(stageDir, taskFileDeleteJournalName)
		raw, readErr := os.ReadFile(journalPath)
		if readErr != nil {
			if !os.IsNotExist(readErr) {
				errs = append(errs, fmt.Errorf("작업 파일 임시 로그 읽기 %s: %w", journalPath, readErr))
				continue
			}
			// Old staging directory without a journal: the task id is in the
			// name. If the task is gone, finish the delete; otherwise leave it
			// alone rather than risk removing a live task's files.
			taskID := strings.TrimPrefix(entry.Name(), "task-")
			if i := strings.IndexByte(taskID, '-'); i > 0 {
				taskID = taskID[:i]
			}
			if taskID != "" && !taskExists(taskID) {
				if rmErr := os.RemoveAll(filepath.Join(dataDir, "tasks", taskID)); rmErr != nil {
					errs = append(errs, fmt.Errorf("이전 작업 디렉터리 %s 정리: %w", taskID, rmErr))
					continue
				}
				if rmErr := os.RemoveAll(stageDir); rmErr != nil {
					errs = append(errs, fmt.Errorf("이전 작업 파일 임시 저장 %s 정리: %w", stageDir, rmErr))
					continue
				}
				recovered++
			}
			continue
		}
		var journal taskFileDeleteJournal
		if err := json.Unmarshal(raw, &journal); err != nil {
			errs = append(errs, fmt.Errorf("작업 파일 임시 로그 파싱 %s: %w", journalPath, err))
			continue
		}
		if !taskFileJournalSafe(dataDir, stageDir, journal) {
			errs = append(errs, fmt.Errorf("범위를 벗어난 작업 파일 임시 저장 로그 %s 거부", journalPath))
			continue
		}
		if taskExists(journal.TaskID) {
			if err := restoreTaskFileJournal(journal); err != nil {
				errs = append(errs, err)
				continue
			}
		}
		if err := removeAllRetry(stageDir, 4); err != nil {
			errs = append(errs, fmt.Errorf("작업 파일 스테이징 정리 %s: %w", stageDir, err))
			continue
		}
		recovered++
	}
	return recovered, errors.Join(errs...)
}

// taskFileJournalSafe keeps a corrupted/attacker-controlled journal from
// turning startup recovery into an arbitrary move. Every source must be inside
// this instance's data dir and every staged path must be inside stageDir.
func taskFileJournalSafe(dataDir, stageDir string, journal taskFileDeleteJournal) bool {
	if journal.Version != 1 || strings.TrimSpace(journal.TaskID) == "" {
		return false
	}
	if !pathInsideDir(dataDir, stageDir) {
		return false
	}
	taskRoot := filepath.Join(dataDir, "tasks", journal.TaskID)
	transcriptRoot := filepath.Join(dataDir, "transcripts")
	expPrefix := fmt.Sprintf("exp%d-", journal.ExplorationID)
	for _, move := range journal.Moves {
		if !pathInsideDir(stageDir, move.Staged) {
			return false
		}
		if pathInsideDir(taskRoot, move.Source) {
			continue
		}
		// Transcripts are shared in one directory: require the journal's own
		// exploration prefix so a tampered journal cannot move another task's file.
		if filepath.Dir(move.Source) == transcriptRoot &&
			strings.HasPrefix(filepath.Base(move.Source), expPrefix) {
			continue
		}
		return false
	}
	return len(journal.Moves) > 0
}

func restoreTaskFileJournal(journal taskFileDeleteJournal) error {
	var errs []error
	for i := len(journal.Moves) - 1; i >= 0; i-- {
		move := journal.Moves[i]
		if _, err := os.Lstat(move.Source); err == nil {
			// Already restored (or a new file appeared): never overwrite it.
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.Source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.Source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.Source, err))
			continue
		}
		if err := os.Rename(move.Staged, move.Source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.Source, err))
		}
	}
	return errors.Join(errs...)
}

// pathInsideDir reports whether candidate is root itself or lies below it.
func pathInsideDir(root, candidate string) bool {
	rootAbs, err := filepath.Abs(root)
	if err != nil {
		return false
	}
	candidateAbs, err := filepath.Abs(candidate)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(rootAbs, candidateAbs)
	if err != nil {
		return false
	}
	return rel == "." || (rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func (s *taskFileDeleteStage) commit() error {
	if s == nil || s.done {
		return nil
	}
	err := removeAllRetry(s.stageDir, 4)
	s.done = true
	return err
}

func (s *taskFileDeleteStage) rollback() error {
	if s == nil || s.done {
		return nil
	}
	var errs []error
	for i := len(s.moves) - 1; i >= 0; i-- {
		move := s.moves[i]
		if _, err := os.Lstat(move.source); err == nil {
			errs = append(errs, fmt.Errorf("restore destination already exists: %s", move.source))
			continue
		} else if !os.IsNotExist(err) {
			errs = append(errs, fmt.Errorf("inspect restore destination %s: %w", move.source, err))
			continue
		}
		if err := os.MkdirAll(filepath.Dir(move.source), 0o755); err != nil {
			errs = append(errs, fmt.Errorf("create restore parent for %s: %w", move.source, err))
			continue
		}
		if err := os.Rename(move.staged, move.source); err != nil {
			errs = append(errs, fmt.Errorf("restore %s: %w", move.source, err))
		}
	}
	if len(errs) == 0 && s.stageDir != "" {
		if err := removeAllRetry(s.stageDir, 4); err != nil {
			errs = append(errs, fmt.Errorf("remove task file stage: %w", err))
		}
	}
	s.done = true
	return errors.Join(errs...)
}

// removeAllRetry는 Windows에서 디렉터리 삭제를 재시도합니다: 백신/인덱싱/핸들 해제로 인해
// os.RemoveAll은 간헐적으로 ENOTEMPTY가 발생하며, 잠시 기다리면 성공합니다; 재시도가 소진된 후에도 원래 오류를 반환합니다.
func removeAllRetry(path string, attempts int) error {
	var err error
	for i := 0; i < attempts; i++ {
		if err = os.RemoveAll(path); err == nil {
			return nil
		}
		time.Sleep(time.Duration(25*(i+1)) * time.Millisecond)
	}
	return err
}

// deleteTaskFiles retains the standalone helper contract used by focused tests.
func deleteTaskFiles(dataDir, taskID string, explorationID int64) (bool, error) {
	stage, err := stageTaskFiles(dataDir, taskID, explorationID)
	if err != nil {
		return false, err
	}
	deleted := stage.deleted
	if err := stage.commit(); err != nil {
		return deleted, err
	}
	return deleted, nil
}

func (m *Manager) Task(id string) (*Task, bool) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	t, ok := m.tasks[id]
	return t, ok
}

// ActiveTask returns the currently active task (or nil).
func (m *Manager) ActiveTask() *Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if m.active == "" {
		return nil
	}
	return m.tasks[m.active]
}

// SetActive switches the active task. Returns false if the id is unknown.
func (m *Manager) SetActive(id string) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.tasks[id]; !ok {
		return false
	}
	m.active = id
	return true
}

func (m *Manager) ResolveTask(id string) *Task {
	if id == "" || id == "active" {
		return m.ActiveTask()
	}
	t, _ := m.Task(id)
	return t
}

func (m *Manager) List() []*Task {
	m.mu.RLock()
	defer m.mu.RUnlock()
	out := make([]*Task, 0, len(m.tasks))
	for _, t := range m.tasks {
		out = append(out, t)
	}
	// 고정 작업 우선, 그룹 내 고정 시간 내림차순; 일반 작업은 id 내림차순. m.tasks는 map,
	// 매 폴링마다 반드시 재정렬해야 하며, id는 같은 시각에 생성된 작업에 안정적이고 유일한 최후 순서를 제공합니다.
	sort.Slice(out, func(i, j int) bool {
		iState := out[i].lifecycleSnapshot()
		jState := out[j].lifecycleSnapshot()
		if (iState.PinnedAt > 0) != (jState.PinnedAt > 0) {
			return iState.PinnedAt > 0
		}
		if iState.PinnedAt != jState.PinnedAt {
			return iState.PinnedAt > jState.PinnedAt
		}
		ai, _ := strconv.ParseInt(out[i].ID, 10, 64)
		aj, _ := strconv.ParseInt(out[j].ID, 10, 64)
		return ai > aj
	})
	return out
}

// Notify signals that the asset/exploration graph changed (debounced consumer
// wakes the planner). Non-blocking.
func (t *Task) Notify() {
	select {
	case t.notify <- struct{}{}:
	default:
	}
}

// NotifyDone is Notify plus a hint: a worker just finished intentID and that is
// what triggered this wake-up. The planner reads the accumulated triggers next
// round so it can spell out which intent finished (+ its output). Events pile up
// (debounce) until the round drains them via drainTriggers.
func (t *Task) NotifyDone(intentID int64) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "done", IntentID: intentID})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyFinding records that a worker reported a finding on intentID (summary),
// then wakes the planner — so the round spells out which intent found what.
func (t *Task) NotifyFinding(intentID int64, summary string) {
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "finding", IntentID: intentID, Detail: summary})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyReview (B2)는 하나의 의도가 exhausted로 종료되고 **쓰기 반환 0**임을 기록합니다(사실/자산/누락 보고 모두 0) —
// '한 라운드를 다 태웠지만 아무것도 남기지 못했다'. Detail은 해당 방향의 최근 몇 단계 실제 동작 요약을 담고, planner는 다음 라운드
// 그대로 사용해 fact를 재검토해 기록하고, 전체 트레이스를 다시 돌릴 필요가 없습니다. 이벤트 또한 조기 종료된 마무리 라운드를 통과할 수 있습니다(drain은 문 뒤에).
func (t *Task) NotifyReview(intentID int64, detail string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "review", IntentID: intentID, Detail: detail})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// NotifyGoal records that one OR MORE goals were added in a single set_goals call —
// by the human via the main agent — then wakes the planner, so the next round spells
// out "사람이 N개의 목표를 추가했습니다: …" instead of the planner having to spot new open goals in
// the overview. One call → one trigger event (set_goals의 일괄 1회는 1건으로 집계, 건별로 도배하지 않음).
// The event survives an early-returning terminal round (drain happens after the gate),
// so a set_goals that revives a done task still surfaces it once the task is running.
func (t *Task) NotifyGoal(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal", Goals: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyHint records that one OR MORE hints were added in a single add_hint call —
// by the human via the main agent, or by cross-task orchestration — then wakes the
// planner, so the next round is told "사람이 전략 힌트 N개를 추가했습니다: …" and looks at them
// directly instead of having to spot the new hint folded into the graph overview.
// One call → one trigger event (a batched add_hint counts as one, not one per hint).
func (t *Task) NotifyHint(texts []string) {
	if len(texts) == 0 {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "hint", Hints: texts})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalDeleted는 사람이 목표를 삭제했음을 기록합니다(개요의 목표 관리에서), 그런 다음
// wakes the planner so the next round spells out which goal was removed. The event
// survives an early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalDeleted(text string) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_deleted", Detail: text})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyGoalEdited는 사람이 목표를 편집했음을 기록한 뒤(개요의 목표 관리를 통해) 깨웁니다
// the planner so the next round spells out the old→new change. The event survives an
// early-returning terminal round (drain happens after the gate).
func (t *Task) NotifyGoalEdited(oldText, newText string) {
	oldText, newText = strings.TrimSpace(oldText), strings.TrimSpace(newText)
	if newText == "" {
		return
	}
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "goal_edited", OldGoal: oldText, NewGoal: newText})
	t.trigMu.Unlock()
	t.Notify()
}

// NotifyCancelled records that the human deleted intentID (reason = 삭제 이유), then
// wakes the planner so the next round spells out which intent was removed and why.
// summary is the intent's text captured before deletion — needed for hard delete,
// where the node is gone by the time the planner reads the trigger. Applies to both
// soft (state='deleted') and hard (physical cascade) delete.
func (t *Task) NotifyCancelled(intentID int64, summary, reason string) {
	if intentID > 0 {
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "cancelled", IntentID: intentID, Summary: summary, Detail: reason})
		t.trigMu.Unlock()
	}
	t.Notify()
}

// drainTriggers returns and clears the trigger events accumulated since the last round.
func (t *Task) drainTriggers() []agent.TriggerEvent {
	t.trigMu.Lock()
	defer t.trigMu.Unlock()
	ev := t.pendingTriggers
	t.pendingTriggers = nil
	return ev
}
