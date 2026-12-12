// Package resource가 호스트/컨테이너의 실제 용량을 탐지하고, 이를 바탕으로 보수적인 리소스 계획을 도출합니다.
//
// 설계 제약(공개판 하향): 프로브는 항상 읽기 전용이며, 실패 시 해당 차원만 강등하고 실행 가능한
// 경고만 하며 시작을 절대 차단하지 않습니다. 계획은 설정 페이지에서 ‘리소스 적응’을 명시적으로 켜거나 수동 재정의를 입력한 경우에만
// 후에야 적용되며, 켜지지 않으면 모든 호출자는 중립값을 보게 됩니다(작업 제한 없음, 스캔 축소 없음).
// 이렇게 하면 업그레이드 전후 공개 버전의 기본 동작이 완전히 동일합니다.
package resource

import (
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Capacity는 한 번의 리소스 탐지 결과입니다. MemTotal/MemCurrent는 컨테이너 내에서 cgroup 한도를 가져옵니다.
// 파생 필드(MemFromCgroup/CPUFromCgroup)는 설정 페이지에서 ‘근거’를 설명하는 데 사용된다.
type Capacity struct {
	CPUCores      float64   `json:"cpu_cores"`
	MemTotal      uint64    `json:"mem_total"`
	MemAvailable  uint64    `json:"mem_available"`
	MemCurrent    uint64    `json:"mem_current"`
	DiskTotal     uint64    `json:"disk_total"`
	DiskFree      uint64    `json:"disk_free"`
	Load1         float64   `json:"load1"`
	CgroupV2      bool      `json:"cgroup_v2"`
	InContainer   bool      `json:"in_container"`
	MemFromCgroup bool      `json:"mem_from_cgroup"`
	CPUFromCgroup bool      `json:"cpu_from_cgroup"`
	Warnings      []string  `json:"warnings,omitempty"`
	DetectedAt    time.Time `json:"detected_at"`
}

// Manual은 자동 계획에 대한 사용자 재정의 항목입니다(nil = 재정의 안 함). 수동 재정의는 객체 전체 교체입니다:
// PUT /api/resource에서 생략된 필드는 「자동 계획 따르기 복원」입니다.
type Manual struct {
	Workers         *int     `json:"workers,omitempty"`
	MaxJobs         *int     `json:"max_jobs,omitempty"`
	JobMaxPerTask   *int     `json:"job_max_per_task,omitempty"`
	JobMemoryMB     *int     `json:"job_memory_mb,omitempty"`
	JobCPUPercent   *int     `json:"job_cpu_percent,omitempty"`
	ScannerScale    *float64 `json:"scanner_scale,omitempty"`
	GoMemLimitMB    *int     `json:"gomemlimit_mb,omitempty"`
	GOMAXPROCS      *int     `json:"gomaxprocs,omitempty"`
	CrackerWorkload *int     `json:"cracker_workload,omitempty"`
	CrackerRuntimeS *int     `json:"cracker_runtime_s,omitempty"`
}

// Plan은 런타임 곳곳에 적용되는 리소스 상한입니다.
type Plan struct {
	// Enabled는 계획이 실제로 적용되는지 나타냅니다. 자동 튜닝이 꺼져 있고 수동 재정의도 없으면 false입니다,
	// 모든 게이트/스케일링은 중립값으로 처리됩니다(업그레이드 전과 완전히 동일).
	Enabled         bool      `json:"enabled"`
	Mode            string    `json:"mode"` // auto|manual
	Workers         int       `json:"workers"`
	TaskConcurrency int       `json:"task_concurrency"`
	MaxJobs         int       `json:"max_jobs"`
	JobMaxPerTask   int       `json:"job_max_per_task"`
	JobMemoryMB     int       `json:"job_memory_mb"`
	JobCPUPercent   int       `json:"job_cpu_percent"`
	JobRuntimeS     int       `json:"job_runtime_s"`
	ScannerScale    float64   `json:"scanner_scale"`
	GoMemLimitMB    int       `json:"gomemlimit_mb"`
	GOMAXPROCS      int       `json:"gomaxprocs"`
	CrackerWorkload int       `json:"cracker_workload"`
	CrackerRuntimeS int       `json:"cracker_runtime_s"`
	Reasons         []string  `json:"reasons,omitempty"`
	GeneratedAt     time.Time `json:"generated_at"`
}

var (
	stateMu     sync.RWMutex
	capacity    Capacity
	plan        Plan
	initialized bool
)

// Init은 프로세스 시작 초기에 호출됩니다: 용량만 탐지하고 중립 계획을 설치하며, 런타임 제한은 변경하지 않습니다.
// 설정에 따라 실제 계획을 생성하는 것은 server가 데이터베이스를 읽은 뒤 Replan을 호출해 수행한다(applyResourcePlan 참조).
func Init(dataDir string) Plan {
	c := Detect(dataDir)
	stateMu.Lock()
	capacity = c
	plan = NeutralPlan()
	initialized = true
	p := plan
	stateMu.Unlock()
	return p
}

// NeutralPlan은 '자동 튜닝이 켜지지 않았고 수동 재정의도 없는' 경우의 중립 계획입니다: 작업을 제한하지 않고,
// 스캔을 확장하지 않고 Go 런타임을 변경하지 않습니다.
func NeutralPlan() Plan {
	return Plan{Mode: "manual", ScannerScale: 1, GeneratedAt: time.Now()}
}

// SetCapacity는 용량 스냅샷을 갱신합니다(계획은 다시 계산하지 않음).
func SetCapacity(c Capacity) {
	stateMu.Lock()
	capacity = c
	initialized = true
	stateMu.Unlock()
}

// Replan은 새 용량 + 수동 재정의로 계획을 다시 생성합니다. mode는 auto|manual만 허용하며 빈 값은 auto로 처리합니다.
// manual 모드에서는 중립 계획을 먼저 가져온 뒤 오버레이를 적용합니다: 사용자가 수동을 선택하면 수동 값만 사용합니다.
func Replan(c Capacity, m Manual, mode string) Plan {
	if mode != "auto" && mode != "manual" {
		mode = "auto"
	}
	var p Plan
	if mode == "manual" {
		p = NeutralPlan()
	} else {
		p = Build(c)
	}
	p.Mode = mode
	p.Enabled = mode != "manual" || HasManualOverrides(m)
	applyManual(&p, m)
	if p.Enabled && p.MaxJobs > 0 && p.JobRuntimeS <= 0 {
		p.JobRuntimeS = 6 * 3600
	}
	p.GeneratedAt = time.Now()
	stateMu.Lock()
	capacity = c
	plan = p
	initialized = true
	stateMu.Unlock()
	return p
}

// Snapshot은 현재 용량, 계획, 초기화 여부를 반환합니다.
func Snapshot() (Capacity, Plan, bool) {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return capacity, plan, initialized
}

// PlanNow는 현재 계획을 반환합니다(0 값은 초기화되지 않았음을 나타냅니다).
func PlanNow() Plan {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return plan
}

// Initialized는 Init/Replan이 이미 실행되었는지 보고합니다.
func Initialized() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return initialized
}

// SetPlan은 테스트/재계산용으로만 사용합니다.
func SetPlan(p Plan) {
	stateMu.Lock()
	plan = p
	initialized = true
	stateMu.Unlock()
}

// Build는 용량에 따라 보수적 계획을 도출합니다(수동 덮어쓰기 제외). 전체 머신 규모는 연속 공식이 아니라 등급으로 구분합니다:
// 작은 머신은 보수적으로, 큰 머신은 제어 가능하게 하며, 단계 경계에서 흔들림도 피합니다.
func Build(c Capacity) Plan {
	effCPU := c.CPUCores
	if effCPU <= 0 {
		effCPU = float64(runtime.NumCPU())
	}
	if effCPU <= 0 {
		effCPU = 2
	}
	effMem := c.MemTotal
	reasons := append([]string{}, c.Warnings...)
	if effMem == 0 {
		effMem = 8 << 30
		reasons = append(reasons, "메모리 총량이 감지되지 않아 8G로 보수적으로 추정")
	}
	usableCPU := effCPU * 0.80
	usableMem := float64(effMem) * 0.70

	workers := 2
	switch {
	case effCPU <= 2:
		workers = 2
	case effCPU <= 4:
		workers = 3
	case effCPU <= 8:
		workers = 4
	case effCPU <= 16:
		workers = 6
	default:
		workers = 8
	}
	if effMem <= 4<<30 && workers > 2 {
		workers = 2
	}
	maxJobs := clampInt(workers*2, 2, 12)
	if effCPU <= 2 {
		maxJobs = workers // 2코어 머신에서 worker당 작업 하나씩, 스캔끼리 코어를 다투지 않도록
	}
	taskConc := clampInt(workers/2, 1, 4)
	// 단일 작업 메모리/CPU 권장값은 힌트와 크래커 저부하 파라미터에만 쓰이며, 강제 cgroup 제한은 하지 않음.
	jobMem := clampInt(int(usableMem/float64(maxJobs)/2)>>20, 256, 8192)
	if capMB := int(usableMem / float64(maxJobs) / float64(1<<20)); capMB > 0 && jobMem > capMB {
		jobMem = capMB
	}
	jobCPU := clampInt(int(usableCPU*100/float64(maxJobs)), 100, 400)
	scale := usableCPU / 8
	if scale > 1 {
		scale = 1
	}
	if scale < 0.3 {
		scale = 0.3
	}
	goMem := clampInt(int(usableMem*0.55)>>20, 512, 28*1024)
	procs := int(math.Ceil(effCPU))
	if procs < 1 {
		procs = 1
	}
	crackW, crackT := 1, 1800
	if effCPU >= 8 && effMem >= 16<<30 {
		crackW, crackT = 2, 3600
	}
	reasons = append(reasons,
		"CPU "+formatFloat(effCPU)+" 코어(cgroup 한도 포함)",
		"메모리"+formatBytes(effMem)+"(cgroup 제한 포함)",
	)
	if c.DiskFree > 0 {
		reasons = append(reasons, "데이터 디렉터리 디스크 남은 공간 "+formatBytes(c.DiskFree))
	}
	return Plan{
		Enabled: true, Mode: "auto", Workers: workers, TaskConcurrency: taskConc,
		MaxJobs: maxJobs, JobMaxPerTask: clampInt(maxJobs/2, 1, 6),
		JobMemoryMB: jobMem, JobCPUPercent: jobCPU, JobRuntimeS: 6 * 3600,
		ScannerScale: scale, GoMemLimitMB: goMem, GOMAXPROCS: procs,
		CrackerWorkload: crackW, CrackerRuntimeS: crackT,
		Reasons: reasons, GeneratedAt: time.Now(),
	}
}

// applyManual은 수동 오버라이드를 계획에 적용합니다. 범위를 벗어난 값은 여기서 클램프됩니다(server의 API 계층
// 먼저 명시적 검증을 수행하고 400을 반환하며, 여기서는 데이터베이스의 잘못된 데이터만 최후 보정합니다).
func applyManual(p *Plan, m Manual) {
	if m.Workers != nil && *m.Workers > 0 {
		p.Workers = clampInt(*m.Workers, 1, 64)
	}
	if m.MaxJobs != nil && *m.MaxJobs > 0 {
		p.MaxJobs = clampInt(*m.MaxJobs, 1, 128)
	}
	if m.JobMaxPerTask != nil && *m.JobMaxPerTask > 0 {
		p.JobMaxPerTask = clampInt(*m.JobMaxPerTask, 1, 32)
	}
	if m.JobMemoryMB != nil && *m.JobMemoryMB > 0 {
		p.JobMemoryMB = clampInt(*m.JobMemoryMB, 128, 128*1024)
	}
	if m.JobCPUPercent != nil && *m.JobCPUPercent > 0 {
		p.JobCPUPercent = clampInt(*m.JobCPUPercent, 10, 6400)
	}
	if m.ScannerScale != nil && *m.ScannerScale > 0 {
		p.ScannerScale = clampFloat(*m.ScannerScale, 0.1, 1)
	}
	if m.GoMemLimitMB != nil && *m.GoMemLimitMB > 0 {
		p.GoMemLimitMB = clampInt(*m.GoMemLimitMB, 256, 256*1024)
	}
	if m.GOMAXPROCS != nil && *m.GOMAXPROCS > 0 {
		p.GOMAXPROCS = clampInt(*m.GOMAXPROCS, 1, 256)
	}
	if m.CrackerWorkload != nil && *m.CrackerWorkload > 0 {
		p.CrackerWorkload = clampInt(*m.CrackerWorkload, 1, 3)
	}
	if m.CrackerRuntimeS != nil && *m.CrackerRuntimeS > 0 {
		p.CrackerRuntimeS = clampInt(*m.CrackerRuntimeS, 60, 24*3600)
	}
}

// HasManualOverrides는 수동 재정의에 유효한 값이 하나 이상 있는지 보고합니다.
func HasManualOverrides(m Manual) bool {
	return (m.Workers != nil && *m.Workers > 0) ||
		(m.MaxJobs != nil && *m.MaxJobs > 0) ||
		(m.JobMaxPerTask != nil && *m.JobMaxPerTask > 0) ||
		(m.JobMemoryMB != nil && *m.JobMemoryMB > 0) ||
		(m.JobCPUPercent != nil && *m.JobCPUPercent > 0) ||
		(m.ScannerScale != nil && *m.ScannerScale > 0) ||
		(m.GoMemLimitMB != nil && *m.GoMemLimitMB > 0) ||
		(m.GOMAXPROCS != nil && *m.GOMAXPROCS > 0) ||
		(m.CrackerWorkload != nil && *m.CrackerWorkload > 0) ||
		(m.CrackerRuntimeS != nil && *m.CrackerRuntimeS > 0)
}

// ScannerScaleNow는 스캐너 속도 스케일을 반환합니다. 계획이 비활성화되면 1을 반환합니다(동작 불변).
func ScannerScaleNow() float64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	if !initialized || !plan.Enabled || plan.ScannerScale <= 0 {
		return 1
	}
	return plan.ScannerScale
}

// NucleiRateLimit은 호출자의 기준 속도(req/s)를 계획에 따라 스케일링합니다; 활성화되지 않으면 0을 반환합니다,
// 호출자가 -rate-limit을 추가하지 않아야 함을 나타냅니다. 명령은 업그레이드 전과 완전히 동일합니다.
func NucleiRateLimit(base int) int {
	if base <= 0 {
		return 0
	}
	scale := ScannerScaleNow()
	if scale >= 1 {
		return 0
	}
	n := int(math.Round(float64(base) * scale))
	if n < 10 {
		n = 10
	}
	if n > base {
		n = base
	}
	return n
}

// MemoryTotal은 감지된 총 메모리 양을 반환합니다(0=알 수 없음).
func MemoryTotal() uint64 {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return capacity.MemTotal
}

// JobGateEnabled는 백그라운드 작업 게이트의 적용 여부를 보고한다.
func JobGateEnabled() bool {
	stateMu.RLock()
	defer stateMu.RUnlock()
	return initialized && plan.Enabled && plan.MaxJobs > 0
}

// ---- 작업 게이트 ----

// jobQueueTimeout은 슬롯 대기 큐의 상한입니다: 오랫동안 슬롯을 얻지 못하면 동시성 구성이 부적절하다는 뜻입니다,
// 도구 호출이 무한히 매달리게 하는 것보다 조치 가능한 오류를 반환하는 편이 낫습니다.
const jobQueueTimeout = 10 * time.Minute

var jobGate = struct {
	mu       sync.Mutex
	inflight int
	perTask  map[int64]int
}{perTask: map[int64]int{}}

// AcquireJob은 백그라운드 작업 슬롯 하나를 획득합니다; 계획 상한을 초과하면 대기열에서 대기합니다.
// 반환된 release는 작업 프로세스가 종료된 후 호출해야 합니다(job_start는 Wait 이후에 호출).
// 계획이 활성화되지 않으면 즉시 빈 release를 반환하므로 호출자는 분기할 필요가 없습니다.
func AcquireJob(ctx context.Context, taskID int64) (func(), error) {
	deadline := time.Now().Add(jobQueueTimeout)
	for {
		p := PlanNow()
		if !Initialized() || !p.Enabled || p.MaxJobs <= 0 {
			return func() {}, nil
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("백그라운드 작업이 %s 이상 대기했지만 여전히 슬롯을 얻지 못했습니다 (전역 상한 %d, 단일 작업 상한 %d)", jobQueueTimeout, p.MaxJobs, p.JobMaxPerTask)
		}
		jobGate.mu.Lock()
		ok := jobGate.inflight < p.MaxJobs
		if ok && p.JobMaxPerTask > 0 && jobGate.perTask[taskID] >= p.JobMaxPerTask {
			ok = false
		}
		if ok {
			jobGate.inflight++
			jobGate.perTask[taskID]++
			jobGate.mu.Unlock()
			var once sync.Once
			return func() {
				once.Do(func() {
					jobGate.mu.Lock()
					jobGate.inflight--
					jobGate.perTask[taskID]--
					if jobGate.perTask[taskID] <= 0 {
						delete(jobGate.perTask, taskID)
					}
					jobGate.mu.Unlock()
				})
			}, nil
		}
		jobGate.mu.Unlock()
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// WrapJobCommand는 백그라운드 작업에 nice를 적용합니다(Linux). 메인 서비스/스캐너와의 코어 경쟁을 줄입니다.
// 리소스 계획이 활성화되지 않았을 때는 그대로 반환하여 업그레이드 전후가 완전히 동일하도록 보장합니다.
func WrapJobCommand(name string, args []string) (string, []string) {
	if !JobGateEnabled() {
		return name, args
	}
	if runtime.GOOS != "linux" {
		return name, args
	}
	if _, err := exec.LookPath("nice"); err != nil {
		return name, args
	}
	out := append([]string{"nice", "-n", "10", name}, args...)
	return out[0], out[1:]
}

var (
	timeoutForegroundOnce sync.Once
	timeoutForegroundOK   bool
)

// TimeoutPrefix는 작업 내부 명령 앞에 감싸는 timeout 접두사(후행 공백 포함)를 반환하며, 지원하지 않으면 빈 문자열을 반환합니다.
// --foreground를 반드시 사용해야 합니다: 기본 모드에서 GNU timeout은 하위 명령을 새 프로세스 그룹에 넣습니다,
// 작업을 일시 중지/삭제할 때 원래 프로세스 그룹으로 kill하면 실제 스캔 프로세스를 놓칩니다; --foreground는 같은 그룹을 유지합니다.
// BusyBox 등 해당 옵션이 없는 timeout은 월 클록을 바로 포기하고(빈 문자열 반환) 작업 시작 시 매개변수 오류가 나는 것을 방지합니다.
func TimeoutPrefix(secs int) string {
	if secs <= 0 {
		return ""
	}
	path, err := exec.LookPath("timeout")
	if err != nil {
		return ""
	}
	timeoutForegroundOnce.Do(func() {
		out, err := exec.Command(path, "--help").CombinedOutput()
		timeoutForegroundOK = err == nil && strings.Contains(string(out), "--foreground") &&
			strings.Contains(string(out), "--kill-after")
	})
	if !timeoutForegroundOK {
		return ""
	}
	return fmt.Sprintf("timeout --foreground --kill-after=30 %d ", secs)
}

// PlanTimeoutPrefix는 백그라운드 작업 게이트가 적용될 때만 timeout 접두사를 반환하며, 수동은 덮어쓰기만 한다
// worker/스캔 등 필드, 작업 상한이 없을 때 작업에 임의로 wall clock을 추가하면 안 됩니다.
func PlanTimeoutPrefix() string {
	if !JobGateEnabled() {
		return ""
	}
	return TimeoutPrefix(PlanNow().JobRuntimeS)
}

// MarshalPlan은 계획을 settings / 로그에 쓰기 쉽게 한다.
func MarshalPlan(p Plan) string {
	b, _ := json.Marshal(p)
	return string(b)
}

// ParseManual은 settings의 수동 재정의를 파싱합니다. 잘못된 데이터는 빈 Manual을 반환합니다(자동을 따르는 것과 동일).
func ParseManual(raw string) Manual {
	var m Manual
	if strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &m)
	}
	return m
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func clampFloat(v, lo, hi float64) float64 {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func formatFloat(v float64) string {
	if v == math.Trunc(v) {
		return strconv.Itoa(int(v))
	}
	return strconv.FormatFloat(v, 'f', 1, 64)
}

func formatBytes(v uint64) string {
	const g = 1 << 30
	if v >= g {
		return formatFloat(float64(v)/float64(g)) + "G"
	}
	return formatFloat(float64(v)/(1<<20)) + "M"
}
