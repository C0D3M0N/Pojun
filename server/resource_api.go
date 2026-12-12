package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"math"
	"net/http"
	"runtime"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/resource"
)

// 리소스 적응: 용량 탐지, 계획 도출 및 설정 읽기/쓰기.
//
// 공개판의 기본값은 내부판과 다르다: auto_tune 기본 false. 켜지 않으면 worker를 바꾸지 않고,
// 백그라운드 작업을 제한하지 않고, 스캔을 확장/축소하지 않으며, Go 런타임을 건드리지 않아 업그레이드 전후 동작이 일관됩니다.
// 사용자가 명시적으로 켜거나 설정 페이지에서 수동 재정의를 입력한 후에만 계획이 적용됩니다.
const (
	settingResourceAutoTune  = "resource_auto_tune"
	settingResourceMode      = "resource_mode"
	settingResourceHigh      = "resource_threshold_high"
	settingResourceCritical  = "resource_threshold_critical"
	settingResourceAutoPause = "resource_auto_pause_scans"
	settingResourceManual    = "resource_manual"

	defaultResourceHigh     = 85
	defaultResourceCritical = 95
)

type resourceSettings struct {
	AutoTune  bool            `json:"auto_tune"`
	Mode      string          `json:"mode"`
	High      int             `json:"threshold_high"`
	Critical  int             `json:"threshold_critical"`
	AutoPause bool            `json:"auto_pause_scans"`
	Manual    resource.Manual `json:"manual"`
}

func (s *Server) loadResourceSettings() resourceSettings {
	rs := resourceSettings{
		AutoTune: false, Mode: "auto", High: defaultResourceHigh,
		Critical: defaultResourceCritical, AutoPause: true,
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return rs
	}
	pg := s.m.pg
	rs.AutoTune = pg.GetBool(settingResourceAutoTune, false)
	rs.AutoPause = pg.GetBool(settingResourceAutoPause, true)
	if v, ok, err := pg.GetSetting(settingResourceMode); err == nil && ok && strings.TrimSpace(v) != "" {
		mode := strings.TrimSpace(v)
		if mode == "auto" || mode == "manual" {
			rs.Mode = mode
		}
	}
	if n, ok := settingIntFromPG(pg, settingResourceHigh); ok {
		rs.High = clampInt(n, 50, 95)
	}
	if n, ok := settingIntFromPG(pg, settingResourceCritical); ok {
		rs.Critical = clampInt(n, 60, 99)
	}
	if rs.Critical <= rs.High {
		rs.Critical = rs.High + 5
		if rs.Critical > 99 {
			rs.Critical = 99
			rs.High = 94
		}
	}
	if raw, ok, err := pg.GetSetting(settingResourceManual); err == nil && ok {
		rs.Manual = resource.ParseManual(raw)
	}
	return rs
}

// settingIntFromPG는 정수 설정을 읽고, 없거나 유효하지 않으면 ok=false를 반환합니다.
func settingIntFromPG(pg *db.DB, key string) (int, bool) {
	raw, ok, err := pg.GetSetting(key)
	if err != nil || !ok {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(raw))
	if err != nil {
		return 0, false
	}
	return n, true
}

// applyResourcePlan은 다시 탐지하고 계획을 런타임(Go 힙/P 수, worker, 작업 게이트)에 적용합니다.
func (s *Server) applyResourcePlan() (resource.Capacity, resource.Plan, resourceSettings) {
	rs := s.loadResourceSettings()
	dataDir := ""
	if s != nil && s.m != nil {
		dataDir = s.m.dir
	}
	c := resource.Detect(dataDir)
	mode := "auto"
	if !rs.AutoTune || rs.Mode == "manual" {
		mode = "manual"
	}
	p := resource.Replan(c, rs.Manual, mode)
	s.applyGoRuntime(p)
	if p.Enabled {
		log.Printf("[resource] 계획 적용 mode=%s workers=%d max_jobs=%d job_max_per_task=%d scanner_scale=%.2f gomemlimit=%dMB gomaxprocs=%d",
			p.Mode, p.Workers, p.MaxJobs, p.JobMaxPerTask, p.ScannerScale, p.GoMemLimitMB, p.GOMAXPROCS)
	} else {
		log.Printf("[resource] 자동 튜닝 비활성화(용량 탐지: CPU=%.2f 메모리=%dMB 컨테이너=%v); worker/작업/스캔/Go 런타임 변경 없음",
			c.CPUCores, c.MemTotal>>20, c.InContainer)
	}
	if len(c.Warnings) > 0 {
		log.Printf("[resource] 프로브 다운그레이드: %s", strings.Join(c.Warnings, "；"))
	}
	return c, p, rs
}

// captureBaseRuntime은 프로세스 시작 시의 Go 런타임 인자를 기록한다. 리소스 자동 적응을 끄면 이 두 가지를 복원한다.
// 값이며, '기본값 = 무제한/NumCPU'라고 가정하지 않습니다—사용자가 GOMEMLIMIT를 명시적으로 설정했을 수 있고, Go
// 1.25+에서는 cgroup 할당량에 따라 GOMAXPROCS가 이미 계산되었을 수도 있습니다.
func (s *Server) captureBaseRuntime() {
	s.baseGOMAXPROCS = runtime.GOMAXPROCS(0)
	s.baseMemLimit = debug.SetMemoryLimit(-1)
}

// applyGoRuntime는 계획이 적용될 때만 Go 힙 상한과 P 수를 설정하며, 비활성화하면 프로세스 시작 값으로 복원합니다.
func (s *Server) applyGoRuntime(p resource.Plan) {
	if p.Enabled {
		if p.GoMemLimitMB > 0 {
			debug.SetMemoryLimit(int64(p.GoMemLimitMB) << 20)
		}
		if p.GOMAXPROCS > 0 {
			runtime.GOMAXPROCS(p.GOMAXPROCS)
		}
		return
	}
	baseMem := int64(math.MaxInt64)
	baseProcs := runtime.NumCPU()
	if s != nil {
		if s.baseMemLimit > 0 {
			baseMem = s.baseMemLimit
		}
		if s.baseGOMAXPROCS > 0 {
			baseProcs = s.baseGOMAXPROCS
		}
	}
	debug.SetMemoryLimit(baseMem)
	runtime.GOMAXPROCS(baseProcs)
}

func (s *Server) resourceStatus() map[string]any {
	c, p, ok := resource.Snapshot()
	rs := s.loadResourceSettings()
	effective := map[string]any{
		"job_gate":      resource.JobGateEnabled(),
		"scanner_scale": resource.ScannerScaleNow(),
		"gomaxprocs":    runtime.GOMAXPROCS(0),
		"gomemlimit_mb": debug.SetMemoryLimit(-1) >> 20,
	}
	if s != nil && s.m != nil {
		effective["workers"] = s.m.Workers()
		on, limit := s.m.ConcurrencyLimit()
		effective["task_concurrency_enabled"] = on
		effective["task_concurrency_limit"] = limit
	}
	return map[string]any{
		"capacity":    c,
		"plan":        p,
		"initialized": ok,
		"settings":    rs,
		"effective":   effective,
		"usage": map[string]any{
			"mem_current": c.MemCurrent,
			"mem_total":   c.MemTotal,
			"load1":       c.Load1,
			"cgroup_v2":   c.CgroupV2,
			"container":   c.InContainer,
		},
		"generated_at": time.Now(),
	}
}

func (s *Server) resourceGet(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	// GET 시 가벼운 새로고침을 한 번 수행(메모리/부하 변동)하지만 계획은 재구성하지 않습니다.
	c := resource.Detect(s.m.dir)
	resource.SetCapacity(c)
	writeJSON(w, http.StatusOK, s.resourceStatus())
}

func (s *Server) resourceRetune(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	s.applyResourcePlan()
	writeJSON(w, http.StatusOK, s.resourceStatus())
}

func (s *Server) resourcePut(w http.ResponseWriter, r *http.Request) {
	if s == nil || s.m == nil || s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	var body struct {
		AutoTune  *bool            `json:"auto_tune"`
		Mode      *string          `json:"mode"`
		High      *int             `json:"threshold_high"`
		Critical  *int             `json:"threshold_critical"`
		AutoPause *bool            `json:"auto_pause_scans"`
		Manual    *resource.Manual `json:"manual"`
	}
	if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 본문이 유효한 JSON이 아닙니다: "+err.Error())
		return
	}
	// 먼저 전체 검증 후 저장: 일부 필드가 유효하지 않으면 'auto_tune 변경됨, manual 미변경'을 남겨서는 안 됩니다.
	// 의 반쯤 기록된 상태.
	mode := ""
	if body.Mode != nil {
		mode = strings.TrimSpace(*body.Mode)
		if mode != "auto" && mode != "manual" {
			writeErr(w, http.StatusBadRequest, "mode는 auto 또는 manual만 가능")
			return
		}
	}
	high, critical := 0, 0
	thresholdsChanged := body.High != nil || body.Critical != nil
	if thresholdsChanged {
		rs := s.loadResourceSettings()
		high, critical = rs.High, rs.Critical
		if body.High != nil {
			high = *body.High
		}
		if body.Critical != nil {
			critical = *body.Critical
		}
		if high < 50 || high > 95 {
			writeErr(w, http.StatusBadRequest, "스로틀 임계값 threshold_high는 50–95 사이여야 합니다")
			return
		}
		if critical < 60 || critical > 99 {
			writeErr(w, http.StatusBadRequest, "일시 중지 임계값 threshold_critical은 60–99 사이여야 합니다")
			return
		}
		if critical <= high {
			writeErr(w, http.StatusBadRequest, "일시 중지 임계값은 스로틀 임계값보다 커야 합니다(critical > high)")
			return
		}
	}
	if body.Manual != nil {
		if err := validateResourceManual(*body.Manual); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
	}

	pg := s.m.pg
	if body.AutoTune != nil {
		if err := pg.SetBool(settingResourceAutoTune, *body.AutoTune); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if body.AutoPause != nil {
		if err := pg.SetBool(settingResourceAutoPause, *body.AutoPause); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if mode != "" {
		if err := pg.SetSetting(settingResourceMode, mode); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if thresholdsChanged {
		if err := pg.SetSetting(settingResourceHigh, strconv.Itoa(high)); err != nil {
			writeInternalError(w, "api", err)
			return
		}
		if err := pg.SetSetting(settingResourceCritical, strconv.Itoa(critical)); err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	if body.Manual != nil {
		raw, err := json.Marshal(body.Manual)
		if err != nil {
			writeErr(w, http.StatusBadRequest, "manual 매개변수 형식 오류")
			return
		}
		if err := pg.SetSetting(settingResourceManual, string(raw)); err != nil {
			writeInternalError(w, "api", err)
			return
		}
		// worker 오버라이드는 일반 설정에도 동시에 기록됩니다: 기존 DB에는 보통 명시적 workers가 이미 있으므로 계획만 변경하고 이 항목은 변경하지 않습니다.
		// “적용되지 않은” 것처럼 보인다. 이는 사용자가 명시적으로 입력해 덮어쓴 데서 비롯된 것이지 자동 재작성이 아니다.
		if body.Manual.Workers != nil {
			if err := s.m.SetWorkers(*body.Manual.Workers); err != nil {
				writeErr(w, http.StatusBadRequest, err.Error())
				return
			}
		}
	}
	s.applyResourcePlan()
	writeJSON(w, http.StatusOK, s.resourceStatus())
}

// validateResourceManual 은 수동 재정의에 대해 명시적 범위 검증을 수행합니다. 비워 두면(필드 생략) 따라감을 의미합니다.
// 자동 계획; 명시적으로 0/음수를 주면 "덮어쓰기 취소"가 아니라 잘못된 값으로 간주하여 프런트엔드가 실수로 비우는 것을 방지.
func validateResourceManual(m resource.Manual) error {
	check := func(name string, v *int, lo, hi int) error {
		if v == nil {
			return nil
		}
		if *v < lo || *v > hi {
			return fmt.Errorf("%s은(는) %d–%d 사이여야 합니다(비워 두면 자동 계획을 따름)", name, lo, hi)
		}
		return nil
	}
	if err := check("workers", m.Workers, 1, 64); err != nil {
		return err
	}
	if err := check("max_jobs", m.MaxJobs, 1, 128); err != nil {
		return err
	}
	if err := check("job_max_per_task", m.JobMaxPerTask, 1, 32); err != nil {
		return err
	}
	if err := check("job_memory_mb", m.JobMemoryMB, 128, 128*1024); err != nil {
		return err
	}
	if err := check("job_cpu_percent", m.JobCPUPercent, 10, 6400); err != nil {
		return err
	}
	if m.ScannerScale != nil && (*m.ScannerScale < 0.1 || *m.ScannerScale > 1) {
		return errors.New("scanner_scale은 0.1–1 사이여야 합니다(1=확대/축소 없음)")
	}
	if err := check("gomemlimit_mb", m.GoMemLimitMB, 256, 256*1024); err != nil {
		return err
	}
	if err := check("gomaxprocs", m.GOMAXPROCS, 1, 256); err != nil {
		return err
	}
	if err := check("cracker_workload", m.CrackerWorkload, 1, 3); err != nil {
		return err
	}
	if err := check("cracker_runtime_s", m.CrackerRuntimeS, 60, 24*3600); err != nil {
		return err
	}
	return nil
}

// resourceLoop는 매시간 다시 계산한다: 컨테이너/VM 확장, systemd 한도 조정 후 서비스를 재시작할 필요가 없다.
// 계획만 다시 계산하고 시스템 설정은 쓰지 않습니다; 실패해도 메인 흐름에 영향을 주지 않습니다.
func (s *Server) resourceLoop(ctx context.Context) {
	ticker := time.NewTicker(time.Hour)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			s.applyResourcePlan()
		}
	}
}
