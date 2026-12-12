package server

// 피크·오프피크 요금 스케줄링과 재시작 시 자동 복구(#99).
//
// 두 기능은 하나의 스케줄링 goroutine을 공유합니다:
//   1. peak_valley_enabled=true일 때, 피크 시간대에 사용자가 일시정지하지 않은 모든 실행 중인 작업을 자동으로 일시정지합니다
//      작업(peak_hold=true 기록), 피크 종료 시 자동 복구(peak_hold 해제).
//   2. auto_resume_on_restart=true이면 서비스 시작 후 이전에 running 상태였던 항목을 자동 복구한다
//      상태 작업(restoreTaskRuntimes가 잔여 의도를 재설정했고, 여기서 Engine.Resume를 보완합니다).

import (
	"context"
	"fmt"
	"log"
	"strings"
	"time"
)

const (
	peakValleyTickInterval   = 5 * time.Minute
	settingPeakValleyEnabled = "peak_valley_enabled"
	settingPeakStart         = "peak_start"
	settingPeakEnd           = "peak_end"
	settingPeakTimezone      = "peak_timezone"
	settingAutoResumeRestart = "auto_resume_on_restart"
)

// peakValleySettings holds the current peak-valley configuration.
type peakValleySettings struct {
	Enabled  bool
	Start    string // "HH:MM"
	End      string // "HH:MM"
	Timezone string // IANA name or "" = system local
}

func (s *Server) loadPeakValleySettings() peakValleySettings {
	out := peakValleySettings{
		Enabled:  false,
		Start:    "22:00",
		End:      "06:00",
		Timezone: "",
	}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	out.Enabled = s.m.pg.GetBool(settingPeakValleyEnabled, false)
	if v, ok, _ := s.m.pg.GetSetting(settingPeakStart); ok && v != "" {
		out.Start = v
	}
	if v, ok, _ := s.m.pg.GetSetting(settingPeakEnd); ok && v != "" {
		out.End = v
	}
	if v, ok, _ := s.m.pg.GetSetting(settingPeakTimezone); ok {
		out.Timezone = v
	}
	return out
}

// autoResumeRestart reports whether running tasks should be auto-resumed on
// restart. Default true (autonomous operation is the platform's core value).
func (s *Server) autoResumeRestart() bool {
	if s == nil || s.m == nil || s.m.pg == nil {
		return true
	}
	return s.m.pg.GetBool(settingAutoResumeRestart, true)
}

// parseHHMM parses "HH:MM" into hours and minutes.
func parseHHMM(s string) (int, int, error) {
	s = strings.TrimSpace(s)
	parts := strings.SplitN(s, ":", 2)
	if len(parts) != 2 {
		return 0, 0, fmt.Errorf("invalid time format %q (want HH:MM)", s)
	}
	var h, m int
	if _, err := fmt.Sscanf(parts[0], "%d", &h); err != nil || h < 0 || h > 23 {
		return 0, 0, fmt.Errorf("invalid hour in %q", s)
	}
	if _, err := fmt.Sscanf(parts[1], "%d", &m); err != nil || m < 0 || m > 59 || len(parts[1]) != 2 {
		return 0, 0, fmt.Errorf("invalid minute in %q", s)
	}
	return h, m, nil
}

// isPeakNow returns true when the current time in the configured timezone falls
// within the peak window [start, end). Handles cross-midnight windows.
func isPeakNow(cfg peakValleySettings) bool {
	if !cfg.Enabled {
		return false
	}
	sh, sm, err := parseHHMM(cfg.Start)
	if err != nil {
		return false
	}
	eh, em, err := parseHHMM(cfg.End)
	if err != nil {
		return false
	}
	loc := time.Local
	if cfg.Timezone != "" {
		if l, lErr := time.LoadLocation(cfg.Timezone); lErr == nil {
			loc = l
		}
	}
	now := time.Now().In(loc)
	curMin := now.Hour()*60 + now.Minute()
	startMin := sh*60 + sm
	endMin := eh*60 + em
	if startMin == endMin {
		return false
	}
	if startMin < endMin {
		return curMin >= startMin && curMin < endMin
	}
	return curMin >= startMin || curMin < endMin
}

// startPeakValleyScheduler runs a background goroutine that checks the peak
// window and pauses/resumes tasks accordingly.
func (s *Server) startPeakValleyScheduler(ctx context.Context) {
	if s == nil || s.m == nil || s.m.pg == nil {
		return
	}
	s.goBackground(func() {
		ticker := time.NewTicker(peakValleyTickInterval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				s.peakValleyTick()
			}
		}
	})
	s.goBackground(func() {
		select {
		case <-ctx.Done():
			return
		case <-time.After(10 * time.Second):
		}
		s.peakValleyTick()
	})
}

// peakValleyTick runs one scheduling pass.
func (s *Server) peakValleyTick() {
	cfg := s.loadPeakValleySettings()
	if !cfg.Enabled {
		s.releaseAllPeakHolds()
		return
	}
	if isPeakNow(cfg) {
		s.applyPeakHold()
	} else {
		s.releasePeakHold()
	}
}

func (s *Server) applyPeakHold() {
	for _, t := range s.m.List() {
		if t == nil {
			continue
		}
		lc := t.lifecycleSnapshot()
		if lc.Status != "running" || lc.Paused || lc.PeakHold {
			continue
		}
		if err := s.m.SetTaskPeakHold(t.ID, true); err != nil {
			log.Printf("[peak-valley] task %s peak_hold 쓰기 실패: %v", t.ID, err)
			continue
		}
		s.engine.Pause(t.ID, fmt.Errorf("LLM 피크 가격 시간대 일시 중지(피크·오프피크 스케줄링)"))
		log.Printf("[peak-valley] task %s이(가) 피크 가격으로 인해 일시 중지되었습니다", t.ID)
	}
}

func (s *Server) releasePeakHold() {
	for _, t := range s.m.List() {
		if t == nil {
			continue
		}
		lc := t.lifecycleSnapshot()
		if !lc.PeakHold {
			continue
		}
		if err := s.m.SetTaskPeakHold(t.ID, false); err != nil {
			log.Printf("[peak-valley] task %s peak_hold 해제 실패: %v", t.ID, err)
			continue
		}
		if !lc.Paused && lc.Status == "running" {
			s.engine.Resume(t)
			log.Printf("[peak-valley] task %s이(가) 피크 가격 종료로 복구되었습니다", t.ID)
		}
	}
}

func (s *Server) releaseAllPeakHolds() {
	for _, t := range s.m.List() {
		if t == nil {
			continue
		}
		lc := t.lifecycleSnapshot()
		if !lc.PeakHold {
			continue
		}
		if err := s.m.SetTaskPeakHold(t.ID, false); err != nil {
			continue
		}
		if !lc.Paused && lc.Status == "running" {
			s.engine.Resume(t)
			log.Printf("[peak-valley] 기능이 비활성화되어 task %s가 peak_hold를 해제하고 복구합니다", t.ID)
		}
	}
}

// applyPeakHoldToNewTask marks a newly created task with peak_hold if the
// current time is in the peak window.
func (s *Server) applyPeakHoldToNewTask(taskID string) {
	cfg := s.loadPeakValleySettings()
	if !cfg.Enabled || !isPeakNow(cfg) {
		return
	}
	if err := s.m.SetTaskPeakHold(taskID, true); err != nil {
		log.Printf("[peak-valley] 새 작업 %s peak_hold 쓰기 실패: %v", taskID, err)
		return
	}
	log.Printf("[peak-valley] 새 작업 %s이(가) 피크 시간대에 생성되어 peak_hold로 표시되었습니다", taskID)
}

// autoResumeRunningTasks resumes tasks that were running before the server
// went down. Called from restoreTaskRuntimes after stale intents are reset.
func (s *Server) autoResumeRunningTasks() {
	if !s.autoResumeRestart() {
		log.Printf("[engine] auto_resume_on_restart=false, 실행 중 작업 자동 복구 건너뜀")
		return
	}
	resumed := 0
	for _, t := range s.m.List() {
		if t == nil {
			continue
		}
		lc := t.lifecycleSnapshot()
		if lc.Status != "running" || lc.Paused || lc.PeakHold || lc.Queued {
			continue
		}
		s.engine.Resume(t)
		resumed++
		log.Printf("[engine] task %s는 재시작 후 자동 복구됩니다", t.ID)
	}
	if resumed > 0 {
		log.Printf("[engine] 실행 중인 작업 %d개를 복구했습니다", resumed)
	}
}

// peakSettingStr reads a string setting with a default fallback.
func (s *Server) peakSettingStr(key, def string) string {
	if s == nil || s.m == nil || s.m.pg == nil {
		return def
	}
	if v, ok, _ := s.m.pg.GetSetting(key); ok && v != "" {
		return v
	}
	return def
}

// peakValleyHoldBlocks reports whether the task should be paused due to
// user pause or peak-valley hold.
func peakValleyHoldBlocks(paused, peakHold bool) bool {
	return paused || peakHold
}
