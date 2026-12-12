package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 자동 마무리 설정(v0.5.0). 전역 적용; 0은 해당 판정 기준 끔(coverage/max).
const (
	settingAutoFinishEnabled    = "auto_finish_enabled"
	settingAutoFinishIdleRounds = "auto_finish_idle_rounds"
	settingAutoFinishMinRounds  = "auto_finish_min_rounds"
	settingAutoFinishCoverage   = "auto_finish_coverage_pct"
	settingAutoFinishMaxRounds  = "auto_finish_max_rounds"

	defaultAutoFinishIdleRounds = 3
	defaultAutoFinishMinRounds  = 5
	defaultAutoFinishCoverage   = 0
	defaultAutoFinishMaxRounds  = 80
)

type autoFinishConfig struct {
	Enabled     bool
	IdleRounds  int
	MinRounds   int
	CoveragePct int
	MaxRounds   int
}

// autoFinishConfigFromPG는 전역 설정을 읽고 안전 범위로 클램프합니다. DB 읽기에 실패하면 기본값을 사용하며,
// 설정 조회 실패로 작업이 “영원히 마무리되지 않음”에 갇혀서는 절대 안 됩니다.
func autoFinishConfigFromPG(pg *db.DB) autoFinishConfig {
	c := autoFinishConfig{
		Enabled:     true,
		IdleRounds:  defaultAutoFinishIdleRounds,
		MinRounds:   defaultAutoFinishMinRounds,
		CoveragePct: defaultAutoFinishCoverage,
		MaxRounds:   defaultAutoFinishMaxRounds,
	}
	if pg == nil {
		return c
	}
	if v, ok, err := pg.GetSetting(settingAutoFinishEnabled); err == nil && ok {
		c.Enabled = v == "true" || v == "1"
	}
	if n, ok := settingInt(pg, settingAutoFinishIdleRounds); ok {
		c.IdleRounds = clampInt(n, 2, 20)
	}
	if n, ok := settingInt(pg, settingAutoFinishMinRounds); ok {
		c.MinRounds = clampInt(n, 1, 50)
	}
	if n, ok := settingInt(pg, settingAutoFinishCoverage); ok {
		c.CoveragePct = clampInt(n, 0, 100)
	}
	if n, ok := settingInt(pg, settingAutoFinishMaxRounds); ok {
		c.MaxRounds = clampInt(n, 0, 500)
	}
	return c
}

func settingInt(pg *db.DB, key string) (int, bool) {
	v, ok, err := pg.GetSetting(key)
	if err != nil || !ok || strings.TrimSpace(v) == "" {
		return 0, false
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil {
		return 0, false
	}
	return n, true
}

func clampInt(n, lo, hi int) int {
	if n < lo {
		return lo
	}
	if n > hi {
		return hi
	}
	return n
}

// evaluateAutoFinish는 순수 판정 함수입니다(단위 테스트 용이). active는 open/running이 존재함을 나타냅니다
// 의도; coveragePct는 0..100이며, 0=커버리지 사용 불가/꺼짐.
//
// 판정 우선순위: 최대 라운드 수(하드 상한, 의도가 있을 때 수집 가능) → 커버리지 → 연속 제로 신규.
// idle/coverage 모두 active=false를 요구해 진행 중인 작업이 잘못 수집되지 않게 합니다.
func evaluateAutoFinish(round int64, idle int, active bool, coveragePct int, cfg autoFinishConfig) (reason, detail string, ok bool) {
	if !cfg.Enabled {
		return "", "", false
	}
	if cfg.MaxRounds > 0 && round >= int64(cfg.MaxRounds) {
		return "auto_rounds", fmt.Sprintf("최대 계획 라운드 수 %d에 도달", cfg.MaxRounds), true
	}
	if round < int64(cfg.MinRounds) {
		return "", "", false
	}
	if active {
		return "", "", false
	}
	if cfg.CoveragePct > 0 && idle >= 1 && coveragePct >= cfg.CoveragePct {
		return "auto_coverage", fmt.Sprintf("자산 커버리지 %d%% ≥ %d%% (연속 %d회 신규 없음)", coveragePct, cfg.CoveragePct, idle), true
	}
	if idle >= cfg.IdleRounds {
		return "auto_idle", fmt.Sprintf("연속 %d회 신규 항목 없음(%d번째 라운드)", idle, round), true
	}
	return "", "", false
}

// freshDirection은 이번 trigger에 사용자 추가 목표/힌트가 포함됐는지 판단; 그러면 마무리 카운트를 0으로,
// 목표를 추가하자마자 기존 idle 카운트로 회수되지 않도록.
func freshDirection(triggers []agent.TriggerEvent) bool {
	for _, ev := range triggers {
		switch ev.Kind {
		case "goal", "goal_edited", "goal_deleted", "hint":
			return true
		}
	}
	return false
}

// recordAndEvaluateAutoFinish는 일반 계획 라운드가 끝난 후 진행 상황을 기록하고 종료 이유를 등록합니다.
// 등록만 하고 settle은 실행하지 않습니다: 호출자(plannerLoop)가 이번 라운드의 inflight가 해제된 뒤 마무리합니다.
func (e *Engine) recordAndEvaluateAutoFinish(t *Task, round int64, triggers []agent.TriggerEvent) {
	pg := e.m.pg
	if pg == nil || t.ExpID <= 0 || t.Store == nil {
		return
	}
	cfg := autoFinishConfigFromPG(pg)
	if !cfg.Enabled {
		return
	}
	facts, findings, err := pg.CountExplorationProgress(t.ExpID)
	if err != nil {
		log.Printf("[auto-finish] task %s 진행률 읽기 실패: %v", t.ID, err)
		return
	}
	tested := int64(0)
	coveragePct := 0
	if t.CoverageEnabled {
		if taskID, err := strconv.ParseInt(t.ID, 10, 64); err == nil && e.m.assets != nil {
			if cov, err := e.m.assets.TaskCoverageWithSources(taskID); err == nil && cov != nil {
				tested = int64(cov.Tested)
				if cov.Pct != nil {
					coveragePct = clampInt(int(*cov.Pct*100+0.5), 0, 100)
				}
			}
		}
	}
	idle, err := pg.RecordTaskProgress(t.ID, round, facts, findings, tested)
	if err != nil {
		log.Printf("[auto-finish] task %s 진행 상황 기록 실패: %v", t.ID, err)
		return
	}
	if freshDirection(triggers) {
		if err := pg.ResetTaskProgress(t.ID); err == nil {
			idle = 0
		}
	}
	active := true
	if a, err := t.Store.HasActiveIntent(); err == nil {
		active = a
	} else {
		log.Printf("[auto-finish] task %s frontier 읽기 실패, 판정 보류: %v", t.ID, err)
		return
	}
	reason, detail, ok := evaluateAutoFinish(round, idle, active, coveragePct, cfg)
	if !ok {
		return
	}
	log.Printf("[auto-finish] task %s 마무리 트리거됨: %s (round=%d idle=%d active=%v coverage=%d%%)",
		t.ID, detail, round, idle, active, coveragePct)
	t.requestSettle(reason, detail)
}

// maybePendingSettle는 plannerLoop에서 대기 중인 마무리를 수행합니다. true를 반환하면 마무리에 들어갔음을 의미합니다.
// goal_met은 「open+running 의도=0」을 요구합니다(frontier를 먼저 비운 뒤 회수). auto_rounds는
// 라운드 수 하드 상한이며 의도가 있으면 끝낼 수 있음(settle이 알아서 drain); idle/coverage는 이미 판정으로 보장됨
// active=false, 여기서 한 번 더 검증하여 동시에 새 의도가 추가되는 것을 방지합니다.
func (e *Engine) maybePendingSettle(ctx context.Context, t *Task) bool {
	reason, detail := t.peekSettle()
	if reason == "" {
		return false
	}
	if e.IsPaused(t.ID) || e.IsDeleting(t.ID) || e.isSettling(t.ID) || t.Store == nil {
		return false
	}
	if isTerminalStatus(t.lifecycleSnapshot().Status) {
		return false
	}
	if reason != "auto_rounds" {
		active, err := t.Store.HasActiveIntent()
		if err != nil {
			return false
		}
		if active {
			log.Printf("[settle] task %s 마무리 보류(%s), 실행 중인 인텐트 종료 대기 중", t.ID, reason)
			return false
		}
	}
	// goal_met은 planner가 '당시'의 목표 집합을 기준으로 내린 판정이며, 새 목표는 먼저 DB에 저장된 후 다시
	// NotifyGoal은 메모리 추가를 트리거하며 둘 사이에 윈도우가 있음; 이전 목표 집합으로 마무리하면 방금 추가된 목표가 함께
	// 작업과 함께 종료됩니다(settleTaskWithReason은 taskGoalProgress로 달성 상황을 재계산합니다).
	// 여기서 데이터베이스를 기준으로 한 번 재검토합니다: 여전히 open 대상이 있으면 → 보류 중인 마무리를 취소하고 계획 라운드로 돌려 다시 판단하게 합니다.
	if reason == "goal_met" {
		open, err := t.Store.HasOpenGoal()
		if err != nil {
			return false // DB 읽기 실패: 차라리 마무리하지 않고 다음 깨어남을 기다립니다
		}
		if open {
			t.clearSettle()
			log.Printf("[settle] task %s goal_met 마무리 취소: 목표 집합이 변경되어 미달성 목표가 남아 있음", t.ID)
			return false
		}
	}
	e.settleTaskWithReason(ctx, t, reason, detail)
	return true
}
