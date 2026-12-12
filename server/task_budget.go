package server

import (
	"context"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 작업 단위 예산 게이트웨이(v0.4.101 P0-3).
//
// 현재 intent 수준 예산은 단일 의도만 제약합니다. planner 라운드, 압축, reporter, 재측정은 모두 예산 밖입니다.
// 여기서 작업 수준으로 게이트를 하나 더 둡니다:
//   - token / USD / 월 클록 세 가지 상한(0=무제한);
//   - warn_pct(기본 80%)에 도달하면 마무리 알림을 한 번 주입합니다; planner는 이를 바탕으로 수렴해 마무리하고 새 장기 체인을 열지 않습니다;
//   - 100%에 도달하면 settleTaskWithReason("budget") 경로를 타며, 종료 상태 사유를 다른 timeout과 구분할 수 있습니다.
//
// 자동 모델 전환은 하지 않습니다: 작업 체인의 profile 비용 차이를 안정적으로 추론할 수 없고, 섣불리 전환하면 작업을
// 사용 불가한 소형 모델로 내립니다. 이후 P1을 위해 남겨 둡니다(profile 가격 메타데이터 필요).
const (
	settingTaskBudgetTokens  = "task_budget_tokens"
	settingTaskBudgetUSD     = "task_budget_usd"
	settingTaskBudgetMinutes = "task_budget_minutes"
	settingTaskBudgetWarnPct = "task_budget_warn_pct"

	defaultTaskBudgetWarnPct = 80
)

type taskBudgetConfig struct {
	Tokens  int64
	USD     float64
	Minutes int
	WarnPct int
}

func (c taskBudgetConfig) enabled() bool {
	return c.Tokens > 0 || c.USD > 0 || c.Minutes > 0
}

func taskBudgetFromPG(pg *db.DB) taskBudgetConfig {
	c := taskBudgetConfig{WarnPct: defaultTaskBudgetWarnPct}
	if pg == nil {
		return c
	}
	if n, ok := settingInt(pg, settingTaskBudgetTokens); ok && n > 0 {
		c.Tokens = int64(clampInt(n, 100_000, 2_000_000_000))
	}
	if v, ok, err := pg.GetSetting(settingTaskBudgetUSD); err == nil && ok {
		if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil && f > 0 {
			if f > 1_000_000 {
				f = 1_000_000
			}
			c.USD = f
		}
	}
	if n, ok := settingInt(pg, settingTaskBudgetMinutes); ok && n > 0 {
		c.Minutes = clampInt(n, 1, 10080)
	}
	if n, ok := settingInt(pg, settingTaskBudgetWarnPct); ok {
		c.WarnPct = clampInt(n, 50, 95)
	}
	return c
}

type taskBudgetStatus struct {
	Config      taskBudgetConfig
	TokensUsed  int64
	USDUsed     float64
	MinutesUsed float64
	Pct         float64
	Level       string // ok|warn|exceeded
	Detail      string
	Unpriced    bool
}

func (e *Engine) taskBudgetStatus(t *Task) *taskBudgetStatus {
	if e == nil || e.m == nil || e.m.pg == nil || t == nil {
		return nil
	}
	cfg := taskBudgetFromPG(e.m.pg)
	if !cfg.enabled() {
		return nil
	}
	st := &taskBudgetStatus{Config: cfg}
	if u, err := e.m.pg.UsageByTask(t.ID); err == nil {
		st.TokensUsed = int64(u.InputTokens + u.OutputTokens)
	}
	if rows, err := e.m.pg.UsageModelsByTask(t.ID); err == nil {
		for _, r := range rows {
			c, known := estimateUSDCost(r.Model, r.InputTokens, r.OutputTokens)
			st.USDUsed += c
			if !known {
				st.Unpriced = true
			}
		}
	}
	// 분 예산 = 최초 실행 이후 경과 - 누적 일시정지 - 이번 일시정지. DB를 직접 읽는다. 대신
	// t.FirstRunAt: 후자는 lifecycleMu 하에서 기록되므로, 그대로 읽으면 StampTaskFirstRun과 경쟁합니다;
	// 일시 중지 시간을 빼지 않으면 '잠시 중지했다가 재개'가 바로 한도에 부딪혀 마무리됩니다.
	if lifecycle := t.lifecycleSnapshot(); lifecycle.FirstRunAt > 0 {
		var secs float64
		err := e.m.pg.QueryRow(`SELECT GREATEST(0,
  EXTRACT(EPOCH FROM (now() - first_run_at))
  - COALESCE(paused_total_seconds,0)
  - CASE WHEN paused_at IS NOT NULL THEN EXTRACT(EPOCH FROM (now() - paused_at)) ELSE 0 END)
FROM tasks WHERE id=$1 AND first_run_at IS NOT NULL`, t.ID).Scan(&secs)
		if err != nil {
			secs = time.Since(time.Unix(lifecycle.FirstRunAt, 0)).Seconds()
		}
		st.MinutesUsed = secs / 60
	}
	maxPct := 0.0
	if cfg.Tokens > 0 {
		p := float64(st.TokensUsed) / float64(cfg.Tokens) * 100
		if p > maxPct {
			maxPct = p
		}
	}
	if cfg.USD > 0 {
		p := st.USDUsed / cfg.USD * 100
		if p > maxPct {
			maxPct = p
		}
	}
	if cfg.Minutes > 0 {
		p := st.MinutesUsed / float64(cfg.Minutes) * 100
		if p > maxPct {
			maxPct = p
		}
	}
	st.Pct = maxPct
	switch {
	case maxPct >= 100:
		st.Level = "exceeded"
	case maxPct >= float64(cfg.WarnPct):
		st.Level = "warn"
	default:
		st.Level = "ok"
	}
	parts := make([]string, 0, 3)
	if cfg.Tokens > 0 {
		parts = append(parts, fmt.Sprintf("tokens %d/%d (%.0f%%)", st.TokensUsed, cfg.Tokens, float64(st.TokensUsed)/float64(cfg.Tokens)*100))
	}
	if cfg.USD > 0 {
		parts = append(parts, fmt.Sprintf("USD %.2f/%.2f (%.0f%%)", st.USDUsed, cfg.USD, st.USDUsed/cfg.USD*100))
	}
	if cfg.Minutes > 0 {
		parts = append(parts, fmt.Sprintf("%.0f/%d min", st.MinutesUsed, cfg.Minutes))
	}
	st.Detail = strings.Join(parts, "；")
	if st.Unpriced {
		st.Detail += "; 일부 모델은 가격 정보가 없어 USD는 하한값입니다"
	}
	return st
}

// enforceTaskBudget is called at planner-round and worker-claim boundaries.
// Returns true when the task was settled due to budget exhaustion.
func (e *Engine) enforceTaskBudget(t *Task) bool {
	if e == nil || t == nil {
		return false
	}
	st := e.taskBudgetStatus(t)
	if st == nil || st.Level == "ok" {
		return false
	}
	switch st.Level {
	case "warn":
		key := fmt.Sprintf("task_budget_warned_%s", t.ID)
		if v, ok, _ := e.m.pg.GetSetting(key); ok {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < 30*time.Minute {
				return false
			}
		}
		_ = e.m.pg.SetSetting(key, strconv.FormatInt(time.Now().Unix(), 10))
		msg := fmt.Sprintf("【작업 예산 경고】작업 예산의 %.0f%%(%s)에 도달했습니다. 즉시 수렴: 새 장기 체인/새 방향 시작 중지,"+
			"기존 단서를 우선 철저히 파고들어 fact/finding에 기록합니다. 예산이 소진되면 작업은 강제로 마무리됩니다.", st.Pct, st.Detail)
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "budget_warn", Detail: msg})
		t.trigMu.Unlock()
		log.Printf("[budget] task %s 작업 예산 %.0f%%(%s), 수렴 알림 주입됨", t.ID, st.Pct, st.Detail)
		t.Notify()
		return false
	case "exceeded":
		log.Printf("[budget] task %s 작업 예산 소진(%s), 강제 마무리", t.ID, st.Detail)
		e.emitActivity(t, db.Activity{Worker: "system", Kind: "text",
			Summary: fmt.Sprintf("작업 예산 소진: %s; 추가 탐색 중지 및 마무리", st.Detail)})
		// 예산 마무리 단계에서는 더 이상 최종 planner를 실행하지 않습니다(그러면 token을 한 번 더 소모합니다). 기존 목표/증거에 따라 바로 최종 상태로 전환합니다.
		e.settleTaskWithReason(context.Background(), t, "budget", "태스크 예산 소진:"+st.Detail)
		return true
	}
	return false
}
