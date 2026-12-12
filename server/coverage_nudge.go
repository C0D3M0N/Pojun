package server

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 覆盖矩阵缺口提醒（v0.4.100 重写）。
//
// 旧实现（v0.4.63）用 6 类关键词正则扫意图文本，和 planner prompt 的 10 类清单、
// graph_overview 的“被 fact 碰过的资产占比”是三套互不一致的口径。现在统一到
// agent.CoverageMatrix（asset × dimension）：引擎只在矩阵里挑“未测数量最多、
// 价值最高”的 1–2 个格子提醒，点名资产样本与维度打法。
//
// 每格每任务 6 小时内只提醒一次；任务意图太少（<5）时不提醒。
const coverageNudgeThrottle = 6 * time.Hour

func (e *Engine) nudgeCoverageGaps(t *Task) {
	if e.m.pg == nil || t == nil || t.Store == nil || e.m.assets == nil {
		return
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 1000)
	if err != nil || len(intents) < 5 {
		// 意图太少（刚开局/测试场景）时先不谈覆盖缺口。
		return
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	if tid <= 0 {
		return
	}
	m := agent.CoverageMatrixForTask(e.m.assets, t.Store, tid)
	if m == nil || m.Assets == 0 {
		return
	}
	nudged := 0
	for _, gap := range m.TopGaps {
		if nudged >= 2 {
			break
		}
		if gap.Untested < 2 || gap.Dimension == "" || gap.Dimension == "other" {
			continue
		}
		settingKey := fmt.Sprintf("coverage_nudge_%s_%s_%s", t.ID, gap.Dimension, gap.AssetType)
		if v, ok, _ := e.m.pg.GetSetting(settingKey); ok {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < coverageNudgeThrottle {
				continue
			}
		}
		samples := strings.Join(gap.Samples, "、")
		if samples == "" {
			samples = "(list_untested_assets로 샘플 보기)"
		}
		msg := fmt.Sprintf("커버리지 매트릭스 결손: %s 유형 자산 중 %d개가 아직 테스트되지 않음【%s】. %s에 해당 유형의 의도 1건을 할당하는 것을 권장——%s "+
			"summary에 목표 endpoint, 도구, 판정 기준을 명확히 작성하세요; 해당 유형이 이 목표에 명확히 적용되지 않으면 아주 작은 확인 의도를 하나 보내거나 fact로 적용되지 않음을 설명하고, 조용히 건너뛰지 마세요.",
			gap.AssetType, gap.Untested, agent.DimensionLabel(gap.Dimension), samples, agent.DimensionTip(gap.Dimension))
		t.trigMu.Lock()
		t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "coverage_gap", Detail: msg})
		t.trigMu.Unlock()
		_ = e.m.pg.SetSetting(settingKey, strconv.FormatInt(time.Now().Unix(), 10))
		log.Printf("[coverage] task %s 공백 알림: %s×%s 미테스트 %d", t.ID, gap.AssetType, gap.Dimension, gap.Untested)
		nudged++
	}
	if nudged > 0 {
		t.Notify()
	}
}
