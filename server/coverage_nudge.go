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

// 커버리지 매트릭스 공백 알림(v0.4.100 재작성).
//
// 이전 구현(v0.4.63)은 6가지 키워드 정규식으로 의도 텍스트를 스캔했으며, planner prompt의 10개 범주 목록,
// graph_overview의 'fact가 건드린 자산 비율'은 서로 일치하지 않는 세 가지 집계 기준입니다. 이제 다음으로 통일합니다
// agent.CoverageMatrix(asset × dimension): 엔진은 매트릭스에서 “미검증 수가 가장 많은,
// 가치가 가장 높은” 1–2개 셀을 알림으로 제시하고, 자산 샘플과 차원별 전술을 짚습니다.
//
// 각 슬롯·작업당 6시간 내 1회만 알림; 작업 의도가 너무 적으면(<5) 알리지 않음.
const coverageNudgeThrottle = 6 * time.Hour

func (e *Engine) nudgeCoverageGaps(t *Task) {
	if e.m.pg == nil || t == nil || t.Store == nil || e.m.assets == nil {
		return
	}
	// 작업별 커버리지 기능이 꺼져 있거나 전역 커버리지 알림이 꺼져 있으면
	// 넛지하지 않는다. RCE-first 작업에서 upload/payment 같은 앱 레이어
	// 커버리지 공백이 본선을 끊는 것을 막기 위한 스위치다.
	if !t.CoverageEnabled || !e.m.pg.GetBool("coverage_nudge_enabled", true) {
		return
	}
	intents, err := t.Store.ListByKind(db.KindIntent, 1000)
	if err != nil || len(intents) < 5 {
		// 의도가 너무 적으면(초반/테스트 시나리오) 커버리지 공백은 우선 논하지 않습니다.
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
