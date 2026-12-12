package agent

// P2-1 도구 라우팅 학습(읽기 전용, 프롬프트 계층): 이 작업의 동일 차원 최종 상태 의도의 과거 도구 성과를
// worker의 system prompt에 주입하여 오류율이 높은 수단을 피하도록 돕습니다. 데이터 출처:
// activity + intent_reflections; 샘플이 충분치 않으면 빈 문자열 반환, 프롬프트는 한 글자도 바뀌지 않음.
//
// 이것은 강제 비활성화가 아닙니다: 목록에 없는 도구도 여전히 사용할 수 있고, 나열된 도구도 못 쓰는 것은 아닙니다 — 단지
// ‘이 차원에서 어떤 경로가 반복해서 오류를 내는지’를 모델에 미리 알려 같은 실수를 반복하지 않도록 합니다.

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/db"
)

// toolRoutingExclude는 쓰기/제어 유형 도구입니다: 이들의 실패는 플랫폼/매개변수 문제이지,
// 「이 차원의 탐지 수단」; 통계에서 제외해 worker가 쓰기 저장 도구를 교체하도록 오도하지 않음.
var toolRoutingExclude = map[string]bool{
	"record_fact": true, "report_finding": true, "insert_assets": true,
	"save_evidence": true, "add_intent": true, "set_goals": true,
	"prove_goal": true, "goal_met": true, "add_hint": true,
	"add_task_scope": true, "retire_intent": true, "steer_work": true,
	"kill_work": true, "job_start": true, "job_stop": true,
	"save_script": true, "Skill": true, "TodoWrite": true,
}

// toolRoutingBlock renders the dimension-scoped tool history. Empty when there
// are fewer than two tools or fewer than 8 total uses (not enough signal).
func toolRoutingBlock(ts *db.ExplorationStore, intent *db.Node, limit int) string {
	if ts == nil || intent == nil {
		return ""
	}
	var p struct {
		Dimension string `json:"dimension"`
		Summary   string `json:"summary"`
		Title     string `json:"title"`
	}
	_ = json.Unmarshal(intent.Payload, &p)
	summary := p.Summary
	if summary == "" {
		summary = p.Title
	}
	dim := IntentDimension(p.Dimension, summary)
	if dim == "" || dim == dimOther {
		return ""
	}
	if limit <= 0 {
		limit = 5
	}
	stats, err := ts.ToolOutcomeStats(dim, limit)
	if err != nil {
		return ""
	}
	riskyRaw, _ := ts.HighErrorTools(dim, 5, 0.6, 3)
	best := make([]db.ToolOutcomeStat, 0, len(stats))
	risky := make([]db.ToolOutcomeStat, 0, len(riskyRaw))
	total := 0
	seen := map[string]bool{}
	accept := func(st db.ToolOutcomeStat, high bool) {
		if toolRoutingExclude[st.Tool] || st.Uses <= 0 || seen[st.Tool] {
			return
		}
		rate := float64(st.Errors) / float64(st.Uses)
		if high && rate < 0.6 {
			return
		}
		if !high && rate >= 0.6 {
			return
		}
		seen[st.Tool] = true
		total += st.Uses
		if high {
			risky = append(risky, st)
		} else {
			best = append(best, st)
		}
	}
	for _, st := range stats {
		accept(st, false)
	}
	for _, st := range riskyRaw {
		accept(st, true)
	}
	if len(best)+len(risky) < 2 || total < 8 {
		return ""
	}
	return renderToolRoutingStats(dim, best, risky)
}

// renderToolRoutingStats is pure so it can be tested without a DB.
func renderToolRoutingStats(dim string, best, risky []db.ToolOutcomeStat) string {
	if len(best) == 0 && len(risky) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【본 차원의 도구 성능(과거 이력, 참고용; 제한 아님)】")
	b.WriteString("\n차원:" + DimensionLabel(dim) + "。")
	writeStats := func(items []db.ToolOutcomeStat) {
		for _, st := range items {
			rate := 0.0
			if st.Uses > 0 {
				rate = float64(st.Errors) / float64(st.Uses) * 100
				if rate > 100 {
					rate = 100 // 하나의 use가 여러 error result에 대응할 수 있음; 표시는 상한 적용
				}
			}
			b.WriteString(fmt.Sprintf("\n- %s：%d회 / 오류 %d（%.0f%%）", st.Tool, st.Uses, st.Errors, rate))
		}
	}
	if len(best) > 0 {
		b.WriteString("\n과거 오류율이 낮은 순서에서 높은 순서로:")
		writeStats(best)
	}
	if len(risky) > 0 {
		b.WriteString("\n【본 차원의 과거 높은 오류율(매개변수/진입점/도구 우선 변경)】")
		writeStats(risky)
	}
	b.WriteString("오류율이 높은 도구는 먼저 파라미터를 바꾸거나 진입점을 바꾸거나 도구를 교체한다; 동일한 실패 방식을 3회 이상 반복하지 말 것. 나열되지 않은 도구가 사용할 수 없다는 것을 의미하지는 않는다.")
	return b.String()
}
