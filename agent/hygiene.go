package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// renderBacklogHygiene 把「排太久」或「前提疑似失效」的 open 意图列进本轮规划输入，
// 要求规划者逐条裁决（保留 / retire_intent 退役 / 按新事实重派）。
//
// 为什么需要（2026-11-13 任务 20 核查）：规划者已经读到新结论（124/124 意图都锚定
// 既有 fact），但没有任何工具能把「已排队的旧意图」撤回——#5225/#5226 在目标被证伪
// 6 小时后仍是 open，worker 迟早会白跑。这里只做提示，退役动作仍由模型显式调用，
// 保留可追溯的原因，不做自动杀。
func renderBacklogHygiene(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	items, err := ts.OpenIntentHygiene(2*time.Hour, 40)
	if err != nil || len(items) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【적체 정리(이번 라운드에서 반드시 처리)】: 다음 대기 중인 의도는 2시간 이상 대기했거나, 해당 앵커 사실이 후속 결론에 의해 부정되었습니다.")
	b.WriteString("항목별 판정: 여전히 유효→유지; 전제가 이미 무효/방향이 배제됨→retire_intent 호출(reason에 어떤 fact/finding이 이를 부정했는지 명시);")
	b.WriteString("중복으로 인해 → retire_intent에는 반드시 superseded_by가 있어야 하며, 이는 살아 있는 대체 의도(open/running/done)를 가리켜야 하고, 이미 은퇴한 의도를 가리키면 안 됩니다;")
	b.WriteString("라운드당 최대 6개만 폐기하고 나머지는 다음 라운드에 처리하세요——대체 관계를 먼저 확실히 확인하고, 적체를 정리하려고 전체 범주의 기능을 비우지 마세요.")
	const maxShow = 5
	for i, it := range items {
		if i == maxShow {
			fmt.Fprintf(&b, "\n- …추가로 %d건의 동일 유형 적체가 있음(graph_overview 참조)", len(items)-maxShow)
			break
		}
		fmt.Fprintf(&b, "\n- #%d (대기 %.1f시간, 우선순위 %d): %s", it.ID, it.AgeHours, it.Priority, clampForPrompt(it.Summary, 70))
		for _, w := range it.Warnings {
			b.WriteString("\n  ⚠ " + clampForPrompt(w, 100))
		}
	}
	return b.String()
}

// clampForPrompt 截断提示词里的长文本（按 rune，保留原意开头）。
func clampForPrompt(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
