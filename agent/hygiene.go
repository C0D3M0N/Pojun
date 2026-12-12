package agent

import (
	"fmt"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// renderBacklogHygiene는 '너무 오래 대기 중'이거나 '전제가 의심스럽게 무효화된' open 의도를 이번 라운드 계획 입력에 넣고,
// 플래너에게 항목별 판정을 요구합니다(유지 / retire_intent로 은퇴 / 새 사실에 따라 재파견).
//
// 왜 필요한가(2026-11-13 작업 20 점검): 플래너는 이미 새 결론을 읽었습니다(124/124 의도 모두 고정
// 기존 fact), 하지만 어떤 도구도 「이미 대기열에 있는 오래된 의도」를 철회할 수 없습니다—#5225/#5226은 대상이 반증되었을 때
// 6시간 후에도 여전히 open이면 worker는 결국 헛수고하게 됩니다. 여기서는 힌트만 제공하며, 폐기 동작은 여전히 모델이 명시적으로 호출합니다,
// 추적 가능한 원인은 남기고 자동으로 종료하지 않습니다.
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

// clampForPrompt는 프롬프트 안의 긴 텍스트를 자릅니다(rune 기준, 원래 의미의 앞부분 유지).
func clampForPrompt(s string, n int) string {
	s = strings.TrimSpace(strings.ReplaceAll(s, "\n", " "))
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
