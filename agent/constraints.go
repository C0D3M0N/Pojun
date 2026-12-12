package agent

import (
	"strings"

	"github.com/chu0119/pojun/db"
)

// constraintBlock renders this task's operation constraints (task_constraints) as a
// high-priority block appended to the planner/worker system prompt. allow/deny are
// grouped; empty string when there are no constraints (or ts is nil). The framing
// deliberately puts these ABOVE the exploration/expansion heuristics so a declared
// boundary wins the tug-of-war against "chase another entry surface".
func constraintBlock(ts *db.ExplorationStore) string {
	if ts == nil {
		return ""
	}
	rows, err := ts.ListConstraints()
	if err != nil || len(rows) == 0 {
		return ""
	}
	var allow, deny []string
	for _, c := range rows {
		text := strings.TrimSpace(c.Text)
		if text == "" {
			continue
		}
		if c.Kind == "allow" {
			allow = append(allow, "- "+text)
		} else {
			deny = append(deny, "- "+text)
		}
	}
	if len(allow) == 0 && len(deny) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\n【작업 제약(최고 우선순위, 아래의 모든 탐색/확장 휴리스틱보다 우선함; 각 의도를 생성할 때마다, 각 동작을 실행하기 전마다 반드시 위반 여부를 먼저 자체 점검해야 하며, 위반하면 수행할 수 없음)】:")
	if len(allow) > 0 {
		b.WriteString("\n허용되는 작업:\n")
		b.WriteString(strings.Join(allow, "\n"))
	}
	if len(deny) > 0 {
		b.WriteString("\n금지된 작업:\n")
		b.WriteString(strings.Join(deny, "\n"))
	}
	b.WriteString("\n（제약 범위 밖의 새 대상/새 포트/새 호스트를 발견한 것은 권한 획득을 의미하지 않습니다: 위에 명시된 허용 범위에 속하지 않으면 out-of-scope 사실로 기록하고 건너뛰며, 이에 대한 파생 의도를 세우거나 동작을 실행해서는 안 됩니다.）")
	return b.String()
}
