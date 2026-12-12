package agent

import (
	"context"
	"encoding/json"
	"strings"

	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// searchExperience is an on-demand, read-only experience search (v0.4.103):
// current-task terminal lessons (intent_reflections) + cross-task successful
// playbooks. Worker/planner call it before repeating a direction or switching
// tactics; it is deliberately not injected wholesale into every prompt.
func (t *ToolSet) searchExperience() actool.CoreTool {
	return readTool(
		"search_experience",
		"경험 검색(읽기 전용): 키워드/차원별로 이 작업의 최종 상태 경험(성공, 무산출, 차단 원인)과 이 작업의 성공 playbook을 조회합니다."+
			"동일 방향 반복, 전술 변경, 또는 특정 경로의 시도 여부를 판단하기 전에 호출하세요; lesson/playbook 요약과 출처를 반환합니다.",
		obj(map[string]any{
			"query":     str("키워드(선택): 요약/lesson/가정/인수 기준 매칭"),
			"dimension": str("차원 필터(선택): recon/authz/injection/upload/ssrf/rce/cred-reuse/data-export/payment/privesc/lateral"),
			"vulnclass": str("취약점 분류(선택, 작업 간 playbook 매칭용)"),
			"techs":     map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "기술 스택 키워드(선택, playbook 매칭용)"},
			"limit":     intp("반환 개수 상한(기본 10, 최대 30)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.ts == nil {
				return actool.Errorf("search_experience에는 작업 컨텍스트가 필요합니다"), nil
			}
			var a struct {
				Query     string   `json:"query"`
				Dimension string   `json:"dimension"`
				VulnClass string   `json:"vulnclass"`
				Techs     []string `json:"techs"`
				Limit     int      `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 {
				limit = 10
			}
			if limit > 30 {
				limit = 30
			}
			q := strings.ToLower(strings.TrimSpace(a.Query))
			dim := IntentDimension(a.Dimension, "")
			lessons := []map[string]any{}
			if items, err := t.ts.RecentReflections(200); err == nil {
				for _, r := range items {
					if dim != "" && r.Dimension != dim {
						continue
					}
					if q != "" {
						hay := strings.ToLower(r.Summary + " " + r.Lesson + " " + r.Hypothesis + " " + r.SuccessCriteria)
						if !strings.Contains(hay, q) {
							continue
						}
					}
					lessons = append(lessons, map[string]any{
						"intent_id": r.IntentID, "dimension": r.Dimension, "state": r.TerminalState,
						"reason": r.TerminalReason, "wrote": r.WroteBack, "calls": r.ToolCalls,
						"errors": r.ToolErrors, "lesson": r.Lesson,
					})
					if len(lessons) >= limit {
						break
					}
				}
			}
			playbooks := []db.Playbook{}
			if MatchPlaybooksFn != nil && (strings.TrimSpace(a.VulnClass) != "" || len(a.Techs) > 0) {
				playbooks = MatchPlaybooksFn(t.taskID, strings.TrimSpace(a.VulnClass), a.Techs, "", limit)
			}
			out := map[string]any{"lessons": lessons, "playbooks": playbooks}
			if len(lessons) == 0 && len(playbooks) == 0 {
				out["note"] = "일치하는 경험이 없습니다. 새로운 방향일 수 있으니 현재 증거에 따라 계속하고, 최종 상태에서 lesson을 다시 기록하세요(엔진 자동)."
			}
			return jsonResult(out)
		})
}
