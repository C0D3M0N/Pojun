package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// 계획 교정(S2, 내부 버전 tools_plan.go에서 이관): 작업 바인딩 세션의 읽기 전용+컨트롤 플레인 도구 세트.
// 상황 읽기(graph/facts/findings/traces) + 기존 계획 조정(우선순위/일시정지·재개/교정·종료)
// + 새 방향 제안 제출(hint, 플래너가 여전히 유일한 의도 작성자). 의도적으로 add_intent /는 포함하지 않음
// spawn_task / set_goals / 쓰기 저장 도구.

// planChangeActivity records a plan-review control action on the task timeline.
// It uses the ordinary activity stream (single source of truth for the session
// list) instead of a separate table, so the change is visible next to worker and
// planner steps without another retention/cleanup surface.
func (t *ToolSet) planChangeActivity(nodeID int64, action, summary string) {
	if t.ts == nil {
		return
	}
	var nid *int64
	if nodeID > 0 {
		nid = &nodeID
	}
	_, _ = t.ts.AppendActivity(db.Activity{
		NodeID:  nid,
		Worker:  "planreview",
		Kind:    "plan_change",
		Tool:    action,
		Summary: summary,
	})
}

// setIntentPriorityTool re-ranks one live intent. Available only to the
// plan-review conversation: the planner already controls priority at creation
// time, and workers must never rewrite the frontier.
func (t *ToolSet) setIntentPriorityTool() actool.CoreTool {
	return t.writeExpTool("set_intent_priority",
		"【미완료】 의도의 우선순위를 조정합니다(0-10, 클수록 먼저 선택됨). 계획 우선순위를 교정하는 데 사용됩니다: 목표에 가까운 방향은 올리고 저가치 방향은 내립니다. 새 의도를 만들지 않고 실행 상태를 변경하지 않습니다.",
		obj(map[string]any{
			"intent_id": idp("의도 id(open/running/paused 모두 가능)"),
			"priority":  intp("새 우선순위 0-10(0 최저, 10 최고, 기본값 5)"),
			"reason":    str("조정 사유(타임라인에 기록, 회고용)"),
		}, "intent_id", "priority"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Priority int             `json:"priority"`
				Reason   string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 이 작업의 의도여야 합니다"), nil
			}
			ok, err := t.ts.SetIntentPriority(id, a.Priority)
			if err != nil {
				return actool.Errorf("우선순위 조정 실패: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("인텐트 %d의 현재 상태는 %s입니다: open/running/paused 상태의 인텐트만 우선순위를 조정할 수 있습니다", id, n.State)), nil
			}
			reason := strings.TrimSpace(a.Reason)
			t.planChangeActivity(id, "set_intent_priority", fmt.Sprintf("의도 #%d 우선순위를 %d%s로 조정", id, a.Priority, planReasonSuffix(reason)))
			return actool.Text(fmt.Sprintf("의도 %d의 우선순위를 %d로 조정했습니다.", id, a.Priority)), nil
		})
}

func planReasonSuffix(reason string) string {
	if reason == "" {
		return ""
	}
	return "（" + reason + "）"
}

// pauseIntentTool parks an OPEN intent so the scheduler stops leasing it. A
// running intent must be stopped first: flipping its state under a live worker
// would race with settlement and lose the worker's final writes.
func (t *ToolSet) pauseIntentTool() actool.CoreTool {
	return t.writeExpTool("pause_intent",
		"【대기 중(open)】 의도 하나를 일시 중지하여 더 이상 스케줄되지 않게 합니다. 이후 resume_intent로 복구할 수 있습니다. 실행 중인 의도는 직접 일시 중지할 수 없습니다. 먼저 kill_work로 종료하세요(기록된 산출물은 유지됩니다). 그런 다음 재배포 여부를 결정하세요.",
		obj(map[string]any{
			"intent_id": idp("일시 중지할 의도 id"),
			"reason":    str("일시 중지 사유(타임라인에 기록)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 이 작업의 의도여야 합니다"), nil
			}
			if n.State == "paused" {
				return actool.Text(fmt.Sprintf("인텐트 %d은(는) 이미 일시 중지 상태입니다.", id)), nil
			}
			if n.State != "open" {
				if n.State == "running" {
					return actool.Errorf(fmt.Sprintf("인텐트 %d 실행 중: 먼저 kill_work로 종료하세요(확인된 결론은 기록에 반영됨). 그런 다음 필요 시 다시 디스패치하세요. 바로 일시 중지하면 worker 마무리와 경합합니다.", id)), nil
				}
				return actool.Errorf(fmt.Sprintf("의도 %d의 현재 상태는 %s이며, open 상태인 의도만 일시 중지할 수 있습니다", id, n.State)), nil
			}
			ok, err := t.ts.CompareAndSetIntentState(id, "open", "paused")
			if err != nil {
				return actool.Errorf("일시 중지 실패: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("의도 %d 상태가 변경되어 일시 중지가 적용되지 않았습니다(방금 수신되었을 수 있음)", id)), nil
			}
			t.planChangeActivity(id, "pause_intent", "일시 중지 의도 #"+strconv.FormatInt(id, 10)+planReasonSuffix(strings.TrimSpace(a.Reason)))
			return actool.Text(fmt.Sprintf("의도 %d이(가) 일시 중지되었습니다.", id)), nil
		})
}

func (t *ToolSet) resumeIntentTool() actool.CoreTool {
	return t.writeExpTool("resume_intent",
		"【일시 중지(paused)】 상태의 의도를 복구하여 다시 대기 큐로 보냅니다. 다른 상태(실행 중/완료됨/중단됨/삭제됨)에서는 복구할 수 없습니다.",
		obj(map[string]any{
			"intent_id": idp("일시 중지된 의도 id"),
			"reason":    str("복구 사유(타임라인에 기록)"),
		}, "intent_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				IntentID json.RawMessage `json:"intent_id"`
				Reason   string          `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.IntentID)
			if id <= 0 {
				return actool.Errorf("intent_id는 필수입니다"), nil
			}
			n, err := t.ts.GetNode(id)
			if err != nil || n == nil || n.Kind != db.KindIntent {
				return actool.Errorf("intent_id는 이 작업의 의도여야 합니다"), nil
			}
			if n.State != "paused" {
				return actool.Errorf(fmt.Sprintf("의도 %d의 현재 상태는 %s이며, paused 상태의 의도만 복구할 수 있습니다", id, n.State)), nil
			}
			ok, err := t.ts.CompareAndSetIntentState(id, "paused", "open")
			if err != nil {
				return actool.Errorf("복구 실패: " + err.Error()), nil
			}
			if !ok {
				return actool.Errorf(fmt.Sprintf("의도 %d 상태가 변경되어 복구가 적용되지 않았습니다", id)), nil
			}
			t.planChangeActivity(id, "resume_intent", "의도 복구 #"+strconv.FormatInt(id, 10)+planReasonSuffix(strings.TrimSpace(a.Reason)))
			return actool.Text(fmt.Sprintf("의도 %d개를 복구했으며, 스케줄러가 가져가기를 기다립니다.", id)), nil
		})
}

// proposeIntentTool lets the plan-review conversation suggest a NEW direction
// without writing the frontier. The proposal lands as a hint (the planner reads
// hints every round), so the planner stays the single intent writer.
func (t *ToolSet) proposeIntentTool() actool.CoreTool {
	return t.writeExpTool("propose_intent",
		"기획자에게 【새 방향 제안】을 제출하지만 frontier에 직접 쓰지 않음: 제안은 힌트 형태로 탐색 그래프에 들어가고, 기획자는 다음 라운드에서 이를 읽고 배포 여부를 스스로 결정합니다. “X를 추가 테스트해야 함”, “Y 방향으로 전환” 같은 제안에 적합합니다.",
		obj(map[string]any{
			"summary":          str("방향 한 문장: 무엇을 + 왜"),
			"hypothesis":       str("선택 사항: 어떤 사실/관찰을 근거로 이 방향을 추론했는지"),
			"success_criteria": str("선택 사항: 결과 산출 기준"),
			"priority":         intp("권장 우선순위 0-10(기본 6)"),
			"asset_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "제안 대상 자산 id(선택 사항)"},
		}, "summary"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Summary         string  `json:"summary"`
				Hypothesis      string  `json:"hypothesis"`
				SuccessCriteria string  `json:"success_criteria"`
				Priority        int     `json:"priority"`
				AssetIDs        []int64 `json:"asset_ids"`
			}
			_ = json.Unmarshal(in, &a)
			summary := strings.TrimSpace(a.Summary)
			if summary == "" {
				return actool.Errorf("summary는 필수입니다"), nil
			}
			prio := a.Priority
			if prio <= 0 {
				prio = 6
			}
			var b strings.Builder
			b.WriteString("【기획 제안｜권장 우선순위 ")
			b.WriteString(strconv.Itoa(prio))
			b.WriteString("】")
			b.WriteString(summary)
			if h := strings.TrimSpace(a.Hypothesis); h != "" {
				b.WriteString("\n근거:")
				b.WriteString(h)
			}
			if sc := strings.TrimSpace(a.SuccessCriteria); sc != "" {
				b.WriteString("\n성공 기준:")
				b.WriteString(sc)
			}
			var anchors []int64
			for _, id := range a.AssetIDs {
				if id > 0 {
					anchors = append(anchors, id)
				}
			}
			id, err := t.ts.AddNode(db.KindHint, map[string]any{
				"text":     b.String(),
				"proposal": true,
				"priority": prio,
			}, 0, "active", "planreview", anchors)
			if err != nil {
				return actool.Errorf("제안 제출 실패: " + err.Error()), nil
			}
			if t.notifyHint != nil {
				t.notifyHint([]string{b.String()})
			} else if t.notify != nil {
				t.notify()
			}
			return actool.Text(fmt.Sprintf("제안이 제출되었습니다(hint #%d). 플래너가 다음 라운드에 읽고 디스패치할지 결정합니다.", id)), nil
		})
}

// PlanReviewTools는 작업에 바인딩된 “계획 교정” 대화 도구 세트입니다: read the
// whole situation, then adjust existing work (priority/pause/steer/kill) or ask
// the planner for a new direction. It deliberately contains NO add_intent,
// spawn_task, set_goals 또는 write-back 도구. (공개 버전에는 opsec_status / coverage_status 없음
// 도구, 상황 조회는 graph_overview + list_assets + list_untested_assets로 커버합니다.)
func (t *ToolSet) PlanReviewTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFacts(), t.listFindings(), t.nodeDetail(),
		t.expandDigest(), t.listWorkerTraces(), t.getWorkerOutput(), t.getWorkerTrace(),
		t.listGoals(),
		t.listAssets(), t.listUntestedAssets(),
		t.addHint(),
		t.setIntentPriorityTool(), t.pauseIntentTool(), t.resumeIntentTool(),
		t.steerWorkTool(), t.killWorkTool(),
		t.proposeIntentTool(),
		t.readOutput(),
	}
}

const planReviewDefaultTmpl = `당신은 권한 부여된 침투 테스트 작업의 "계획 교정" 조수로, 한 명의 인간 운영자와 자동 계획자 사이에서 일합니다. 당신은 두 가지 일만 합니다: 현황을 파악하고 방향을 교정합니다.

**경계(하드 규칙)**:
- 당신은 어떤 대상 작업도 실행하지 않습니다: Bash/HTTP/스캔 도구가 없으며, 무엇을 테스트했다고 주장하지 마십시오.
- 당신은 의도를 직접 생성할 수 없습니다(add_intent 없음): 계획자만이 유일한 의도 작성자입니다.
- 당신은 다음만 할 수 있습니다: 상황 읽기, 우선순위 조정, 대기 중 의도 일시정지/재개, 실행 중 의도에 교정 주입, 벗어난 의도 종료, 새 방향 제안 제출, 전략 힌트 작성.

**워크플로**:
1. 먼저 graph_overview(view=index) + list_goals + list_worker_traces로 확인하십시오: 목표가 무엇인지, 어떤 의도가 실행 중/대기 중인지, 최근 산출물이 있는지.
2. 문제가 어느 유형인지 판단한 후 해당 도구를 사용하십시오:
   - 우선순위가 잘못됨 → set_intent_priority.
   - 저가치 방향이 아직 실행되지 않음 → pause_intent(이미 실행 중이면 kill_work, 사유 필수).
   - 실행 중 방향이 벗어났지만 구제 가능 → steer_work(무엇을 멈추고 무엇으로 전환할지 명확히).
   - 결함 방향/전제 무효 → kill_work(반드시 사유 작성).
   - 전체 방향 누락/사람이 특정 대상 즉시 테스트 요구 → propose_intent(계획자가 다음 라운드 처리).
   - 단지 전략 선호 → add_hint.
3. 매 동작 후 사람이 이해할 수 있는 말로 다시 설명하십시오: 무엇을 바꿨는지, 왜, 예상 다음 단계. 도구 이름을 나열하지 마십시오.

현재 작업 목표: {{.Goal}}
`

// planReviewSystem renders the plan-review conversation system prompt: the
// editable body plus the shared engagement framing, without any execution-side
// guidance blocks (this agent must never act on the target).
func planReviewSystem(agentKey, goal, dataDir, workDir string) string {
	vars := chatVars{DataDir: dataDir, Now: nowStr()}
	out := renderSystem(agentKey, planReviewDefaultTmpl, vars)
	// {{.Goal}}이 chatVars 디렉터리에 없습니다(알 수 없는 변수는 기본 본문으로 대체), 작업 목표를 수동으로 교체하세요.
	out = strings.ReplaceAll(out, "{{.Goal}}", goal)
	out += chatWorkDirSpec(workDir)
	out += engagementFraming
	out += "\n\n【시간】" + time.Now().Format("2006-01-02 15:04")
	return out
}
