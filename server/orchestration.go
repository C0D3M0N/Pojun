package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// jsonResult marshals v to a JSON tool result.
func jsonResult(v any) (actool.Result, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return actool.Errorf(err.Error()), nil
	}
	return actool.Text(string(b)), nil
}

// 本文件实现 P2「跨任务编排工具集」(docs/跑分编排 §2 P2)。这些是 host 工具——需要
// Manager(임의 작업의 Store), Engine(일시정지), 그리고 작업 생성 흐름에 접근하므로 server 계층에 있습니다.
// 읽기 계열 도구는 「기존 per-task 도구」를 대상 작업의 store로 리다이렉트해 실행한다(임시 ToolSet 생성
// 그리고 해당 도구를 Call)하여, 완전히 동일한 로직을 재사용; 제어 유형(spawn/pause)은 Manager/Engine을 직접 호출합니다.
// 이들은 트래픽 도구처럼 tools 테이블에 seed되고, agent별로 바인딩된다(오케스트레이션 agent에만 바인딩해야 보임).

// hostTools is the runtime host-tool provider fed to ToolAugment: traffic tools
// (gated by capture) + cross-task orchestration tools + user-defined custom tools.
// The second return is the names of custom tools flagged `deferred` (schema
// withheld, routed via SearchExtraTools/ExecuteExtraTool). Per-agent binding still
// decides who actually sees any of them.
//
//nolint:unused // used as the hostTools provider in wireAgentAugment
func (s *Server) hostTools() ([]actool.CoreTool, map[string][]string) {
	tools := append([]actool.CoreTool{}, s.m.HostTools()...)
	tools = append(tools, s.orchestrationTools()...)
	tools = append(tools, s.findingRetestTools()...)
	tools = append(tools, s.platformTools()...) // 플랫폼 조작 도구(skill/도구/MCP 생성·수정, Auto용)
	tools = append(tools, s.proxyTools()...)    // 프록시 풀: 상태 조회 + 불량 출구 보고
	custom, err := s.customTools()
	if err != nil {
		log.Printf("[custom-tool] 로드 실패: %v", err)
		return tools, nil
	}
	tools = append(tools, custom...)
	// deferred custom tools → name -> its bound agent keys. ToolAugment turns a
	// name into a deferred entry only for agents it's actually bound to (so we don't
	// advertise a tool the per-agent binding will drop from the callable set).
	deferred := map[string][]string{}
	rows, _ := s.m.pg.ListCustomTools()
	for _, t := range rows {
		if t.Deferred && t.Enabled {
			deferred[t.Key] = t.Agents
		}
	}
	return tools, deferred
}

// orchestrationTools returns the cross-task tool set. Bound per-agent via the
// tools table (default: no binding — opt-in for orchestration agents).
func (s *Server) orchestrationTools() []actool.CoreTool {
	return []actool.CoreTool{
		s.toolListTasks(),
		s.toolListLLMProfiles(),
		s.toolSpawnTask(),
		s.toolPauseTask(),
		s.toolGetTaskGraph(),
		s.toolListTaskFindings(),
		s.toolAddHint(),
		s.toolGetWorkerTrace(),
		s.toolListWorkerTraces(),
		s.toolSearchWorkerTraces(),
		s.toolGetTaskNodeDetail(),
		s.toolUpdateFindingReport(),
		s.toolGetFindingTraffic(),
		s.toolBindFindingTraffic(),
	}
}

// --- schema helpers ---

func strParam(desc string) map[string]any {
	return map[string]any{"type": "string", "description": desc}
}

// parseProfileID reads an LLM profile id from a tool arg that may arrive as a JSON
// number (5) or a numeric string ("5"); returns 0 when absent/unparseable.
func parseProfileID(raw json.RawMessage) int64 {
	if len(raw) == 0 {
		return 0
	}
	var n int64
	if json.Unmarshal(raw, &n) == nil {
		return n
	}
	var str string
	if json.Unmarshal(raw, &str) == nil {
		v, _ := strconv.ParseInt(strings.TrimSpace(str), 10, 64)
		return v
	}
	return 0
}

func objSchema(props map[string]any, required ...string) map[string]any {
	m := map[string]any{"type": "object", "properties": props}
	if len(required) > 0 {
		req := make([]any, len(required))
		for i, r := range required {
			req[i] = r
		}
		m["required"] = req
	}
	return m
}

func roTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		ReadOnly:   func(json.RawMessage) bool { return true },
		Concurrent: func(json.RawMessage) bool { return true },
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

func wrTool(name, desc string, schema map[string]any, run func(context.Context, json.RawMessage) (actool.Result, error)) actool.CoreTool {
	return actool.Build(actool.Spec{
		Name: name, Description: desc, Schema: schema,
		Permissions: func(context.Context, json.RawMessage, permission.Context) permission.Decision {
			return permission.Allowed()
		},
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			return run(ctx, in)
		},
	})
}

// delegateToTask resolves the `task_id` in the input, builds a ToolSet bound to
// that task's store, strips task_id, and calls the chosen per-task tool — so the
// cross-task read reuses the exact in-task logic against another task.
func (s *Server) delegateToTask(ctx context.Context, in json.RawMessage, pick func(*agent.ToolSet) actool.CoreTool) (actool.Result, error) {
	var head struct {
		TaskID string `json:"task_id"`
	}
	_ = json.Unmarshal(in, &head)
	if strings.TrimSpace(head.TaskID) == "" {
		return actool.Errorf("task_id는 필수입니다"), nil
	}
	t, ok := s.m.Task(head.TaskID)
	if !ok {
		return actool.Errorf("task가 존재하지 않습니다: " + head.TaskID), nil
	}
	var m map[string]json.RawMessage
	_ = json.Unmarshal(in, &m)
	delete(m, "task_id")
	inner, _ := json.Marshal(m)
	tsx := agent.NewToolSet(t.Store, "orchestrator")
	if s.m.Assets() != nil {
		tsx.SetAssetStore(s.m.Assets(), s.m.Assets().Companies())
	}
	tsx.SetNotify(t.Notify)         // 범용 웨이크업(전용 콜백이 없는 쓰기 작업이 이를 사용; 읽기 도구는 no-op)
	tsx.SetNotifyHint(t.NotifyHint) // add_hint → '사람이 전략 힌트 N개를 추가함: …'을 기록하여 트리거하고 planner를 깨웁니다
	return pick(tsx).Call(ctx, inner, nil)
}

// --- tools ---

func (s *Server) toolListTasks() actool.CoreTool {
	return roTool("list_tasks",
		"모든 작업을 나열합니다(id/설명/목표/상태/실행 시간/상위 작업/LLM 구성). 오케스트레이션 에이전트가 이를 사용해 전체 상황을 파악하고, 어떤 작업이 너무 오래 막혀 있는지, 각각 어떤 LLM을 사용하는지 확인합니다. 실행 시간: 실행 중=생성→현재, 최종 상태=생성→마지막 활동(초). llm_profile: 작업 planner/worker가 사용하는 구성 이름, (활성 구성)=전역 활성 구성을 따름.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			lastAct, _ := s.m.PG().LastActivityAll()
			// id -> name to resolve each task's pinned LLM profile.
			profName := map[int64]string{}
			if profs, err := s.m.pg.ListProfiles(); err == nil {
				for _, p := range profs {
					profName[p.ID] = p.Name
				}
			}
			out := make([]map[string]any, 0)
			for _, t := range s.m.List() {
				status := s.deriveTaskStatus(t)
				end := lastAct[t.ExpID]
				if live := s.engine.LastActivity(t.ID); live > end {
					end = live
				}
				dur := int64(0)
				if status == "running" {
					dur = time.Now().Unix() - t.CreatedAt
				} else if end > t.CreatedAt {
					dur = end - t.CreatedAt
				}
				row := map[string]any{"id": t.ID, "description": t.Description, "goal": t.Goal, "status": status, "run_seconds": dur}
				if t.ParentRef != "" {
					row["parent_ref"] = t.ParentRef
				}
				llmState := t.llmStateSnapshot()
				if llmState.ProfileID == nil {
					row["llm_profile"] = "(활성 구성)"
				} else if n, ok := profName[*llmState.ProfileID]; ok {
					row["llm_profile"] = n
				} else {
					row["llm_profile"] = fmt.Sprintf("#%d(삭제됨)", *llmState.ProfileID)
				}
				out = append(out, row)
			}
			return jsonResult(out)
		})
}

// toolListLLMProfiles lists the available LLM profiles (name/model/active) so an
// orchestration agent can pick one for spawn_task's llm_profile. Never leaks keys.
func (s *Server) toolListLLMProfiles() actool.CoreTool {
	return roTool("list_llm_profiles",
		"사용 가능한 LLM 구성(profile)을 나열합니다: id, 이름, 모델, 형식, 현재 활성 구성 여부. id를 사용해 spawn_task의 llm_profile_id 파라미터로 하위 작업 전용 LLM을 지정하세요(예: 정찰에는 저렴한 모델, 익스플로잇에는 강한 모델). API Key는 포함하지 않습니다.",
		objSchema(map[string]any{}),
		func(context.Context, json.RawMessage) (actool.Result, error) {
			profs, err := s.m.pg.ListProfiles()
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			out := make([]map[string]any, 0, len(profs))
			for _, p := range profs {
				out = append(out, map[string]any{
					"id": p.ID, "name": p.Name, "model": p.Model, "format": p.Format, "is_active": p.IsDefault,
				})
			}
			return jsonResult(map[string]any{"profiles": out})
		})
}

func (s *Server) toolSpawnTask() actool.CoreTool {
	return wrTool("spawn_task",
		"새 하위 작업을 생성하고 탐색 엔진을 시작한 후 task_id를 반환합니다. 하나의 일(예: 문제 하나/목표 하나)을 독립 작업으로 분배하는 데 사용합니다. parent_ref는 선택 사항: 현재 오케스트레이션에 연결된 상위 작업 id를 입력해 부모-자식 관계를 설정합니다."+
			"**하나의 작업 = 하나의 대상 + 전체 침투 체인**(자산 발견→서비스 식별→취약점 탐지→검증→보고): 동일 대상의 여러 단계는 반드시 같은 작업의 goal에 작성해야 합니다,"+
			"단계별로 여러 작업으로 나누어 병렬 실행하지 마세요——같은 자산을 중복 스캔하게 되고, 뒤 작업은 시작 시 선행 자산이 전혀 없습니다. 서로 의존하지 않는 여러 목표가 있을 때만 여러 작업을 만드세요.",
		objSchema(map[string]any{
			"description":            strParam("작업 설명(짧은 제목)"),
			"goal":                   strParam("작업 목표(달성해야 할 사항)"),
			"parent_ref":             strParam("선택 사항: 상위 작업 id(부모-자식 연결)"),
			"source_task_ids":        map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": fmt.Sprintf("선택 사항: 읽기 전용으로 상속할 원본 작업 id 목록(최대 %d개). 하위 작업은 이 작업들에서 이미 확인된 자산/결론을 시작점으로 읽기 전용 참조할 수 있습니다. parent_ref의 순수 부모-자식 포인터와 달리 이는 내용 상속입니다.", db.MaxTaskSourceCount)},
			"llm_profile_id":         map[string]any{"type": "integer", "description": "선택 사항: 이 하위 작업의 planner/worker용 LLM 구성 id 지정(list_llm_profiles 참조). 비워 두면 상위 작업을 상속하고, 이후 전역 활성 구성으로 폴백합니다."},
			"timeout_seconds":        map[string]any{"type": "integer", "description": "선택 사항: 작업 수준 타임아웃(초). 시간이 되면 정상적 마무리를 트리거하고 timeout 최종 상태로 진입합니다. 비워 두거나 0 = 시간 제한 없음"},
			"plan_heartbeat_seconds": map[string]any{"type": "integer", "description": "선택 사항: planner 하트비트 트리거 간격(초). 이전 계획 라운드 종료/작업 시작 후 해당 값에 도달할 때까지 트리거가 없으면 → 계획 라운드를 트리거합니다(데드락 대비 + 감독하기 위해 진행 중인 worker를 깨움). 비워 두거나 0 = 기본값 600(10min);"},
			"seed_first_intent":      map[string]any{"type": "boolean", "description": "선택 사항: 단순 작업에 활성화할 수 있으며, 생성 시 시드 의도(내용=설명+목표)를 바로 전달하여 worker가 첫 planner를 기다리지 않고 테스트를 바로 시작하게 합니다. 기본값 false(표준 방식으로 먼저 계획 후 실행)."},
		}, "description", "goal"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Description          string          `json:"description"`
				Goal                 string          `json:"goal"`
				ParentRef            string          `json:"parent_ref"`
				SourceTaskIDs        []string        `json:"source_task_ids"`
				LLMProfileID         json.RawMessage `json:"llm_profile_id"`
				TimeoutSeconds       int             `json:"timeout_seconds"`
				PlanHeartbeatSeconds int             `json:"plan_heartbeat_seconds"`
				SeedFirstIntent      bool            `json:"seed_first_intent"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Description) == "" {
				a.Description = "이름 없는 작업"
			}
			if strings.TrimSpace(a.Goal) == "" {
				return actool.Errorf("goal은 필수입니다"), nil
			}
			if a.TimeoutSeconds < 0 {
				a.TimeoutSeconds = 0
			}
			// 읽기 전용 상속 원본 작업: 수량 상한 + 각 id의 유효성/중복 제거/존재 여부, 검증 규칙은 HTTP 작업 생성과 같다.
			if len(a.SourceTaskIDs) > db.MaxTaskSourceCount {
				return actool.Errorf(fmt.Sprintf("연관 작업은 최대 %d개까지 선택할 수 있습니다", db.MaxTaskSourceCount)), nil
			}
			sourceIDs := make([]int64, 0, len(a.SourceTaskIDs))
			seenSources := map[int64]bool{}
			for _, raw := range a.SourceTaskIDs {
				id, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
				if err != nil || id <= 0 || seenSources[id] {
					return actool.Errorf("연관 작업 id가 유효하지 않거나 중복되었습니다"), nil
				}
				if _, ok := s.m.Task(strconv.FormatInt(id, 10)); !ok {
					return actool.Errorf(fmt.Sprintf("연결된 작업 #%d이(가) 없습니다", id)), nil
				}
				seenSources[id] = true
				sourceIDs = append(sourceIDs, id)
			}
			// LLM profile resolution: explicit id > inherit parent's pin > active(nil).
			var pin *int64
			if id := parseProfileID(a.LLMProfileID); id > 0 {
				if _, ok := s.loadProfileConfig(id); !ok {
					return actool.Errorf(fmt.Sprintf("LLM 구성 #%d이(가) 없거나 API Key가 설정되지 않았습니다", id)), nil
				}
				pin = &id
			} else if a.ParentRef != "" {
				if pt, ok := s.m.Task(a.ParentRef); ok {
					pin = pt.LLMProfileID
				}
			}
			var llmIDs []int64
			if pin != nil {
				llmIDs = []int64{*pin}
			}
			t, err := s.m.CreateTaskWithOptions(a.Description, a.Goal, db.TaskCreateOptions{
				SourceTaskIDs:        sourceIDs,
				LLMProfileIDs:        llmIDs,
				TimeoutSeconds:       a.TimeoutSeconds,
				PlanHeartbeatSeconds: a.PlanHeartbeatSeconds,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if a.ParentRef != "" {
				t.ParentRef = a.ParentRef
				if id, e := strconv.ParseInt(t.ID, 10, 64); e == nil {
					_ = s.m.PG().SetParentRef(id, a.ParentRef)
				}
			}
			// 공유된 생성 후 흐름으로, HTTP 작업 생성(server.go createTask)과 동일한 launchTask 구간을 재사용:
			// seed + 백그라운드에서 가시적으로 목표 분해(0라운드/LLM 단계/goal별) + engine.Run.
			// seed_first_intent 기본값 false(표준은 먼저 계획 후 실행); 간단한 작업은 켜서 work 하나를 바로 내려 테스트할 수 있음.
			s.launchTask(t, a.Description+" "+a.Goal, a.SeedFirstIntent)
			return actool.Text(fmt.Sprintf("task created: %s", t.ID)), nil
		})
}

func (s *Server) toolPauseTask() actool.CoreTool {
	return wrTool("pause_task", "지정된 작업을 일시 중지합니다(planner/worker 루프 중지).",
		objSchema(map[string]any{"task_id": strParam("일시 중지할 작업 id")}, "task_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				TaskID string `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			t, ok := s.m.Task(a.TaskID)
			if !ok {
				return actool.Errorf("task가 존재하지 않습니다: " + a.TaskID), nil
			}
			if _, err := s.applyTaskControlWithCause(t, "pause", agent.AbortPausedByOrchestrator); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text("task paused: " + a.TaskID), nil
		})
}

func (s *Server) toolGetTaskGraph() actool.CoreTool {
	return roTool("get_task_graph", "지정한 작업의 탐색 그래프 개요를 읽습니다(graph_overview와 동일: 자산 수/frontier/발견/커버리지 등). task_id로 작업을 지정합니다.",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GraphOverviewTool)
		})
}

func (s *Server) toolListTaskFindings() actool.CoreTool {
	return roTool("list_task_findings", "지정한 작업의 확인된 취약점을 읽습니다(flag/PoC 포함; 각 항목에 id/task_id/intent_id/vulnclass/severity/요약/상태 포함). task_id로 작업을 지정합니다.",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListFindingsTool)
		})
}

func (s *Server) toolAddHint() actool.CoreTool {
	return wrTool("add_task_hint", "지정된 작업에 전략적 힌트를 주입합니다(해당 작업의 planner가 다음 라운드에서 의도를 생성할 때 읽게 됩니다).\n"+
		"★배치 우선: 여러 힌트를 hints 배열에 넣어 한 번에 제출(ids 배열 반환, hints와 같은 길이·순서, 실패 항목 id=0); 단일이면 hints를 생략하고 최상위 text에 직접 지정.",
		objSchema(map[string]any{
			"task_id":      strParam("작업 id"),
			"hints":        map[string]any{"type": "array", "description": "[우선 사용] 힌트 배열, 각 요소 필드는 최상위와 동일(text/asset_ids/traffic_refs).", "items": objSchema(map[string]any{"text": strParam("프롬프트 내용"), "asset_ids": map[string]any{"type": "array", "items": map[string]any{"type": "integer"}}, "traffic_refs": agent.HintTrafficSchema()})},
			"text":         strParam("[단일] 힌트 내용"),
			"traffic_refs": agent.HintTrafficSchema(),
			"asset_ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "앵커된 자산 id(선택, 0/1/여러 개; 해당 작업 내 자산 id)"},
		}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).AddHintTool)
		})
}

func (s *Server) toolGetWorkerTrace() actool.CoreTool {
	return roTool("get_task_worker_trace",
		"지정된 작업에서 특정 work(의도)의 실행 과정 보기: get_task_worker_trace(task_id, intent_id)로 단계 요약을 확인하고, step_ids=[...]를 함께 지정해 해당 단계들의 전체 내용을 가져옵니다(한 번에 최대 5개, 더 많이 전달하면 앞의 5개만 반환).",
		objSchema(map[string]any{
			"task_id":   strParam("작업 id"),
			"intent_id": map[string]any{"type": "integer", "description": "인텐트 id(해당 작업의 work)"},
			"step_ids":  map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "선택 사항: 전체 내용을 가져올 단계 id(한 번에 최대 5개, 더 많이 전달하면 처음 5개만 반환되고 나머지는 omitted_step_ids에 나열됨)"},
		}, "task_id", "intent_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).GetWorkerTraceTool)
		})
}

func (s *Server) toolListWorkerTraces() actool.CoreTool {
	return roTool("list_task_worker_traces", "지정된 작업에서 실행된 work(의도)와 각 단계 수를 나열하여, 어떤 work를 검토할 가치가 있는지 찾는 데 사용합니다(이어서 get_task_worker_trace 사용).",
		objSchema(map[string]any{"task_id": strParam("작업 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).ListWorkerTracesTool)
		})
}

func (s *Server) toolSearchWorkerTraces() actool.CoreTool {
	return roTool("search_task_worker_traces", "지정한 작업에서 키워드로 모든 work의 실행 과정을 검색합니다(일치한 단계 요약 + intent_id 반환).",
		objSchema(map[string]any{"task_id": strParam("작업 id"), "q": strParam("검색 키워드")}, "task_id", "q"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).SearchWorkerTracesTool)
		})
}

func (s *Server) toolGetTaskNodeDetail() actool.CoreTool {
	return roTool("get_task_node_detail",
		"지정한 작업에서 특정 탐색 그래프 노드의 전체 내용(발견/사실/의도/목표: 요약 + 상세/증거/PoC)을 읽습니다. id는 탐색 노드 id입니다(예: report_finding이 반환한 id 또는 list_task_findings의 id). 취약점 보고서를 작성하기 전에 이를 사용해 해당 취약점의 전체 증거를 가져옵니다.",
		objSchema(map[string]any{
			"task_id": strParam("작업 id"),
			"id":      map[string]any{"type": "integer", "description": "탐색 그래프 노드 id(자산 id 아님)"},
		}, "task_id", "id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			return s.delegateToTask(ctx, in, (*agent.ToolSet).NodeDetailTool)
		})
}

// toolUpdateFindingReport writes/overwrites a finding's detailed Markdown report.
// finding_id is the id report_finding returned ("finding recorded: <id>", the
// finding node id). The write (SetFindingReportByNodeID) is keyed by node_id and
// task-agnostic, so this host tool needs no task_id / exploration store.
func (s *Server) toolUpdateFindingReport() actool.CoreTool {
	return wrTool("update_finding_report",
		"등록된 취약점에 대해 【상세 보고서】를 작성/업데이트합니다(Markdown 전체 내용, 전체 단락을 이전 내용에 덮어씀). finding_id에는 report_finding이 반환한 id(\"finding recorded: <id>\" 안의 숫자)를 전달합니다. 보고서에는 취약점 개요, 영향 및 피해, 재현 단계, 증거/PoC, 수정 권고를 포함하는 것이 좋습니다.",
		objSchema(map[string]any{
			"finding_id":       map[string]any{"type": "integer", "description": "대상 취약점 id(report_finding이 반환한 id)"},
			"report":           strParam("상세 보고서 전체, Markdown 형식"),
			"evidence_version": map[string]any{"type": "integer", "description": "get_finding_traffic이 반환한 증거 version; 보고서가 새로운 증거 변경을 덮어쓰지 않도록 방지하는 데 사용됩니다"},
		}, "finding_id", "report"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				EvidenceVersion *int64          `json:"evidence_version"`
				FindingID       json.RawMessage `json:"finding_id"`
				Report          string          `json:"report"`
			}
			_ = json.Unmarshal(in, &a)
			nodeID := parseProfileID(a.FindingID) // ‘숫자 또는 숫자 문자열’ 파싱을 재사용
			if nodeID <= 0 {
				return actool.Errorf("finding_id가 유효하지 않습니다"), nil
			}
			n, err := s.m.pg.SetFindingReportVersionByNodeID(ctx, nodeID, a.Report, a.EvidenceVersion)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if n == 0 {
				return actool.Errorf(fmt.Sprintf("finding_id=%d에 해당하는 취약점 기록을 찾을 수 없습니다(먼저 report_finding으로 등록하세요)", nodeID)), nil
			}
			return actool.Text(fmt.Sprintf("finding %d report updated (%d chars)", nodeID, len(a.Report))), nil
		})
}

// deriveTaskStatus mirrors listTasks' status derivation for the list_tasks tool.
func (s *Server) deriveTaskStatus(t *Task) string {
	lifecycle := t.lifecycleSnapshot()
	switch {
	case isTerminalStatus(lifecycle.Status):
		return lifecycle.Status
	case lifecycle.Paused || s.engine.IsPaused(t.ID):
		return "paused"
	case s.engine.ReadyFor(t) && s.engine.Started(t.ID):
		return "running"
	}
	return "created"
}

// orchestrationToolSeeds seeds the cross-task tools into the tools table so they
// are bindable per-agent (default: bound to nobody — opt-in for orchestration
// agents). First-insert only, like the traffic seeds.
func (s *Server) seedOrchestrationTools() {
	// task-op + platform tools default-bind to the built-in Auto agent (그것은 태생적으로 ...에 사용됩니다
	// 운영 플랫폼). SeedTool 최초 삽입 시 적용; 레거시 DB에서 이미 seed된 행은 seedAutoDefaultBindings가 보충 바인딩합니다.
	autoAgents, _ := json.Marshal([]string{"auto"})
	for _, t := range s.orchestrationTools() {
		schema, _ := json.Marshal(t.InputSchema())
		bindings := autoAgents
		if t.Name() == "bind_finding_traffic" {
			bindings = json.RawMessage(`["reporter"]`)
		}
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, bindings)
	}
	for _, t := range s.platformTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, autoAgents)
	}
	// 프록시 풀 도구는 기본적으로 worker + planner에 바인딩됩니다: 실행자가 「대상 연결 불가」 상황에서 풀 상태를 조회할 수 있어야 합니다
	// 또한 불량 이그레스를 보고하며, 계획자가 상황을 읽을 때도 쓸 수 있습니다.
	proxyAgents, _ := json.Marshal([]string{"worker", "planner"})
	for _, t := range s.proxyTools() {
		schema, _ := json.Marshal(t.InputSchema())
		_ = s.m.PG().SeedTool(t.Name(), t.Description(), schema, proxyAgents)
	}
	s.refreshBuiltinToolSchemas()
	s.seedAutoDefaultBindings()
	s.seedPlannerDefaultBindings()
	s.seedPlannerListAssetsBinding()
	s.seedCompanyScopeRebind()
	s.seedWorkerReadToolsUnbind() // list_facts/list_companies/list_worker_traces를 worker에서 기본적으로 분리(일회성)
	s.seedWorkerReadbackRebind()  // 구 마이그레이션의 잘못된 삭제 수정: search_all_worker_traces/get_worker_trace/node_detail을 worker에 다시 바인딩(일회성)
	s.seedAutoReportFindingBinding()
	s.reseedGoalsPrompt()             // goals 프롬프트에 「추출 작업 제약」 단계 추가 → 기존 라이브러리에 새 기본값 한 버전 추가(일회성)
	s.reseedMainAgentPrompt()         // mainagent 프롬프트에 「목표 달성 후 add_intent로 목표 생성 여부를 되묻기」(1회성) 추가
	s.reseedPlannerPrompt()           // planner 프롬프트: '0 의도'의 정당한 이유를 다시 작성 + 정량적 인수 확인 추가(일회성)
	s.reseedWorkerPrompt()            // worker 프롬프트: 부정 결론 증거 기준 추가(일회성)
	s.seedReporterAgent()             // 「보고서 작성」 agent 프리셋 + 도구 바인딩 + finding 트리거(일회성)
	s.upgradeReporterTriggerMessage() // 구 DB 마이그레이션 보충: reporter가 evidence_version을 한 번만 회신하도록 합니다
	s.seedFindingTrafficTools()       // 선택적 증거 매개변수와 읽기 전용 증거 도구를 추가하고 사용자 구성을 유지
	s.seedFindingWorkflowTools()
	// 참고: pentest의 기본 도구 바인딩은 마이그레이션이 필요 없습니다——BuiltinToolSeeds가 완전히 새로 초기화될 때 이미
	// list_assets/insert_assets/report_finding/list_findings/list_companies 와 함께
	// pentest도 함께 seed했습니다(프로젝트에 아직 기존 DB가 없어 마이그레이션은 하지 않음).
}

// refreshBuiltinToolSchemas propagates code schema/description changes on the
// orchestration + platform tools into already-seeded rows ONCE per version flag —
// SeedTool is first-insert-only, so a new param (e.g. spawn_task의 llm_profile) never
// reaches an old DB otherwise. Preserves each tool's agent binding + enabled flag.
// Bump the flag whenever these tools' schemas/descriptions change in code.
func (s *Server) refreshBuiltinToolSchemas() {
	const flag = "tool_schema_refresh_v8_spawntask_one_target"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	tools := append(s.orchestrationTools(), s.platformTools()...)
	for _, t := range tools {
		schema, _ := json.Marshal(t.InputSchema())
		if err := s.m.pg.RefreshToolDefaults(t.Name(), t.Description(), schema); err != nil {
			log.Printf("[tools] refresh %s schema failed: %v", t.Name(), err)
		}
	}
	// 동시에 일부 내장 agent 도구를 코드 기본값으로 덮어씀:
	//   - goal_met: 구 DB seed 설명에 “이번 계획 라운드 종료”라는 오해를 부르는 표현이 있어, planner가 이를 그렇게 받아들이게 합니다
	//     “빈 라운드 종료” 수단, 시작하자마자 전체 작업 완료로 오판.
	//   - insert_assets: related 입력 파라미터 추가(자산이 현재 작업과 관련 있는지 표시, 커버리지 포함 여부 결정),
	//     SeedTool은 최초 삽입만 수행하며, 이미 seed된 스키마의 기존 DB는 그렇지 않으면 이 새 파라미터를 받을 수 없습니다.
	//   - list_facts: 페이지네이션으로 변경, limit/before/q 입력 매개변수 추가; 기존 DB에 이미 seed된 빈 schema는 그렇지 않으면
	//     도구 관리 페이지에 「매개변수 없음」을 표시하며, 모델도 이 매개변수 설명을 얻을 수 없다.
	refreshBuiltin := map[string]bool{"goal_met": true, "insert_assets": true, "list_facts": true}
	for _, sd := range agent.BuiltinToolSeeds() {
		if !refreshBuiltin[sd.Key] {
			continue
		}
		schema, _ := json.Marshal(sd.Schema)
		if err := s.m.pg.RefreshToolDefaults(sd.Key, sd.Desc, schema); err != nil {
			log.Printf("[tools] refresh %s desc failed: %v", sd.Key, err)
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
	log.Printf("[tools] orchestration/platform 도구 schema를 코드 기본값으로 새로 고쳤습니다(일회성)")
}

// reseedGoalsPrompt는 goals 목표 분해기의 프롬프트를 【현재 코드 기본값】으로 새로 고칩니다——기본 본문에 새로 추가되었기 때문입니다
// 「먼저 작업 제약(set_constraints)을 추출한 뒤 목표를 분해」하는 단계이며, SeedPromptIfEmpty는 최초 삽입 only이고, 기존 라이브러리는
// 기존 version 1은 이 단계를 받지 못합니다. 여기서는 버전 관리로 [새 버전 추가] 후 전환합니다(ResetPromptToDefault),
// 이전 버전은 여전히 기록에 남아 있으며, 사용자가 사용자 정의한 경우 버전 기록에서 찾을 수 있다. settings flag 가드 → 한 번만 수행;
// 앞으로 기본값이 또 바뀌면 이 flag를 bump하세요. 새 DB는 처리할 필요 없습니다(SeedPromptIfEmpty가 이미 최신 기본값을 seed함).
func (s *Server) reseedGoalsPrompt() {
	const flag = "goals_prompt_constraint_step_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 관계없이 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("goals")
	if err != nil || a == nil {
		return // 새 데이터베이스에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션이 필요 없습니다
	}
	tmpl := agent.BuiltinPromptSeeds()["goals"]
	if tmpl == "" {
		return
	}
	// 새 라이브러리의 seedPrompts에는 최신 기본값이 이미 seed되었습니다 → 현재 버전은 이미 코드 기본값과 같으므로 중복 버전을 더 추가할 필요가 없습니다.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] goals 프롬프트를 새 기본값으로 다시 쓰기 실패: %v", err)
		return
	}
	log.Printf("[prompts] goals 프롬프트에 새 기본 버전이 추가되었습니다(추출 작업 제약 단계 추가, 일회성)")
}

// reseedMainAgentPrompt는 mainagent 프롬프트를 【현재 코드 기본값】으로 다시 시드합니다—기본 본문에 「목표 전체」가 새로 추가되었습니다.
// 달성 후 add_intent가 인텐트를 직접 투입할 때, 사람에게 공식 목표로 등록할지 되묻는」 이 안내 문구이며, SeedPromptIfEmpty가 먼저 삽입합니다
// only, 기존 저장소에 이미 있는 버전은 받을 수 없음. 버전 관리에서 【새 버전 추가】하고 전환(ResetPromptToDefault), 이전 버전은 여전히
// 히스토리에 보존되며, 사용자가 사용자 지정한 경우 버전 기록에서 복원 가능. settings flag 가드 → 한 번만. 새 라이브러리는 처리 불필요
// (SeedPromptIfEmpty가 최신 기본값을 이미 seed함). reseedGoalsPrompt와 완전히 같은 구조다.
func (s *Server) reseedMainAgentPrompt() {
	const flag = "mainagent_prompt_goalless_intent_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 관계없이 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("mainagent")
	if err != nil || a == nil {
		return // 새 데이터베이스에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션이 필요 없습니다
	}
	tmpl := agent.BuiltinPromptSeeds()["mainagent"]
	if tmpl == "" {
		return
	}
	// 새 라이브러리의 seedPrompts에는 최신 기본값이 이미 seed되었습니다 → 현재 버전은 이미 코드 기본값과 같으므로 중복 버전을 더 추가할 필요가 없습니다.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] mainagent 프롬프트를 새 기본값으로 다시 설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] mainagent 프롬프트에 새 기본 버전 추가됨(목표 달성 후 목표 생성을 되묻도록 추가, 일회성)")
}

// reseedPlannerPrompt는 planner 프롬프트를 【현재 코드 기본값】으로 갱신합니다. 기본 본문은 간소화 리팩터링되었고, 「절제」를 다음으로 격하했습니다
// 중복 제거만 수행하고, 「깊이가 커버리지보다 우선」「하드 베이스라인: 목표 미달성이고 실행 중 의도가 없으면 반드시 산출」을 추가하며, 부정 결론 재검토에 상한을 둡니다.
// 기본적으로 실질 변경이 있을 때마다 아래 flag(현재 v2)를 bump하여 기존 구버전 DB를 한 번 더 갱신합니다. SeedPromptIfEmpty는 최초 삽입 전용이라 기존 DB에 이미 버전이 있으면 받지 못하므로 버전 관리로 처리합니다
// [새 버전 추가] 후 해당 버전으로 전환(ResetPromptToDefault), 이전 버전은 히스토리에 그대로 남으며, 사용자가 직접 설정한 적이 있으면 버전 기록에서
// 복구. settings flag 가드 → 한 번만 수행. 완전히 새로운 DB는 처리할 필요 없음(SeedPromptIfEmpty가 최신 기본값을 이미 seed함). 및
// reseedGoalsPrompt와 완전히 동형입니다.
func (s *Server) reseedPlannerPrompt() {
	const flag = "planner_prompt_compact_realistic_v2"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 관계없이 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("planner")
	if err != nil || a == nil {
		return // 새 데이터베이스에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션이 필요 없습니다
	}
	tmpl := agent.BuiltinPromptSeeds()["planner"]
	if tmpl == "" {
		return
	}
	// 새 라이브러리의 seedPrompts에는 최신 기본값이 이미 seed되었습니다 → 현재 버전은 이미 코드 기본값과 같으므로 중복 버전을 더 추가할 필요가 없습니다.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] planner 프롬프트를 새 기본값으로 재설정 실패: %v", err)
		return
	}
	log.Printf("[prompts] planner 프롬프트에 새 기본 버전이 추가되었습니다(간소화 리팩터링+절제된 다운그레이드 중복 제거+깊이 우선+부정 재검토 상한, 일회성)")
}

// reseedWorkerPrompt는 worker 프롬프트를 【현재 코드 기본값】으로 덮어씁니다 — 기본 본문의 record_fact 구간에서 「부정형 결론」이 삭제되었습니다
// 관찰+시험적 해석」 문장 전체를 쓰고, confidence(observed/inferred)와 「본 의도의 수단을 모두 소진했는지」를 분리한다(이는 기획자를 오도하기 쉽다),
// 동시에 facts 배열 항목을 「서로 완전히 독립적이어서 병합할 수 없는」 극소수 예외로 더 엄격히 좁힙니다. flag를 v3로 bump하여 기존 레거시 DB도 한 번 더 갱신되게 합니다.
// SeedPromptIfEmpty는 최초 삽입만 하고 기존 DB의 기존 버전은 받을 수 없으므로, 버전 관리로 【새 버전을 추가】하고 전환합니다. 이전 버전은 이력에 남아 복구할 수 있습니다.
// settings flag 가드 → 한 번만 수행. 완전히 새로운 DB는 처리할 필요 없음. reseedGoalsPrompt와 완전히 동일 구조.
func (s *Server) reseedWorkerPrompt() {
	const flag = "worker_prompt_compact_v4"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 관계없이 한 번만 시도
	a, err := s.m.pg.GetAgentByKey("worker")
	if err != nil || a == nil {
		return // 새 데이터베이스에 아직 agent 행이 없으면 seedPrompts가 최신 기본값을 바로 seed하므로 이 마이그레이션이 필요 없습니다
	}
	tmpl := agent.BuiltinPromptSeeds()["worker"]
	if tmpl == "" {
		return
	}
	// 새 라이브러리의 seedPrompts에는 최신 기본값이 이미 seed되었습니다 → 현재 버전은 이미 코드 기본값과 같으므로 중복 버전을 더 추가할 필요가 없습니다.
	if cur, err := s.m.pg.CurrentPrompt(a.ID); err == nil && cur == tmpl {
		return
	}
	if _, err := s.m.pg.ResetPromptToDefault(a.ID, tmpl); err != nil {
		log.Printf("[prompts] worker 프롬프트를 새 기본값으로 다시 적용 실패: %v", err)
		return
	}
	log.Printf("[prompts] worker 프롬프트에 새 기본 버전이 추가되었습니다(컨텍스트 조회 섹션은 list_assets/list_findings로 수렴, list_facts/node_detail/asset_neighbors 제거, 일회성)")
}

// reporterToolCallMessage는 무조건 get_finding_traffic을 먼저 한 번 읽은 뒤 보고서를 작성하도록 요구해야 한다.
// 이 도구는 읽기 전용이며 '캡처 스위치에 의존하지 않습니다'. 자동 바인딩이 켜져 있든 꺼져 있든 수동 바인딩된 증거를 읽을 수 있습니다. 만약 여기서
// '자동 바인딩을 활성화해야 읽음'으로 작성하면, 기본 비활성 구성에서 reporter는 evidence_version을 전달하지 않습니다,
// SetFindingReportVersionByNodeID는 legacy 의미대로 -1을 기록하며, 취약점 상세와 Markdown 내보내기는
// 이때부터 「증거가 변경됨, 보고서 업데이트 대기」가 상주하며, UI에는 이를 지울 수 있는 진입점이 없다.
const reporterToolCallMessage = "방금 위에서 report_finding으로 취약점 하나가 등록되었습니다. 반환된 JSON의 finding_id(독립 취약점 레코드 ID)와 finding_node_id(탐색 노드 ID)를 읽으세요," +
	"먼저 get_finding_traffic(finding_id)로 현재 증거 목록과 version을 읽으세요(빈 목록은 정상이며, 평소대로 보고서를 작성하세요);" +
	"실행 가이드에서 자동 바인딩이 활성화된 경우, 읽기 전에 이번 취약점의 트래픽을 먼저 확인하고 연결하세요. 노드 상세 정보는 finding_node_id를 사용하세요." +
	"마지막으로 update_finding_report(finding_id=finding_node_id, report, evidence_version=실제 읽은 버전)를 호출해 저장," +
	"evidence_version을 반드시 전달해야 하며, 그렇지 않으면 보고서가 영구적으로 업데이트 대기로 표시됩니다. 두 가지 번호를 혼용하지 마세요."

// 구버전 트리거 메시지(0.3.8 및 이전). 여전히 그것과 글자 단위로 동일한 레코드만 마이그레이션으로 덮어쓰며, 사용자가 수정한 것은 그대로 유지됩니다.
const reporterToolCallMessageV1 = "방금 위에서 취약점이 report_finding에 등록되었습니다. 트리거 컨텍스트에서 finding_id를 추출하세요" +
	"(도구가 반환한 \"finding recorded: <id>\"의 숫자)와 작업 id를 바탕으로, 담당 역할에 따라 이 취약점의 상세 보고서를 작성하십시오," +
	"마지막으로 update_finding_report(finding_id, report)를 호출해 저장합니다."

// upgradeReporterTriggerMessage는 구 DB에서 여전히 기본 문구인 reporter 트리거 메시지를 새 버전으로 갱신합니다.
// seedReporterAgent는 reporter_agent_seed_v1로 보호되며 새 agent 생성 시에만 트리거를 작성하므로
// 업그레이드된 라이브러리는 새 문구를 얻지 못함 — 도구 schema는 seedFindingTrafficTools가 채웠습니다
// evidence_version, 하지만 reporter에게 이를 사용하라고 알려주는 것은 없다. 일회성이며, 변경되지 않은 문구만 커버한다.
func (s *Server) upgradeReporterTriggerMessage() {
	const flag = "reporter_trigger_evidence_version_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 한 번만 시도한다
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 트리거 읽기 실패: %v", err)
		return
	}
	for _, t := range triggers {
		if !t.OnToolCall || t.ToolCallMessage != reporterToolCallMessageV1 {
			continue // 사용자가 수정했거나 finding 트리거가 아니면 건드리지 않습니다.
		}
		t.ToolCallMessage = reporterToolCallMessage
		if err := s.m.pg.UpdateTrigger(t); err != nil {
			log.Printf("[reporter] 업그레이드 트리거 메시지 실패: %v", err)
			return
		}
		log.Printf("[reporter] 트리거 메시지가 evidence_version을 읽고 다시 전송하도록 업그레이드되었습니다")
	}
}

// seedReporterAgent 는 「보고서 작성」 사용자 정의 agent(builtin=false, UI에서 편집/삭제 가능)를 미리 설정합니다:
// update_finding_report + 작업 조회 도구를 바인딩하고, 'report_finding 호출 즉시 트리거'되는
// 트리거 —— 취약점을 등록할 때마다 호출해 상세 보고서를 작성. 일회성(settings flag 가드): 사용자가 삭제한 뒤에는 재생성하지 않음.
// 의존성: orchestration 도구가 이 함수 위에서 SeedTool로 이미 등록되었으므로 바인딩할 수 있습니다.
//
// flag 가드는 '한 번 실행되면 영원히 방치'가 아닙니다: agent가 존재하지만 트리거/도구 바인딩이 누락된 경우(실수로 삭제,
// DB 마이그레이션, DB 초기화 후 복구), 반드시 **빠진 부분을 보충**해야 함 — 아니면 취약점 보고 후 자동으로
// 보고 Agent를 트리거하면 트래픽 증거도 아무도 대조하지 않게 됩니다. 이미 존재하는 부분은 **덮어쓰지 않음**,
// 사용자가 수정한 내용은 그대로 유지한다.
func (s *Server) seedReporterAgent() {
	const flag = "reporter_agent_seed_v1"
	seeded := false
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		seeded = true
	}
	if !seeded {
		defer func() { _ = s.m.pg.SetSetting(flag, "true") }() // 성공 여부와 관계없이 한 번만 시도
	}

	exist, _ := s.m.pg.GetAgentByKey("reporter")
	if exist != nil {
		// agent가 이미 있음(builtin 또는 사용자 직접 생성) — 누락된 트리거와 바인딩만 보완하고 덮어쓰지 않는다.
		s.repairReporterAgent(exist)
		return // key가 이미 사용 중(사용자가 직접 생성함)—덮어쓰지 않음
	}
	a, err := s.m.pg.CreateAgent("reporter", "보고서 작성",
		"취약점 상세 보고서 작성: 취약점 발견 시 자동으로 트리거되며, 증거와 실행 과정을 조회한 후 Markdown 보고서를 작성하고 다시 기록합니다.")
	if err != nil {
		log.Printf("[reporter] agent 생성 실패: %v", err)
		return
	}
	if err := s.m.pg.SeedPromptIfEmpty(a.ID, agent.KoreanPrompt("reporter", agent.ReporterDefaultPrompt)); err != nil {
		log.Printf("[reporter] seed prompt 실패: %v", err)
	}
	// 실행 정책 트리거: parallel + none —— 취약점당 보고서 하나, 여러 finding이 동시에 각자 작성.
	// merge는 반드시 none이어야 합니다: 그렇지 않으면(기본 all) 한 무리의 finding이 하나의 실행으로 병합되어 병렬 처리가 의미 없어집니다.
	// maxParallel=5: 동시 보고 세션 최대 5개, 순간적인 LLM 호출 과다 방지.
	if err := s.m.pg.SetAgentTriggerBehavior("reporter", "parallel", "none", 5); err != nil {
		log.Printf("[reporter] 트리거 실행 정책 설정 실패: %v", err)
	}
	// 필요한 도구를 바인딩한다: 보고서 작성 + 증거/실행 과정/상황 읽기.
	if err := s.m.pg.AddAgentToToolBinding("reporter", []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	}); err != nil {
		log.Printf("[reporter] 도구 바인딩 실패: %v", err)
	}
	// 트리거: report_finding이 호출되면 즉시 트리거됩니다(도구가 "finding recorded: <id>"를 반환하며 finding_id를 포함하고,
	// 작업 id도 트리거 메시지에 포함됩니다).
	if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
		AgentKey:        "reporter",
		Enabled:         true,
		OnToolCall:      true,
		ToolNames:       []string{"report_finding"},
		ToolCallMessage: reporterToolCallMessage,
	}); err != nil {
		log.Printf("[reporter] 트리거 생성 실패: %v", err)
	}
	log.Printf("[reporter] '보고서 작성' agent + finding 트리거가 미리 설정됨")
}

// repairReporterAgent가 reporter에 누락된 report_finding 트리거와 도구 바인딩을 보완합니다.
// 이미 존재하는 부분은 건드리지 않음——사용자가 도구 목록이나 트리거 메시지를 수정했을 수 있음.
func (s *Server) repairReporterAgent(a *db.Agent) {
	triggers, err := s.m.pg.ListTriggersFor("reporter")
	if err != nil {
		log.Printf("[reporter] 트리거 읽기 실패: %v", err)
		return
	}
	hasFindingTrigger := false
	for _, t := range triggers {
		if t.OnToolCall && containsString(t.ToolNames, "report_finding") {
			hasFindingTrigger = true
			break
		}
	}
	if !hasFindingTrigger {
		if _, err := s.m.pg.CreateTrigger(&db.AgentTrigger{
			AgentKey:        "reporter",
			Enabled:         true,
			OnToolCall:      true,
			ToolNames:       []string{"report_finding"},
			ToolCallMessage: reporterToolCallMessage,
		}); err != nil {
			log.Printf("[reporter] report_finding 트리거 재생성 실패: %v", err)
		} else {
			log.Printf("[reporter] 누락된 report_finding 트리거를 보완 생성했습니다")
		}
	}
	// 도구 바인딩도 마찬가지: 빠진 것만 보충하고, 이미 바인딩된 것은 건드리지 않습니다.
	for _, key := range []string{
		"update_finding_report", "get_task_node_detail", "list_task_findings",
		"get_task_worker_trace", "list_task_worker_traces", "search_task_worker_traces",
		"get_task_graph",
	} {
		if err := s.m.pg.AddAgentToToolBinding("reporter", []string{key}); err != nil {
			log.Printf("[reporter] 도구 %s 재바인딩 실패: %v", key, err)
		}
	}
	_ = a
}

// containsString reports whether list contains s.
func containsString(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// seedAutoReportFindingBinding adds "auto" to report_finding's binding ONCE so
// conversation-context agents can call it without requiring an intent_id.
func (s *Server) seedAutoReportFindingBinding() {
	const flag = "auto_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("auto", []string{"report_finding"}); err != nil {
		log.Printf("[auto] report_finding 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerDefaultBindings adds "planner" to report_finding's binding ONCE
// (guarded by a settings flag), so existing DBs — whose report_finding row was
// seeded as worker-only — also let the planner record findings. Fresh DBs already
// get it via PlannerTools(); this only backfills without overriding a user unbind.
func (s *Server) seedPlannerDefaultBindings() {
	const flag = "planner_report_finding_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"report_finding"}); err != nil {
		log.Printf("[planner] report_finding 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedPlannerListAssetsBinding adds "planner" to list_assets's binding ONCE
// (guarded by a settings flag), so existing DBs — whose list_assets row was seeded
// as auto/pentest-only — also let the planner query the asset store by DSL. Fresh
// DBs already get it via PlannerTools(); this only backfills without overriding a
// user unbind.
func (s *Server) seedPlannerListAssetsBinding() {
	const flag = "planner_list_assets_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"list_assets"}); err != nil {
		log.Printf("[planner] list_assets 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedCompanyScopeRebind changes add_company_scope's default binding ONCE on
// existing DBs (guarded by a settings flag): the tool moves off worker and onto
// planner — defining a company's asset scope is a planning/main/auto concern, not
// something a worker does mid-exploration. Fresh DBs already get planner via
// PlannerTools() and lack worker via WorkerTools(); this only backfills old rows.
// One-shot + flag-guarded so a user who later re-binds worker isn't overridden.
func (s *Server) seedCompanyScopeRebind() {
	const flag = "company_scope_rebind_v1" // worker→planner 기본 바인딩 전환
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("planner", []string{"add_company_scope"}); err != nil {
		log.Printf("[planner] add_company_scope 기본 바인딩 실패: %v", err)
		return
	}
	if err := s.m.pg.RemoveAgentFromTool("worker", "add_company_scope"); err != nil {
		log.Printf("[worker] add_company_scope 바인딩 해제 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadToolsUnbind strips the read-context tools off worker's default
// binding ONCE on existing DBs (guarded by a settings flag): a worker executes one
// intent and writes back — reading facts/companies and listing all workers' traces is
// a planning/main concern, not the executor's. Fresh DBs already lack these via
// WorkerTools(); this only backfills old rows without overriding a user who
// deliberately re-binds worker. Each RemoveAgentFromTool is per-tool +
// membership-guarded, so planner/mainagent bindings of the same tool are untouched.
//
// NOTE: search_all_worker_traces / get_worker_trace / node_detail are intentionally NOT
// unbound — worker owns them for cross-work look-back + node drill-down (see WorkerTools).
// They used to be in this list back when worker lacked them; seedWorkerReadbackRebind
// repairs DBs whose old run stripped them.
func (s *Server) seedWorkerReadToolsUnbind() {
	const flag = "worker_readtools_unbind_v1"
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	for _, k := range []string{
		"list_facts", "list_companies", "list_worker_traces",
	} {
		if err := s.m.pg.RemoveAgentFromTool("worker", k); err != nil {
			log.Printf("[worker] worker에서 %s 바인딩 해제 실패: %v", k, err)
			return // 오류가 나면 flag를 남기지 않고, 다음 시작 시 재시도
		}
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedWorkerReadbackRebind re-binds the cross-work look-back / drill-down tools onto
// worker ONCE (guarded by a settings flag): an earlier seedWorkerReadToolsUnbind wrongly
// stripped search_all_worker_traces / get_worker_trace / node_detail from worker after
// they had been added to WorkerTools(), so any DB that ran that migration lost them.
// Fresh DBs already have them via WorkerTools() and this is a harmless no-op there.
// One-shot + flag-guarded so a user who later deliberately unbinds them isn't overridden.
func (s *Server) seedWorkerReadbackRebind() {
	const flag = "worker_readback_rebind_v2" // v2: node_detail 추가
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	if err := s.m.pg.AddAgentToToolBinding("worker", []string{
		"search_all_worker_traces", "get_worker_trace", "node_detail",
	}); err != nil {
		log.Printf("[worker] 다시보기/상세 도구 추가 바인딩 실패: %v", err)
		return // 오류가 나면 flag를 남기지 않고, 다음 시작 시 재시도
	}
	_ = s.m.pg.SetSetting(flag, "true")
}

// seedAutoDefaultBindings adds "auto" to the task-op + platform tools' bindings
// ONCE (guarded by a settings flag), so existing DBs whose tool rows were seeded
// before Auto existed still give Auto its default toolset — without re-adding it
// after a user deliberately unbinds.
func (s *Server) seedAutoDefaultBindings() {
	const flag = "auto_default_bindings_v3" // v3: 이전 자산 도구 이름을 교체하고 insert_assets/add_company_scope 추가
	if v, _, _ := s.m.pg.GetSetting(flag); v == "true" {
		return
	}
	keys := make([]string, 0, len(platformToolKeys)+12)
	for _, t := range s.orchestrationTools() {
		keys = append(keys, t.Name())
	}
	keys = append(keys, platformToolKeys...)
	// 자산 도구: Auto 운영 플랫폼은 흔히 자산 조회/등록, 회사 범위 관리를 필요로 합니다.
	keys = append(keys, "insert_assets", "add_company_scope", "list_assets")
	if err := s.m.pg.AddAgentToToolBinding("auto", keys); err != nil {
		log.Printf("[auto] 기본 바인딩 실패: %v", err)
		return
	}
	_ = s.m.pg.SetSetting(flag, "true")
	// goal_met은 기본적으로 planner에 바인딩됩니다(마감 기준 적용; 시작 시 바인딩된 적 없는 인스턴스는 보완하고, 수동으로 .unbind한
	// 이로 인해 다시 추가될 수 있습니다—허용 가능: 이 설정은 v4 변경점으로 명명되며, auto의 v3와 같은 의미입니다).
	const goalFlag = "goal_met_planner_binding_v1"
	if v, _, _ := s.m.pg.GetSetting(goalFlag); v != "true" {
		if err := s.m.pg.AddAgentToToolBinding("planner", []string{"goal_met"}); err != nil {
			log.Printf("[toolcatalog] goal_met planner 바인딩 실패: %v", err)
		} else {
			_ = s.m.pg.SetSetting(goalFlag, "true")
			log.Printf("[toolcatalog] goal_met은 기본적으로 planner에 바인딩됨(마무리 기준)")
		}
	}
}
