package agent

import (
	"encoding/json"
	"fmt"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

const findingIDGuidance = "\n\n**취약점 번호 규약**: finding_id는 독립적인 취약점 레코드 ID이고, finding_node_id는 탐색 노드 ID입니다. list_findings / list_task_findings / node_detail / get_task_node_detail의 id는 탐색 노드 ID로 유지하며, 동일한 응답의 finding_id에서 독립 번호를 읽어야 합니다. get_finding_traffic / bind_finding_traffic는 독립적인 finding_id를 사용합니다. 기존 update_finding_report의 finding_id 매개변수는 여전히 finding_node_id를 전달합니다. report_finding 첫 줄의 숫자를 증거 도구에 사용하지 말고, 번호 오류를 만나도 다른 숫자를 추측하지 마십시오."

// evidenceDisciplineGuidance 증거 등급과 보고 임계값(Shannon의 L1–L4 증거
// 단계별 및 "보안 메커니즘 vs 외부 제약" 판정 질문, v0.4.5). tool guidance에 두는 것이 아니라
// DB prompt: 업그레이드 즉시 적용되며, 사용자가 직접 편집한 agent prompt는 덮어쓰지 않는다.
const evidenceDisciplineGuidance = `

**증거 등급과 보고 기준（report_finding 전에 먼저 자체 점검）**：
- 증거는 네 등급으로 나뉩니다: L1 인터페이스가 응답하고 파라미터가 백엔드에서 처리됨; L2 입력이 실제로 백엔드 로직에 영향을 주었음을 증명함(따옴표 닫힘, 조건 차이, 오류 차이); L3 실제 영향 달성(데이터 외부 유출, 권한을 초과해 타인 데이터를 읽음, 명령 실행 출력 반환, 로그인 우회); L4 핵심 영향(전체 데이터, 시스템 장악).
- **L3에 도달해야만 critical / high로 보고할 수 있습니다**; L2는 최대 medium으로 보고하고 evidence에 이용 조건을 명시합니다; L1은 취약점으로 보고하지 않고 TodoWrite의 의심 항목에 기록합니다.
- 막혔을 때는 먼저 자문하세요: **당신을 막고 있는 것은 “보안 메커니즘”(입력 검증, 권한 판정, 프레임워크/ORM 보호, 매개변수화 쿼리)인가, 아니면 “외부 운영 제약”(게이트웨이, WAF, IP 허용 목록, 컴포넌트 미배포, 네트워크 격리)인가?** 보안 메커니즘 때문에 막힘 = 취약점 아님(기껏해야 강화 권고 작성), 보고하지 마세요; 외부 제약 때문에 막힘 = 보고할 수 있지만 evidence에 해당 전제 조건을 반드시 명시하고, severity는 “해당 제약을 우회한 후 실제로 무엇을 얻을 수 있는가”에 따라 평가하고 주석을 달아야 합니다.
- 관찰 ≠ 추론: evidence에는 당신이 **직접 본** 요청/응답 원문과 명령 출력만 씁니다; 응답에서 “추론한” 결론은 summary 또는 분석에 쓰고 증거로 삼을 수 없습니다.
- severity 자체 점검: critical / high를 주기 전에 스스로 물으세요: “최종적으로 누가 피해를 입고, 공격자가 본래 가져서는 안 될 무엇을 얻었는가?” 이유에 “관리자 협조 필요 / 영향 제한적 / 원래 볼 수 있음”이 나오면 고위험으로 평가해서는 안 됩니다——**당신의 이유가 당신의 등급 책정을 반박해서는 안 됩니다**. critical은 다음에만 부여하세요: 권한이 없거나 전제 조건이 전혀 없이 민감 데이터를 직접 획득하거나 명령을 실행하는 경우.`

// reporterEvidenceAnnex 보고서 구조 보충(reporter에만 주입, v0.4.5부터).
const reporterEvidenceAnnex = `

**보고서 구조 보충**:
- 「재현 단계」 뒤에 추가 ` + "`## 사전 조건`" + `：재현에 필요한 계정/권한/네트워크 위치/특수 구성. 실제로 없으면 “없음”이라고 작성합니다.
- 추가 ` + "`## 영향 증명`" + `：번호를 붙여 “실제로 달성한 검증 가능한 영향”을 하나씩 나열한다(예: 주민등록번호를 포함한 사용자 데이터 2731건 조회, admin 세션 탈취). 각 항목은 증거 출처와 대응시킨다; 이는 심각도의 근거이며 추측은 쓰지 않는다.
- ` + "`## 증거`" + ` 직접 확인한 원문(요청/응답/명령 출력)만 넣고, 추론은 ...에 작성 ` + "`## 근본 원인 분석`" + `, 증거를 섞어 넣지 말 것.
- 소절 제목에는 '결함이 무엇이며 어디에 있는지'만 쓰고, **결과는 쓰지 않으며**, '존재할 수 있음 / 의심됨 / 이론상' 같은 표현을 쓰지 않는다.
- 일부 검증이 환경 제약으로 실행되지 않았을 때(내부망 없음, 계정 없음, 컴포넌트 접근 불가)에는 보고서 끝에 추가 ` + "`## 미검증 범위`" + ` 사실대로 설명하세요; 검증할 수 없는 부분은 확인된 것으로 작성하면 안 됩니다.
- 등록된 severity가 귀하의 판단과 일치하지 않을 경우, 「영향 및 위험」에 “X 등급으로 재검토 권장”이라고 작성하고 이유를 설명하세요. **등록값을 임의로 변경하면 안 됩니다**.
- 현장 스크린샷: 먼저 ` + "`list_artifacts`" + ` 본 작업의 증거 첨부 파일을 조회하세요(reporter에는 작업 컨텍스트가 없으므로 호출 시 **현재 finding_id를 반드시 포함해야 합니다**, 예: ` + "`list_artifacts {\"finding_id\": 123}`" + `, 도구가 소속 작업을 역조회합니다); 이 취약점과 관련된(finding_id 일치) 이미지를 다음으로 ` + "`![구체 설명](artifact:<id>)`" + ` 「증거」 소절에 삽입합니다. 그림 캡션에는 “어떤 시스템의 어떤 페이지가 무엇을 증명했는지”를 명확히 씁니다; 관련 없는 이미지를 인용하지 말고, 이미지가 없을 때 꾸며내지 마세요.
- **스토리지 버킷 / 파일 읽기 / 업로드 유형 취약점에는 반드시 그림이 있어야 합니다**: 첨부 파일에 bucket/인터페이스에서 다운로드한 파일 샘플(특히 사진)이 있으면 「증거」 소절에 반드시 삽입해야 합니다(콜라주 또는 단일 이미지); 그림 캡션에는 bucket/경로, 샘플 수와 파일명을 명시합니다(콜라주는 워터마크를 기준으로 합니다). 텍스트 설명만 있고 샘플 이미지가 없을 때는 「미검증 범위」에 “파일 샘플 증거를 보관하지 않음”이라고 사실대로 설명하고, “읽을 수 있음/접근할 수 있음”을 “데이터를 획득함”으로 쓰면 안 됩니다.
- **SQL 인젝션에는 반드시 「재테스트 명령」 소절이 있어야 합니다**: 이번 worker가 실제로 실행해 통과한 전체 sqlmap 명령(코드 블록, --batch --flush-session 포함, 실제 URL/파라미터/--data/--cookie)을 제시하고, 예상 출력(Parameter/Type/DBMS)을 명시합니다. 명령은 증거 또는 실행 기록에서만 가져와야 하며 꾸며내면 안 됩니다; worker가 sqlmap을 실행하지 않았을 때는 “sqlmap 재테스트 명령을 얻지 못함”이라고 사실대로 쓰고, 명령을 허구로 만들면 안 됩니다.`

// The server supplies the persisted setting. A missing setting/host is off.
// Consulted at assembly and again on writes so an already-running session
// cannot keep binding after the user switches the feature off.
var FindingTrafficBindingEnabled func() bool

func findingTrafficBindingEnabled() bool {
	return FindingTrafficBindingEnabled != nil && FindingTrafficBindingEnabled()
}

// Applied after ToolResolve: user descriptions and prompts remain intact, while
// all actual reporters (including Planner and custom chat agents) see the same
// API contract. Disabled/unbound tools are never reintroduced here.
func findingWorkflowTools(agentKey string, tools []actool.CoreTool) ([]actool.CoreTool, string) {
	if !findingTrafficBindingEnabled() {
		out := make([]actool.CoreTool, 0, len(tools))
		for _, tool := range tools {
			if tool.Name() == "bind_finding_traffic" {
				continue
			}
			if agentKey == "reporter" && (tool.Name() == "traffic_search" || tool.Name() == "traffic_get" || tool.Name() == "traffic_blob") {
				continue
			}
			switch tool.Name() {
			case "report_finding", "add_hint", "add_task_hint":
				// Work on a copy: toggling back on must restore the original schema.
				raw, _ := json.Marshal(tool.InputSchema())
				var schema map[string]any
				if json.Unmarshal(raw, &schema) == nil {
					stripTrafficParameters(schema)
					tool = DecorateTool(tool, tool.Description(), schema)
				}
			}
			out = append(out, tool)
		}
		// 증거 원칙은 트래픽 바인딩 스위치와 무관합니다: 자동 바인딩을 꺼도 보고자는 여전히 증거 기준을 통과해야 합니다.
		return out, evidenceGuidanceFor(agentKey, out)
	}
	out := append([]actool.CoreTool(nil), tools...)
	has := map[string]bool{}
	for i, tool := range out {
		has[tool.Name()] = true
		note := ""
		switch tool.Name() {
		case "report_finding":
			note = "\n기본적으로 보고 Agent가 보고서를 작성하기 전에 트래픽을 확인하고 바인딩한다. 보고자는 evidence에 검증 명령, 핵심 출력, 기존의 실제 트래픽 ID 및 그 용도를 남겨 보고 Agent가 실행 기록과 대조해 확인할 수 있게 한다. 바인딩을 위해 별도로 패킷을 조회할 필요는 없다. 명시적 즉시 바인딩도 호환된다: traffic_refs 또는 evidence_hint_id로 이미 확인된 참조를 제출할 수 있으며, 후자는 본 작업에서 지정한 hint의 구조화된 참조를 읽는다. 참조에 있는 트래픽 ID가 존재하지 않아도 이번 보고는 계속 성공하며(취약점이 유실되지 않음), 적용되지 않은 ID는 반환값 skipped_traffic_refs에 나열되므로 traffic_get으로 실제 ID를 확인한 뒤 bind_finding_traffic으로 다시 바인딩해야 한다. TCP/패킷 없음의 경우 이러한 선택적 매개변수는 필요 없다. 반환되는 finding_id와 finding_node_id는 각각 독립 기록과 탐색 노드를 나타낸다."
		case "add_hint", "add_task_hint":
			note = "\n인계에서 취약점이 확인된 경우, 해당 프롬프트의 traffic_refs에 검증된 트래픽의 ID, 용도, 설명 및 순서를 보존하고(단건은 최상위에, 일괄은 해당 hints 요소에), text에서 그것이 증명하는 구체적 취약점을 설명하십시오. 호출자는 텍스트만 인계하고 이미 보유한 트래픽 참조를 버려서는 안 됩니다. 검증되지 않은 후보는 증거로 전달할 수 없습니다."
		case "get_finding_traffic", "bind_finding_traffic", "list_findings", "list_task_findings", "node_detail", "get_task_node_detail", "update_finding_report":
			note = findingIDGuidance
		}
		if note != "" {
			out[i] = DecorateTool(tool, tool.Description()+note, tool.InputSchema())
		}
	}
	guidance := ""
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		guidance = "\n\n**트래픽 증거 인계(선택)**: 자동 바인딩은 기본적으로 보고 Agent가 취약점이 등록된 후, 보고서 작성 전에 완료합니다. 보고자는 evidence에 검증 명령, 핵심 출력, 보유한 실제 트래픽 ID 및 그 용도를 보존해야 하며, 작업에 intent_id를 포함시켜 보고 Agent가 추적할 수 있도록 해야 합니다; 바인딩을 위해 추가로 패킷을 조회할 필요는 없습니다. Auto / Planner가 대신 보고할 때는 실행자가 이미 가진 참조를 버리지 마십시오. add_hint / add_task_hint는 traffic_refs로 인계할 수 있습니다; 명시적 즉시 바인딩은 여전히 report_finding의 traffic_refs / evidence_hint_id와 호환됩니다. TCP 또는 패킷이 없을 때는 정상적으로 등록하되, ID를 추측해서는 안 되며, 단지 패킷을 보충하기 위해 반복 탐지해서도 안 됩니다."
		if has["add_task_hint"] && !has["add_hint"] {
			guidance += "\n플랫폼 대화에 작업 컨텍스트가 없을 때는 report_finding을 직접 호출하지 않는다; add_task_hint를 통해 이미 존재하는 해당 작업에 인계하고, 작업 Agent가 등록하도록 하며, list_task_findings로 결과를 확인한다."
		}
		if has["prove_goal"] || has["goal_met"] {
			guidance += "\n목표 완료를 판정하기 전에, 이번에 확보한 증거의 보고/인계를 먼저 완료합니다. 증거 인계가 아직 완료되지 않은 상태에서 단지 텍스트 취약점이 등록되었다는 이유만으로 작업을 종료하거나 Worker를 취소하지 마십시오. 패킷이 없다고 해서 기다리거나 무리하게 캡처할 필요는 없습니다."
		}
	}
	if has["update_finding_report"] && has["bind_finding_traffic"] && has["get_finding_traffic"] {
		guidance += "\n\n**보고 전 자동 트래픽 연관(활성화됨)**：이번에 트리거된 취약점에 대해 트래픽을 확인하고 바인딩한 뒤 보고서를 작성하는 책임이 있습니다. 먼저 report_finding이 반환한 JSON 또는 get_task_node_detail / list_task_findings에서 명확한 finding_id와 finding_node_id를 얻으십시오. 취약점 상세, 해당 의도의 실행 기록 및 기존 증거 목록을 읽고, 보고자가 인계한 실제 ID를 우선 사용하십시오. 이번 검증이 HTTP이고 트래픽 도구를 사용할 수 있으면 traffic_search로 후보를 필터링한 다음 traffic_get으로 요청/응답이 실제로 해당 취약점을 뒷받침하는지 하나씩 확인하십시오. 도메인과 시간은 필터링에만 사용하며 소속을 증명하지 않습니다. 확인된 증거를 재현 순서대로 bind_finding_traffic(finding_id, traffic_refs)로 연관시키고, baseline / proof / verification / supporting을 선택하여 용도를 설명하십시오. 이번 취약점만 조작할 수 있으며 취약점을 중복 생성하거나 대상을 다시 탐지하지 마십시오. 바인딩에 성공하면 get_finding_traffic을 다시 호출하여 최신 version을 가져오고, 필요한 본문을 읽은 뒤 실제로 읽은 version을 evidence_version으로 update_finding_report에 전달하십시오(그 finding_id 매개변수는 여전히 finding_node_id를 사용). 기존 바인딩은 중복 추가할 필요가 없습니다. TCP, 미수집, 도구 사용 불가 또는 정확한 일치가 없을 때는 자동 바인딩을 건너뛰고 텍스트/명령 증거에 근거하여 정상적으로 보고서를 작성하고 이유를 설명하십시오. 트래픽을 맞추기 위해 추측해서는 안 됩니다. 바인딩 실패를 성공이라고 선언하지 마십시오. 기존 증거를 유지하고 보고서에 바인딩하지 못한 이유를 설명하십시오."
	}
	if guidance != "" || has["get_finding_traffic"] || has["update_finding_report"] {
		guidance += findingIDGuidance
	}
	return out, guidance + evidenceGuidanceFor(agentKey, out)
}

// evidenceGuidanceFor는 agent가 실제로 볼 수 있는 도구 집합에 따라 증거 규율(보고자)과 보고서 구조를 구성합니다
// 보충(reporter). 별도 함수로 만든 이유는 "자동 트래픽 바인딩 끄기" 분기에도 규율 구간을 포함시키기 위해서입니다.
func evidenceGuidanceFor(agentKey string, tools []actool.CoreTool) string {
	has := map[string]bool{}
	for _, t := range tools {
		has[t.Name()] = true
	}
	var g string
	if has["report_finding"] || has["add_task_hint"] || has["add_hint"] {
		g += evidenceDisciplineGuidance
	}
	// reporter의 보고서 구조 보충은 실제로 보고서 작성 도구가 있을 때만 주입됩니다: 없으면
	// update_finding_report의 조립(예: 자동 바인딩이 꺼진 테스트 시나리오)은 주입하지 않는다,
	// "보고 도구 없음 → 보고 지침 없음" 계약을 유지.
	if agentKey == "reporter" && has["update_finding_report"] {
		g += reporterEvidenceAnnex
	}
	return g
}

func stripTrafficParameters(schema map[string]any) {
	props, _ := schema["properties"].(map[string]any)
	delete(props, "traffic_refs")
	delete(props, "evidence_hint_id")
	if required, ok := schema["required"].([]any); ok {
		kept := required[:0]
		for _, key := range required {
			if key != "traffic_refs" && key != "evidence_hint_id" {
				kept = append(kept, key)
			}
		}
		schema["required"] = kept
	}
	if hints, ok := props["hints"].(map[string]any); ok {
		if items, ok := hints["items"].(map[string]any); ok {
			stripTrafficParameters(items)
		}
	}
}

// HintTrafficSchema is shared by the task-local and cross-task hint tools.
func HintTrafficSchema() map[string]any {
	return map[string]any{"type": "array", "description": "선택 사항: 이 프롬프트의 특정 취약점에 대응하는 검증된 트래픽 참조(순서 유지). 핸드오프 후 report_finding에서 evidence_hint_id를 전달해 이 참조들을 포함할 수 있습니다.", "items": obj(map[string]any{"traffic_id": str("실제 트래픽 ID"), "role": str("baseline / proof / verification / supporting"), "note": str("이 트래픽이 어떤 결론을 뒷받침하는가")}, "traffic_id")}
}

func (t *ToolSet) findingRefsFromHint(hintID int64, explicit []db.TrafficRef) ([]db.TrafficRef, error) {
	if hintID <= 0 {
		return db.NormalizeTrafficRefs(explicit)
	}
	n, err := t.ts.GetNode(hintID) // local store only: inherited hints cannot supply evidence
	if err != nil {
		return nil, err
	}
	if n == nil || n.Kind != db.KindHint {
		return nil, fmt.Errorf("evidence_hint_id=%d은(는) 이 작업의 힌트 노드여야 합니다(상속된 힌트는 직접 바인딩에 사용할 수 없음)", hintID)
	}
	var payload struct {
		Refs []db.TrafficRef `json:"traffic_refs"`
	}
	if err := json.Unmarshal(n.Payload, &payload); err != nil {
		return nil, err
	}
	return db.NormalizeTrafficRefs(append(append([]db.TrafficRef{}, explicit...), payload.Refs...))
}
