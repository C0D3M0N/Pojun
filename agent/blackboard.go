package agent

import (
	"encoding/json"
	"fmt"
	"strings"
)

// 컨텍스트 계층화(v0.4.105 / P1-1):
//
// 상황 정보는 더 이상 통째 JSON으로 무차별 주입하지 않고, 고정된 세 계층으로:
//
//	Index   ≤3KB, 항상 주입: 작업/목표 갭/프런티어 카운트/hints/종료 상태 경험/실패 방향/커버리지 갭
//	Summary는 온디맨드(graph_overview 기본): 최신 N개 사실 및 취약점, 의도 윈도, 커버리지 매트릭스 요약
//	Raw    필요 시(node_detail / list_facts / list_findings / expand_digest): 전체 증거
//
// 계층화는 【렌더링 계층】에서만 발생하고, 저장 계층은 전혀 변하지 않습니다——잘린 내용은 모두 id로 다시 가져올 수 있습니다.
// 접을 수 없는 두 가지 제약(가장 쉽게 "압축"되기 때문에 여기에 적습니다):
//   - hints는 사람/메인 agent가 그래프에 붙인 전략적 힌트이며 항상 Index에 들어갑니다;
//   - recent_lessons와 실패/무성과 방향은 "이렇게 다시는 치지 마"라는 경험이며, 항상 Index에 들어간다.
//
// 예산이 빠듯할 때는 선택 섹션(최신 사실/취약점/공백)을 먼저 삭제하고, 그다음 hints/lessons 본문을 단계적으로 줄입니다,
// 마지막에는 id만 남깁니다—하지만 전체 범주의 정보를 한 문장 요약으로 접거나 항목을 삭제하지는 않습니다.
const (
	// blackboardIndexBudgetBytes는 Index 계층의 하드 예산입니다(UTF-8 바이트, 중국어 약 3바이트/글자).
	blackboardIndexBudgetBytes = 3000
	// blackboardSummaryBudgetBytes는 Summary 계층의 목표 예산입니다. 초과하면 고정된 순서로 다운그레이드하며,
	// planner가 매 라운드 주입하는 상황 정보에 상한을 두어, 작업 규모에 따라 선형으로 팽창하지 않게 한다.
	blackboardSummaryBudgetBytes = 12000
)

// blackboardPlannerGuidance는 코드가 소유한 프롬프트 꼬리로(DB의 편집 가능한 prompt와 함께 사라지지 않음):
// 세 계층 읽기 계약을 설명하여 모델이 “요약 윈도”를 “전체 사실”로 오인하지 않게 합니다.
const blackboardPlannerGuidance = `

**컨텍스트 계층별 읽기 계약(v0.4.105)**: 매 라운드 주입되는 상황 정보는 세 계층으로 나뉘며, 필요에 따라 취득——
- **Index(매 라운드 필독, ≤3KB)**: 목표 갭, 프런티어 카운트, hints, 종료 상태 경험, 실패/무산 방향. hints와 실패 경험은 **절대 접히지 않으며**, 이를 무시하면 같은 함정을 반복하게 된다.
- **Summary(기본적으로 Index와 함께 주입)**: 최신 8개 사실/취약점, open/running 창, 커버리지 갭. **이것은 창일 뿐 전체가 아니다**.
- **Raw(필요 시)**: node_detail(id)로 전체 증거 확인; list_facts / list_findings로 더 이전 기록 열람; expand_digest(id)로 콜드 영역 펼치기. 요약에서 보지 못한 오래된 사실이 존재하지 않는다는 뜻은 아니다——'이미 커버되었는지/이미 시도했는지' 판단 전에 먼저 페이지를 넘겨 확인하라.`

// BlackboardView는 상황 렌더링 계층입니다.
type BlackboardView int

const (
	BlackboardIndex BlackboardView = iota
	BlackboardSummary
	BlackboardFull
)

func (v BlackboardView) String() string {
	switch v {
	case BlackboardIndex:
		return "index"
	case BlackboardFull:
		return "full"
	default:
		return "summary"
	}
}

// parseBlackboardView는 index/summary/full을 받습니다(detail/raw도 full의 별칭으로 허용).
func parseBlackboardView(s string) BlackboardView {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "index", "idx", "brief":
		return BlackboardIndex
	case "full", "detail", "raw", "all":
		return BlackboardFull
	default:
		return BlackboardSummary
	}
}

// renderBlackboard는 지정된 계층의 상황 텍스트를 생성한다.
func renderBlackboard(data map[string]any, view BlackboardView) string {
	switch view {
	case BlackboardIndex:
		return renderBlackboardIndex(data)
	case BlackboardFull:
		b, err := json.Marshal(data)
		if err != nil {
			return ""
		}
		return "\n\n【전체 상황（graph_overview view=full）】：\n" + string(b)
	default:
		return renderGraphOverview(data)
	}
}

// renderBlackboardIndex는 ≤3KB의 인덱스를 렌더링합니다. 이는 단독으로 호출될 수 있습니다(worker/planner 주입,
// graph_overview view=index), summary/full의 선행으로도 사용할 수 있습니다.
func renderBlackboardIndex(data map[string]any) string {
	if len(data) == 0 {
		return ""
	}
	// 본문을 단계적으로 압축해 예산 안에 들게 합니다. id/카운트/구조는 항상 유지하며, 예산이 빠듯하면 먼저 버립니다.
	// 선택 섹션(갭/최신 사실/취약점) 후 hints/경험/실패 방향의 본문을 더 줄입니다—이 세 가지
	// 항목은 삭제하지 않습니다(최대 id만 남김).
	type attempt struct {
		cap      int
		optional bool
	}
	for _, a := range []attempt{
		{56, true}, {40, true}, {28, true},
		{24, false}, {16, false}, {8, false}, {0, false},
	} {
		s := buildBlackboardIndex(data, a.cap, a.optional)
		if len(s) <= blackboardIndexBudgetBytes {
			return s
		}
	}
	return buildBlackboardIndex(data, 0, false)
}

func buildBlackboardIndex(data map[string]any, textCap int, optional bool) string {
	var b strings.Builder
	b.WriteString("[상황 인덱스]")
	if task := mapValue(data["task"]); task != nil {
		if g := textValue(task["goal"]); g != "" {
			b.WriteString("목표 " + clipText(g, 80))
		} else if d := textValue(task["description"]); d != "" {
			b.WriteString("작업 " + clipText(d, 80))
		}
	}
	b.WriteString("\n")

	// 목표: 미달성 우선, 모든 id/상태/텍스트 나열. 목표 수는 보통 매우 적음.
	goals := sliceMaps(data["goals"])
	unmet, met := 0, 0
	var goalLines []string
	for _, g := range goals {
		state := textValue(g["state"])
		if state == "met" {
			met++
			continue
		}
		unmet++
		if len(goalLines) < 6 {
			line := fmt.Sprintf("#%v[%s] %s", g["id"], state, clipText(textValue(g["text"]), indexCap(textCap, 64)))
			if c := textValue(g["criteria"]); c != "" {
				line += " | 검수: " + clipText(c, indexCap(textCap, 48))
			}
			goalLines = append(goalLines, line)
		}
	}
	b.WriteString(fmt.Sprintf("목표: %d/%d 미달성", unmet, len(goals)))
	if met > 0 {
		b.WriteString(fmt.Sprintf("(달성됨 %d)", met))
	}
	if len(goalLines) > 0 {
		b.WriteString(": " + strings.Join(goalLines, "; "))
	}
	b.WriteString("\n")

	// 카운트: 한 줄로 규모를 파악해 모델이 직접 목록을 세지 않도록 합니다. planner에는 프런티어/종료 상태 카운트가 있습니다;
	// worker의 슬림화 상태에 이 필드들이 없으면 사실/취약점 수만 보고하고 0을 위조하지 않습니다.
	if _, ok := data["frontier_open"]; ok {
		b.WriteString(fmt.Sprintf("규모: open=%v running=%v done=%v facts=%v findings=%v",
			valueOrZero(data["frontier_open"]), len(sliceMaps(data["running_intents"])),
			valueOrZero(data["done_intents_total"]), valueOrZero(data["facts"]), valueOrZero(data["findings_total"])))
	} else {
		b.WriteString(fmt.Sprintf("규모: facts=%v findings=%v",
			valueOrZero(data["facts"]), valueOrZero(data["findings_total"])))
	}
	if cov := mapValue(data["coverage"]); cov != nil {
		if pct, ok := cov["pct"]; ok && pct != nil {
			b.WriteString(fmt.Sprintf(" coverage=%v%%", pct))
		}
		b.WriteString(fmt.Sprintf(" hosts=%v", valueOrZero(cov["host_count"])))
	}
	b.WriteString("\n")

	// hints: 전략 힌트, 접지 않음. 본문은 최대 10개까지 표시하고 나머지는 id만 나열(여전히 표시됨).
	hints := sliceMaps(data["hints"])
	if len(hints) > 0 {
		b.WriteString("HINTS(필독, 접지 않음):\n")
		for i, h := range hints {
			if i >= 10 {
				var ids []string
				for _, rest := range hints[i:] {
					ids = append(ids, fmt.Sprintf("#%v", rest["id"]))
				}
				b.WriteString(" +나머지 " + strings.Join(ids, ",") + "\n")
				break
			}
			b.WriteString(fmt.Sprintf("- #%v[%s] %s\n", h["id"], textValue(h["state"]), clipText(textValue(h["text"]), indexCap(textCap, 72))))
		}
	} else {
		b.WriteString("HINTS: 없음\n")
	}

	// 종료 상태 경험: 엔진이 결정적으로 기록한 lesson은 접지 않습니다.
	lessons := sliceMaps(data["recent_lessons"])
	if len(lessons) > 0 {
		b.WriteString("경험(접지 않음):\n")
		for i, r := range lessons {
			if i >= 8 {
				b.WriteString(fmt.Sprintf("- +%d 건은 graph_overview(view=summary) 참조\n", len(lessons)-i))
				break
			}
			lesson := textValue(r["lesson"])
			if lesson == "" {
				lesson = textValue(r["reason"])
			}
			b.WriteString(fmt.Sprintf("- #%v[%s/%s] %s\n", r["intent_id"], textValue(r["dimension"]), textValue(r["state"]), clipText(lesson, indexCap(textCap, 72))))
		}
	}

	// 실패/제로 산출 방향: 이는 planner가 가장 쉽게 반복해서 빠지는 함정이며, 항상 인덱스에 들어갑니다.
	failed := failedIntents(data, 8)
	if len(failed) > 0 {
		b.WriteString("실패/산출 없음(접지 않음):\n")
		for _, it := range failed {
			b.WriteString(fmt.Sprintf("- #%v %s yields=%d %s | %s\n",
				it["id"], textValue(it["state"]), len(anySlice(it["yields"])),
				clipText(textValue(it["stop_reason"]), indexCap(textCap, 40)),
				clipText(textValue(it["summary"]), indexCap(textCap, 48))))
		}
	}

	// 커버리지 갭: planner에게 주는 추가 테스트 단서(선택 섹션, 예산 부족 시 가장 먼저 밀려남).
	var gaps []string
	if cov := mapValue(data["coverage"]); cov != nil {
		if m := mapValue(cov["matrix"]); m != nil {
			for i, g := range sliceMaps(m["top_gaps"]) {
				if i >= 3 {
					break
				}
				gaps = append(gaps, fmt.Sprintf("%s×%s 미측정%d", textValue(g["dimension"]), textValue(g["asset_type"]), intValue(g["untested"])))
			}
		}
	}
	if optional {
		if len(gaps) > 0 {
			b.WriteString("누락: " + strings.Join(gaps, "; ") + "\n")
		}

		// 최신 사실/취약점: id + 한 줄 요약만 제공하고, 본문/증거는 Raw 계층으로 전달합니다.
		facts := sliceMaps(data["recent_facts"])
		if len(facts) > 0 {
			b.WriteString("최신 사실: ")
			for i, f := range facts {
				if i >= 3 {
					break
				}
				if i > 0 {
					b.WriteString(" | ")
				}
				b.WriteString(fmt.Sprintf("#%v %s", f["id"], clipText(textValue(f["summary"]), indexCap(textCap, 48))))
			}
			b.WriteString("\n")
		}
		findings := sliceMaps(data["finding_list"])
		if len(findings) > 0 {
			b.WriteString("최신 취약점: ")
			for i, f := range findings {
				if i >= 3 {
					break
				}
				if i > 0 {
					b.WriteString(" | ")
				}
				b.WriteString(fmt.Sprintf("#%v %s", f["id"], clipText(textValue(f["summary"]), indexCap(textCap, 48))))
			}
			b.WriteString("\n")
		}
	}
	return b.String()
}

// failedIntents는 "실패 또는 산출 0"의 종료 상태 인텐트를 추출합니다. 판정은 state보다 넓습니다: done이지만 yields가 0인 경우도 포함합니다
// (정상적으로 완료했지만 아무것도 다시 쓰지 않음 = 공회전으로 끝남), stop_reason에 "증가분 없음/산출률 0"도 동일하게 해당됩니다.
func failedIntents(data map[string]any, limit int) []map[string]any {
	done := sliceMaps(data["recent_done_intents"])
	out := make([]map[string]any, 0, limit)
	for _, it := range done {
		state := textValue(it["state"])
		reason := textValue(it["stop_reason"])
		zeroYield := len(anySlice(it["yields"])) == 0
		isFailed := state == "exhausted" || state == "blocked" || zeroYield ||
			strings.Contains(reason, "증분 없음") || strings.Contains(reason, "산출률") || strings.Contains(reason, "쓰기 백 없음")
		if !isFailed {
			continue
		}
		out = append(out, it)
		if len(out) >= limit {
			break
		}
	}
	return out
}

// blackboardSummaryData가 Summary 계층을 생성합니다: 의사결정에 필요한 윈도우는 유지하고, 매 라운드 반복되는 큰 블록은 삭제합니다.
// 정적 정보(전체 도구 목록, 콜드 영역 전문, 연관 작업 장문). 삭제된 내용은 모두 id로 다시 조회할 수 있습니다.
func blackboardSummaryData(data map[string]any) map[string]any {
	out := make(map[string]any, len(data))
	for k, v := range data {
		out[k] = v
	}
	out["view"] = "summary"
	out["note"] = "이것은 상황 요약입니다: 최신 사실/취약점은 창만 제공하고, 원본 증거는 node_detail(id)로 확인하세요. 더 이전 것은 list_facts/list_findings로 페이지를 넘기세요. 전체 스냅샷은 graph_overview(view=full)입니다."

	if task := mapValue(data["task"]); task != nil {
		out["task"] = map[string]any{
			"description": clipText(textValue(task["description"]), 800),
			"goal":        clipText(textValue(task["goal"]), 800),
		}
	}
	// 창 크기: 사실/취약점 각 8개; open/running 각 8개; recent_done은 실패 방향을 보존
	// 우선, 나머지는 최신으로 10개를 채운다 — 실패 방향은 아무리 오래되어도 윈도우에서 밀려나지 않는다.
	if v, ok := data["recent_facts"]; ok {
		out["recent_facts"] = capSliceMaps(v, 8)
	}
	if v, ok := data["finding_list"]; ok {
		out["finding_list"] = capSliceMaps(v, 8)
	}
	if v, ok := data["open_intents"]; ok {
		out["open_intents"] = sanitizeIntents(v, 8)
	}
	if v, ok := data["running_intents"]; ok {
		out["running_intents"] = sanitizeIntents(v, 8)
	}
	out["recent_done_intents"] = selectRecentDone(data, 10)

	// 콜드 영역 요약: id/멤버 수 + 본문 첫 단락을 유지하며, 전체 텍스트에는 expand_digest를 사용합니다.
	if cds := sliceMaps(data["cold_digests"]); len(cds) > 0 {
		kept := make([]map[string]any, 0, len(cds))
		for i, d := range cds {
			if i >= 8 {
				break
			}
			m := map[string]any{"id": d["id"], "member_count": d["member_count"]}
			if body := textValue(d["body"]); body != "" {
				m["body_head"] = clipText(body, 240)
			}
			kept = append(kept, m)
		}
		out["cold_digests"] = kept
		if more := anySlice(data["cold_digests_more"]); len(more) > 0 {
			out["cold_digests_more_count"] = len(more)
			delete(out, "cold_digests_more")
		}
	}

	// 도구 목록: 요약 계층은 이름만 주고, 매 라운드 수십 개의 용도 설명을 반복하지 않는다; 전체 목록은 view=full.
	if tools := mapValue(data["tools"]); tools != nil {
		m := map[string]any{}
		if av := anySlice(tools["available"]); len(av) > 0 {
			names := make([]string, 0, len(av))
			for _, x := range av {
				s := textValue(x)
				if i := strings.IndexByte(s, ':'); i > 0 {
					s = s[:i]
				}
				names = append(names, strings.TrimSpace(s))
			}
			m["available"] = names
		}
		if ms := anySlice(tools["missing"]); len(ms) > 0 {
			m["missing_count"] = len(ms)
		}
		m["hint"] = "available은 명령 이름만 나열합니다. 익숙하지 않은 도구는 먼저 --help로 실제 기능을 확인하고, 전체 용도 목록은 graph_overview(view=full)을 사용하세요."
		out["tools"] = m
	}

	// coverage: 분모/측정됨/백분율 + 행렬 카운트 + 상위 5개 부족분만; by_dimension 전체는 너무 크다.
	if cov := mapValue(data["coverage"]); cov != nil {
		m := map[string]any{}
		for _, k := range []string{"denominator", "tested", "pct", "status", "host_count"} {
			if v, ok := cov[k]; ok {
				m[k] = v
			}
		}
		if mx := mapValue(cov["matrix"]); mx != nil {
			mxOut := map[string]any{}
			for _, k := range []string{"assets", "tested", "in_progress", "untested_assets", "findings"} {
				if v, ok := mx[k]; ok {
					mxOut[k] = v
				}
			}
			if gaps := sliceMaps(mx["top_gaps"]); len(gaps) > 0 {
				mxOut["top_gaps"] = capSliceMaps(gaps, 5)
			}
			m["matrix"] = mxOut
		}
		out["coverage"] = m
	}

	// 관련 작업: 요약 계층에는 처음 2개 출처의 개요만 두고, 전체 내용은 view=full / 해당 읽기 전용 도구로.
	if rt := mapValue(data["related_tasks"]); rt != nil {
		if list := sliceMaps(rt["tasks"]); len(list) > 0 {
			out["related_tasks"] = map[string]any{
				"tasks": capSliceMaps(list, 2),
				"note":  "요약은 처음 2개의 소스 작업만 표시합니다. 전체 내용은 graph_overview(view=full)를 확인하세요.",
			}
		}
	}
	return out
}

// selectRecentDone은 실패/제로 산출 방향을 우선 보존하고, 최신 의도로 limit까지 보충.
func selectRecentDone(data map[string]any, limit int) []map[string]any {
	done := sliceMaps(data["recent_done_intents"])
	if len(done) <= limit {
		out := make([]map[string]any, 0, len(done))
		for _, it := range done {
			out = append(out, sanitizeIntent(it))
		}
		return out
	}
	seen := make(map[string]bool, len(done))
	out := make([]map[string]any, 0, limit)
	for _, it := range failedIntents(data, limit) {
		out = append(out, sanitizeIntent(it))
		seen[fmt.Sprint(it["id"])] = true
	}
	for _, it := range done {
		if len(out) >= limit {
			break
		}
		if seen[fmt.Sprint(it["id"])] {
			continue
		}
		out = append(out, sanitizeIntent(it))
	}
	return out
}

// sanitizeIntent는 payload에서 매우 길 수 있지만 요약 계층에 필요 없는 필드를 제거합니다.
func sanitizeIntent(it map[string]any) map[string]any {
	m := map[string]any{}
	keep := []string{"id", "summary", "state", "stop_reason", "yields", "parents", "asset_ids", "tokens", "wall_ms", "dimension", "source_task_id", "inherited"}
	for _, k := range keep {
		if v, ok := it[k]; ok {
			m[k] = v
		}
	}
	if s := textValue(m["summary"]); len([]rune(s)) > 240 {
		m["summary"] = clipText(s, 240)
	}
	return m
}

// sanitizeIntents는 윈도 내 각 인텐트의 필드를 잘라냅니다(summary는 240자로 제한), 단일 항목이
// 너무 긴 의도 요약이 Summary 예산을 다 써버린다.
func sanitizeIntents(v any, limit int) []map[string]any {
	xs := capSliceMaps(v, limit)
	out := make([]map[string]any, 0, len(xs))
	for _, it := range xs {
		out = append(out, sanitizeIntent(it))
	}
	return out
}

// trimSummaryToBudget은 고정된 저하 순서에 따라 Summary를 예산 내로 압축합니다. 저하 순서는 의도적으로
// hints/recent_lessons/recent_done_intents는 마지막에 두고 삭제하지 않습니다 — 이 세 범주는 접히지 않는 항목입니다.
func trimSummaryToBudget(data map[string]any) map[string]any {
	if jsonBytes(data) <= blackboardSummaryBudgetBytes {
		return data
	}
	// 1) 연관 작업, 가드 귀속, 콜드 영역 본문을 버립니다(모두 읽기 전용 도구로 다시 가져올 수 있음).
	delete(data, "related_tasks")
	delete(data, "guard_attributions")
	if cds := sliceMaps(data["cold_digests"]); len(cds) > 0 {
		for _, d := range cds {
			if body := textValue(d["body_head"]); len([]rune(body)) > 80 {
				d["body_head"] = clipText(body, 80)
			}
		}
	}
	if jsonBytes(data) <= blackboardSummaryBudgetBytes {
		return data
	}
	// 2) 의도 창을 먼저 좁힙니다(사실/취약점 창은 의사결정 입력이므로 가능한 한 마지막까지 남겨 두었다가 줄입니다).
	for _, step := range []struct {
		key string
		n   int
	}{{"open_intents", 5}, {"running_intents", 5}} {
		if v, ok := data[step.key]; ok {
			data[step.key] = capSliceMaps(v, step.n)
		}
	}
	if jsonBytes(data) <= blackboardSummaryBudgetBytes {
		return data
	}
	// 3) 커버리지 매트릭스는 카운트만 남기고 갭은 제거합니다.
	if cov := mapValue(data["coverage"]); cov != nil {
		if mx := mapValue(cov["matrix"]); mx != nil {
			delete(mx, "top_gaps")
		}
	}
	if jsonBytes(data) <= blackboardSummaryBudgetBytes {
		return data
	}
	// 4) 접지 않는 항목은 마지막에만 건드립니다: 본문은 단계적으로 줄이지만 항목은 하나도 삭제하지 않습니다. 먼저 실패 방향과 경험을 압축하고,
	//    hints를 다시 압축——hints는 사람의 지시이며 우선순위가 가장 높습니다.
	for _, capRunes := range []int{120, 80, 40, 24, 0} {
		for _, m := range sliceMaps(data["goals"]) {
			shortenField(m, "text", capRunes)
			shortenField(m, "criteria", capRunes)
		}
		if task := mapValue(data["task"]); task != nil {
			shortenField(task, "description", capRunes)
			shortenField(task, "goal", capRunes)
		}
		for _, m := range sliceMaps(data["recent_done_intents"]) {
			shortenField(m, "summary", capRunes)
			shortenField(m, "stop_reason", capRunes)
		}
		for _, key := range []string{"open_intents", "running_intents"} {
			for _, m := range sliceMaps(data[key]) {
				shortenField(m, "summary", capRunes)
			}
		}
		for _, m := range sliceMaps(data["recent_lessons"]) {
			shortenField(m, "lesson", capRunes)
			shortenField(m, "reason", capRunes)
			shortenField(m, "summary", capRunes)
		}
		for _, m := range sliceMaps(data["hints"]) {
			shortenField(m, "text", capRunes)
		}
		if jsonBytes(data) <= blackboardSummaryBudgetBytes {
			return data
		}
	}
	// 5) 여전히 예산 초과일 때만 사실/취약점 창을 축소합니다(8→5→3).
	for _, step := range []struct {
		key string
		n   int
	}{{"recent_facts", 5}, {"finding_list", 5}, {"recent_facts", 3}, {"finding_list", 3}} {
		if v, ok := data[step.key]; ok {
			data[step.key] = capSliceMaps(v, step.n)
		}
		if jsonBytes(data) <= blackboardSummaryBudgetBytes {
			return data
		}
	}
	return data
}

func shortenField(m map[string]any, key string, n int) {
	s := textValue(m[key])
	if s == "" {
		return
	}
	m[key] = clipText(s, n)
}

func jsonBytes(v any) int {
	b, err := json.Marshal(v)
	if err != nil {
		return 0
	}
	return len(b)
}

func indexCap(cap int, max int) int {
	if cap <= 0 {
		return 0
	}
	if cap < max {
		return cap
	}
	return max
}

func clipText(s string, n int) string {
	s = strings.ReplaceAll(strings.TrimSpace(s), "\n", " ")
	if n <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}

func mapValue(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func sliceMaps(v any) []map[string]any {
	switch xs := v.(type) {
	case []map[string]any:
		return xs
	case []CoverageGap:
		out := make([]map[string]any, 0, len(xs))
		for _, g := range xs {
			out = append(out, map[string]any{
				"dimension": g.Dimension, "label": g.Label, "asset_type": g.AssetType,
				"untested": g.Untested, "samples": g.Samples, "score": g.Score,
			})
		}
		return out
	case []any:
		out := make([]map[string]any, 0, len(xs))
		for _, x := range xs {
			if m, ok := x.(map[string]any); ok {
				out = append(out, m)
			}
		}
		return out
	}
	return nil
}

func capSliceMaps(v any, n int) []map[string]any {
	xs := sliceMaps(v)
	if n < 0 {
		n = 0
	}
	if len(xs) <= n {
		return xs
	}
	return xs[:n]
}

func anySlice(v any) []any {
	switch xs := v.(type) {
	case []any:
		return xs
	case []int64:
		out := make([]any, 0, len(xs))
		for _, x := range xs {
			out = append(out, x)
		}
		return out
	case []string:
		out := make([]any, 0, len(xs))
		for _, x := range xs {
			out = append(out, x)
		}
		return out
	}
	return nil
}

func textValue(v any) string {
	s, _ := v.(string)
	return s
}

func intValue(v any) int64 {
	switch n := v.(type) {
	case int:
		return int64(n)
	case int64:
		return n
	case float64:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func valueOrZero(v any) any {
	if v == nil {
		return 0
	}
	return v
}
