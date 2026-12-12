package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/pricing"
)

// estimateUSDCost는 모델명으로 1회 사용 비용을 추정; 가격표는 pricing 패키지에 있음(server와
// 오프라인 평가 harness가 동일한 사본을 공유하여 양쪽에서 계산한 비용이 어긋나지 않도록 한다).
func estimateUSDCost(model string, inTok, outTok int) (usd float64, known bool) {
	return pricing.Estimate(model, int64(inTok), int64(outTok))
}

// profileCost는 profile별로 집계된 비용 뷰입니다.
type profileCost struct {
	ProfileName  string  `json:"profile_name"`
	Calls        int     `json:"calls"`
	InputTokens  int     `json:"input_tokens"`
	OutputTokens int     `json:"output_tokens"`
	CostUSD      float64 `json:"cost_usd"`
}

// pgUsageCost는 비용 추정치를 반환합니다. ?task=<id>일 때 해당 작업을 반환합니다(모델별로 각각 가격 책정);
// 그렇지 않으면 전체 사이트를 profile 기준으로 집계한 값 + 총계를 반환합니다. 모든 금액은 '내장 참고가 추정치'이며, 응답에는
// unpriced_models를 그대로 포함해 프런트엔드가 어떤 모델의 가격을 책정할 수 없는지 알리도록 합니다(무료로 계산하지 않도록).
func (s *Server) pgUsageCost(w http.ResponseWriter, r *http.Request) {
	pg := s.m.PG()
	if pg == nil {
		writeJSON(w, 200, map[string]any{"total_cost_usd": 0})
		return
	}
	if task := strings.TrimSpace(r.URL.Query().Get("task")); task != "" {
		rows, err := pg.UsageModelsByTask(task)
		if err != nil {
			writeErr(w, 500, err.Error())
			return
		}
		var total db.TaskUsage
		total.TaskID = task
		var cost float64
		unpriced := map[string]bool{}
		for _, row := range rows {
			c, known := estimateUSDCost(row.Model, row.InputTokens, row.OutputTokens)
			cost += c
			if !known {
				unpriced[row.Model] = true
			}
			total.Calls += row.Calls
			total.InputTokens += row.InputTokens
			total.OutputTokens += row.OutputTokens
		}
		writeJSON(w, 200, map[string]any{
			"task":            total,
			"cost_usd":        round4(cost),
			"unpriced_models": keysOf(unpriced),
			"pricing_note":    "내장 참고가로 추정(USD/백만 token), 상대 비교에만 사용되며 청구 정확성은 보장하지 않음; 보관된 작업은 포함하지 않음.",
		})
		return
	}

	rows, err := pg.UsageByModel()
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	byProfile := map[string]*profileCost{}
	var totalIn, totalOut int
	var totalCost float64
	unpriced := map[string]bool{}
	for _, row := range rows {
		c, known := estimateUSDCost(row.Model, row.InputTokens, row.OutputTokens)
		if !known {
			unpriced[row.Model] = true
		}
		p := byProfile[row.ProfileName]
		if p == nil {
			p = &profileCost{ProfileName: row.ProfileName}
			byProfile[row.ProfileName] = p
		}
		p.Calls += row.Calls
		p.InputTokens += row.InputTokens
		p.OutputTokens += row.OutputTokens
		p.CostUSD += c
		totalIn += row.InputTokens
		totalOut += row.OutputTokens
		totalCost += c
	}
	out := make([]profileCost, 0, len(byProfile))
	for _, p := range byProfile {
		p.CostUSD = round4(p.CostUSD)
		out = append(out, *p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CostUSD > out[j].CostUSD })
	writeJSON(w, 200, map[string]any{
		"total": map[string]any{
			"input_tokens":  totalIn,
			"output_tokens": totalOut,
			"cost_usd":      round4(totalCost),
		},
		"by_profile":      out,
		"unpriced_models": keysOf(unpriced),
		"pricing_note":    "내장 참고가로 추정(USD/백만 token), 상대 비교에만 사용되며 청구 정확성은 보장하지 않음; 보관된 작업은 포함하지 않음.",
	})
}

func round4(v float64) float64 {
	return float64(int64(v*10000+0.5)) / 10000
}

func keysOf(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
