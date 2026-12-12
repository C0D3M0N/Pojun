// Package pricing은 내장 모델 참조 가격의 단일 소스입니다.
//
// 가격은 근사치일 수밖에 없습니다: 업체별 가격은 버전/채널에 따라 변동하므로, 여기서는 공개 정가의 규모를 제공하며, 다음 용도로 사용됩니다.
// 사용자가 '어떤 작업, 어떤 profile이 비용을 태우는지'의 상대적 분포를 파악하게 하되, 청구서 정확도는 보장하지 않습니다.
// 접두사 매칭, 선언 순서대로 매칭(specific이 앞, free가 맨 앞, ':free'가 유료로 처리되지 않도록).
package pricing

import "strings"

type ModelPrice struct {
	Prefix string
	In     float64 // USD / 1M input tokens
	Out    float64 // USD / 1M output tokens
}

var modelPrices = []ModelPrice{
	{"free", 0, 0},
	{"claude-opus", 15, 75},
	{"claude-sonnet", 3, 15},
	{"claude-haiku", 0.8, 4},
	{"gpt-4o", 2.5, 10},
	{"gpt-4.1", 2, 8},
	{"gpt-5", 1.25, 10},
	{"o3", 2, 8},
	{"gemini-2.5-pro", 1.25, 10},
	{"gemini-2.5-flash", 0.3, 2.5},
	{"deepseek", 0.27, 1.1},
	{"glm", 0.6, 2},
	{"qwen", 0.4, 1.2},
	{"kimi", 0.6, 2.5},
	{"nemotron", 0, 0},
	{"llama", 0.2, 0.6},
}

// Estimate는 모델 이름 기준으로 추정한 USD 비용을 반환합니다; known=false는 모델이 가격표에 없음을 의미하며,
// 비용은 0으로 처리하고 호출자는 모델명을 사용자에게 보고해야 합니다(조용히 틀리게 계산하지 않음).
func Estimate(model string, inTok, outTok int64) (usd float64, known bool) {
	m := strings.ToLower(model)
	for _, p := range modelPrices {
		if strings.Contains(m, p.Prefix) {
			return (float64(inTok)*p.In + float64(outTok)*p.Out) / 1e6, true
		}
	}
	return 0, false
}

// Table은 내장 가격의 복사본을 반환한다(평가 보고서 표시용).
func Table() []ModelPrice {
	out := make([]ModelPrice, len(modelPrices))
	copy(out, modelPrices)
	return out
}
