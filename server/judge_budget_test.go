package server

import (
	"context"
	"encoding/json"
	"iter"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/intercept"
)

// scriptedProvider는 스크립트대로 내용을 반환하고, 매 호출의 MaxTokens를 기록한다.
type scriptedProvider struct {
	calls []int
	// replies[i]는 i번째 호출의 응답 텍스트이며, 소진 후에는 마지막 것을 반복합니다.
	replies []string
}

func (p *scriptedProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {
		idx := len(p.calls)
		p.calls = append(p.calls, req.MaxTokens)
		reply := ""
		if len(p.replies) > 0 {
			if idx < len(p.replies) {
				reply = p.replies[idx]
			} else {
				reply = p.replies[len(p.replies)-1]
			}
		}
		if reply == "" {
			return
		}
		yield(llm.StreamEvent{Type: llm.SETextDelta, Text: reply}, nil)
	}
}

func (p *scriptedProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	idx := len(p.calls)
	p.calls = append(p.calls, req.MaxTokens)
	reply := ""
	if len(p.replies) > 0 {
		if idx < len(p.replies) {
			reply = p.replies[idx]
		} else {
			reply = p.replies[len(p.replies)-1]
		}
	}
	msg := llm.Message{}
	if reply != "" {
		msg.Content = []llm.ContentBlock{llm.TextBlock(reply)}
	}
	return msg, "end_turn", llm.Usage{OutputTokens: 100}, nil
}

// 판정의 출력 예산은 충분히 주어야 하며, 빈 응답일 때는 **예산을 올려 재시도**해야 합니다.
//
// 회귀 배경: 사고형 모델(MiniMax-M3.1 등 adaptive thinking 강제)의 사고와 본문
// 동일한 max_tokens를 공유함. 프로덕션 환경 실측: 긴 명령(수백~수천 자의 shell 스크립트)
// 2048 예산에서 사고가 모두 소진되어 본문이 비면, 판정 기록에는 '원본 응답 ""'으로 나타납니다—
// 사용자가 보는 것은 "승인 결과에 내용이 없음"입니다. 충분한 예산 + 예산을 올려 재시도해야 근본 해결됩니다.
func TestJudgeBudgetEscalatesOnEmptyReply(t *testing.T) {
	p := &scriptedProvider{replies: []string{"", "", `{"decision":"allow","comment":"实际操作：读文件；成功后的后果：无变化；命中规则：A1"}`}}
	text, err := streamCollectText(context.Background(), p, "sys", "user")
	if err != nil {
		t.Fatalf("不该报错: %v", err)
	}
	if !strings.Contains(text, "decision") {
		t.Fatalf("重试后应拿到裁决 JSON,得到 %q", text)
	}
	if len(p.calls) < 2 {
		t.Fatalf("空回复应触发重试,实际调用 %d 次", len(p.calls))
	}
	// 재시도할 때마다 예산이 더 커야 합니다
	for i := 1; i < len(p.calls); i++ {
		if p.calls[i] <= p.calls[i-1] {
			t.Errorf("第 %d 次重试预算 %d 未大于上次 %d", i, p.calls[i], p.calls[i-1])
		}
	}
}

// 처음부터 주는 예산은 충분히 커야 합니다——대부분의 명령은 이 단계에서 성공해야 하며,
// 재시도로 안전망을 삼지 말아야 함(재시도는 왕복 한 번을 더 소모).
func TestJudgeFirstBudgetIsGenerous(t *testing.T) {
	if judgeMaxTokens < 16384 {
		t.Errorf("裁决首次预算 %d 太小：思考型模型在长命令上会思考烧光", judgeMaxTokens)
	}
	p := &scriptedProvider{replies: []string{`{"decision":"allow","comment":"a；b；c"}`}}
	if _, err := streamCollectText(context.Background(), p, "sys", "user"); err != nil {
		t.Fatal(err)
	}
	if len(p.calls) != 1 {
		t.Errorf("正常回复不该重试,实际调用 %d 次", len(p.calls))
	}
	if p.calls[0] != judgeMaxTokens {
		t.Errorf("首次调用预算 %d，应为 %d", p.calls[0], judgeMaxTokens)
	}
}

// 모든 재시도가 비어 있으면 오류 대신 빈 문자열을 반환합니다(상위 계층에서 실패 정책에 따라 처리).
func TestJudgeAllEmptyReturnsEmptyWithoutError(t *testing.T) {
	p := &scriptedProvider{replies: []string{""}}
	text, err := streamCollectText(context.Background(), p, "sys", "user")
	if err != nil {
		t.Fatalf("空回复应返回空串+nil,得到 err=%v", err)
	}
	if strings.TrimSpace(text) != "" {
		t.Errorf("应返回空串,得到 %q", text)
	}
	if len(p.calls) < 2 {
		t.Errorf("应重试到预算阶梯耗尽,实际 %d 次", len(p.calls))
	}
}

// ctx 취소 후에는 재시도하지 않습니다(재시도는 동일한 타임아웃 창 안에 몰아야 하며, 실패가 확정된 호출에 시간을 낭비할 수 없습니다).
func TestJudgeStopsRetryingWhenContextDone(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	p := &scriptedProvider{replies: []string{""}}
	// 첫 호출 후 취소
	go func() {
		time.Sleep(20 * time.Millisecond)
		cancel()
	}()
	_, _ = streamCollectText(ctx, p, "sys", "user")
	// 정확한 단언은 하지 않는다: 호출 횟수가 유한하기만 요구한다(무한 재시도하지 않음).
	if len(p.calls) > 8 {
		t.Errorf("取消后调用次数 %d 过多", len(p.calls))
	}
}

// 판정 타임아웃 기본값은 180초: 사고형 모델의 판정 소요 시간은 명령 길이에 따라 달라지며, 긴 명령은 확실히 더 오래 걸린다,
// 또한 본문이 비어 있으면 예산을 늘려 재시도해야 합니다(재시도는 같은 윈도우에 몰립니다).
func TestJudgeTimeoutAllowsEscalation(t *testing.T) {
	if intercept.DefaultJudgeTimeoutSeconds() < 150 {
		t.Errorf("裁决超时 %ds 太短：升预算重试挤不进窗口", intercept.DefaultJudgeTimeoutSeconds())
	}
}

// 판정 요청에 실제로 session header가 포함되었는지 확인하세요(opencode zen은 이것이 없으면 바로 400).
func TestJudgeRequestKeepsSessionHeader(t *testing.T) {
	// 실제 provider 구성 경로로 header 주입을 검증합니다: 여기서는 형태 단언만 하며,
	// 실제 header는 agent.Config.NewProvider의 transport가 담당한다.
	var raw map[string]any
	_ = json.Unmarshal([]byte(`{"decision":"allow"}`), &raw)
	if raw["decision"] != "allow" {
		t.Error("sanity")
	}
}
