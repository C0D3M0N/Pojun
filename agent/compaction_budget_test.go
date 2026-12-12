package agent

import (
	"context"
	"fmt"
	"iter"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/chu0119/pojun/db"
)

// fakeProvider는 제어 가능한 가짜 provider입니다: 각 호출의 MaxTokens와 입력 길이를 기록하고,
// 스크립트 반환 내용 또는 빈 본문에 따라 처리한다.
//
// calls는 뮤텍스로 보호됩니다: 하위 청크 압축은 **동시**에 수행됩니다(compressChunked 주석 참고),
// 잠그지 않으면 동시성 테스트에서 -race가 발생하고, 호출 순서도 더 이상 확정적이지 않습니다(동시성 하에서 call 번호
// 본질적으로 하위 블록 번호와 대응함을 보장하지 않는다).
type fakeProvider struct {
	mu    sync.Mutex
	calls []fakeCall
	// reply는 각 호출에 반환되는 본문입니다. 빈 문자열 = "모델이 생각만 하고 본문은 없음" 시뮬레이션.
	reply func(call int, maxTokens int, input string) string
	// stop은 stop reason을 반환합니다
	stop func(call int) string
}

type fakeCall struct {
	MaxTokens int
	Input     string
}

func (f *fakeProvider) Stream(ctx context.Context, req llm.CompletionRequest) iter.Seq2[llm.StreamEvent, error] {
	return func(yield func(llm.StreamEvent, error) bool) {}
}

func (f *fakeProvider) Complete(ctx context.Context, req llm.CompletionRequest) (llm.Message, string, llm.Usage, error) {
	in := ""
	for _, m := range req.Messages {
		in += m.Text()
	}
	f.mu.Lock()
	f.calls = append(f.calls, fakeCall{MaxTokens: req.MaxTokens, Input: in})
	idx := len(f.calls) - 1
	f.mu.Unlock()
	body := ""
	if f.reply != nil {
		body = f.reply(idx, req.MaxTokens, in)
	}
	stop := ""
	if f.stop != nil {
		stop = f.stop(idx)
	}
	msg := llm.Message{}
	if body != "" {
		msg.Content = []llm.ContentBlock{llm.TextBlock(body)}
	}
	return msg, stop, llm.Usage{InputTokens: 100, OutputTokens: 50}, nil
}

// callCount는 시작된 호출 수를 반환합니다(스레드 안전).
func (f *fakeProvider) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.calls)
}

// snapshotCalls는 호출 기록의 복사본을 반환합니다(스레드 안전).
func (f *fakeProvider) snapshotCalls() []fakeCall {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]fakeCall(nil), f.calls...)
}

// 압축된 출력 예산은 반드시 **충분히 확보**해야 합니다.
//
// 회귀 배경: 과거에 MaxTokens: 1500을 하드코딩했습니다. adaptive thinking을 강제하는 모델을 실측한 결과
// (MiniMax-M3.1)의 사고 길이는 이 예산에 따라 선형으로 팽창합니다——예산 1500/2048/4096/8192 모두
// 「사고 소진, 본문 비어 있음」이 나와 97.5% 압축은 실패; 32768을 줘야 정상적으로 본문이 출력됨.
// 따라서 기본값은 충분히 커야 하며 호출자가 재정의할 수 있어야 합니다.
func TestCompressOutputBudgetIsGenerous(t *testing.T) {
	prov := &fakeProvider{reply: func(int, int, string) string { return "摘要正文" }}
	c := NewCompactor(prov, "test-model")

	if c.outTokens < 32768 {
		t.Errorf("默认输出预算太小: %d（思考型模型需要足够冗余）", c.outTokens)
	}
	if c.maxDur < 10*time.Minute {
		t.Errorf("默认墙钟上限太小: %v（长输入的思考型模型要跑很久）", c.maxDur)
	}
	// 단일 블록 상한은 충분히 작아야 한다: 실측 26개 노드 한 블록은 반드시 실패, 9개 노드 한 블록은 3개 블록 중 1개 실패,
	// 6개 노드가 한 블록에서 안정적으로 성공합니다. 기본값은 실측에서 가장 안정적인 값을 사용합니다.
	if c.maxBlockMembers != 6 {
		t.Errorf("默认单块上限 %d，应为 6（实测最稳）", c.maxBlockMembers)
	}
}

// SetOutputTokens가 덮어쓴 후에는 compress가 실제로 새 예산을 사용해야 합니다.
func TestCompressUsesConfiguredOutputBudget(t *testing.T) {
	prov := &fakeProvider{reply: func(int, int, string) string { return "摘要正文" }}
	c := NewCompactor(prov, "test-model")
	c.SetOutputTokens(65536)

	g := &coldGraph{}
	b := block{Members: []int64{1, 2}}
	body, err := c.compress(context.Background(), g, b, map[int64]*db.Node{})
	if err != nil {
		t.Fatalf("compress 失败: %v", err)
	}
	if body != "摘要正文" {
		t.Errorf("正文不对: %q", body)
	}
	if prov.callCount() != 1 {
		t.Fatalf("应调用一次,实际 %d 次", prov.callCount())
	}
	if prov.snapshotCalls()[0].MaxTokens != 65536 {
		t.Errorf("未使用配置的输出预算: %d", prov.snapshotCalls()[0].MaxTokens)
	}
}

// SetOutputTokens(0)은 기본값을 복원합니다. SetMaxDuration도 마찬가지입니다.
func TestCompactorSettersFallBackToDefaults(t *testing.T) {
	c := NewCompactor(&fakeProvider{}, "m")
	c.SetOutputTokens(1234)
	c.SetMaxDuration(3 * time.Minute)
	if c.outTokens != 1234 {
		t.Errorf("SetOutputTokens 未生效: %d", c.outTokens)
	}
	if c.maxDur != 3*time.Minute {
		t.Errorf("SetMaxDuration 未生效: %v", c.maxDur)
	}
	c.SetOutputTokens(0)
	c.SetMaxDuration(0)
	if c.outTokens != defaultCompactionTokens {
		t.Errorf("0 应恢复默认预算,得到 %d", c.outTokens)
	}
	if c.maxDur != defaultCompactionDuration {
		t.Errorf("0 应恢复默认时长,得到 %v", c.maxDur)
	}
}

// 빈 본문은 반드시 진단 정보를 포함해야 합니다.
// 회귀 배경: 예전에는 「empty body from model」 한마디만 반환해서, 문제 해결 시 완전히 손을 쓸 수 없었음——
// stop=length(잘림)인지, 사고 블록만 있고 본문이 없는 건지 알 수 없습니다.
func TestCompressEmptyBodyCarriesDiagnostics(t *testing.T) {
	prov := &fakeProvider{
		reply: func(int, int, string) string { return "" },
		stop:  func(int) string { return "length" },
	}
	c := NewCompactor(prov, "test-model")
	g := &coldGraph{}
	b := block{Members: []int64{1}}
	_, err := c.compress(context.Background(), g, b, map[int64]*db.Node{})
	if err == nil {
		t.Fatal("空正文应报错")
	}
	msg := err.Error()
	for _, want := range []string{"empty body", "length", "in=", "out="} {
		if !strings.Contains(msg, want) {
			t.Errorf("错误信息缺少 %q: %s", want, msg)
		}
	}
}

// 단일 블록이 너무 크면 자동으로 여러 하위 블록으로 나누어 각각 압축해야 합니다.
//
// 회귀 배경: 실측 26개 노드의 연결 컴포넌트(3084 prompt token)가 사고형 모델을 빠지게 만든다
// 초장문 사고—32768 예산을 줘도 모두 소진하고 211초 동안 본문이 나오지 않습니다. 3개 노드(743 token)라면
// 정상 마무리. 모델의 마무리 가능 여부는 **단일 입력 규모**에 달려 있으며 예산 크기와 무관함을 설명.
// 따라서 매우 큰 블록은 반드시 분할해야 하며, 각 요청의 규모가 모델이 처리할 수 있는 범위에 들어오게 해야 한다.
func TestCompressSplitsOversizedBlock(t *testing.T) {
	var prov fakeProvider
	prov.reply = func(call int, maxTokens int, input string) string {
		return fmt.Sprintf("子块%d", call)
	}
	c := NewCompactor(&prov, "test-model")
	c.SetMaxBlockMembers(4) // 테스트용 작은 임계값

	// 10개 멤버의 블록 → 3개 블록(4+4+2)으로 잘려야 함
	members := make([]int64, 10)
	nodeByID := map[int64]*db.Node{}
	for i := range members {
		members[i] = int64(i + 1)
		nodeByID[members[i]] = &db.Node{ID: members[i], Kind: db.KindFact, State: "confirmed"}
	}
	g := &coldGraph{}
	b := block{Members: members}
	bodies, err := c.compressChunked(context.Background(), g, b, nodeByID)
	if err != nil {
		t.Fatalf("compressChunked 失败: %v", err)
	}
	if len(bodies) != 3 {
		t.Errorf("10 个成员按 4 切应得 3 块,得到 %d", len(bodies))
	}
	if prov.callCount() != 3 {
		t.Errorf("应发起 3 次调用,实际 %d", prov.callCount())
	}
	// 각 호출 입력의 구성원 수가 임계값을 넘지 않습니다.
	for i, call := range prov.snapshotCalls() {
		n := strings.Count(call.Input, "\n- #")
		if n > 4 {
			t.Errorf("第 %d 次调用含 %d 个成员,超过阈值 4", i, n)
		}
	}
}

// 임계값 0 / 음수 = 기본값(12)으로 복원하며, "분할 안 함"이 아닙니다.
// 의도적으로 "분할 안 함"을 제공하지 않습니다: 실측상 초대형 연결 컴포넌트는 사고형 모델을 매우 긴 사고에 빠뜨립니다.
func TestCompressThresholdZeroRestoresDefault(t *testing.T) {
	prov := &fakeProvider{reply: func(int, int, string) string { return "x" }}
	c := NewCompactor(prov, "m")
	c.SetMaxBlockMembers(4)
	c.SetMaxBlockMembers(0)
	if c.maxBlockMembers != defaultCompactionMaxMembers {
		t.Errorf("0 应恢复默认阈值,得到 %d", c.maxBlockMembers)
	}
}

// 압축 입력에서 노드 요약이 올바르게 전달되어야 합니다(노드 텍스트에 따옴표/줄바꿈이 있을 수 있음).
func TestBuildCompressionInputEscapesNodeText(t *testing.T) {
	nodeByID := map[int64]*db.Node{
		1: {ID: 1, Kind: db.KindFact, State: "confirmed", Payload: []byte(`{"summary":"含\"引号\"和\n换行"}`)},
	}
	g := &coldGraph{}
	in := buildCompressionInput(g, block{Members: []int64{1}}, nodeByID)
	if !strings.Contains(in, `含"引号"`) {
		t.Errorf("节点摘要未带出: %s", in)
	}
}

// 하위 블록은 반드시 **동시** 압축해야 한다——직렬 처리하면 백그라운드 압축의 월클록 상한에 부딪힌다.
//
// 회귀 배경: 실측에서 200개 노드의 연결 블록을 6개 노드/블록으로 잘라 32개 하위 블록이 나왔고, 단일 하위 블록은 약
// 124초. 직렬은 32×124 ≈ 66분이지만, 단일 백그라운드 압축의 월클록 상한은 20분뿐입니다
// （defaultCompactionDuration）— 반드시 context deadline exceeded. 운영 환경이 바로 이겁니다.
// 형태: 한 블록이 '하위 블록 15/32 압축 실패'를 보고하면, 앞선 14개 하위 블록은 이미 30분을 허비했습니다
// LLM 시간, 블록 전체 무효 처리.
//
// 동시성 상한은 compactionSubConcurrency(4): 32개 동시 실행은 공유 속도 제한 게이트웨이를
// 과부하시키면 오히려 전부 실패하고; 4개 경로가 66분을 약 17분으로 줄여 상한 안에 안정적으로 들어옵니다.
func TestCompressChunkedRunsSubBlocksConcurrently(t *testing.T) {
	const (
		members  = 40 // 멤버 40개
		limit    = 4  // 블록당 4개 → 하위 블록 10개
		wantSubs = members / limit
	)
	var (
		mu      sync.Mutex
		inFlt   = 0
		maxSeen = 0
	)
	prov := &fakeProvider{}
	prov.reply = func(call int, maxTokens int, input string) string {
		// 동시에 진행 중인 서브 블록 수를 기록.
		mu.Lock()
		inFlt++
		if inFlt > maxSeen {
			maxSeen = inFlt
		}
		mu.Unlock()
		// 단일 호출을 길게 만들어 동시성 창을 관측 가능하게 합니다.
		time.Sleep(30 * time.Millisecond)
		mu.Lock()
		inFlt--
		mu.Unlock()
		return fmt.Sprintf("子块%d", call)
	}

	c := NewCompactor(prov, "test-model")
	c.SetMaxBlockMembers(limit)

	ms := make([]int64, members)
	nodeByID := map[int64]*db.Node{}
	for i := range ms {
		ms[i] = int64(i + 1)
		nodeByID[ms[i]] = &db.Node{ID: ms[i], Kind: db.KindFact, State: "confirmed"}
	}
	bodies, err := c.compressChunked(context.Background(), &coldGraph{}, block{Members: ms}, nodeByID)
	if err != nil {
		t.Fatalf("compressChunked 失败: %v", err)
	}
	if len(bodies) != wantSubs {
		t.Fatalf("应得 %d 个子块摘要,得到 %d", wantSubs, len(bodies))
	}
	if prov.callCount() != wantSubs {
		t.Fatalf("应发起 %d 次调用,实际 %d", wantSubs, prov.callCount())
	}
	mu.Lock()
	observed := maxSeen
	mu.Unlock()
	if observed < 2 {
		t.Errorf("子块应并发执行,但同时在飞的最多只有 %d 个（并发未生效）", observed)
	}
	if observed > compactionSubConcurrency {
		t.Errorf("同时在飞的子块 %d 个,超过并发上限 %d", observed, compactionSubConcurrency)
	}
}
