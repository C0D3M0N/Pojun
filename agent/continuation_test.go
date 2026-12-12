package agent

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/chu0119/pojun/db"
)

// summary 길이 상한: 초과분은 잘라내고 앞부분(목표+수행 내용이 시작에 위치)을 보존합니다.
func TestClampIntentSummaryTruncates(t *testing.T) {
	long := strings.Repeat("探测目标主机的登录面并尝试默认口令", 60)
	got := clampIntentSummary(long)
	if utf8.RuneCountInString(got) > maxIntentSummaryRunes {
		t.Fatalf("截断后仍过长: %d rune", utf8.RuneCountInString(got))
	}
	if !strings.Contains(got, "잘렸") {
		t.Errorf("截断后应有标记: %q", got[:min(80, len(got))])
	}
	// 헤더는 반드시 남겨야 한다——목표+무엇을 할지가 시작 부분에 있다.
	if !strings.HasPrefix(got, "探测目标主机") {
		t.Errorf("头部未保留: %q", got[:min(40, len(got))])
	}
}

// 정상 길이는 변경되어서는 안 됩니다.
func TestClampIntentSummaryKeepsShort(t *testing.T) {
	short := "对 10.10.47.11 用已拿到的 root 提取 ZStack 管理 API 凭据"
	if got := clampIntentSummary(short); got != short {
		t.Fatalf("短 summary 不该被改: got %q", got)
	}
}

// 빈 summary는 여전히 유효하지 않습니다.
func TestClampIntentSummaryEmpty(t *testing.T) {
	if got := clampIntentSummary("   "); got != "" {
		t.Fatalf("空白应被清成空串: %q", got)
	}
}

// 연결 세대: 하나의 연결 체인의 세대는 올바르게 누적되어야 함.
func TestContinuationDepthAccumulates(t *testing.T) {
	// 구 노드(continuation_depth 필드 없음)를 첫 탐색으로 사용합니다.
	old := &db.Node{Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"x"}`)}
	if got := continuationDepthOf(old); got != 1 {
		t.Fatalf("无字段的旧意图应算 1 代,got %d", got)
	}
	// 명시적으로 기록된 대수.
	n2 := &db.Node{Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"x","continuation_depth":2}`)}
	if got := continuationDepthOf(n2); got != 2 {
		t.Fatalf("应读出 2 代,got %d", got)
	}
	// 유효하지 않은 값은 1로 되돌립니다.
	bad := &db.Node{Kind: db.KindIntent, Payload: json.RawMessage(`{"summary":"x","continuation_depth":0}`)}
	if got := continuationDepthOf(bad); got != 1 {
		t.Fatalf("非法代数应退回 1,got %d", got)
	}
	// nil 안전.
	if got := continuationDepthOf(nil); got != 1 {
		t.Fatalf("nil 应返回 1,got %d", got)
	}
	// payload가 유효한 JSON이 아니어도 안전합니다.
	broken := &db.Node{Kind: db.KindIntent, Payload: json.RawMessage(`not json`)}
	if got := continuationDepthOf(broken); got != 1 {
		t.Fatalf("坏 payload 应返回 1,got %d", got)
	}
}

// 연속 세대 상한은 반드시 3이어야 합니다——2는 너무 빡빡하고(정당한 심층 탐색을 잘못 차단), 4+는 너무 느슨합니다(무한 연속을 막지 못함).
func TestMaxContinuationDepthValue(t *testing.T) {
	if maxContinuationDepth != 3 {
		t.Fatalf("接续代数上限应为 3,got %d", maxContinuationDepth)
	}
}

// intentItem은 continues 필드를 반드시 파싱할 수 있어야 합니다.
func TestIntentItemParsesContinues(t *testing.T) {
	var it intentItem
	in := `{"summary":"接续 #578 继续挖","continues":[578],"parent_ids":[558],"asset_ids":[12]}`
	if err := json.Unmarshal([]byte(in), &it); err != nil {
		t.Fatal(err)
	}
	if got := pidList(it.Continues); len(got) != 1 || got[0] != 578 {
		t.Fatalf("continues 解析错误: %v", got)
	}
	if got := pidList(it.ParentIDs); len(got) != 1 || got[0] != 558 {
		t.Fatalf("parent_ids 解析错误: %v", got)
	}
}

// continues를 주지 않으면 비어 있습니다(0 요소 안에 0이 있는 것이 아님).
func TestIntentItemWithoutContinues(t *testing.T) {
	var it intentItem
	if err := json.Unmarshal([]byte(`{"summary":"全新方向"}`), &it); err != nil {
		t.Fatal(err)
	}
	if got := pidList(it.Continues); len(got) != 0 {
		t.Fatalf("未给 continues 应为空: %v", got)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}
