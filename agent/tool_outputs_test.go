package agent

import (
	"context"
	"strings"
	"testing"
)

// v0.4.29(P0b #2): 증거 그대로 재검증 — 증거 내 유효 줄은 이번 도구 에코에서 출처가 확인되어야 합니다.
func TestToolOutputLedgerVerifyEvidence(t *testing.T) {
	l := NewToolOutputLedger()
	l.Add("HTTP/1.1 200 OK\nServer: nginx/1.25.3 (Ubuntu)\n\n{\"total\":63631,\"data\":[...]}\nX-Powered-By: PHP/8.1.2")
	l.Add("$ id\nuid=0(root) gid=0(root)")

	// 두 행 모두 문자 그대로 찾을 수 있다(공백 차이 정규화 포함).
	ev := "  Server: nginx/1.25.3 (Ubuntu)   \n  \"total\":63631,\"data\":[...]  \nuid=0(root) gid=0(root)"
	matched, total := l.VerifyEvidence(ev)
	if matched != 3 || total != 3 {
		t.Fatalf("matched=%d total=%d want 3/3 (ev=%q)", matched, total, ev)
	}
	if v := evidenceVerdict(matched, total); v != "good" {
		t.Fatalf("verdict=%s want good", v)
	}

	// 전부 전언 → none.
	ev = "该接口未授权返回了 6 万多条患者记录，说明存在未授权访问。"
	matched, total = l.VerifyEvidence(ev)
	if matched != 0 || total != 1 { // 단일 행 긴 문장은 집계되지만 매칭되지 않음
		t.Fatalf("matched=%d total=%d want 0/1", matched, total)
	}
	if v := evidenceVerdict(matched, total); v != "good" {
		// total<2는 판정 불가로 간주 → good(방해하지 않음)
		t.Fatalf("verdict=%s want good for undecidable evidence", v)
	}

	// 두 개 이상이고 출처가 전혀 없음 → none.
	ev = "第一条转述结论写在这里支撑漏洞判断。\n第二条转述结论继续描述影响范围。"
	matched, total = l.VerifyEvidence(ev)
	if matched != 0 || total != 2 {
		t.Fatalf("matched=%d total=%d want 0/2", matched, total)
	}
	if v := evidenceVerdict(matched, total); v != "none" {
		t.Fatalf("verdict=%s want none", v)
	}

	// 부분 적중 → partial(적중률 절반 미만).
	ev = "Server: nginx/1.25.3 (Ubuntu)\n这是一条纯转述、工具输出里不存在的内容。\n另一条同样不在工具输出里的补充说明文字。"
	matched, total = l.VerifyEvidence(ev)
	if matched != 1 || total != 3 {
		t.Fatalf("matched=%d total=%d want 1/3", matched, total)
	}
	if v := evidenceVerdict(matched, total); v != "partial" {
		t.Fatalf("verdict=%s want partial", v)
	}

	// 짧은 줄(<20 바이트)은 분모에 포함되지 않습니다.
	matched, total = l.VerifyEvidence("id\nls\n这是一个足够长的转述句子用来测试分母是否忽略短行。")
	if total != 1 {
		t.Fatalf("total=%d want 1 (short lines must be ignored)", total)
	}
}

// ANSI 제어 시퀀스는 매칭에 영향을 주지 않아야 함.
func TestToolOutputLedgerANSI(t *testing.T) {
	l := NewToolOutputLedger()
	l.Add("\x1b[31mERROR: access denied for user admin\x1b[0m")
	if matched, total := l.VerifyEvidence("ERROR: access denied for user admin"); matched != 1 || total != 1 {
		t.Fatalf("matched=%d total=%d want 1/1", matched, total)
	}
}

// ctx 마운트/읽기.
func TestToolOutputsContext(t *testing.T) {
	l := NewToolOutputLedger()
	ctx := WithToolOutputs(context.Background(), l, EvidenceVerifyBlock)
	got, mode := ToolOutputsFromContext(ctx)
	if got != l || mode != EvidenceVerifyBlock {
		t.Fatalf("got ledger=%p mode=%v", got, mode)
	}
	if led, m := ToolOutputsFromContext(context.Background()); led != nil || m != EvidenceVerifyOff {
		t.Fatalf("empty ctx must yield nil/off, got %v/%v", led, m)
	}
	// 단계 파싱
	for in, want := range map[string]EvidenceVerifyMode{
		"off": EvidenceVerifyOff, "block": EvidenceVerifyBlock, "warn": EvidenceVerifyWarn,
		"": EvidenceVerifyWarn, "strict": EvidenceVerifyBlock, "0": EvidenceVerifyOff,
	} {
		if got := EvidenceVerifyModeFromString(in); got != want {
			t.Fatalf("mode(%q)=%v want %v", in, got, want)
		}
	}
}

// 원장이 상한을 넘으면 가장 오래된 기록을 롤링 방식으로 버린다.
func TestToolOutputLedgerRolling(t *testing.T) {
	l := NewToolOutputLedger()
	for i := 0; i < toolOutputLedgerMaxEntries+10; i++ {
		l.Add(strings.Repeat("x", 32))
	}
	l.mu.Lock()
	n := len(l.entries)
	l.mu.Unlock()
	if n > toolOutputLedgerMaxEntries {
		t.Fatalf("entries=%d must be capped at %d", n, toolOutputLedgerMaxEntries)
	}
}
