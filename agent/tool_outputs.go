package agent

// 도구 출력 원장 및 증거를 축자 재검증(v0.4.29, 동종 비교 분석 P0b #2).
//
// 출처: PentestGPT 신버전 agent의 evidence_excerpt 메커니즘(MIT, 메커니즘 자체 구현 재작성) —
// executor가 반환한 증거 참조는 이 episode의 실제 명령 출력에서 글자 그대로 연속된 부분 문자열이어야 하며,
// append-only trace에서 출처를 찾을 수 없으면 validation 실패로 판정. 위조 증거는 SRC 시나리오 오탐/
// 신뢰 상실의 최대 원인이며, '검토해 주세요'류 prompt보다도 더 강합니다.
//
// 우리의 적용 방식은 「먼저 관찰 후 차단」의 3단계 모드(부정 최적화 방지):
//   off   —— 검증하지 않음(기본값 외에 명시적으로 끌 때 사용)
//   warn —— 검사만 하고 report_finding 반환에 안내를 덧붙이며 차단하지 않음(기본)
//   block — critical/high이고 증거의 어떤 줄도 이번 도구 출력에서 출처를 찾을 수 없으면 → 반려
//
// 매칭 규칙은 PentestGPT의 두 단계 완화 방식으로 재작성: 공백 정규화 후 줄별 부분 문자열 매칭; 증거에서
// 짧은 줄(<20자)은 분모에 포함하지 않아 "GET /api" 같은 일반적인 줄이 판정을 방해하지 않도록 합니다.

import (
	"context"
	"regexp"
	"strings"
	"sync"
)

// EvidenceVerifyMode는 증거 재검증 등급입니다.
type EvidenceVerifyMode int

const (
	EvidenceVerifyOff EvidenceVerifyMode = iota
	EvidenceVerifyWarn
	EvidenceVerifyBlock
)

// EvidenceVerifyModeFromString 설정값 파싱(알 수 없는 값은 warn으로 폴백—차단보다 경고 우선).
func EvidenceVerifyModeFromString(v string) EvidenceVerifyMode {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "off", "false", "0":
		return EvidenceVerifyOff
	case "block", "strict":
		return EvidenceVerifyBlock
	default:
		return EvidenceVerifyWarn
	}
}

type toolOutputCtxKey struct{}

type toolOutputsCtx struct {
	ledger *ToolOutputLedger
	mode   EvidenceVerifyMode
}

// WithToolOutputs는 이번 run의 도구 출력 기록과 재검증 단계를 ctx에 연결하고, report_finding
// ctx에서 읽습니다(agent 패키지는 데이터베이스 설정 계층에 의존하지 않음).
func WithToolOutputs(ctx context.Context, ledger *ToolOutputLedger, mode EvidenceVerifyMode) context.Context {
	if ledger == nil {
		return ctx
	}
	return context.WithValue(ctx, toolOutputCtxKey{}, toolOutputsCtx{ledger: ledger, mode: mode})
}

// ToolOutputsFromContext는 원장과 단계를 가져옵니다 (연결되지 않은 경우 ledger=nil).
func ToolOutputsFromContext(ctx context.Context) (*ToolOutputLedger, EvidenceVerifyMode) {
	v, ok := ctx.Value(toolOutputCtxKey{}).(toolOutputsCtx)
	if !ok || v.ledger == nil {
		return nil, EvidenceVerifyOff
	}
	return v.ledger, v.mode
}

const (
	toolOutputLedgerMaxEntries = 200
	toolOutputLedgerMaxBytes   = 4 << 20 // 4MB 정규화 텍스트 상한
	toolOutputLedgerEntryCap   = 16 << 10
)

// ToolOutputLedger는 이번 run에서 모델이 실제로 보았던 도구 에코 텍스트입니다(잘린 내용——
// 마침 모델이 참조할 수 있는 모든 텍스트이기도 하다). addFinding은 이를 사용해 증거 출처를 대조한다.
type ToolOutputLedger struct {
	mu      sync.Mutex
	entries []string // 정규화된 출력
	bytes   int
}

// NewToolOutputLedger는 빈 원장을 만듭니다.
func NewToolOutputLedger() *ToolOutputLedger { return &ToolOutputLedger{} }

var ansiEscapeRe = regexp.MustCompile(`\x1b\[[0-9;?]*[ -/]*[@-~]`)

// normalizeForMatch는 ANSI 제어 시퀀스를 제거하고 행 내 연속 공백을 단일 공백으로 압축합니다.
func normalizeForMatch(s string) string {
	s = ansiEscapeRe.ReplaceAllString(s, "")
	if !strings.ContainsAny(s, " \t\r\f\v") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for _, r := range s {
		switch r {
		case ' ', '\t', '\r', '\f', '\v':
			space = true
			continue
		case '\n':
			space = false
			b.WriteRune('\n')
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	return b.String()
}

// Add: 도구 에코 한 건을 추가합니다(잘린 텍스트).
func (l *ToolOutputLedger) Add(text string) {
	if l == nil || strings.TrimSpace(text) == "" {
		return
	}
	if len(text) > toolOutputLedgerEntryCap {
		text = text[:toolOutputLedgerEntryCap]
	}
	norm := normalizeForMatch(text)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.entries = append(l.entries, norm)
	l.bytes += len(norm)
	for len(l.entries) > toolOutputLedgerMaxEntries || l.bytes > toolOutputLedgerMaxBytes {
		l.bytes -= len(l.entries[0])
		l.entries = l.entries[1:]
	}
}

// VerifyEvidence는 증거에서 「의미 있는 줄」(공백 제거 후 ≥20바이트)이 도구에서 …될 수 있는 개수를 센다
// 에코 출력에서 문자 그대로 찾습니다. (일치 행 수, 집계 행 수)를 반환합니다. total이 0이면 증거가 너무 짧거나 유효한 행이 없음을 의미합니다,
// 호출자는 판정을 건너뛰어야 합니다.
func (l *ToolOutputLedger) VerifyEvidence(evidence string) (matched, total int) {
	if l == nil {
		return 0, 0
	}
	l.mu.Lock()
	joined := strings.Join(l.entries, "\n")
	l.mu.Unlock()
	if joined == "" {
		return 0, 0
	}
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 20 {
			continue
		}
		total++
		if strings.Contains(joined, normalizeForMatch(line)) {
			matched++
		}
	}
	return matched, total
}

// evidenceVerdict는 적중 상황을 세 단계로 분류하며, total<2는 판정 불가로 봅니다(good 반환, 알리지 않음).
func evidenceVerdict(matched, total int) string {
	if total < 2 {
		return "good"
	}
	if matched == 0 {
		return "none"
	}
	if matched*2 >= total {
		return "good"
	}
	return "partial"
}

// String은 설정 값 형식(off|warn|block)을 반환하며 설정 에코에 사용됩니다.
func (m EvidenceVerifyMode) String() string {
	switch m {
	case EvidenceVerifyOff:
		return "off"
	case EvidenceVerifyBlock:
		return "block"
	default:
		return "warn"
	}
}
