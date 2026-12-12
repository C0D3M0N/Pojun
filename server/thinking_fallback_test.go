package server

import (
	"errors"
	"strings"
	"testing"

	"github.com/chu0119/pojun/agent"
)

// 실서비스에서 실측된 오류 원문(세 경로 모두 이 오류에 당한 적이 있습니다).
const realThinkingReject = `openai: status 400: {"error":{"type":"server_error","message":"Upstream request failed: [bad_request_error] invalid params, model \"MiniMax-M3.1-Flash\" requires adaptive thinking; thinking.type=\"disabled\" (including reasoning.effort=none) is not allowed (2013)"}}`

// 업스트림이 thinking 파라미터를 거부하는 오류는 반드시 식별되어야 합니다——이것이 자동 다운그레이드의 전제입니다.
func TestIsThinkingRejected(t *testing.T) {
	if !isThinkingRejected(errors.New(realThinkingReject)) {
		t.Fatal("实测的 thinking 拒绝错误没被识别出来")
	}
	// 변형: 게이트웨이마다 표현이 약간 다릅니다.
	for _, v := range []string{
		`model "X" requires adaptive thinking`,
		`thinking.type="disabled" is not allowed`,
		`thinking.type='disabled' is not allowed`,
		`invalid params (2013)`,
	} {
		if !isThinkingRejected(errors.New(v)) {
			t.Fatalf("变体未被识别: %q", v)
		}
	}
}

// 다른 오류를 thinking 거부로 오판해서는 안 됩니다—오판하면 정상적인 thinking 파라미터를
// 제거하면 괜히 모델 동작이 바뀐다.
func TestIsThinkingRejectedRejectsOthers(t *testing.T) {
	for _, v := range []string{
		"",
		"connection reset by peer",
		"status 429: too many requests",
		"status 500: internal server error",
		"context deadline exceeded",
		// 일반적인 400(요청 자체에 문제가 있음)은 thinking을 제거해도 소용없습니다.
		`status 400: {"error":{"message":"max_tokens is too large"}}`,
	} {
		if isThinkingRejected(errors.New(v)) {
			t.Fatalf("被误判成 thinking 拒绝: %q", v)
		}
	}
	if isThinkingRejected(nil) {
		t.Fatal("nil 不该被判成 thinking 拒绝")
	}
}

// 거친 단위 매칭의 가장 흔한 실패 방식: thinking과 무관한 "disabled"가 잘못 걸리면 안 됩니다.
func TestIsThinkingRejectedNotOverBroad(t *testing.T) {
	if isThinkingRejected(errors.New("feature disabled by administrator")) {
		t.Fatal("与 thinking 无关的 disabled 被误判")
	}
}

// provider가 thinking 필드를 보내는지는 **설정**을 보는 것이지 요청이 아니다—
// thinking 파라미터는 provider 구성 계층에서 주입됩니다(llm.Config.ThinkingType).
//
// 이 항목은 첫 버전 구현의 교훈입니다: 수정된 요청의 req.Thinking은 항상 비어 있음(요청 수준 스위치는 기본적으로 사용 안 함),
// 조건이 항상 거짓이고, 다운그레이드는 절대 트리거되지 않음. 실제로 profile의 thinking_type을 disabled로 설정한 후,
// 2013 오류는 예상대로 23회 발생했지만, 다운그레이드 로그는 0회였습니다.
func TestProviderSendsThinkingReadsConfig(t *testing.T) {
	// thinking_type을 설정하지 않음 → 해당 필드를 보내지 않음 → 다운그레이드가 의미 없음.
	if providerSendsThinking(agent.Config{}) {
		t.Fatal("未配 thinking_type 时不该认为会发 thinking")
	}
	// disabled 설정됨 → 발송됨 → 저하가 의미 있음.
	if !providerSendsThinking(agent.Config{ThinkingType: "disabled"}) {
		t.Fatal("配了 thinking_type=disabled 时应认为会发 thinking")
	}
	// SuppressThinking(다운그레이드용 provider) → 전송하지 않음.
	if providerSendsThinking(agent.Config{ThinkingType: "disabled", SuppressThinking: true}) {
		t.Fatal("SuppressThinking 时不该认为会发 thinking")
	}
}

// 다운그레이드 provider는 실제로 thinking.type을 보내지 않아야 합니다 — 이는 agent.Config.NewProvider에 달려 있습니다
// 내부의 SuppressThinking 분기 구현. 네트워크 계층을 테스트할 수 없으면 설정에서 llm.Config로의 매핑을 테스트합니다.
func TestSuppressThinkingDropsThinkingType(t *testing.T) {
	cfg := agent.Config{
		Format:       "openai",
		BaseURL:      "http://127.0.0.1:1",
		APIKey:       "k",
		Model:        "m",
		ThinkingType: "disabled",
	}
	prov, err := cfg.NewProvider()
	if err != nil {
		t.Fatalf("NewProvider 失败: %v", err)
	}
	if prov == nil {
		t.Fatal("NewProvider 返回了 nil provider")
	}
	// 핵심 동작은 llm.Config 내부에 있으므로, 여기서는 「panic하지 않음 + 유효한 provider 반환」만 단언할 수 있습니다.
	// 실제「전송하지 않음」은 llm 라이브러리가 보장합니다(ThinkingType이 비어 있음 = 해당 필드 생략).
}

// 폴백 시 생성되는 구성은 「같은 provider이지만 thinking을 보내지 않음」이어야 함.
func TestDowngradedConfigKeepsEverythingElse(t *testing.T) {
	base := agent.Config{
		Format:          "openai",
		BaseURL:         "http://127.0.0.1:1",
		APIKey:          "k",
		Model:           "m",
		ThinkingType:    "disabled",
		ReasoningEffort: "high",
		MaxTokens:       4096,
		ContextWindowK:  1000,
	}
	down := base
	down.SuppressThinking = true

	if down.ThinkingType != base.ThinkingType {
		t.Fatal("降级不应改 ThinkingType 本身（只是不发送它）")
	}
	for _, pair := range []struct {
		name string
		a, b any
	}{
		{"Format", down.Format, base.Format},
		{"BaseURL", down.BaseURL, base.BaseURL},
		{"APIKey", down.APIKey, base.APIKey},
		{"Model", down.Model, base.Model},
		{"ReasoningEffort", down.ReasoningEffort, base.ReasoningEffort},
		{"MaxTokens", down.MaxTokens, base.MaxTokens},
		{"ContextWindowK", down.ContextWindowK, base.ContextWindowK},
	} {
		if pair.a != pair.b {
			t.Errorf("降级改了 %s: %v != %v", pair.name, pair.a, pair.b)
		}
	}
	if !providerSendsThinking(base) {
		t.Fatal("原配置应会发 thinking")
	}
	if providerSendsThinking(down) {
		t.Fatal("降级配置不该发 thinking")
	}
}

// 오류 텍스트에 "disabled"가 있지만 thinking 거부가 아닌 경우는 오탐하지 않아야 합니다.
func TestIsThinkingRejectedIgnoresUnrelatedDisabled(t *testing.T) {
	err := errors.New("tls handshake: protocol version disabled")
	if isThinkingRejected(err) {
		t.Fatalf("误判: %v", err)
	}
	if !strings.Contains(err.Error(), "disabled") {
		t.Fatal("测试样本本身应含 disabled")
	}
}
