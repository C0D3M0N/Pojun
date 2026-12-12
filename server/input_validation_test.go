package server

import (
	"strings"
	"testing"
)

// DB CHECK 제약의 사전 검증입니다. 회귀 배경: 계약 점검에서 발견
// POST /api/llm/profiles와 POST /api/mcp는 format/transport가 유효하지 않을 때 반환
// 500 + SQLSTATE 23514(데이터베이스 제약 오류를 사용자에게 그대로 노출), 그리고 POST
// /api/llm/profiles/active는 profile이 없을 때도 500을 반환함.
// 세 가지 모두 4xx여야 합니다: 호출자가 이를 통해 요청을 바로잡을 수 있어야 하며, '서버 내부 오류'를 보면 안 됩니다.

func TestCheckEnumRejectsInvalidValues(t *testing.T) {
	if msg := checkEnum("format", "openai", validLLMProfileFormats); msg != "" {
		t.Fatalf("valid format rejected: %s", msg)
	}
	if msg := checkEnum("format", "gemini", validLLMProfileFormats); msg == "" {
		t.Fatal("invalid format accepted")
	} else if !strings.Contains(msg, "format") || !strings.Contains(msg, "gemini") {
		t.Fatalf("error message should name the field and the value: %s", msg)
	}
	if msg := checkEnum("format", "", validLLMProfileFormats); msg == "" {
		t.Fatal("empty format accepted")
	}
	if msg := checkEnum("transport", "sse", validMCPTransports); msg != "" {
		t.Fatalf("valid transport rejected: %s", msg)
	}
	if msg := checkEnum("transport", "grpc", validMCPTransports); msg == "" {
		t.Fatal("invalid transport accepted")
	}
}

// 합법 값 집합은 db/schema.sql의 CHECK와 일치해야 하며, 그렇지 않으면 사전 검증이 통과시킨다
// 데이터베이스가 여전히 거부하는 값(다시 500으로 돌아감).
func TestValidSetsMatchSchemaConstraints(t *testing.T) {
	for _, f := range []string{"openai", "anthropic", "openai-responses"} {
		if !validLLMProfileFormats[f] {
			t.Errorf("format %q must be accepted (schema CHECK allows it)", f)
		}
	}
	if len(validLLMProfileFormats) != 3 {
		t.Errorf("format set size = %d, want 3", len(validLLMProfileFormats))
	}
	for _, tr := range []string{"stdio", "http", "sse"} {
		if !validMCPTransports[tr] {
			t.Errorf("transport %q must be accepted (schema CHECK allows it)", tr)
		}
	}
	if len(validMCPTransports) != 3 {
		t.Errorf("transport set size = %d, want 3", len(validMCPTransports))
	}
}
