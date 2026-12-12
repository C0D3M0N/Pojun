package server

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func TestRedactMCPError(t *testing.T) {
	m := &db.MCPServer{Env: json.RawMessage(`{"X-API-Key":"supersecretvalue","EMPTY":""}`)}
	raw := errors.New("dial https://alice:p%40ss@mcp.example.com/sse?token=abc123 failed; key=supersecretvalue")
	got := redactMCPError(m, raw)

	for _, leak := range []string{"alice", "p%40ss", "token=abc123", "supersecretvalue"} {
		if strings.Contains(got, leak) {
			t.Errorf("redacted error leaked %q: %s", leak, got)
		}
	}
	if !strings.Contains(got, "mcp.example.com") {
		t.Errorf("host should remain for diagnosis: %s", got)
	}
	if strings.Contains(got, "\n") {
		t.Errorf("error must be single-line: %q", got)
	}
	if len([]rune(got)) > 501 {
		t.Errorf("error too long: %d runes", len([]rune(got)))
	}
}

func TestRedactMCPErrorNilSafe(t *testing.T) {
	if got := redactMCPError(nil, nil); got != "" {
		t.Errorf("nil error should produce empty message: %q", got)
	}
	// env가 없어도 panic하면 안 됩니다.
	if got := redactMCPError(&db.MCPServer{}, errors.New("boom")); got != "boom" {
		t.Errorf("got %q", got)
	}
}

func TestMCPHealthTimeoutBound(t *testing.T) {
	// 시작 자체 점검은 멈춘 stdio MCP를 무한정 기다릴 수 없습니다; npx 콜드 스타트는 실측상 보통 30–90s 걸립니다,
	// 상한을 90s(v0.9.90)로 완화하며, 초과 시 여전히 유계 타임아웃으로 돌아가야 합니다.
	if mcpHealthCheckTimeout <= 0 || mcpHealthCheckTimeout > 90*time.Second {
		t.Fatalf("mcpHealthCheckTimeout = %v", mcpHealthCheckTimeout)
	}
}
