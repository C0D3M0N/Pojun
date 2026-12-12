package db

import (
	"encoding/json"
	"testing"
	"time"
)

// MCP 헬스 필드는 v0.4.107에서 추가된 mcp_servers 컬럼입니다: last_ok NULL=미검사,
// 실패 시 기존 tool_count를 유지하고, 성공 시에만 덮어씁니다.
func TestMCPHealthRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable: %v", err)
	}
	defer d.Close()

	name := "t-health-" + time.Now().Format("150405.000000000")
	d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name)
	t.Cleanup(func() { d.Exec(`DELETE FROM mcp_servers WHERE name=$1`, name) })

	id, err := d.SaveMCP(&MCPServer{
		Name: name, Transport: "stdio", Command: "true",
		Args: json.RawMessage(`[]`), Env: json.RawMessage(`{}`), Enabled: true,
	})
	if err != nil {
		t.Fatal(err)
	}

	load := func() *MCPServer {
		all, err := d.ListMCP()
		if err != nil {
			t.Fatal(err)
		}
		for _, m := range all {
			if m.ID == id {
				return m
			}
		}
		t.Fatalf("mcp %d not found", id)
		return nil
	}

	// 미검사: LastOK는 nil이어야 함(프론트엔드는 이에 따라 “미검사”를 표시하며 “이상”이 아님).
	if m := load(); m.LastOK != nil || m.LastCheckAt != nil {
		t.Fatalf("new mcp should be unchecked: ok=%v at=%v", m.LastOK, m.LastCheckAt)
	}

	// 실패: 오류 저장, 지연 저장, 기존 tool_count가 0으로 초기화되지 않음.
	if err := d.SaveMCPHealth(id, false, 120*time.Millisecond, "连接超时", 0); err != nil {
		t.Fatal(err)
	}
	m := load()
	if m.LastOK == nil || *m.LastOK {
		t.Fatalf("last_ok = %v, want false", m.LastOK)
	}
	if m.LastError != "连接超时" || m.LastLatencyMS != 120 {
		t.Fatalf("health = %q/%d", m.LastError, m.LastLatencyMS)
	}
	if m.LastCheckAt == nil {
		t.Fatal("last_check_at should be set")
	}

	// 성공: 오류를 지우고 tool_count를 씁니다.
	if err := d.SaveMCPHealth(id, true, 80*time.Millisecond, "ignored", 7); err != nil {
		t.Fatal(err)
	}
	m = load()
	if m.LastOK == nil || !*m.LastOK {
		t.Fatalf("last_ok = %v, want true", m.LastOK)
	}
	if m.LastError != "" || m.ToolCount != 7 || m.LastLatencyMS != 80 {
		t.Fatalf("health after success = %q/%d/%d", m.LastError, m.ToolCount, m.LastLatencyMS)
	}

	// 이후 실패: 오류가 설정되지만 마지막 성공한 tool_count는 유지됩니다(UI는 여전히 “한때 7개의 도구가 있었다”를 표시 가능).
	if err := d.SaveMCPHealth(id, false, 50*time.Millisecond, "network down", 0); err != nil {
		t.Fatal(err)
	}
	m = load()
	if m.LastOK == nil || *m.LastOK || m.ToolCount != 7 {
		t.Fatalf("failure should keep tool_count: ok=%v count=%d", m.LastOK, m.ToolCount)
	}
}
