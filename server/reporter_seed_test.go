package server

import (
	"testing"

	"github.com/chu0119/pojun/db"
)

// reporter의 seed는 settings flag의 「일회성」 가드를 따릅니다. flag=true이면 바로 return합니다,
// **agent는 존재하나 트리거가 없는** 경우 영원히 복구할 수 없음을 뜻합니다.
//
// 실측에서 겪음(2026-10-21 전체 재설정): TRUNCATE ... CASCADE가 연쇄적으로 지워 버렸습니다
// agent_triggers, reporter의 report_finding 트리거가 사라졌는데 flag는 여전히 true.
// 결과: 취약점 보고 후 보고서 Agent가 더 이상 자동 트리거되지 않음 → 트래픽 증거의 바인딩을 확인할 사람이 없음 →
// 보고서의 HTTP 증거가 모두 누락됨(traffic_evidence_snapshots /
// finding_traffic_bindings가 전부 0건).
//
// 수정: flag=true일 때도 '누락 항목 보완'을 한 번 수행하며, 이미 존재하는 부분은 덮어쓰지 않습니다.
func TestSeedReporterAgentRepairsMissingTrigger(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil {
		t.Skipf("no database config (%v) — skipping", err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer pg.Close()

	// 격리: reporter의 트리거와 flag를 백업하고, 테스트 후 복원합니다.
	origTriggers, err := pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}
	origFlag, _, _ := pg.GetSetting("reporter_agent_seed_v1")
	t.Cleanup(func() {
		for _, tr := range origTriggers {
			_ = pg.DeleteTrigger(tr.ID)
		}
		for _, tr := range origTriggers {
			_, _ = pg.CreateTrigger(&db.AgentTrigger{
				AgentKey:        tr.AgentKey,
				Enabled:         tr.Enabled,
				IntervalSec:     tr.IntervalSec,
				OnToolCall:      tr.OnToolCall,
				ToolNames:       tr.ToolNames,
				ToolCallMessage: tr.ToolCallMessage,
			})
		}
		_ = pg.SetSetting("reporter_agent_seed_v1", origFlag)
	})

	// 전제: reporter agent 존재, flag=true, 트리거 전부 삭제
	if _, err := pg.GetAgentByKey("reporter"); err != nil {
		t.Skipf("reporter agent missing (%v) — skipping", err)
	}
	for _, tr := range origTriggers {
		if err := pg.DeleteTrigger(tr.ID); err != nil {
			t.Fatal(err)
		}
	}
	if err := pg.SetSetting("reporter_agent_seed_v1", "true"); err != nil {
		t.Fatal(err)
	}
	if list, _ := pg.ListTriggersFor("reporter"); len(list) != 0 {
		t.Fatalf("precondition: triggers should be empty, got %d", len(list))
	}

	// seed 실행 —— flag가 이미 true이면 기존 구현은 바로 return합니다(트리거를 되살릴 수 없음)
	s := &Server{m: &Manager{pg: pg}}
	s.seedReporterAgent()

	list, err := pg.ListTriggersFor("reporter")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tr := range list {
		if tr.OnToolCall && containsString(tr.ToolNames, "report_finding") {
			found = true
			break
		}
	}
	if !found {
		t.Fatalf("report_finding trigger was not repaired: %+v", list)
	}
}
