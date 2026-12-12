package db

import (
	"context"
	"strings"
	"testing"
)

// 같은 작업·같은 지문의 중복 보고: 새 행을 삽입하지 않고 증거를 병합하며, 원래 finding_id + Duplicate를 반환합니다.
func TestRecordFindingDedup(t *testing.T) {
	dsn, _, err := DSN()
	if err != nil || dsn == "" {
		t.Skip("requires POJUN_PG_DSN")
	}
	d, err := Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	ctx := context.Background()

	task, err := d.CreateTask("dedup test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	// 실제 자산 행(anchors에 asset 외래 키가 있음)
	var assetA, assetB int64
	if err := d.QueryRow(`INSERT INTO assets (type, domain, root_domain) VALUES ('service','a.dedup.test','dedup.test') RETURNING id`).Scan(&assetA); err != nil {
		t.Fatal(err)
	}
	if err := d.QueryRow(`INSERT INTO assets (type, domain, root_domain) VALUES ('service','b.dedup.test','dedup.test') RETURNING id`).Scan(&assetB); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id IN ($1,$2)`, assetA, assetB) })

	in := RecordFindingInput{
		TaskID:        task.ID,
		ExplorationID: task.ExplorationID,
		VulnClass:     "sqli",
		Name:          "Union-based SQLi on /login",
		Severity:      "high",
		Summary:       "classic union sqli",
		Evidence:      "' OR 1=1 -- returned admin row",
		Worker:        "work#1",
		AssetIDs:      []int64{assetB, assetA},
	}

	r1, err := d.Exploration(in.ExplorationID).RecordFinding(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if r1.Duplicate {
		t.Fatal("first report must not be duplicate")
	}

	// 동일 지문으로 한 번 더(다른 worker/증거/자산 순서)
	in2 := in
	in2.Worker = "work#2"
	in2.Evidence = "second confirmation with time-based blind sqli"
	in2.AssetIDs = []int64{assetA, assetB} // 순서가 달라도 지문은 반드시 같아야 함
	r2, err := d.Exploration(in2.ExplorationID).RecordFinding(ctx, in2)
	if err != nil {
		t.Fatal(err)
	}
	if !r2.Duplicate || r2.FindingID != r1.FindingID {
		t.Fatalf("second report: duplicate=%v id=%d want dup of %d", r2.Duplicate, r2.FindingID, r1.FindingID)
	}

	// DB에는 한 행만 있고, 증거에는 두 번의 내용이 포함되어 있음
	var rows int
	if err := d.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1`, task.ID).Scan(&rows); err != nil {
		t.Fatal(err)
	}
	if rows != 1 {
		t.Fatalf("rows=%d want 1", rows)
	}
	var ev string
	if err := d.QueryRow(`SELECT evidence FROM findings WHERE task_id=$1`, task.ID).Scan(&ev); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(ev, "second confirmation") || !strings.Contains(ev, "OR 1=1") {
		t.Fatal("evidence merge lost one of the reports")
	}

	// 다른 지문(name 변경) → 새 행
	in3 := in
	in3.Name = "Boolean-based SQLi on /search"
	r3, err := d.Exploration(in3.ExplorationID).RecordFinding(ctx, in3)
	if err != nil {
		t.Fatal(err)
	}
	if r3.Duplicate || r3.FindingID == r1.FindingID {
		t.Fatalf("different fingerprint must create new finding: dup=%v id=%d", r3.Duplicate, r3.FindingID)
	}
}
