package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// record_fact에 존재하지 않는 asset id를 전달한 경우: 팩트는 반드시 기록되어야 하고 모델은 반드시 알림을 받아야 함
// 해당 id는 존재하지 않습니다.
//
// 회귀 배경(2026-10-21 프로덕션 장애): 모델이 기억으로 asset id를 지어냈고, record_fact
// FK 제약에 직접 부딪혀 오류가 나면 해당 사실이 앵커와 함께 롤백되어 사라지므로 planner는 이 사실을 볼 수 없습니다,
// 같은 방향이 다시 탐색됩니다. 그리고 모델은 자신의 id가 가짜인 줄도 모르고 다음에도 계속 사용합니다.
//
// 수정은 두 계층으로 나뉩니다: db 계층은 dangling anchor를 건너뛰고(사실 보존), 도구 계층은 무효 id를 모델에 보고합니다
// (list_assets에서 조회한 실제 id를 사용하도록 합니다).
func TestRecordFactReportsMissingAssetIDs(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("fact-asset-hint", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	exp, err := d.CreateExploration("fact-asset-hint", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, exp) })
	store := d.Exploration(exp)

	intentID, err := store.AddIntent(map[string]any{"summary": "探测某接口"}, 5, nil, "planner")
	if err != nil {
		t.Fatal(err)
	}

	assets := d.Assets()
	realID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "fact-hint-host.invalid", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{realID}) })

	tools := NewToolSet(store, "worker")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, assets.Companies())

	const missingID = int64(987654321)
	input := fmt.Sprintf(`{"summary":"引用了假资产 id 的事实","intent_id":%d,"asset_ids":[%d,%d]}`, intentID, realID, missingID)

	tool := tools.recordFact()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("record_fact must not fail on a missing asset id: %v", err)
	}
	text := res.Flatten()

	// 사실은 반드시 실제로 DB에 저장되어야 합니다.
	facts, err := store.ListByKind(db.KindFact, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(facts) != 1 {
		t.Fatalf("facts persisted = %d, want 1", len(facts))
	}

	// 실제 자산의 앵커는 반드시 유지해야 합니다.
	var anchored int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, facts[0].ID, realID).Scan(&anchored); err != nil {
		t.Fatal(err)
	}
	if anchored != 1 {
		t.Errorf("valid asset anchor = %d, want 1", anchored)
	}

	// 가짜 id는 반환 결과에 반드시 포함되어야 합니다—모델이 어디서 틀렸는지 알아야 하니까요.
	if !strings.Contains(text, fmt.Sprint(missingID)) {
		t.Errorf("tool result must mention the missing asset id %d; got: %s", missingID, text)
	}
	if !strings.Contains(text, "list_assets") {
		t.Errorf("tool result must point the model at list_assets; got: %s", text)
	}
}

// 모든 asset id가 유효할 때 반환 결과에 불필요한 경고가 있어서는 안 됩니다——모델 컨텍스트를 오염시키지 않도록 해야 합니다.
func TestRecordFactNoWarningWhenAssetsValid(t *testing.T) {
	d := testDB(t)
	defer d.Close()

	task, err := d.CreateTask("fact-asset-ok", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })

	exp, err := d.CreateExploration("fact-asset-ok", "goal")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM explorations WHERE id=$1`, exp) })
	store := d.Exploration(exp)

	assets := d.Assets()
	realID, err := assets.UpsertRootDomain(db.UpsertRootDomainReq{Domain: "fact-ok-host.invalid", TaskID: task.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _, _ = assets.DeleteByIDs([]int64{realID}) })

	tools := NewToolSet(store, "worker")
	tools.SetTaskID(task.ID)
	tools.SetAssetStore(assets, assets.Companies())

	input := fmt.Sprintf(`{"summary":"锚点全有效的事实","asset_ids":[%d]}`, realID)
	tool := tools.recordFact()
	res, err := tool.Call(context.Background(), json.RawMessage(input), nil)
	if err != nil {
		t.Fatalf("record_fact: %v", err)
	}
	text := res.Flatten()
	if strings.Contains(text, "不存在") {
		t.Errorf("no warning expected when every asset id is valid; got: %s", text)
	}
	if !strings.Contains(text, "fact recorded") {
		t.Errorf("unexpected result shape: %s", text)
	}
}

var _ = actool.CoreTool(nil)
