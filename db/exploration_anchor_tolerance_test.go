package db

import (
	"testing"
)

// 앵커가 존재하지 않는 자산을 참조하더라도 노드 자체는 그대로 기록되어야 한다.
//
// 회귀 배경(2026-10-21 프로덕션 장애): worker가 record_fact를 호출해 탐색 사실 하나를 기록합니다,
// asset_ids에 존재하지 않는 자산 id가 섞여 있습니다(모델이 기억으로 지어냈거나 자산이 삭제됨).
// exploration_anchors.asset_id에 FK REFERENCES assets(id)가 있어 INSERT에서 오류가 발생합니다
//
//	ERROR: insert or update on table "exploration_anchors" violates foreign key
//	       constraint "exploration_anchors_asset_id_fkey" (SQLSTATE 23503)
//
// AddNode는 노드 INSERT와 앵커 INSERT를 **하나의 트랜잭션**에 넣는데——앵커가 실패하면,
// 전체 트랜잭션이 롤백되어 **모델이 힘들게 탐지한 결론과 함께 사실 노드도 사라집니다**. planner는 볼 수 없습니다
// 이 fact 때문에 같은 방향이 다시 탐사되어 순전히 헛수고.
//
// 올바른 의미: 앵커는 '선택적 추적 엣지'이지 사실의 매체가 아니다. 앵커가 가리키는 자산이 사라지면,
// 버려지는 것은 엣지이지 사실이 아닙니다.
func TestAddNodeSkipsMissingAssetAnchors(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "锚点容错")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	// 실제로 존재하는 자산 + 절대 존재하지 않는 자산 id.
	realID, err := d.Assets().UpsertRootDomain(UpsertRootDomainReq{Domain: "anchor-ok.example"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM assets WHERE id=$1`, realID) })
	const missingID = int64(999999999)

	// fact 하나를 작성해 존재하는 자산과 존재하지 않는 자산 모두에 앵커링합니다.
	nodeID, err := es.AddNode(KindFact, map[string]any{"summary": "锚点里有坏 id 也要写成"}, 5, "confirmed", "worker-1", []int64{realID, missingID})
	if err != nil {
		t.Fatalf("AddNode must not fail on a missing asset anchor: %v", err)
	}
	if nodeID <= 0 {
		t.Fatalf("node id = %d, want > 0", nodeID)
	}

	// 노드는 반드시 실제로 DB에 저장되어야 합니다(이것이 회귀된 경로입니다).
	var cnt int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_nodes WHERE id=$1 AND kind='fact'`, nodeID).Scan(&cnt); err != nil {
		t.Fatal(err)
	}
	if cnt != 1 {
		t.Fatalf("fact node persisted = %d, want 1", cnt)
	}

	// 실제 앵커는 반드시 유지해야 합니다.
	var anchored int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, nodeID, realID).Scan(&anchored); err != nil {
		t.Fatal(err)
	}
	if anchored != 1 {
		t.Errorf("valid asset anchor kept = %d, want 1", anchored)
	}

	// 존재하지 않는 자산은 dangling 앵커 행을 남길 수 없음.
	var dangling int
	if err := d.QueryRow(`SELECT count(*) FROM exploration_anchors WHERE node_id=$1 AND asset_id=$2`, nodeID, missingID).Scan(&dangling); err != nil {
		t.Fatal(err)
	}
	if dangling != 0 {
		t.Errorf("dangling anchor = %d, want 0", dangling)
	}
}

// AddIntent는 같은 AddNode 경로를 타며, 잘못된 앵커도 의도 쓰기를 뚫지 못합니다—
// 의도를 기록하지 못하면 탐색 방향이 곧바로 사라지며, 사실 손실보다 더 심각합니다.
func TestAddIntentSkipsMissingAssetAnchors(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	expID, err := d.CreateExploration("test", "意图锚点容错")
	if err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM explorations WHERE id=$1`, expID)
	es := d.Exploration(expID)

	intentID, err := es.AddIntent(map[string]any{"summary": "锚点含坏 id 的意图"}, 5, []int64{999999998}, "planner")
	if err != nil {
		t.Fatalf("AddIntent must not fail on a missing asset anchor: %v", err)
	}
	if intentID <= 0 {
		t.Fatalf("intent id = %d, want > 0", intentID)
	}

	// 의도는 반드시 실제로 frontier에 들어가야 합니다(worker가 가져갈 수 있어야 함).
	fr, err := es.Frontier(10)
	if err != nil {
		t.Fatal(err)
	}
	if len(fr) != 1 || fr[0].ID != intentID {
		t.Fatalf("frontier = %+v, want the intent to survive", fr)
	}
}
