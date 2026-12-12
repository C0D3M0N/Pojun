// 자산 그래프 연동의 서버 측 배선: vulnintel 동기화가 끝나면 새 CVE의 자산 지문 일치를
// hint 형태로 영향을 받은 작업의 탐색 그래프에 추가합니다. 별도 파일에 두고 manager.go에 섞지 않습니다.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/vulnintel"
)

// linkVulnIntelAssets runs after each vulnintel sync pass: newly synced CVEs
// are matched against service assets' technology fingerprints; every affected
// task gets ONE hint per asset (aggregated CVE list), linked (anchored) to the
// asset so the planner reads it next round and the lineage is explicit.
// Best-effort: errors are logged, never fatal to the sync.
func (m *Manager) linkVulnIntelAssets() {
	m.mu.RLock()
	vi := m.vulnintel
	m.mu.RUnlock()
	if vi == nil {
		return
	}
	ctx := context.Background()
	since := time.Now().Add(-7 * 24 * time.Hour) // 증분 윈도와 중첩, 누락 방지
	res, err := vi.LinkAssetsToVulns(ctx, since)
	if err != nil {
		log.Printf("[vulnintel] 자산 연동 조회 실패: %v", err)
		return
	}
	if len(res.Matches) == 0 {
		return
	}
	// task → asset → matches 집계; exploration id는 일괄 조회.
	perTask := map[int64]map[int64][]vulnintel.AssetVulnMatch{}
	taskIDs := []int64{}
	seenTask := map[int64]bool{}
	for _, mt := range res.Matches {
		if mt.TaskID <= 0 {
			continue
		}
		if !seenTask[mt.TaskID] {
			seenTask[mt.TaskID] = true
			taskIDs = append(taskIDs, mt.TaskID)
		}
		if perTask[mt.TaskID] == nil {
			perTask[mt.TaskID] = map[int64][]vulnintel.AssetVulnMatch{}
		}
		perTask[mt.TaskID][mt.AssetID] = append(perTask[mt.TaskID][mt.AssetID], mt)
	}
	expOf := map[int64]int64{}
	rows, err := m.pg.Query(`SELECT id, exploration_id FROM tasks WHERE id = ANY($1)`, taskIDs)
	if err != nil {
		log.Printf("[vulnintel] 자산 연동 작업 가져오기 실패: %v", err)
		return
	}
	for rows.Next() {
		var id, exp int64
		if err := rows.Scan(&id, &exp); err == nil {
			expOf[id] = exp
		}
	}
	rows.Close()

	added := 0
	for taskID, perAsset := range perTask {
		exp, ok := expOf[taskID]
		if !ok || exp <= 0 {
			continue
		}
		ts := m.pg.Exploration(exp)
		// 디바운스: 6h마다 동기화 한 라운드가 동일 자산을 반복 적중합니다 — 최근 24h hint에 이미 포함됨
		// 동일 자산 세그먼트("자산(id=N)")에는 더 이상 연결하지 않는다. hint 수는 작업별로 제어 가능(최대 500).
		recent, err := ts.ListByKind(db.KindHint, 500)
		if err != nil {
			log.Printf("[vulnintel] 작업 %d에서 hint 읽기 실패(디바운스 건너뜀): %v", taskID, err)
			recent = nil
		}
		alerted := map[int64]bool{}
		day := time.Now().Add(-24 * time.Hour)
		for _, n := range recent {
			var p struct {
				Text string `json:"text"`
			}
			_ = json.Unmarshal(n.Payload, &p)
			if !strings.HasPrefix(p.Text, intelHintPrefix) {
				continue
			}
			if !n.CreatedAt.IsZero() && n.CreatedAt.Before(day) {
				continue
			}
			for _, mt := range res.Matches {
				if strings.Contains(p.Text, assetTag(mt.AssetID)) {
					alerted[mt.AssetID] = true
				}
			}
		}
		for assetID, ms := range perAsset {
			if alerted[assetID] {
				continue
			}
			text := intelHintPrefix + vulnintel.FormatHint(ms, assetID)
			// "human" 작성자 슬롯 = 플랫폼이 주입한 힌트이며, UI에서 수동으로 add_hint한 것과 동일한 출처로 보입니다.
			if _, err := ts.AddNode(db.KindHint, map[string]any{"text": text}, 0, "active", "human", []int64{assetID}); err != nil {
				log.Printf("[vulnintel] 작업 %d에 인텔 hint 연결 실패: %v", taskID, err)
				continue
			}
			added++
		}
	}
	log.Printf("[vulnintel] 자산 연동: 적중 자산 %d, hint %d건 연결(작업 %d개)",
		res.MatchedAssets, added, len(perTask))
}

// intelHintPrefix는 연동 hint의 중복 판정 접두사입니다(FormatHint 본문은 "[정보 연동]"로 시작하며,
// 접두사를 같은 곳에 추가하고, 디바운스 매칭은 그것을 사용).
const intelHintPrefix = "[인텔리전스 연동]"

// assetTag returns the substring FormatHint writes for one asset, used for
// dedup matching against existing hints' text.
func assetTag(assetID int64) string {
	return fmt.Sprintf("자산(id=%d)", assetID)
}
