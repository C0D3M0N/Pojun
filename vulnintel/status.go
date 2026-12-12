package vulnintel

// StatusSnapshot은 상태 페이지에 필요한 데이터를 집계합니다: 각 소스 동기화 수위 + 저장소 내 항목 수.
// 한 번의 쿼리로 해결, 프런트엔드는 여러 요청을 조합할 필요 없음.
import (
	"context"
	"strings"
	"time"
)

func (s *Store) StatusSnapshot(ctx context.Context) map[string]any {
	sources := []SyncState{}
	rows, err := s.db.QueryContext(ctx, `SELECT source,
		COALESCE(to_char(last_sync_at AT TIME ZONE 'UTC','YYYY-MM-DD"T"HH24:MI:SS"Z"'),''),
		cursor, total_synced, last_error, enabled FROM vuln_sync_state ORDER BY source`)
	if err == nil {
		for rows.Next() {
			var st SyncState
			var last string
			if err := rows.Scan(&st.Source, &last, &st.Cursor, &st.TotalSynced, &st.LastError, &st.Enabled); err == nil {
				if t, e := time.Parse(time.RFC3339, last); e == nil {
					st.LastSyncAt = &t
				}
				sources = append(sources, st)
			}
		}
		rows.Close()
	}
	counts := map[string]int64{}
	for table, q := range map[string]string{
		"cves": `SELECT count(*) FROM vuln_cves`,
		"kev":  `SELECT count(*) FROM vuln_cves WHERE kev`,
		"pocs": `SELECT count(*) FROM vuln_pocs`,
		"ghsa": `SELECT count(*) FROM vuln_cves WHERE source='ghsa'`,
		"epss": `SELECT count(*) FROM vuln_cves WHERE epss IS NOT NULL`,
	} {
		var n int64
		_ = s.db.QueryRowContext(ctx, q).Scan(&n)
		counts[table] = n
	}
	// EPSS 커버리지: 상태 페이지는 '점수가 실제로 얼마나 보완됐는지'에 답해야 하며, 개수만 봐서는 비율을 알 수 없음.
	// 기존 CVE만 업데이트하는 설계에서는 scored/total이 유일하게 신뢰할 수 있는 진행 지표입니다.
	var total, scored int64
	_ = s.db.QueryRowContext(ctx, `SELECT count(*), count(epss) FROM vuln_cves`).Scan(&total, &scored)
	pct := 0.0
	if total > 0 {
		pct = float64(scored) * 100 / float64(total)
	}
	return map[string]any{
		"sources": sources,
		"counts":  counts,
		"coverage": map[string]any{
			"epss": map[string]any{
				"scored": scored,
				"total":  total,
				"pct":    pct,
			},
		},
	}
}

// EgressHint는 사용자 설정의 콜백 도달 가능 주소 설명(settings.egress_hint)을 읽습니다.
func (s *Store) EgressHint(ctx context.Context) string {
	var v string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='egress_hint'`).Scan(&v)
	return strings.TrimSpace(v)
}

// EgressPortMap는 포트 매핑 설명(settings.egress_port_map)을 읽습니다. 예: "4444-4450:4444-4450".
func (s *Store) EgressPortMap(ctx context.Context) string {
	var v string
	_ = s.db.QueryRowContext(ctx, `SELECT value FROM settings WHERE key='egress_port_map'`).Scan(&v)
	return strings.TrimSpace(v)
}
