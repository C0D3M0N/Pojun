package server

import (
	"fmt"
	"runtime"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/traffic"
)

// diagQuery는 읽기 전용 쿼리 하나를 실행하고 결과를 []map[string]any(컬럼명 → 값)로 변환합니다.
// []byte를 string으로, time.Time을 RFC3339로 일괄 변환하여 JSON에 base64가 나타나지 않게 합니다.
func diagQuery(pg *db.DB, q string, args ...any) ([]map[string]any, error) {
	rows, err := pg.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	cols, err := rows.Columns()
	if err != nil {
		return nil, err
	}
	out := make([]map[string]any, 0, 32)
	for rows.Next() {
		vals := make([]any, len(cols))
		ptrs := make([]any, len(cols))
		for i := range vals {
			ptrs[i] = &vals[i]
		}
		if err := rows.Scan(ptrs...); err != nil {
			return out, err
		}
		m := make(map[string]any, len(cols))
		for i, c := range cols {
			switch v := vals[i].(type) {
			case nil:
				m[c] = nil
			case []byte:
				m[c] = string(v)
			case time.Time:
				m[c] = v.UTC().Format(time.RFC3339)
			default:
				m[c] = v
			}
		}
		out = append(out, m)
	}
	return out, rows.Err()
}

// diagSettings는 settingsPayload를 복사한다. v0.8: 진단 패키지는 더 이상 프록시 URL 마스킹/로그 마스킹을 하지 않으며,
// 내보내면 전체(사용자가 전체 진단을 명시적으로 요구); 인증/자격 증명 암호화는 여전히 플랫폼 보안 기반이 보장.
func (s *Server) diagSettings() map[string]any {
	raw := s.settingsPayload()
	out := make(map[string]any, len(raw)+1)
	for k, v := range raw {
		out[k] = v
	}
	// 프록시 URL에는 user:pass가 포함될 수 있으며, 진단 패키지는 사용자가 개발자에게 전달하므로 플랫폼 자체 자격 증명은 반드시 마스킹해야 합니다.
	for _, k := range []string{"global_proxy", "web_search_proxy", "install_proxy", "update_proxy", "update_proxy_effective"} {
		if v, ok := out[k].(string); ok && v != "" {
			out[k] = maskProxyURL(v)
		}
	}
	out["proxypool_allow_socks5"] = s.socks5Allowed()
	return out
}

// diagMeta는 프로세스 및 데이터베이스 규모의 런타임 지표를 반환합니다.
func diagMeta(pg *db.DB) map[string]any {
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	out := map[string]any{
		"generated_at": time.Now().Format(time.RFC3339),
		"version":      BuildVersion,
		"go_version":   runtime.Version(),
		"os":           runtime.GOOS,
		"arch":         runtime.GOARCH,
		"uptime_s":     int(time.Since(startTime).Seconds()),
		"goroutines":   runtime.NumGoroutine(),
		"heap_alloc":   ms.HeapAlloc,
		"heap_sys":     ms.HeapSys,
		"gc_count":     ms.NumGC,
	}
	if pg != nil {
		var size int64
		if err := pg.QueryRow(`SELECT pg_database_size(current_database())`).Scan(&size); err == nil {
			out["db_size_bytes"] = size
		}
	}
	return out
}

// diagIntegrity는 핵심 테이블의 행 수 집계 + schema 컬럼 탐지를 수행하여 "테이블 비어 있음"과 "쿼리/마이그레이션 손상"을 구분합니다.
func diagIntegrity(pg *db.DB) (map[string]any, error) {
	out := map[string]any{}
	counts, err := diagQuery(pg, `
		SELECT 'tasks' AS table_name, count(*) FROM tasks WHERE deleted_at IS NULL
		UNION ALL SELECT 'explorations', count(*) FROM explorations
		UNION ALL SELECT 'exploration_nodes', count(*) FROM exploration_nodes
		UNION ALL SELECT 'activity', count(*) FROM activity
		UNION ALL SELECT 'findings', count(*) FROM findings
		UNION ALL SELECT 'server_logs', count(*) FROM server_logs
		UNION ALL SELECT 'intercept_pending', count(*) FROM intercept_pending
		UNION ALL SELECT 'autopilot_events', count(*) FROM autopilot_events
		UNION ALL SELECT 'llm_usage', count(*) FROM llm_usage
		UNION ALL SELECT 'tool_usage', count(*) FROM tool_usage`)
	if err != nil {
		return out, err
	}
	out["table_counts"] = counts
	cols, colErr := diagQuery(pg, `
		SELECT table_name, column_name FROM information_schema.columns
		 WHERE table_schema='public' AND (
		   (table_name='findings' AND column_name IN ('fingerprint','status','report','severity'))
		   OR (table_name='exploration_nodes' AND column_name IN ('blocked_reason','completed_at'))
		   OR (table_name='tasks' AND column_name IN ('timeout_seconds','deadline_at'))
		   OR (table_name='llm_usage' AND column_name IN ('intent_id','worker','status'))
		 ) ORDER BY 1,2`)
	if colErr != nil {
		out["columns_error"] = colErr.Error()
	} else {
		out["columns"] = cols
	}
	logs, logErr := diagQuery(pg, `SELECT count(*) AS rows, min(created_at) AS first_at, max(created_at) AS last_at FROM server_logs`)
	if logErr != nil {
		out["logs_error"] = logErr.Error()
	} else {
		out["server_logs"] = logs
	}
	return out, nil
}

// diagFindingsDebug는 '취약점이 실제로 DB에 들어갔는지'를 바로 답합니다.
func diagFindingsDebug(pg *db.DB) (map[string]any, error) {
	rows, err := diagQuery(pg, `
		SELECT
		 (SELECT count(*) FROM findings) AS table_rows,
		 (SELECT count(*) FROM findings WHERE task_id IS NULL) AS null_task,
		 (SELECT count(*) FROM findings WHERE status='pending') AS pending,
		 (SELECT count(*) FROM findings WHERE status='confirmed') AS confirmed,
		 (SELECT count(*) FROM findings WHERE fingerprint='') AS no_fingerprint,
		 (SELECT count(*) FROM findings WHERE severity NOT IN ('critical','high','medium','low')) AS bad_severity,
		 (SELECT count(*) FROM exploration_nodes WHERE kind='finding') AS graph_finding_nodes,
		 (SELECT count(*) FROM exploration_nodes n WHERE n.kind='finding'
		    AND NOT EXISTS (SELECT 1 FROM findings f WHERE f.node_id=n.id)) AS node_without_row`)
	if err != nil {
		return nil, err
	}
	if len(rows) == 0 {
		return map[string]any{}, nil
	}
	return rows[0], nil
}

// diagTasks는 작업의 전체 필드 + 대상/의도/취약점 개수를 반환합니다(더 이상 4개 열만 주지 않음).
func diagTasks(pg *db.DB) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT t.id::text AS id, t.name, t.description, t.goal, t.status, t.paused, t.queued,
		       t.timeout_seconds, t.created_at, t.first_run_at, t.deadline_at, t.completed_at,
		       t.updated_at, t.exploration_id::text AS exploration_id, e.round_no,
		       (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal') AS goals_total,
		       (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='goal' AND n.state='met') AS goals_met,
		       (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='intent' AND n.state='open') AS open_intents,
		       (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='intent' AND n.state='running') AS running_intents,
		       (SELECT count(*) FROM exploration_nodes n WHERE n.exploration_id=t.exploration_id AND n.kind='intent' AND n.state='exhausted') AS exhausted_intents,
		       (SELECT count(*) FROM findings f WHERE f.task_id=t.id) AS findings_total,
		       (SELECT max(a.created_at) FROM activity a WHERE a.exploration_id=t.exploration_id) AS last_activity,
		       (SELECT count(*) FROM activity a WHERE a.exploration_id=t.exploration_id AND a.created_at >= now()-interval '1 hour') AS activity_1h,
		       (SELECT kind||' '||left(coalesce(detail,''),200) FROM autopilot_events ev
		         WHERE ev.task_id=t.id::text ORDER BY id DESC LIMIT 1) AS last_event
		  FROM tasks t JOIN explorations e ON e.id=t.exploration_id
		 WHERE t.deleted_at IS NULL ORDER BY t.id DESC LIMIT 200`)
}

// diagGoals는 목표 상세(criteria/상태/증명 간선 수 포함)를 반환합니다.
func diagGoals(pg *db.DB) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT n.id::text AS id, t.id::text AS task_id,
		       left(coalesce(n.payload->>'text',''),500) AS text,
		       left(coalesce(n.payload->>'criteria',''),500) AS criteria,
		       coalesce(n.payload->>'vulnclass','') AS vulnclass,
		       n.state, n.created_at, n.completed_at,
		       (SELECT count(*) FROM exploration_edges e WHERE e.dst_id=n.id AND e.rel='proves') AS proof_edges
		  FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		 WHERE n.kind='goal' AND t.deleted_at IS NULL
		 ORDER BY n.id DESC LIMIT 500`)
}

// diagIntents는 intent 상세 정보를 반환합니다: 상태, owner, blocked_reason, stop_reason, write-back/도구 카운트.
func diagIntents(pg *db.DB, limit int, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT n.id::text AS id, t.id::text AS task_id, n.state, n.priority, n.owner,
		       left(coalesce(n.payload->>'summary',''),500) AS summary,
		       coalesce(n.payload->>'stop_reason','') AS stop_reason,
		       coalesce(n.payload->>'terminal','') AS terminal,
		       coalesce(n.payload->>'wall_ms','') AS wall_ms,
		       coalesce(n.payload->>'continues','') AS continues,
		       coalesce(n.blocked_reason,'') AS blocked_reason,
		       n.created_at, n.completed_at,
		       (SELECT count(*) FROM exploration_edges e WHERE e.src_id=n.id AND e.rel='yields') AS yields,
		       (SELECT count(*) FROM activity a WHERE a.node_id=n.id AND a.kind='tool_use') AS tool_calls,
		       (SELECT count(*) FROM activity a WHERE a.node_id=n.id AND a.kind='tool_result' AND a.is_error) AS tool_errors
		  FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		 WHERE n.kind='intent' AND t.deleted_at IS NULL AND n.created_at >= $1
		 ORDER BY n.id DESC LIMIT $2`, since, limit)
}

// diagFindings는 취약점 메타데이터를 반환합니다(BIGINT::text 수정), 증거/보고서 본문은 포함하지 않습니다.
func diagFindings(pg *db.DB, limit int, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT f.id::text AS id, COALESCE(f.task_id::text,'') AS task_id,
		       COALESCE(f.status,'') AS status, COALESCE(f.severity,'') AS severity,
		       COALESCE(f.vulnclass,'') AS vulnclass, left(COALESCE(f.name,''),160) AS name,
		       left(COALESCE(f.fingerprint,''),64) AS fingerprint,
		       COALESCE(jsonb_array_length(f.asset_ids),0) AS asset_count,
		       (COALESCE(f.report,'') <> '') AS has_report,
		       length(COALESCE(f.report,'')) AS report_len,
		       length(COALESCE(f.evidence,'')) AS evidence_len,
		       COALESCE(f.worker,'') AS worker, f.created_at
		  FROM findings f WHERE f.created_at >= $1
		 ORDER BY f.id DESC LIMIT $2`, since, limit)
}

// diagFacts는 사실 요약을 반환(창에 따라 확대 가능).
func diagFacts(pg *db.DB, limit int, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT n.id::text AS id, t.id::text AS task_id, n.exploration_id::text AS exploration_id,
		       n.state, left(coalesce(n.payload->>'summary',''),500) AS summary,
		       coalesce(n.payload->>'confidence','') AS confidence, n.created_at
		  FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		 WHERE n.kind='fact' AND t.deleted_at IS NULL AND n.created_at >= $1
		 ORDER BY n.id DESC LIMIT $2`, since, limit)
}

// diagActivity는 도구/모델 활동 요약을 반환한다(detail 본문 제외).
func diagActivity(pg *db.DB, limit int, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT a.id::text AS id, t.id::text AS task_id, coalesce(a.worker,'') AS worker,
		       coalesce(a.kind,'') AS kind, coalesce(a.tool,'') AS tool, a.is_error,
		       left(coalesce(a.summary,''),300) AS summary,
		       a.input_tokens, a.output_tokens, a.created_at
		  FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id
		 WHERE a.created_at >= $1 ORDER BY a.id DESC LIMIT $2`, since, limit)
}

// diagTimeline은 자율 진행 이벤트, 의도 종료 상태, 태스크 종료 상태, 도구 오류를 병합하고 시간 역순으로 정렬합니다.
func diagTimeline(pg *db.DB, limit int, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT * FROM (
		  SELECT 'autopilot' AS src, id::text AS ref, task_id, kind, left(coalesce(detail,''),300) AS detail, created_at
		    FROM autopilot_events WHERE created_at >= $1
		  UNION ALL
		  SELECT 'intent', n.id::text, t.id::text, n.state, left(coalesce(n.blocked_reason,n.payload->>'stop_reason',''),300), n.completed_at
		    FROM exploration_nodes n JOIN tasks t ON t.exploration_id=n.exploration_id
		   WHERE n.kind='intent' AND n.completed_at >= $1
		  UNION ALL
		  SELECT 'task', t.id::text, t.id::text, t.status, '', t.completed_at
		    FROM tasks t WHERE t.completed_at >= $1 AND t.deleted_at IS NULL
		  UNION ALL
		  SELECT 'tool_error', a.id::text, t.id::text, coalesce(a.tool,''), left(coalesce(a.summary,''),300), a.created_at
		    FROM activity a JOIN tasks t ON t.exploration_id=a.exploration_id
		   WHERE a.is_error AND a.created_at >= $1
		) x ORDER BY created_at DESC LIMIT $2`, since, limit)
}

// diagLLMUsage는 작업×역할×모델×profile×status로 집계하고, 의도 수준 top과 서킷 브레이커 상태를 제공합니다.
func diagLLMUsage(pg *db.DB, since time.Time) (map[string]any, error) {
	rows, err := diagQuery(pg, `
		SELECT coalesce(task_id,'') AS task_id, coalesce(worker,'') AS role,
		       coalesce(model,'') AS model, coalesce(profile_name,'') AS profile,
		       coalesce(status,'') AS status, count(*) AS calls,
		       sum(input_tokens) AS input_tokens, sum(output_tokens) AS output_tokens,
		       sum(cache_read) AS cache_read, sum(cache_write) AS cache_write,
		       round(avg(latency_ms)) AS avg_latency_ms
		  FROM llm_usage WHERE ts >= $1
		 GROUP BY 1,2,3,4,5 ORDER BY sum(input_tokens+output_tokens) DESC LIMIT 200`, since)
	if err != nil {
		return nil, err
	}
	intents, ierr := diagQuery(pg, `
		SELECT intent_id::text AS intent_id, count(*) AS calls,
		       sum(input_tokens+cache_read+cache_write) AS input_tokens, sum(output_tokens) AS output_tokens
		  FROM llm_usage WHERE ts >= $1 AND intent_id > 0
		 GROUP BY 1 ORDER BY sum(input_tokens+cache_read+cache_write) DESC LIMIT 20`, since)
	out := map[string]any{"by_role_model": rows, "top_intents": intents}
	if ierr != nil {
		out["top_intents_error"] = ierr.Error()
	}
	health, herr := diagQuery(pg, `
		SELECT h.profile_id::text AS profile_id, coalesce(p.name,'') AS name,
		       h.fails, h.trips, h.open_until, left(coalesce(h.last_error,''),300) AS last_error, h.last_at
		  FROM llm_profile_health h LEFT JOIN llm_profiles p ON p.id=h.profile_id`)
	if herr != nil {
		out["health_error"] = herr.Error()
	} else {
		out["profile_health"] = health
	}
	return out, nil
}

// diagLogs는 로그를 계층적으로 내보낸다: 오류 클러스터(중복 제거) + warn/info는 tag별 샘플링 + 레벨 카운트.
func diagLogs(pg *db.DB, since time.Time, detail bool) (map[string]any, error) {
	errLimit := 100
	sampleWarn, sampleInfo := 10, 5
	if detail {
		errLimit, sampleWarn, sampleInfo = 300, 50, 20
	}
	clusters, err := pg.LogErrorClusters(since, errLimit)
	if err != nil {
		return nil, err
	}
	cl := make([]map[string]any, 0, len(clusters))
	for _, c := range clusters {
		cl = append(cl, map[string]any{
			"sample_id": c.SampleID, "level": c.Level, "tag": c.Tag, "text": c.Text,
			"count": c.Count, "first_at": c.FirstAt.UTC().Format(time.RFC3339),
			"last_at": c.LastAt.UTC().Format(time.RFC3339),
		})
	}
	warn, werr := pg.LogSampleByLevel(since, "warn", sampleWarn)
	info, ierr := pg.LogSampleByLevel(since, "info", sampleInfo)
	toRows := func(in []*db.DBLog) []map[string]any {
		out := make([]map[string]any, 0, len(in))
		for _, l := range in {
			out = append(out, map[string]any{
				"ts": l.CreatedAt.UTC().Format(time.RFC3339), "level": l.Level,
				"tag": l.Tag, "text": l.Text,
			})
		}
		return out
	}
	counts, cerr := pg.LogLevelCounts(since)
	crows := make([]map[string]any, 0, len(counts))
	for _, c := range counts {
		crows = append(crows, map[string]any{"level": c.Level, "tag": c.Tag, "count": c.Count})
	}
	out := map[string]any{
		"since": since.Format(time.RFC3339), "error_clusters": cl,
		"warn_samples": toRows(warn), "info_samples": toRows(info), "level_counts": crows,
	}
	if werr != nil {
		out["warn_error"] = werr.Error()
	}
	if ierr != nil {
		out["info_error"] = ierr.Error()
	}
	if cerr != nil {
		out["counts_error"] = cerr.Error()
	}
	return out, nil
}

// diagProxyPool은 프록시 풀 런타임 상태(v0.8: 진단 패키지가 평문 URL을 내보내며 마스킹하지 않음) + 출구 실패 원인 분석을 반환합니다.
func (s *Server) diagProxyPool() map[string]any {
	out := map[string]any{}
	if s == nil || s.m == nil || s.m.traffic == nil {
		out["available"] = false
		return out
	}
	st := s.loadProxyPool()
	eff, blocked := s.effectivePoolEntries(st)
	out["available"] = true
	out["enabled"] = st.Enabled
	out["strategy"] = st.Strategy
	out["total"] = len(st.Entries)
	out["effective"] = len(eff)
	out["socks5_blocked"] = blocked
	out["socks5_allowed"] = s.socks5Allowed()
	out["global_proxy_set"] = s.m.GlobalProxy() != ""
	out["capturing"] = s.m.TrafficEnabled()
	out["usable"] = s.m.traffic.ProxyPoolAvailable()
	// 항목 URL도 user:pass를 마스킹합니다(진단 패키지가 전달될 수 있음; 플랫폼 자체 자격 증명은 내보내지 않음).
	masked := make([]traffic.PoolEntry, len(st.Entries))
	copy(masked, st.Entries)
	for i := range masked {
		masked[i].URL = maskProxyURL(masked[i].URL)
	}
	out["entries"] = masked
	return out
}

// diagToolUsage는 도구 호출 통계를 반환합니다(윈도우 기준 가능).
func diagToolUsage(pg *db.DB, since time.Time) ([]map[string]any, error) {
	return diagQuery(pg, `
		SELECT tool_key AS tool, coalesce(agent_key,'') AS agent, count(*) AS count
		  FROM tool_usage WHERE ts >= $1 GROUP BY 1,2 ORDER BY count(*) DESC LIMIT 200`, since)
}

// diagLLMNote는 manifest에 대한 한 줄 힌트입니다: flash 등급에서 심층 분석을 하면 판단력이 크게 떨어집니다.
func diagLLMNote(usage map[string]any) string {
	rows, _ := usage["by_role_model"].([]map[string]any)
	for _, r := range rows {
		role, _ := r["role"].(string)
		model, _ := r["model"].(string)
		if role == "planner" || role == "worker" {
			if model != "" {
				return fmt.Sprintf("planner/worker는 현재 %s을(를) 사용합니다. 심층 조사/익스플로잇 체인 판단에는 강한 추론 등급을 바인딩하는 것이 좋습니다(설정 → 모델 바인딩).", model)
			}
		}
	}
	return ""
}
