package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"
)

// v0.9 다중 키 중복 제거: 하나의 finding이 여러 식별 키를 가질 수 있고, 강한 키는 자동 병합되며 약한 키는 후보로만 처리됩니다.
//
// 설계 트레이드오프:
//   - root/cve/endpoint/param/legacy는 강한 키이며, 일치하면 동일한 하위 취약점으로 간주한다;
//   - asset_class/name은 약한 키로, '중복 가능' 힌트에만 사용되며 절대 자동 병합하지 않습니다,
//     같은 자산 아래 실제로 다른 두 발견을 잘못 병합하지 않도록;
//   - 모든 키는 동일 작업으로 한정됩니다. 교차 작업은 목록/상세에서만 알리며 자동으로 다시 쓰지 않습니다.
const (
	FindingKeyRoot       = "root"
	FindingKeyCVE        = "cve"
	FindingKeyIdem       = "idem"
	FindingKeyEndpoint   = "endpoint"
	FindingKeyParam      = "param"
	FindingKeyLegacy     = "legacy"
	FindingKeyAssetClass = "asset_class"
	FindingKeyName       = "name"
)

type FindingKey struct {
	Key  string `json:"key"`
	Kind string `json:"kind"`
}

// strongFindingKeyRank는 식별 키의 강도 순위를 반환합니다: 값이 작을수록 강하며, 99는 약한 키를 의미합니다.
//
// 아이덴티티는 반드시 의미에서 와야 하며, 위치를 아이덴티티로 삼을 수 없다. endpoint / param은 '어디에' 있는지를 설명한다 —
// 동일한 host+path는 원래 IDOR, 인증 우회, 매개변수 주입, SSRF 등 여러 서로 다른
// 취약점; 이들을 강한 키로 취급하는 것은 「같은 위치가 곧 같은 취약점」이라고 단정하는 것이며, 서로 다른 취약점이 물리적으로 병합되게 함
// 같은 findings 행으로 들어가고, 각자의 보고서는 이후 서로 덮어씁니다. 둘 다 여전히 생성됩니다(중복 알림 및 감사용),
// 단, 약한 키로만 계산되며 자동 병합에는 참여하지 않습니다.
func strongFindingKeyRank(kind string) int {
	switch kind {
	case FindingKeyRoot:
		return 1
	case FindingKeyCVE:
		return 2
	case FindingKeyIdem:
		// v0.4.101: vulnclass + endpoint + param의 멱등 키입니다. legacy 지문보다 더 구체적이며,
		// 같은 유형의 취약점이 같은 파라미터 위치에서 중복 보고되면 자동 병합되게 하고, 모델의 자발성에 기대지 않는다.
		return 3
	case FindingKeyLegacy:
		return 5
	}
	return 99
}

func normalizeRootCauseKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	var b strings.Builder
	lastDash := false
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == ':', r == '_', r == '-':
			b.WriteRune(r)
			lastDash = false
		default:
			if !lastDash {
				b.WriteByte('-')
				lastDash = true
			}
		}
	}
	out := strings.Trim(b.String(), "-")
	if len(out) > 96 {
		out = out[:96]
	}
	// 너무 짧거나 단지 일반 단어인 것은 근본 원인 식별자가 되지 못합니다. 무관한 취약점들을 함께 묶게 됩니다.
	// 근본 원인 키는 '같은 근본 원인을 명시적으로 선언'하는 수단이라 신중해야 함—잘못된 값을 전달하면 전달하지 않은 것과 같음.
	if len(out) < 4 || genericRootCauseKeys[out] {
		return ""
	}
	return out
}

// genericRootCauseKeys는 서로 다른 수많은 취약점이 공유하는 일반 용어라서 근본 원인 식별자로 쓸 수 없습니다.
var genericRootCauseKeys = map[string]bool{
	"vuln": true, "vulns": true, "vulnerability": true, "bug": true, "issue": true,
	"xss": true, "sqli": true, "ssrf": true, "idor": true, "rce": true, "csrf": true,
	"injection": true, "inject": true, "auth": true, "authn": true, "authz": true,
	"auth-bypass": true, "info-leak": true, "infoleak": true, "info-disclosure": true,
	"generic": true, "default": true, "unknown": true, "other": true, "misc": true,
	"none": true, "null": true, "test": true, "tmp": true, "todo": true,
}

// normalizeFindingEndpoint는 URL 또는 경로를 host+path로 정규화합니다(host 소문자화, query/hash 제거,
// 끝 슬래시 제거). 경로는 대소문자를 유지하세요—HTTP 경로는 대소문자에 민감할 수 있습니다.
func normalizeFindingEndpoint(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		u, err := url.Parse(s)
		if err != nil || u.Host == "" {
			// fail-closed: 해석할 수 없는 «URL»은 신원을 구성하지 않습니다. 이전에는 여기서 원문으로 폴백했습니다.
			// 소문자로 바뀌어, 문장 부호에 딸려온 조각(예: 'http://host(설명 텍스트')이 됩니다.
			// 쓰레기 키이며, 그룹 결과가 문구 표현에 따라 달라지게 합니다.
			return ""
		}
		host := strings.ToLower(u.Host)
		path := strings.TrimRight(u.EscapedPath(), "/")
		if path == "" {
			path = "/"
		}
		return host + path
	}
	if i := strings.IndexAny(s, "?#"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimRight(s, "/")
	if s == "" {
		s = "/"
	}
	return strings.ToLower(s)
}

// findingEndpointIsRoot는 정규화된 엔드포인트가 구체적인 경로 없이 자산 기본 주소일 뿐인지 판단합니다.
// normalizeFindingEndpoint는 루트가 아닌 경로의 끝 슬래시를 제거하므로, 루트 경로만 "/"로 끝납니다.
func findingEndpointIsRoot(endpoint string) bool {
	return strings.HasSuffix(endpoint, "/")
}

// firstFindingURL은 이름/요약/증거에서 첫 번째 http(s) URL을 추출하여 엔드포인트 키 소스로 사용합니다.
func firstFindingURL(in RecordFindingInput) string {
	for _, text := range []string{in.Endpoint, in.Name, in.Summary, in.Evidence} {
		if m := findingURLRe.FindString(text); m != "" {
			return m
		}
	}
	if strings.TrimSpace(in.Endpoint) != "" {
		return in.Endpoint
	}
	return ""
}

// FindingDedupKeys는 이번 보고의 모든 ID 키를 생성합니다(이미 중복 제거됨).
func FindingDedupKeys(in RecordFindingInput, fp string) []FindingKey {
	seen := map[string]bool{}
	out := make([]FindingKey, 0, 8)
	add := func(kind, key string) {
		key = strings.TrimSpace(key)
		if key == "" || seen[key] {
			return
		}
		seen[key] = true
		out = append(out, FindingKey{Key: key, Kind: kind})
	}

	if root := normalizeRootCauseKey(in.RootCauseKey); root != "" {
		add(FindingKeyRoot, "root:"+root)
	}
	text := in.Name + "\n" + in.Summary + "\n" + in.Evidence
	for _, cve := range findingCVERe.FindAllString(text, -1) {
		add(FindingKeyCVE, "cve:"+strings.ToUpper(cve))
	}
	// 엔드포인트 키는 경로가 루트가 아닐 때만 생성됩니다: 순수 자산 베이스(host + "/")는 엔드포인트 정체성을 구성하지 않으며,
	// 그렇지 않으면 동일 자산의 모든 취약점이 같은 endpoint:<host>/ 키에 떨어집니다.
	endpoint := normalizeFindingEndpoint(firstFindingURL(in))
	if endpoint != "" && !findingEndpointIsRoot(endpoint) {
		add(FindingKeyEndpoint, "endpoint:"+endpoint)
		param := strings.ToLower(strings.TrimSpace(in.Parameter))
		if param != "" {
			add(FindingKeyParam, "param:"+endpoint+":"+param)
		}
		// v0.4.101 멱등 키: 같은 범주 + 같은 엔드포인트 + 같은 파라미터는 동일 발견의 재보고로 간주.
		if vc := NormalizeVulnClass(in.VulnClass); vc != "" {
			add(FindingKeyIdem, "idem:"+strings.ToLower(vc)+":"+endpoint+":"+param)
		}
	}
	if fp != "" {
		add(FindingKeyLegacy, "legacy:"+fp)
	}
	if name := normalizeFindingName(in.Name); name != "" {
		add(FindingKeyName, "name:"+name)
	}
	if len(in.AssetIDs) > 0 && strings.TrimSpace(in.VulnClass) != "" {
		ids := append([]int64{}, in.AssetIDs...)
		sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
		parts := make([]string, 0, len(ids))
		for _, id := range ids {
			parts = append(parts, fmt.Sprintf("%d", id))
		}
		add(FindingKeyAssetClass, "asset_class:"+strings.Join(parts, ",")+":"+strings.ToLower(strings.TrimSpace(in.VulnClass)))
	}
	return out
}

func insertFindingKeysTx(tx *sql.Tx, findingID int64, keys []FindingKey) error {
	for _, k := range keys {
		if _, err := tx.Exec(`INSERT INTO finding_keys(finding_id,dedup_key,kind) VALUES($1,$2,$3)
ON CONFLICT (finding_id,dedup_key) DO NOTHING`, findingID, k.Key, k.Kind); err != nil {
			return err
		}
	}
	return nil
}

func findingUpdateAssetsJSON(ids []int64) string {
	if ids == nil {
		ids = []int64{}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func findingUpdateTrafficJSON(prepared []PreparedTrafficEvidence) string {
	ids := make([]string, 0, len(prepared))
	for _, p := range prepared {
		if strings.TrimSpace(p.Ref.TrafficID) != "" {
			ids = append(ids, p.Ref.TrafficID)
		}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func insertFindingUpdateTx(tx *sql.Tx, findingID int64, kind string, sourceID int64, in RecordFindingInput, summary, evidence string, prepared []PreparedTrafficEvidence) error {
	var source any
	if sourceID > 0 {
		source = sourceID
	}
	var intent any
	if in.IntentID > 0 {
		intent = in.IntentID
	}
	_, err := tx.Exec(`INSERT INTO finding_updates(finding_id,kind,source_id,worker,intent_id,summary,evidence,asset_ids,traffic_ids)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)`,
		findingID, kind, source, in.Worker, intent, summary, evidence,
		findingUpdateAssetsJSON(in.AssetIDs), findingUpdateTrafficJSON(prepared))
	return err
}

func lockFindingRowTx(tx *sql.Tx, id int64) (taskID sql.NullInt64, nodeID int64, status, rootKey, assetJSON string, err error) {
	err = tx.QueryRow(`SELECT task_id, COALESCE(node_id,0), status, COALESCE(root_cause_key,''), COALESCE(asset_ids::text,'[]')
FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&taskID, &nodeID, &status, &rootKey, &assetJSON)
	return
}

func resolveFindingMergeRootTx(tx *sql.Tx, id int64) (int64, error) {
	seen := map[int64]bool{}
	for id > 0 {
		if seen[id] {
			return 0, fmt.Errorf("취약점 병합 체인에 순환이 있습니다(finding_id=%d)", id)
		}
		seen[id] = true
		var merged sql.NullInt64
		if err := tx.QueryRow(`SELECT merged_into_id FROM findings WHERE id=$1`, id).Scan(&merged); err != nil {
			if err == sql.ErrNoRows {
				return 0, ErrFindingNotFound
			}
			return 0, err
		}
		if !merged.Valid || merged.Int64 == 0 || merged.Int64 == id {
			return id, nil
		}
		id = merged.Int64
	}
	return 0, ErrFindingNotFound
}

// findFindingMergeTargetTx는 강한 키로 자동 병합 대상을 찾음. 우선순위:
// 명시적 merge_into > root > cve > param > endpoint > legacy.
// 같은 작업의 pending/in_progress/confirmed 레코드만 고려합니다.
func findFindingMergeTargetTx(tx *sql.Tx, in RecordFindingInput, fp string, keys []FindingKey) (int64, error) {
	if in.MergeIntoFindingID > 0 {
		root, err := resolveFindingMergeRootTx(tx, in.MergeIntoFindingID)
		if err != nil {
			return 0, err
		}
		var taskID sql.NullInt64
		if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, root).Scan(&taskID); err != nil {
			return 0, err
		}
		if in.TaskID > 0 && (!taskID.Valid || taskID.Int64 != in.TaskID) {
			return 0, fmt.Errorf("merge_into_finding_id는 현재 작업에 속해야 합니다")
		}
		return root, nil
	}

	// 이전 데이터 호환: 기록에 아직 finding_keys가 없을 수 있으므로 먼저 이전 지문으로 정확히 일치시킵니다.
	if fp != "" {
		var id int64
		err := tx.QueryRow(`SELECT id FROM findings
WHERE task_id=$1 AND fingerprint=$2 AND status IN ('pending','in_progress','confirmed')
ORDER BY id LIMIT 1 FOR UPDATE`, in.TaskID, fp).Scan(&id)
		if err == nil {
			return id, nil
		}
		if err != sql.ErrNoRows {
			return 0, err
		}
	}

	strong := make([]FindingKey, 0, len(keys))
	for _, k := range keys {
		if strongFindingKeyRank(k.Kind) < 99 {
			strong = append(strong, k)
		}
	}
	if len(strong) == 0 {
		return 0, nil
	}
	args := []any{in.TaskID}
	ph := make([]string, 0, len(strong))
	for _, k := range strong {
		args = append(args, k.Key)
		ph = append(ph, fmt.Sprintf("$%d", len(args)))
	}
	q := `SELECT f.id, f.created_at,
       MIN(CASE fk.kind WHEN 'root' THEN 1 WHEN 'cve' THEN 2 WHEN 'param' THEN 3 WHEN 'endpoint' THEN 4 WHEN 'legacy' THEN 5 ELSE 99 END) AS prio
FROM finding_keys fk
JOIN findings f ON f.id=fk.finding_id
WHERE f.task_id=$1 AND f.status IN ('pending','in_progress','confirmed')
  AND fk.kind NOT IN ('endpoint','param')
  AND fk.dedup_key IN (` + strings.Join(ph, ",") + `)
GROUP BY f.id, f.created_at
ORDER BY prio, f.created_at, f.id
LIMIT 10`
	rows, err := tx.Query(q, args...)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var candidates []int64
	for rows.Next() {
		var id int64
		var created time.Time
		var prio int
		if err := rows.Scan(&id, &created, &prio); err != nil {
			return 0, err
		}
		candidates = append(candidates, id)
	}
	if err := rows.Err(); err != nil {
		return 0, err
	}
	for _, id := range candidates {
		var status string
		if err := tx.QueryRow(`SELECT status FROM findings WHERE id=$1 FOR UPDATE`, id).Scan(&status); err != nil {
			if err == sql.ErrNoRows {
				continue
			}
			return 0, err
		}
		switch status {
		case FindingPending, FindingInProgress, FindingConfirmed:
			return id, nil
		}
	}
	return 0, nil
}

// mergeReportIntoTargetTx는 새 보고를 기존 마스터 레코드에 병합합니다: 증거 추가, 심각도 상향,
// 자산 합집합, 트래픽 마이그레이션, 업데이트 기록 작성, ID 키 보완. 원본 데이터는 새 행에 쓰지 않음.
func mergeReportIntoTargetTx(ctx context.Context, tx *sql.Tx, targetID int64, in RecordFindingInput, prepared []PreparedTrafficEvidence, keys []FindingKey) (*RecordedFinding, error) {
	_, nodeID, status, rootKey, assetJSON, err := lockFindingRowTx(tx, targetID)
	if err != nil {
		return nil, err
	}
	if status == FindingDuplicate {
		if root, err := resolveFindingMergeRootTx(tx, targetID); err == nil && root != targetID {
			targetID = root
			_, nodeID, _, rootKey, assetJSON, err = lockFindingRowTx(tx, targetID)
			if err != nil {
				return nil, err
			}
		}
	}
	stamp := time.Now().UTC().Format("2006-01-02 15:04")
	title := strings.TrimSpace(in.SurfaceNote)
	if title == "" {
		title = "2차 확인"
	}
	appendix := fmt.Sprintf("\n\n--- %s(worker=%s, %s UTC) ---\n%s", title, in.Worker, stamp, in.Evidence)

	assets := mergeInt64JSON(assetJSON, in.AssetIDs)
	root := rootKey
	if root == "" {
		root = normalizeRootCauseKey(in.RootCauseKey)
	}
	if _, err := tx.Exec(`UPDATE findings SET evidence = evidence || $2,
  severity = CASE
    WHEN $3='critical' OR severity='critical' THEN 'critical'
    WHEN $3='high' OR severity='high' THEN 'high'
    WHEN $3='medium' OR severity='medium' THEN 'medium'
    WHEN $3='low' OR severity='low' THEN 'low'
    ELSE severity END,
  asset_ids = $4::jsonb,
  root_cause_key = CASE WHEN COALESCE(root_cause_key,'')='' THEN $5 ELSE root_cause_key END,
  merge_count = merge_count + 1,
  last_merged_at = now(),
  evidence_version = evidence_version + 1
WHERE id=$1`, targetID, appendix, in.Severity, assetsJSONString(assets), root); err != nil {
		return nil, err
	}
	if err := appendEvidenceToFindingNodeTx(tx, nodeID, appendix, in.Severity, assets); err != nil {
		return nil, err
	}
	if in.IntentID > 0 && nodeID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id)
			SELECT $1,$2,$3,$4 WHERE NOT EXISTS(
				SELECT 1 FROM exploration_edges WHERE exploration_id=$1 AND src_id=$2 AND rel=$3 AND dst_id=$4)`,
			in.ExplorationID, in.IntentID, RelYields, nodeID); err != nil {
			return nil, err
		}
	}
	if err := insertFindingKeysTx(tx, targetID, keys); err != nil {
		return nil, err
	}
	summary := in.Summary
	if strings.TrimSpace(in.SurfaceNote) != "" {
		summary = in.SurfaceNote
	}
	if err := insertFindingUpdateTx(tx, targetID, "merge", 0, in, summary, in.Evidence, prepared); err != nil {
		return nil, err
	}
	if err := AddFindingTrafficTx(tx, targetID, prepared); err != nil {
		return nil, err
	}
	out := &RecordedFinding{FindingID: targetID, NodeID: nodeID, Duplicate: true}
	out.Traffic, err = FindingTrafficTx(tx, targetID)
	return out, err
}

func assetsJSONString(ids []int64) string {
	if ids == nil {
		ids = []int64{}
	}
	b, _ := json.Marshal(ids)
	return string(b)
}

func mergeInt64JSON(existing string, add []int64) []int64 {
	var cur []int64
	_ = json.Unmarshal([]byte(existing), &cur)
	return mergeInt64Slices(cur, add)
}

func mergeInt64Slices(existing, add []int64) []int64 {
	seen := map[int64]bool{}
	out := make([]int64, 0, len(existing)+len(add))
	for _, id := range existing {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	for _, id := range add {
		if id > 0 && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i] < out[j] })
	return out
}

func appendEvidenceToFindingNodeTx(tx *sql.Tx, nodeID int64, appendix, severity string, assets []int64) error {
	if nodeID <= 0 {
		return nil
	}
	if _, err := tx.Exec(`UPDATE exploration_nodes
  SET payload = jsonb_set(
        jsonb_set(payload,'{severity}',to_jsonb($2::text),true),
        '{evidence,poc}', to_jsonb(COALESCE(payload->'evidence'->>'poc','') || $3), true)
WHERE id=$1`, nodeID, severity, appendix); err != nil {
		return err
	}
	for _, asset := range assets {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, nodeID, asset); err != nil {
			return err
		}
	}
	return nil
}

// MergeFindings 수동 병합: sourceIDs를 targetID에 병합합니다(반드시 동일 작업).
// 원본 레코드는 물리 삭제하지 않고 duplicate + merged_into_id로 표시해 감사와 향후 분리를 용이하게 한다.
func (d *DB) MergeFindings(ctx context.Context, taskID, targetID int64, sourceIDs []int64, reason string) (*DBFinding, error) {
	if targetID <= 0 || len(sourceIDs) == 0 {
		return nil, fmt.Errorf("target_id와 source_ids는 비어 있을 수 없습니다")
	}
	err := d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		root, err := resolveFindingMergeRootTx(tx, targetID)
		if err != nil {
			return err
		}
		targetID = root
		targetTask, targetNode, targetStatus, _, targetAssets, err := lockFindingRowTx(tx, targetID)
		if err != nil {
			return err
		}
		if taskID > 0 && (!targetTask.Valid || targetTask.Int64 != taskID) {
			return fmt.Errorf("대상 취약점이 현재 작업에 속하지 않습니다")
		}
		if !targetTask.Valid || targetTask.Int64 <= 0 {
			return fmt.Errorf("대상 취약점에 연결된 작업이 없어 병합할 수 없습니다")
		}
		taskID = targetTask.Int64
		if targetStatus == FindingDuplicate {
			return fmt.Errorf("대상 취약점이 이미 병합되어 더 이상 병합 대상이 될 수 없습니다")
		}
		assets := mergeInt64JSON(targetAssets, nil)
		bumped := false
		for _, sourceID := range sourceIDs {
			if sourceID <= 0 || sourceID == targetID {
				continue
			}
			srcID, err := resolveFindingMergeRootTx(tx, sourceID)
			if err != nil {
				return err
			}
			if srcID == targetID {
				continue
			}
			srcTask, srcNode, srcStatus, _, _, err := lockFindingRowTx(tx, srcID)
			if err != nil {
				return err
			}
			if taskID > 0 && (!srcTask.Valid || srcTask.Int64 != taskID) {
				return fmt.Errorf("취약점 #%d은 현재 작업에 속하지 않아 작업 간 병합할 수 없습니다", srcID)
			}
			if srcStatus == FindingDuplicate {
				continue
			}
			var name, evidence, worker, report, srcSeverity string
			var sourceAssetIDs []int64
			var srcAssetJSON string
			if err := tx.QueryRow(`SELECT COALESCE(name,''), COALESCE(evidence,''),
COALESCE(worker,''), COALESCE(report,''), COALESCE(severity,''), COALESCE(asset_ids::text,'[]')
FROM findings WHERE id=$1`, srcID).Scan(&name, &evidence, &worker, &report, &srcSeverity, &srcAssetJSON); err != nil {
				return err
			}
			_ = json.Unmarshal([]byte(srcAssetJSON), &sourceAssetIDs)
			assets = mergeInt64Slices(assets, sourceAssetIDs)
			stamp := time.Now().UTC().Format("2006-01-02 15:04")
			header := strings.TrimSpace(reason)
			if header == "" {
				header = "수동 병합"
			}
			appendix := fmt.Sprintf("\n\n--- 병합 출처 #%d %s(worker=%s, %s UTC；%s) ---\n%s",
				srcID, name, worker, stamp, header, evidence)
			if _, err := tx.Exec(`UPDATE findings SET evidence = evidence || $2,
  severity = CASE
    WHEN severity='critical' THEN 'critical'
    WHEN $3='critical' THEN 'critical'
    WHEN severity='high' THEN 'high'
    WHEN $3='high' THEN 'high'
    WHEN severity='medium' THEN 'medium'
    WHEN $3='medium' THEN 'medium'
    ELSE 'low' END,
  asset_ids = $4::jsonb,
  report = CASE
    WHEN COALESCE($5,'')='' THEN report
    WHEN COALESCE(report,'')='' THEN $5
    ELSE report || E'\n\n--- 병합 출처 #' || $6::text || ' ---\n' || $5 END,
  merge_count = merge_count + 1,
  last_merged_at = now(),
  evidence_version = evidence_version + 1
WHERE id=$1`, targetID, appendix, srcSeverity, assetsJSONString(assets), report, fmt.Sprintf("%d", srcID)); err != nil {
				return err
			}
			if err := appendEvidenceToFindingNodeTx(tx, targetNode, appendix, srcSeverity, assets); err != nil {
				return err
			}
			// 트래픽 바인딩 마이그레이션: snapshot 기준으로 중복 제거하고, position은 대상 끝에 이어 붙인다.
			if _, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position,created_at)
SELECT $1, snapshot_id, role, note,
       position + COALESCE((SELECT MAX(position) FROM finding_traffic_bindings WHERE finding_id=$1), 0) + 1,
       created_at
FROM finding_traffic_bindings WHERE finding_id=$2
ON CONFLICT (finding_id,snapshot_id) DO NOTHING`, targetID, srcID); err != nil {
				return err
			}
			if _, err := tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1`, srcID); err != nil {
				return err
			}
			if srcNode > 0 && targetNode > 0 {
				if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id)
SELECT $1, asset_id FROM exploration_anchors WHERE node_id=$2
ON CONFLICT DO NOTHING`, targetNode, srcNode); err != nil {
					return err
				}
			}
			if _, err := tx.Exec(`INSERT INTO finding_keys(finding_id,dedup_key,kind)
SELECT $1, dedup_key, kind FROM finding_keys WHERE finding_id=$2
ON CONFLICT (finding_id,dedup_key) DO NOTHING`, targetID, srcID); err != nil {
				return err
			}
			in := RecordFindingInput{TaskID: taskID, ExplorationID: 0, Worker: worker, AssetIDs: sourceAssetIDs}
			if err := insertFindingUpdateTx(tx, targetID, "merge", srcID, in, header, evidence, nil); err != nil {
				return err
			}
			if _, err := tx.Exec(`UPDATE findings SET status=$2, merged_into_id=$3, last_merged_at=now() WHERE id=$1`,
				srcID, FindingDuplicate, targetID); err != nil {
				return err
			}
			bumped = true
		}
		if !bumped {
			return nil
		}
		return bumpEvidenceVersionTx(tx, targetID)
	})
	if err != nil {
		return nil, err
	}
	return d.GetFinding(targetID)
}

// weakFindingCandidatesTx는 약한 키에 매칭된 동일 작업 후보 id를 반환(자신 제외), 힌트만 제공하고 병합하지 않음.
func weakFindingCandidatesTx(tx *sql.Tx, findingID int64, keys []FindingKey) []int64 {
	var weak []string
	for _, k := range keys {
		switch k.Kind {
		case FindingKeyName, FindingKeyAssetClass, FindingKeyEndpoint, FindingKeyParam:
			weak = append(weak, k.Key)
		}
	}
	if len(weak) == 0 || findingID <= 0 {
		return nil
	}
	args := []any{findingID}
	ph := make([]string, 0, len(weak))
	for _, k := range weak {
		args = append(args, k)
		ph = append(ph, fmt.Sprintf("$%d", len(args)))
	}
	rows, err := tx.Query(`SELECT DISTINCT fk2.finding_id
FROM finding_keys fk1
JOIN finding_keys fk2 ON fk2.dedup_key=fk1.dedup_key AND fk2.finding_id<>fk1.finding_id
JOIN findings f ON f.id=fk2.finding_id
WHERE fk1.finding_id=$1 AND fk1.kind IN ('name','asset_class','endpoint','param')
  AND fk1.dedup_key IN (`+strings.Join(ph, ",")+`)
  AND f.status IN ('pending','in_progress','confirmed')
  AND f.task_id=(SELECT task_id FROM findings WHERE id=$1)
LIMIT 10`, args...)
	if err != nil {
		return nil
	}
	defer rows.Close()
	var out []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err == nil {
			out = append(out, id)
		}
	}
	return out
}

// FindingCrossTaskCandidates는 다른 작업에서 동일 키의 레코드를 반환하며, 알림만 하고 자동 병합하지 않습니다.
func (d *DB) FindingCrossTaskCandidates(ctx context.Context, findingID int64) ([]*DBFinding, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT f2.id
FROM finding_keys fk1
JOIN finding_keys fk2 ON fk2.dedup_key=fk1.dedup_key AND fk2.finding_id<>fk1.finding_id
JOIN findings f2 ON f2.id=fk2.finding_id
JOIN findings f1 ON f1.id=fk1.finding_id
WHERE fk1.finding_id=$1 AND f2.task_id IS NOT NULL AND f2.task_id<>f1.task_id
  AND f2.status IN ('pending','in_progress','confirmed')
LIMIT 10`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*DBFinding, 0, len(ids))
	for _, id := range ids {
		f, err := d.GetFinding(id)
		if err != nil {
			return nil, err
		}
		if f != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// FindingUpdates는 취약점 업데이트 기록을 반환합니다(내림차순).
func (d *DB) FindingUpdates(ctx context.Context, findingID int64) ([]map[string]any, error) {
	rows, err := d.QueryContext(ctx, `SELECT id, kind, COALESCE(source_id,0), worker, COALESCE(intent_id,0),
COALESCE(summary,''), COALESCE(evidence,''), COALESCE(report,''), COALESCE(asset_ids::text,'[]'),
COALESCE(traffic_ids::text,'[]'), created_at
FROM finding_updates WHERE finding_id=$1 ORDER BY id DESC LIMIT 200`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]map[string]any, 0, 8)
	for rows.Next() {
		var id, sourceID, intentID int64
		var kind, worker, summary, evidence, report, assetsJSON, trafficJSON string
		var created time.Time
		if err := rows.Scan(&id, &kind, &sourceID, &worker, &intentID, &summary, &evidence, &report, &assetsJSON, &trafficJSON, &created); err != nil {
			return nil, err
		}
		var assets []int64
		var trafficIDs []string
		_ = json.Unmarshal([]byte(assetsJSON), &assets)
		_ = json.Unmarshal([]byte(trafficJSON), &trafficIDs)
		out = append(out, map[string]any{
			"id": id, "kind": kind, "source_id": sourceID, "worker": worker, "intent_id": intentID,
			"summary": summary, "evidence": evidence, "report": report,
			"asset_ids": assets, "traffic_ids": trafficIDs, "created_at": created,
		})
	}
	return out, rows.Err()
}

// FindingMergeCandidates는 약한 키로 매칭된 동일 작업 후보를 반환합니다(병합됨/종료 상태 제외).
func (d *DB) FindingMergeCandidates(ctx context.Context, findingID int64) ([]*DBFinding, error) {
	rows, err := d.QueryContext(ctx, `SELECT DISTINCT fk2.finding_id
FROM finding_keys fk1
JOIN finding_keys fk2 ON fk2.dedup_key=fk1.dedup_key AND fk2.finding_id<>fk1.finding_id
JOIN findings f ON f.id=fk2.finding_id
WHERE fk1.finding_id=$1 AND fk1.kind IN ('name','asset_class','endpoint','param')
  AND f.status IN ('pending','in_progress','confirmed')
  AND f.task_id=(SELECT task_id FROM findings WHERE id=$1)
LIMIT 20`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	ids := make([]int64, 0, 8)
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]*DBFinding, 0, len(ids))
	for _, id := range ids {
		f, err := d.GetFinding(id)
		if err != nil {
			return nil, err
		}
		if f != nil {
			out = append(out, f)
		}
	}
	return out, nil
}

// BackfillFindingKeys는 기존 findings에 식별 키를 보충한다(멱등, 배치 단위). 업그레이드 후 기존 데이터도
// 새 다중 키 병합에 참여한다; 실패 시 오류만 반환하고 시작을 막지 않는다.
func (d *DB) BackfillFindingKeys(ctx context.Context, limit int) error {
	if limit <= 0 {
		limit = 5000
	}
	rows, err := d.QueryContext(ctx, `SELECT f.id, COALESCE(f.task_id,0), COALESCE(f.vulnclass,''), COALESCE(f.name,''),
COALESCE(f.severity,''), COALESCE(f.summary,''), COALESCE(f.evidence,''), COALESCE(f.worker,''),
COALESCE(f.asset_ids::text,'[]'), COALESCE(f.fingerprint,''), COALESCE(f.root_cause_key,'')
FROM findings f
WHERE NOT EXISTS (SELECT 1 FROM finding_keys k WHERE k.finding_id=f.id)
ORDER BY f.id LIMIT $1`, limit)
	if err != nil {
		return err
	}
	type row struct {
		id                                      int64
		taskID                                  int64
		vulnclass, name, severity, summary, evi string
		worker, assetsJSON, fp, rootKey         string
	}
	var batch []row
	for rows.Next() {
		var r row
		if err := rows.Scan(&r.id, &r.taskID, &r.vulnclass, &r.name, &r.severity, &r.summary, &r.evi, &r.worker, &r.assetsJSON, &r.fp, &r.rootKey); err != nil {
			rows.Close()
			return err
		}
		batch = append(batch, r)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	return d.WithEvidenceTx(ctx, func(batchTx *sql.Tx) error {
		for _, r := range batch {
			var assets []int64
			_ = json.Unmarshal([]byte(r.assetsJSON), &assets)
			in := RecordFindingInput{
				TaskID: r.taskID, VulnClass: NormalizeVulnClass(r.vulnclass), Name: r.name,
				Severity: r.severity, Summary: r.summary, Evidence: r.evi, Worker: r.worker,
				AssetIDs: assets, RootCauseKey: r.rootKey,
			}
			keys := FindingDedupKeys(in, r.fp)
			// 기록의 지문은 이전 알고리즘에서 나왔을 수 있으므로 legacy 키를 항상 유지합니다.
			if r.fp != "" {
				found := false
				for _, k := range keys {
					if k.Kind == FindingKeyLegacy {
						found = true
					}
				}
				if !found {
					keys = append(keys, FindingKey{Key: "legacy:" + r.fp, Kind: FindingKeyLegacy})
				}
			}
			if err := insertFindingKeysTx(batchTx, r.id, keys); err != nil {
				return err
			}
		}
		return nil
	})
}
