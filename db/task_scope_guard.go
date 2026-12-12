package db

import (
	"fmt"
	"strings"
)

// ═══ v0.4.63: 권한 경계 가드(작업 간 자산 혼용 방지 4계층 방어선의 ④번째 계층 강화)═══
//
// 현장 회고(고객 환경, 작업 4): task 1/2/3은 dkfvtg.cn을 공격 중이고, 새 작업 4는 aibuji.com을 공격 중이며,
// 하지만 worker가 병렬 작업 컨텍스트의 JeecgBoot 단서를 aibuji.com에 갖다 붙였습니다(fact #1901에 그렇게 기록
// observed/confirmed), planner는 이 미검증 사실을 기반으로 연쇄 파견하고, 최종 finding의 asset_ids
// dkfvtg가 연결된 자산 — 권한 경계는 처음부터 끝까지 소프트 제약입니다.
//
// 이 쿼리 그룹은 '자산이 특정 작업과 어떤 관계인지'를 결정적 답으로 바꾸어 쓰기 게이트에 사용합니다:
//   own    —— 이 작업 자체의 task_scope와 일치하거나, 자산이 원래 이 작업에서 발견/등록된 경우(task_ids에 이 작업이 포함됨)
//   source —— 출처/상속 작업(task_relations)의 scope만 매칭하거나, 출처 작업에 의해서만 등록되는
//   foreign——어느 쪽에도 속하지 않음(완전히 범위 밖)
//
// 의미(쓰기 반영 게이트, server/asset_scope_guard.go 참조):
//   own    → 쓰기 가능;
//   source → 기본 거부(상속 범위 읽기 전용은 이중 그래프 설계의 일관된 기준; 실제로 이 작업의 권한일 때는 사용
//            add_task_scope로 명시적으로 포함하거나, 사용자가 scope_inherit_writes를 활성화해야 합니다);
//   foreign→ 은 전부 거부.

// ownScopeTargetCTE는 이 작업 자체가 선언한 scope만 본다(출처 작업은 포함하지 않음).
const ownScopeTargetCTE = `
own_scope_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  WHERE ts.task_id=$1
)`

// sourceScopeTargetCTE 는 출처/상속 작업(task_relations)이 선언한 scope 만 봅니다.
const sourceScopeTargetCTE = `
source_scope_assets AS (
  SELECT DISTINCT a.id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND (ts.net >>= try_inet(a.ip) OR ts.net >>= try_inet(a.domain)))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
  JOIN task_relations relation ON relation.source_task_id = ts.task_id
  WHERE relation.task_id=$1
)`

// AssetScopeClass는 단일 자산이 특정 작업에 속하는 분류입니다.
type AssetScopeClass string

const (
	ScopeClassOwn     AssetScopeClass = "own"
	ScopeClassSource  AssetScopeClass = "source"
	ScopeClassForeign AssetScopeClass = "foreign"
)

// ClassifyAssetsForTask는 ids를 own/source/foreign으로 분류함. 조회 실패 시 오류를 반환하며,
// 호출자가 실패 정책을 결정합니다(게이트는 정상 작업이 모두 막히지 않도록 fail-open을 권장하되 로그를 남김).
func (s *AssetStore) ClassifyAssetsForTask(taskID int64, ids []int64) (own, source, foreign []int64, err error) {
	if len(ids) == 0 {
		return nil, nil, nil, nil
	}
	ph := make([]string, len(ids))
	args := make([]any, 0, len(ids)+1)
	args = append(args, taskID)
	for i, id := range ids {
		ph[i] = fmt.Sprintf("$%d", i+2)
		args = append(args, id)
	}
	q := `WITH ` + ownScopeTargetCTE + `, ` + sourceScopeTargetCTE + `
SELECT id,
  CASE
    WHEN id IN (SELECT id FROM own_scope_assets) OR $1::bigint = ANY(task_ids) THEN 'own'
    WHEN id IN (SELECT id FROM source_scope_assets)
      OR EXISTS (SELECT 1
                 FROM unnest(task_ids) u
                 JOIN tasks st ON st.id = u AND st.deleted_at IS NULL
                 JOIN task_relations relation ON relation.source_task_id = st.id
                 WHERE relation.task_id = $1)
      THEN 'source'
    ELSE 'foreign'
  END AS cls
FROM assets WHERE id IN (` + strings.Join(ph, ",") + `)`
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, nil, nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id int64
		var cls string
		if err := rows.Scan(&id, &cls); err != nil {
			return nil, nil, nil, err
		}
		switch AssetScopeClass(cls) {
		case ScopeClassOwn:
			own = append(own, id)
		case ScopeClassSource:
			source = append(source, id)
		default:
			foreign = append(foreign, id)
		}
	}
	return own, source, foreign, rows.Err()
}

// FindForeignAssetForTask는 '자산 삽입/인수' 전에 식별 필드(도메인/IP/URL 접두사)로 역검색:
// 본 작업에 속하지 않고(task_ids에 본 작업 미포함) 본 작업 자체 scope에 없는 기존 자산이 있는지 여부.
// 적중하면 이 삽입이 남의 자산을 이 작업에 몰래 귀속시킨다는 뜻입니다(고객 환경 자산 혼입의 ④계층 취약점),
// 해당 자산의 id와 소속 태스크 ids를 반환하며, 없으면 nil을 반환합니다.
func (s *AssetStore) FindForeignAssetForTask(taskID int64, domains, ips, urls []string) (id int64, ownerTasks string, err error) {
	if len(domains) == 0 && len(ips) == 0 && len(urls) == 0 {
		return 0, "", nil
	}
	if len(domains) > 16 {
		domains = domains[:16]
	}
	if len(ips) > 16 {
		ips = ips[:16]
	}
	if len(urls) > 16 {
		urls = urls[:16]
	}
	q := `WITH ` + ownScopeTargetCTE + `
SELECT a.id, COALESCE(array_to_string(a.task_ids, ','), '')
FROM assets a
WHERE NOT ($1::bigint = ANY(a.task_ids))
  AND a.id NOT IN (SELECT id FROM own_scope_assets)
  AND (
        COALESCE(a.domain,'') = ANY($2::text[])
     OR COALESCE(a.root_domain,'') = ANY($2::text[])
     OR (cardinality($3::text[]) > 0 AND COALESCE(a.ip,'') <> ''
         AND EXISTS (SELECT 1 FROM unnest($3::text[]) u WHERE try_inet(a.ip) = try_inet(u)))
     OR EXISTS (SELECT 1 FROM unnest($4::text[]) u
                WHERE u<>'' AND COALESCE(a.url,'')<>''
                  AND (left(a.url, length(u))=u OR left(u, length(a.url))=a.url))
  )
ORDER BY a.id LIMIT 1`
	err = s.db.QueryRow(q, taskID, domains, ips, urls).Scan(&id, &ownerTasks)
	if err != nil {
		return 0, "", nil // no row → 매칭 없음, 오류로 보지 않음
	}
	return id, ownerTasks, nil
}
