package vulnintel

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"strings"
	"time"
)

// '최근 고위험 패스트트랙': **막 공개된 고위험 취약점**을 최대한 빨리 인텔리전스 라이브러리로 보내는 전용 경로입니다.
//
// ## 왜 필요한가
//
// 메인 동기화는 NVD의 lastModifiedDate 윈도(≤120일)로 진행하고, 커서는 윈도에 따라 전진하며 한 라운드
// MaxRuntime으로는 끝까지 훑을 수 없습니다. 이 구조는 「과거 디렉터리 보완」에는 맞지만, 「방금 터져 나온
// 취약점」은 틀렸습니다—어제 공개된 CRITICAL 한 건은 메인 동기화 커서가 해당 창까지 올라가야 합니다.
// 그제서야 DB에 저장됩니다.
//
// 2026-10-22의 실측이 이를 입증했고, 두 번째 문제도 드러냈습니다:
//
//	CVE-2026-109618(2026-10-21 공개, CRITICAL, PHP → RCE)
//	CVE-2026-109619(2026-10-21 공개, CRITICAL, PHP → RCE)
//
// 두 건 모두 **어제** 공개되었으며, NVD에 이미 전체 기록(설명, 참조 링크, GHSA advisory,
// Wiz 분석 블로그는 다 있지만: 메인 동기화가 아직 그 윈도에 도달하지 못함 → DB에 없음; 게다가 그것들의
// **영향받는 버전 범위가 비어 있음**(cpe:2.3:a:php:php:*:*:*:*:*:*:*:*:*) — NVD는 아직
// 채우는 것은 동기화되었더라도 대상 PHP 버전이 영향을 받는지 판단할 수 없음을 의미합니다.
//
// 패스트 패스가 두 가지를 해결합니다:
//  1. **시효성**: publishedDate 기준 작은 윈도로 「방금 공개된」 항목을 가져와 CVSS≥9.0 또는
//     CISA KEV, 수십 분 내에 DB에 반영;
//  2. **버전 미정 사항이 보이도록**: 버전 범위가 빠졌을 때 **'영향 없음'으로 판정할 수 없습니다** — 명시적으로 표시해야 합니다
//     '버전 미정'으로, 모델이 이 컴포넌트를 시도해볼 가치가 있음을 알게 한다(VersionRangeUndetermined 참고).
//
// ## 메인 동기화와의 관계
//
// - **vuln_cves 테이블 공유**: agent가 같은 DB를 조회하므로 두 번째 조회 진입점이 필요 없음.
// - **커서 독립**(fastLaneSyncSource ≠ "nvd"): 빠른 채널이 푸시하는 것은 publishedDate
//   커서로서, 메인 동기화의 lastModified 커서를 밀어내면 안 됩니다.
// - **창 중첩**(fastLaneOverlapHours): NVD 측은 새 레코드 인덱싱에 지연이 있어 중첩하지 않음
//   누락됩니다.
// - **페이지네이션 상한**: 한 라운드에서 다 가져오지 못하면 다음 라운드에서 이어감(커서는 윈도우 단위로 진행), 무리하지 않음.

const (
	// fastLaneSyncSource는 빠른 채널의 커서 key입니다(vuln_sync_state.source에 존재).
	//
	// 반드시 독립된 값이어야 한다: 메인 동기화는 "nvd"로 lastModified 커서를 기록하며, 둘의 의미는 다르다
	// (하나는 '언제 변경됐는지', 다른 하나는 '언제 공개됐는지')이며, 커서 하나를 공유합니다
	// 그중 한 체인의 진행 상황을 흐트러뜨립니다.
	fastLaneSyncSource = "nvd_fastlane"

	// fastLaneMinWindowDays는 빠른 채널 창의 하한(일)입니다.
	//
	// 7은 감으로 정한 게 아니다: 실측(2026-10-22, 프록시 경유) **1~3일 publishedDate 윈도우
	// 타임아웃될 수 있음**（NVD는 방금 게시된 레코드를 아직 인덱싱 중이라 조회가 느림）, 7일 창 24513건
	// 17초면 완료됩니다. 창이 더 작으면 → 가져올 수 없고, 창이 더 크면 → 느리고 데이터가 중복됩니다.
	fastLaneMinWindowDays = 7

	// fastLaneOverlapHours는 인접한 두 라운드 윈도우가 겹치는 시간(시간)입니다.
	//
	// NVD는 방금 공개된 기록에 인덱싱 지연이 있습니다—방금 공개된 CVE는 처음 가져올 때 아직 조회되지 않을 수 있습니다
	// 미만. 24시간 겹침은 실측에서 NVD 자체의 lastModified 증분 창에 사용된 값이며,
	// 여기서는 하한 12시간을 적용한다: CRITICAL 한 건을 놓치는 대가가 조금 더 가져오는 것보다 훨씬 크다.
	fastLaneOverlapHours = 12

	// fastLanePageSize는 빠른 채널의 페이지당 항목 수입니다.
	//
	// 실측: publishedDate 차원에서 단일 페이지 2000건은 타임아웃됩니다(60s 클라이언트 타임아웃),
	// 1000이 더 안정적입니다. 주 동기화가 2000을 쓰는 것은 lastModified 창 기준이고 데이터 분포가 달라서입니다.
	fastLanePageSize = 1000

	// fastLaneMaxPagesPerRun은 한 번 실행당 최대 페이지 수입니다.
	//
	// 상한은 '한 라운드를 다 차지하지 않도록' 하기 위함입니다: 빠른 채널의 가치는 적시성에 있으므로 메인 동기화와 경쟁하면 안 됩니다.
	// 시간 예산. 다 가져오지 못하면 커서를 남겨 다음 라운드에 이어서 진행합니다.
	fastLaneMaxPagesPerRun = 20
)

// VersionRangeUndetermined는 특정 CVE의 영향받는 버전 범위가 '미확인'인지 판단합니다.
//
// 현상(2026-10-22 실측): 새로 공개된 CVE에 대해 NVD는 흔히 ...만 제공
// `cpe:2.3:a:php:php:*:*:*:*:*:*:*:*`——버전 자리는 `*`이며, 아무것도 없습니다
// versionStart/versionEnd 필드. 이때 **대상 버전이 영향을 받지 않는다**고 판정하면 **안 됩니다**.
//
// 「확인됨」으로 판정하는 두 가지 형태:
//  1. criteria의 버전 자리는 구체적인 버전입니다(고정 버전 제품, 예: 1.2.3);
//  2. Ranges에 명확한 시작/끝 경계가 있습니다(예: 2.4.49 ~ <2.4.50).
func VersionRangeUndetermined(c CVE) bool {
	// 구조화된 구간 있음 → 확인됨.
	for _, r := range c.Ranges {
		if r.StartIncluding != "" || r.StartExcluding != "" ||
			r.EndIncluding != "" || r.EndExcluding != "" {
			return false
		}
	}
	// criteria에 *가 아닌 버전 자리가 있으면 → 확인됨(고정 버전).
	for _, crit := range c.Criteria {
		if cpeVersionPinned(crit) {
			return false
		}
	}
	// criteria가 전혀 없음 → 영향을 받는 범위도 알 수 없음.
	if len(c.Criteria) == 0 {
		return true
	}
	return true
}

// cpeVersionPinned는 CPE의 버전 필드가 구체 버전인지(* 또는 -가 아닌지) 판단한다.
func cpeVersionPinned(criteria string) bool {
	if !strings.HasPrefix(criteria, "cpe:2.3:") {
		return false
	}
	parts := splitUnescapedColons(criteria)
	// cpe:2.3:<part>:<vendor>:<product>:<version>:...
	// 분할 후: parts[0]=cpe, [1]=2.3, [2]=part, [3]=vendor, [4]=product,
	// [5]=version(cpeVendorProduct의 인덱스 규칙과 일치).
	if len(parts) < 6 {
		return false
	}
	v := parts[5]
	return v != "" && v != "*" && v != "-"
}

// VersionUndeterminedNote는 '버전 미정'일 때의 안내 문구입니다.
//
// 표현이 중요합니다: 반드시 '**영향을 받지 않는다는 뜻은 아님**'을 명확히 해야 합니다. 그렇지 않으면 모델이 '버전 범위 알 수 없음'을
// 「버전이 영향 범위에 없음」으로 읽고 바로 건너뜁니다——신규 공개 CVE에서 가장 쉽게 놓치는 부분입니다.
func VersionUndeterminedNote() string {
	return "영향받는 버전 범위 미확인(NVD 아직 입력되지 않음): 대상 버전이 영향을 받지 않는다는 뜻은 아닙니다," +
		"「해당 구성 요소에 최근 고위험 취약점이 있음」으로 처리하세요——제조사 advisory(refs의 GHSA/)를 확인하세요" +
		"보안 공지) 영향을 받는 버전과 수정 버전을 확인한 후 검증 여부를 결정하세요."
}

// FastLaneConfig는 패스트 레인의 구성입니다.
type FastLaneConfig struct {
	// ProxyURL은 외부 연결 프록시(빈 값 = 직접 연결).
	ProxyURL string
	// NvdAPIKey는 NVD 속도 제한 한도를 높입니다(선택 사항).
	NvdAPIKey string
	// WindowDays는 되돌아보기 창(일)이다. fastLaneMinWindowDays보다 작으면 하한으로 올려진다.
	WindowDays int
	// MaxRuntime은 단일 라운드의 벽시계(wall-clock) 상한입니다.
	MaxRuntime time.Duration
	// PageDelay는 페이지 간격입니다(NVD 익명 접근 속도 제한은 약 5회/30s).
	PageDelay time.Duration
}

// FastLaneResult는 한 라운드의 패스트레인 결과이다.
type FastLaneResult struct {
	// Scanned는 이번 라운드에서 스캔한 레코드 수입니다(가져온 전체이며, 저장된 것만이 아님).
	Scanned int
	// Stored는 이번 라운드에 저장된 건수(고위험 판정 통과).
	Stored int
	// KEVStored는 그중 CISA KEV의 항목 수입니다.
	KEVStored int
	// VersionUndetermined은 저장된 레코드에서 「버전 미정」인 건수입니다.
	VersionUndetermined int
	// Cursor는 이번 라운드 종료 시점의 커서입니다(다음에 여기서 이어감).
	Cursor string
	// Truncated가 true이면 이번 라운드가 페이지 수/시간 한도 때문에 완료되지 않았음을 의미합니다(커서는 유지됨).
	Truncated bool
}

// RunFastLane pulls recently-published critical CVEs and stores them.
//
// 흐름: publishedDate 기준 작은 윈도로 페이지 조회 → 고위험 필터링 → DB 저장(UpsertCVE 재사용,
// 같은 테이블과 같은 CPE 인덱스 사용) → 커서 진행.
//
// 기본 동기화와의 차이는 두 가지뿐입니다: 조회 차원(publishedDate vs lastModifiedDate)과
// 필터링(고위험만 vs 전부 수집). **새 테이블 추가 없음, 새 agent 도구 진입점 추가 없음**—agent 측
// 여전히 같은 DB를 조회하며, '최근 고위험' 쿼리가 하나 더 추가될 뿐입니다.
func RunFastLane(ctx context.Context, st *Store, cfg FastLaneConfig) (FastLaneResult, error) {
	var res FastLaneResult
	client, err := NewNvdClient(cfg.NvdAPIKey, cfg.ProxyURL)
	if err != nil {
		return res, err
	}
	state, err := st.GetSyncState(ctx, fastLaneSyncSource)
	if err != nil {
		return res, err
	}

	now := time.Now()
	windowDays := cfg.WindowDays
	if windowDays < fastLaneMinWindowDays {
		windowDays = fastLaneMinWindowDays
	}
	// 커서는 '지난번에 어디까지 가져왔는가'입니다. 커서 없음 → windowDays 전부터 시작; 커서 있음 → 부터
	// 커서를 overlap시간 앞으로 이동합니다(중복, NVD 인덱스 지연으로 인한 기록 누락 방지).
	from := now.AddDate(0, 0, -windowDays)
	if state.Cursor != "" {
		if t, e := time.Parse(time.RFC3339, state.Cursor); e == nil {
			from = t.Add(-time.Duration(fastLaneOverlapHours) * time.Hour)
		}
	}

	deadline := time.Now().Add(cfg.MaxRuntime)
	pages := 0
	for winStart := from; winStart.Before(now); {
		winEnd := winStart.AddDate(0, 0, windowDays)
		if winEnd.After(now) {
			winEnd = now
		}
		startIndex := 0
		for {
			if pages >= fastLaneMaxPagesPerRun {
				res.Truncated = true
				break
			}
			if !deadline.IsZero() && time.Now().After(deadline) {
				res.Truncated = true
				break
			}
			page, err := client.FetchPublished(ctx, startIndex, fastLanePageSize, winStart, winEnd)
			if err != nil {
				// 윈도우가 당겨지지 않음(NVD 측 간헐적 타임아웃)은 실패가 아님: 커서 유지, 다음 라운드 재시도.
				log.Printf("[vulnintel] 고속 채널 윈도우 %s의 %d번째 페이지 실패: %v",
					winStart.Format("2006-01-02"), startIndex, err)
				break
			}
			if len(page.Vulnerabilities) == 0 {
				break
			}
			pages++
			for _, w := range page.Vulnerabilities {
				res.Scanned++
				c, ok := ToCVE(w)
				if !ok {
					continue
				}
				score, _, _ := pickScore(w.CVE.Metrics)
				// KEV 표시는 이번 라운드에서 확인하지 않습니다(KEV에는 별도의 동기화 소스가 있음), 점수만 봅니다.
				if !isRecentCritical(score, false) {
					continue
				}
				if err := st.UpsertCVE(ctx, c); err != nil {
					log.Printf("[vulnintel] 빠른 채널 저장 %s 실패: %v", c.ID, err)
					continue
				}
				res.Stored++
				// '버전 미정'은 **두 소스 병합**으로 판정합니다: NVD에 구간이 없으면 미정으로 보지 않습니다,
				// GHSA에 이미 범위가 보강된 경우(HasVersionRange는 DB 저장 후의
				// 실제 상태(GHSA가 보충한 항목 포함)라면 이 항목의 버전 범위는 알려져 있습니다.
				//
				// NVD의 VersionRangeUndetermined(c)만 보면 「GHSA가 이미
				// 「구간 보완」 취약점도 보류로 간주—그것이 바로 M10이 고칠 문제.
				if VersionRangeUndetermined(c) && !st.HasVersionRange(ctx, c.ID) {
					res.VersionUndetermined++
				}
			}
			startIndex += fastLanePageSize
			if startIndex >= page.TotalResults {
				break
			}
			// 페이지 간격은 여기서 기다리지 않습니다—NvdClient.fetch의 **공유 속도 제한 게이트**가 이미
			// 통합 제어(메인 동기화와 패스트 채널이 할당량을 공유, ratelimit.go 참조). 여기서 더 대기
			// 한 번에 속도를 절반으로 줄이는 것과 같습니다.
		}
		if res.Truncated {
			break
		}
		// 윈도우 완료 → 커서가 윈도우 끝으로 전진.
		state.Cursor = winEnd.UTC().Format(time.RFC3339)
		state.TotalSynced += int64(res.Stored)
		state.LastError = ""
		if err := st.SaveSyncState(ctx, state); err != nil {
			return res, err
		}
		res.Cursor = state.Cursor
		winStart = winEnd
	}
	if res.Cursor == "" {
		res.Cursor = state.Cursor
	}
	if res.Truncated {
		// 다 가져오지 못함: 커서는 현재 창 시작점에 남고, 다음 라운드는 거기서 이어집니다(겹침 추가).
		state.Cursor = from.UTC().Format(time.RFC3339)
		state.LastError = "패스트 채널이 이번 라운드에서 다 가져오지 못함(페이지 수 또는 시간 상한), 커서는 보존됨"
		if err := st.SaveSyncState(ctx, state); err != nil {
			return res, err
		}
		res.Cursor = state.Cursor
	}
	return res, nil
}

// RecentCriticalHits는 '최근 고위험 취약점' 조회 결과입니다.
type RecentCriticalHits struct {
	CVEID    string  `json:"cve_id"`
	Severity string  `json:"severity"`
	Score    float64 `json:"cvss_score"`
	KEV      bool    `json:"kev"`
	Title    string  `json:"title"`
	// Published는 ISO 날짜 문자열입니다.
	Published string `json:"published"`
	// VersionUndetermined가 true이면 NVD에 아직 영향받는 버전 범위가 입력되지 않았음을 의미한다.
	VersionUndetermined bool `json:"version_undetermined"`
	// Products는 영향을 받는 제품(vendor/product 형태)입니다.
	Products []string `json:"products"`
}

// SearchRecentCritical returns recently published critical CVEs.
//
// SearchVulns와의 차이: SearchVulns는 **컴포넌트** 기준으로 조회(제품명 → CVE)하고, 이 항목은
// **시간** 조회(최근 공개된 고위험)이므로 worker는 '방금 PHP 자산을 스캔함'일 때
// 「최근 PHP에 어떤 고위험 취약점이 생겼는지」를 직접 묻고, 어떤 CVE 번호를 조회해야 하는지 미리 알 필요가 없습니다.
//
// days는 조회 기간(일)을 제한합니다(기본 7일, 0 = 기본값 사용). limit 상한은 100입니다.
func (s *Store) SearchRecentCritical(ctx context.Context, days, limit int) ([]RecentCriticalHits, error) {
	if days <= 0 {
		days = 7
	}
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	rows, err := s.db.QueryContext(ctx, `
SELECT c.cve_id, c.severity, COALESCE(c.cvss_score,0), c.kev,
       COALESCE(c.published_at::text,''), COALESCE(c.title,''),
       COALESCE(c.cpe_criteria::text,'[]')
  FROM vuln_cves c
 WHERE c.published_at > now() - ($1 || ' days')::interval
   AND (c.kev = true OR COALESCE(c.cvss_score,0) >= $2)
 ORDER BY c.kev DESC, c.cvss_score DESC NULLS LAST, c.published_at DESC
 LIMIT $3`, fmt.Sprint(days), recentCriticalScoreThreshold, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []RecentCriticalHits{}
	for rows.Next() {
		var h RecentCriticalHits
		var criteria string
		if err := rows.Scan(&h.CVEID, &h.Severity, &h.Score, &h.KEV,
			&h.Published, &h.Title, &criteria); err != nil {
			return nil, err
		}
		h.Products = productsFromCriteria(criteria)
		h.VersionUndetermined = len(h.Products) > 0 && allCriteriaUnpinned(criteria)
		out = append(out, h)
	}
	return out, rows.Err()
}

// productsFromCriteria는 cpe_criteria JSON 배열에서 vendor/product 형태를 추출합니다.
func productsFromCriteria(criteriaJSON string) []string {
	var crits []string
	if err := json.Unmarshal([]byte(criteriaJSON), &crits); err != nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	for _, c := range crits {
		v, p, ok := cpeVendorProduct(c)
		if !ok || p == "" {
			continue
		}
		key := p
		if v != "" {
			key = v + "/" + p
		}
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, key)
	}
	return out
}

// allCriteriaUnpinned은 criteria 배열의 버전 자리가 모두 *인지 판단합니다(버전 미정).
func allCriteriaUnpinned(criteriaJSON string) bool {
	var crits []string
	if err := json.Unmarshal([]byte(criteriaJSON), &crits); err != nil {
		return true
	}
	if len(crits) == 0 {
		return true
	}
	for _, c := range crits {
		if cpeVersionPinned(c) {
			return false
		}
	}
	return true
}
