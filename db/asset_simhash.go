package db

import (
	"encoding/json"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// 자산 URL 구조 지문(v0.4.94 경험 계층): 동일 root_domain 아래 「동일 패턴」의 endpoint
// 동일 클러스터로 묶어 변형 분석 의도군이 같은 종류의 엔드포인트를 찾게 함. 지문은 64-bit simhash:
//   - 경로 세그먼트 정규화(숫자→N, 긴 hex→H, UUID→U—— 버전/ID 차이가 유사성을 깨지 않음)
//   - 매개변수 이름 집합(값은 참여하지 않음—같은 매개변수 이름이면 같은 의미 진입점)
//   - title과 content_length 버킷팅(페이지 동형성 약한 신호)
//
// 정규화 전략은 XBOW 자산 클러스터링(SimHash)과 bbot의 URL 유형화 사상에서 착안해 자체 구현.
// 평문 선호: 구조 특징만 취하고 내용은 저장하지 않습니다.

var (
	simNumRE  = regexp.MustCompile(`^\d+$`)
	simHexRE  = regexp.MustCompile(`^[0-9a-fA-F]{8,}$`)
	simUUIDRE = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
)

// simFeatures는 URL의 구조적 특징 token을 추출합니다(가중 의미: 경로 세그먼트 ×3, 파라미터명 ×2, title ×1).
func simFeatures(rawURL, title string, contentLength int64) map[string]int {
	feats := map[string]int{}
	add := func(tok string, w int) { feats[tok] += w }
	u, err := url.Parse(rawURL)
	if err != nil {
		return feats
	}
	add("scheme:"+u.Scheme, 1)
	add("host:"+u.Hostname(), 2)
	for _, seg := range strings.Split(strings.Trim(u.Path, "/"), "/") {
		if seg == "" {
			continue
		}
		switch {
		case simUUIDRE.MatchString(seg):
			add("seg:U", 3)
		case simHexRE.MatchString(seg):
			add("seg:H", 3)
		case simNumRE.MatchString(seg):
			add("seg:N", 3)
		case strings.Contains(seg, "."):
			add("seg:file:"+strings.ToLower(filepathExt(seg)), 3)
		default:
			add("seg:"+strings.ToLower(seg), 3)
		}
	}
	q := u.Query()
	for k := range q {
		add("param:"+strings.ToLower(k), 2)
	}
	tt := strings.ToLower(strings.TrimSpace(title))
	if tt != "" {
		for _, w := range strings.Fields(tt) {
			if len(w) > 2 {
				add("title:"+w, 1)
			}
		}
	}
	switch {
	case contentLength <= 0:
		add("len:0", 1)
	case contentLength < 1024:
		add("len:S", 1)
	case contentLength < 10240:
		add("len:M", 1)
	default:
		add("len:L", 1)
	}
	return feats
}

func filepathExt(name string) string {
	i := strings.LastIndex(name, ".")
	if i < 0 {
		return name
	}
	return name[i+1:]
}

// URLStructureSimhash는 64-bit simhash를 계산합니다: 각 특징 token의 해시를 부호 가중치로 누적하고,
// 최종적으로 비트 단위 부호를 취합니다(>0이면 1).
func URLStructureSimhash(rawURL, title string, contentLength int64) int64 {
	feats := simFeatures(rawURL, title, contentLength)
	if len(feats) == 0 {
		return 0
	}
	var v [64]int
	for tok, w := range feats {
		h := fnv64(tok)
		for bit := 0; bit < 64; bit++ {
			if h&(1<<uint(bit)) != 0 {
				v[bit] += w
			} else {
				v[bit] -= w
			}
		}
	}
	var out int64
	for bit := 0; bit < 64; bit++ {
		if v[bit] > 0 {
			out |= 1 << uint(bit)
		}
	}
	return out
}

// fnv64는 FNV-1a 64bit입니다(의존성 없음, simhash 비트 폴딩에 충분한 분포).
func fnv64(s string) uint64 {
	h := uint64(14695981039346656037)
	for i := 0; i < len(s); i++ {
		h ^= uint64(s[i])
		h *= 1099511628211
	}
	return h
}

// Hamming64는 64-bit 지문의 해밍 거리를 계산합니다.
func Hamming64(a, b int64) int {
	x := uint64(a ^ b)
	n := 0
	for x != 0 {
		x &= x - 1
		n++
	}
	return n
}

// SimhashHex 지문의 16진수 표시(디버깅/목록용).
func SimhashHex(v int64) string {
	return "0x" + strconv.FormatUint(uint64(v), 16)
}

// SimilarHTTPEndpoints는 동일 root_domain 아래에서 simhash 해밍 거리 ≤6인 동종 엔드포인트를 찾습니다
// (변형 분석 의도 패밀리의 후보 소스). 후보 집합은 해당 도메인의 모든 service 자산(유한 집합)입니다.
// Go 메모리에서 거리를 계산합니다; excludeID는 원본 자산을 제외하는 데 사용됩니다.
func (d *DB) SimilarHTTPEndpoints(taskID int64, rootDomain string, simhash int64, excludeID int64, limit int) ([]Asset, error) {
	if d == nil || taskID <= 0 || rootDomain == "" || simhash == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 2
	}
	rows, err := d.Query(`
SELECT id, url, COALESCE(page_title,''), COALESCE(array_to_json(technologies)::text,'[]'), simhash
FROM assets
WHERE root_domain = $1 AND type = 'service' AND simhash <> 0 AND id <> $2
  AND $3 = ANY(task_ids)`,
		rootDomain, excludeID, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	type cand struct {
		a    Asset
		dist int
	}
	var cands []cand
	for rows.Next() {
		var a Asset
		var sh int64
		var techJSON string
		if err := rows.Scan(&a.ID, &a.URL, &a.PageTitle, &techJSON, &sh); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		dist := Hamming64(simhash, sh)
		if dist <= 6 {
			cands = append(cands, cand{a, dist})
		}
	}
	for i := 0; i < len(cands); i++ {
		for j := i + 1; j < len(cands); j++ {
			if cands[j].dist < cands[i].dist {
				cands[i], cands[j] = cands[j], cands[i]
			}
		}
	}
	out := make([]Asset, 0, limit)
	for _, c := range cands {
		if len(out) >= limit {
			break
		}
		out = append(out, c.a)
	}
	return out, nil
}

// SimilarTechEndpoints는 동일 작업 범위에서 이 finding 자산과 기술 스택을 공유하는
// endpoint/service/app(변형 2.0의 두 번째 후보 출처, v0.9.86). SimHash는 오직
// 'URL 구조 동일 패턴', 기술 스택 교집합은 '같은 컴포넌트지만 구조가 다른' 동일 출처 구현을 포괄합니다.
func (d *DB) SimilarTechEndpoints(taskID int64, techs []string, excludeID int64, limit int) ([]Asset, error) {
	if d == nil || taskID <= 0 || len(techs) == 0 {
		return nil, nil
	}
	if limit <= 0 {
		limit = 2
	}
	rows, err := d.Query(`
SELECT id, COALESCE(url,''), COALESCE(page_title,''), COALESCE(array_to_json(technologies)::text,'[]')
FROM assets
WHERE $1 = ANY(task_ids) AND id <> $2
  AND type IN ('endpoint','service','app')
  AND technologies && $3::text[]
ORDER BY (COALESCE(url,'') <> '') DESC, id DESC
LIMIT $4`, taskID, excludeID, techs, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Asset{}
	for rows.Next() {
		var a Asset
		var techJSON string
		if err := rows.Scan(&a.ID, &a.URL, &a.PageTitle, &techJSON); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(techJSON), &a.Technologies)
		out = append(out, a)
	}
	return out, rows.Err()
}

// derefI64는 *int64를 안전하게 역참조합니다(nil=0).
func derefI64(p *int64) int64 {
	if p == nil {
		return 0
	}
	return *p
}
