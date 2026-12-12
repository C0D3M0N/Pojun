package eval

// 지식베이스 검색 평가.
//
// 기존 eval 패키지는 “작업이 예상 취약점을 맞혔는지”를 평가합니다; 여기서는 “kb_search가 ...을 가져올 수 있는지”를 평가합니다
// 올바른 항목을 상위 K에 배치”. 두 기준이 달라 별도 유형으로 만들고 Scenario/ScoreTask를 오염시키지 않습니다.
// 순수 Go, 읽기 전용; 평가 모드에서는 검색 로그를 기록하지 않습니다(Search는 NoLog를 인식).
//
// 내장 샘플은 이 저장소에서 패키지로 함께 배포되는 3개의 kb-pack(Web/API, Java 미들웨어, 클라우드/K8s)에만 의존합니다.
// 쿼리와 기대 제목은 모두 코드에 하드코딩되어 있으며, 외부 네트워크에 접근하지 않고 DB의 기존 id에 의존하지 않는다.

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// GoldenQuery는 수동/반자동으로 레이블링된 검색 쿼리이다. ExpectedIDs와 ExpectedTitles
// 최소한 하나를 제공합니다: 전자는 고정 라이브러리 기준선에, 후자는 배포 간(id 불안정) 내장 샘플에 사용합니다.
type GoldenQuery struct {
	ID             string   `json:"id"`
	Query          string   `json:"query"`
	ExpectedIDs    []int64  `json:"expected_ids,omitempty"`
	ExpectedTitles []string `json:"expected_titles,omitempty"`
	K              int      `json:"k,omitempty"`
	Note           string   `json:"note,omitempty"`
}

func (q GoldenQuery) expectedCount() int {
	if len(q.ExpectedIDs) > 0 {
		return len(q.ExpectedIDs)
	}
	return len(q.ExpectedTitles)
}

// KBSearcher는 평가에 필요한 최소 검색 인터페이스이며, *db.KBStore가 직접 충족함.
type KBSearcher interface {
	Search(db.KBSearchQuery) ([]*db.KBSearchHit, error)
}

// RetrievalMetrics는 쿼리 집합의 집계 지표입니다.
type RetrievalMetrics struct {
	Queries      int       `json:"queries"`
	RecallAt5    float64   `json:"recall_at_5"`
	MRRAt10      float64   `json:"mrr_at_10"`
	NDCGAt10     float64   `json:"ndcg_at_10"`
	NoResultRate float64   `json:"no_result_rate"`
	P95LatencyMS float64   `json:"p95_latency_ms"`
	StartedAt    time.Time `json:"started_at"`
	FinishedAt   time.Time `json:"finished_at"`
}

// LoadGoldenQueries는 JSONL을 읽습니다(한 줄에 하나). 빈 줄과 # 주석은 건너뜁니다.
func LoadGoldenQueries(path string) ([]GoldenQuery, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []GoldenQuery
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		var q GoldenQuery
		if err := json.Unmarshal([]byte(text), &q); err != nil {
			return nil, fmt.Errorf("golden line %d: %w", line, err)
		}
		if strings.TrimSpace(q.Query) == "" || q.expectedCount() == 0 {
			continue
		}
		if q.K <= 0 {
			q.K = 10
		}
		out = append(out, q)
	}
	return out, sc.Err()
}

// WriteGoldenQueries는 JSONL을 작성한다(베이스라인 구축용).
func WriteGoldenQueries(path string, queries []GoldenQuery) error {
	var b strings.Builder
	for _, q := range queries {
		raw, _ := json.Marshal(q)
		b.Write(raw)
		b.WriteByte('\n')
	}
	return os.WriteFile(path, []byte(b.String()), 0o644)
}

// BuildGoldenFromKB는 approved 항목의 제목으로 “자기 점검 쿼리”를 생성한다. 이것은 기준선이며, 다음이 아니다
// 수동 골든셋: '제목에서 자신을 다시 조회'의 하한을 측정함.
func BuildGoldenFromKB(ctx context.Context, kb *db.KBStore, limit int) ([]GoldenQuery, error) {
	if limit <= 0 || limit > 500 {
		limit = 120
	}
	var out []GoldenQuery
	page := 1
	for len(out) < limit {
		entries, total, err := kb.List(db.KBFilter{Status: db.KBStatusApproved}, page, 100)
		if err != nil {
			return nil, err
		}
		if len(entries) == 0 {
			break
		}
		for _, e := range entries {
			title := strings.TrimSpace(e.Title)
			if title == "" {
				continue
			}
			out = append(out, GoldenQuery{
				ID:          fmt.Sprintf("kb-%d", e.ID),
				Query:       title,
				ExpectedIDs: []int64{e.ID},
				K:           10,
				Note:        "title-derived baseline",
			})
			if len(out) >= limit {
				break
			}
		}
		if page*100 >= total {
			break
		}
		page++
	}
	_ = ctx
	return out, nil
}

// EvaluateQueries는 항목별로 검색하고 Recall@5 / MRR@10 / nDCG@10을 계산한다.
// ExpectedTitles와 매칭된 제목은 소문자 및 공백 축약으로 비교하며, ExpectedIDs가 우선입니다.
func EvaluateQueries(ctx context.Context, searcher KBSearcher, queries []GoldenQuery) RetrievalMetrics {
	m := RetrievalMetrics{Queries: len(queries), StartedAt: time.Now()}
	if len(queries) == 0 {
		m.FinishedAt = time.Now()
		return m
	}
	var recall, mrr, ndcg float64
	var noResult int
	latencies := make([]float64, 0, len(queries))
	for _, q := range queries {
		start := time.Now()
		hits, err := searcher.Search(db.KBSearchQuery{Query: q.Query, Limit: 10, NoLog: true})
		latencies = append(latencies, float64(time.Since(start).Milliseconds()))
		if err != nil || len(hits) == 0 {
			noResult++
			continue
		}
		relevant := make([]bool, len(hits))
		idSet := map[int64]bool{}
		for _, id := range q.ExpectedIDs {
			idSet[id] = true
		}
		titleSet := map[string]bool{}
		for _, t := range q.ExpectedTitles {
			titleSet[normGoldenTitle(t)] = true
		}
		for i, h := range hits {
			if idSet[h.ID] || titleSet[normGoldenTitle(h.Title)] {
				relevant[i] = true
			}
		}
		expectedN := q.expectedCount()
		recall += recallAtK(relevant, expectedN, 5)
		mrr += reciprocalRank(relevant, 10)
		ndcg += ndcgAtK(relevant, expectedN, 10)
	}
	n := float64(len(queries))
	m.RecallAt5 = recall / n
	m.MRRAt10 = mrr / n
	m.NDCGAt10 = ndcg / n
	m.NoResultRate = float64(noResult) / n
	m.P95LatencyMS = percentile(latencies, 0.95)
	m.FinishedAt = time.Now()
	_ = ctx
	return m
}

func normGoldenTitle(s string) string {
	return strings.ToLower(strings.Join(strings.Fields(s), " "))
}

func recallAtK(relevant []bool, expectedN, k int) float64 {
	if expectedN == 0 {
		return 0
	}
	hit := 0
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			hit++
		}
	}
	if hit > expectedN {
		hit = expectedN
	}
	return float64(hit) / float64(expectedN)
}

func reciprocalRank(relevant []bool, k int) float64 {
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			return 1 / float64(i+1)
		}
	}
	return 0
}

func ndcgAtK(relevant []bool, expectedN, k int) float64 {
	dcg := 0.0
	for i, rel := range relevant {
		if i >= k {
			break
		}
		if rel {
			dcg += 1 / log2(float64(i+2))
		}
	}
	ideal := 0.0
	for i := 0; i < expectedN && i < k; i++ {
		ideal += 1 / log2(float64(i+2))
	}
	if ideal == 0 {
		return 0
	}
	return dcg / ideal
}

func log2(v float64) float64 {
	if v <= 0 {
		return 1
	}
	return math.Log2(v)
}

func percentile(values []float64, p float64) float64 {
	if len(values) == 0 {
		return 0
	}
	cp := append([]float64(nil), values...)
	sort.Float64s(cp)
	// 최근 순위법(nearest-rank): P95 of 5 = 최댓값. floor 대신 ceil 사용,
	// 소규모 샘플이 P95를 실제보다 더 좋은 분위수로 보고하는 것을 방지합니다.
	idx := int(math.Ceil(p*float64(len(cp)))) - 1
	if idx < 0 {
		idx = 0
	}
	if idx >= len(cp) {
		idx = len(cp) - 1
	}
	return cp[idx]
}

// BuiltinGoldenQueries는 바이너리와 함께 배포되는 검색 회귀 샘플로, 게시된 3개를 커버합니다
// kb-pack의 중국어 장문, 영어 컴포넌트명, 클라우드 메타데이터 시나리오. 기대 제목은 패키지 내 제목과 반드시 일치해야 합니다.
// 완전 일치(대소문자/공백 정규화 후 비교); 패키지가 임포트되지 않았을 때 해당 쿼리는 무결과율에 집계됩니다.
func BuiltinGoldenQueries() []GoldenQuery {
	return []GoldenQuery{
		{ID: "web-jwt", Query: "JWT alg none kid 주입 약한 키", ExpectedTitles: []string{"JWT 테스트: alg/none, kid 주입 및 약한 키"}},
		{ID: "web-idor", Query: "권한 우회 IDOR 이중 신원 A/B 매트릭스", ExpectedTitles: []string{"IDOR/권한 초과 A/B 이중 신원 매트릭스"}},
		{ID: "web-graphql", Query: "GraphQL introspection 일괄 쿼리", ExpectedTitles: []string{"GraphQL introspection 및 배치 쿼리 남용"}},
		{ID: "web-race", Query: "쿠폰 동시성 경쟁 상태 재고", ExpectedTitles: []string{"경쟁 조건: 쿠폰/출금/재고"}},
		{ID: "web-ssrf", Query: "SSRF 클라우드 메타데이터 169.254.169.254 자격 증명", ExpectedTitles: []string{"SSRF 클라우드 메타데이터 검증(AWS/GCP/알리바바 클라우드)"}},
		{ID: "java-shiro", Query: "Shiro rememberMe 역직렬화 deleteMe", ExpectedTitles: []string{"Shiro rememberMe 역직렬화: 식별과 경계"}},
		{ID: "java-log4j", Query: "Log4j2 JNDI OOB User-Agent", ExpectedTitles: []string{"Log4j2 JNDI: 진입점 열거 및 OOB"}},
		{ID: "java-nacos", Query: "Nacos 미인증 기본 token 키", ExpectedTitles: []string{"Nacos 무인증/기본 token 키"}},
		{ID: "java-actuator", Query: "Spring Boot Actuator heapdump 포렌식", ExpectedTitles: []string{"Spring Boot Actuator: env/heapdump 포렌식"}},
		{ID: "cloud-imds", Query: "AWS IMDS 자격 증명 체인 역할 STS", ExpectedTitles: []string{"AWS IMDS 자격 증명 체인 검증"}},
		{ID: "cloud-s3", Query: "S3 버킷 익명 객체 나열", ExpectedTitles: []string{"AWS S3 버킷 구성 오류 검증"}},
		{ID: "cloud-k8s", Query: "K8s API Server 익명 RBAC 탐지", ExpectedTitles: []string{"K8s API Server 익명/RBAC 프로빙"}},
	}
}
