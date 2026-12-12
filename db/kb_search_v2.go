package db

// 지식 검색 v2: 어휘(FTS) + 구조화된 facets + 사용 사전확률의 3경로 RRF.
//
// 왜 pg_trgm/벡터를 쓰지 않는가: 라이브러리 규모는 수백~수천 수준이고, 명령/태그/본문에서 가장 가치 있는 것은
// “원어 적중”; 먼저 commands/tags를 search_text에 포함한 뒤 built-in simple 사전을 사용합니다.
// tsvector 매칭으로 이미 대부분의 시나리오를 커버할 수 있다. 벡터는 평가에서 이점이 입증된 뒤 추가한다.
//
// 중국어는 바이그램 단위로 search_text(kbTokenize)에 기록되므로 「중국어 긴 문장」도 검색 가능합니다:
// 쿼리를 겹치는 bigram으로 나눈 뒤 OR로 조합해 pg의 중국어 분절 확장에 의존하지 않습니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode/utf8"
)

// Search는 agent 검색 진입점입니다: 기본값 auto(v2 실패/0건 적중 시 legacy로 폴백).
// 로그는 최종 결과를 받은 뒤 한 번만 기록해, v2 0 적중 + legacy 적중 시
// 제로 결과율은 100%로 기록됩니다.
func (s *KBStore) Search(q KBSearchQuery) ([]*KBSearchHit, error) {
	started := time.Now()
	mode := strings.ToLower(strings.TrimSpace(q.Mode))
	query := strings.TrimSpace(q.Query)
	if mode == "legacy" {
		hits, err := s.searchLegacy(q)
		if err != nil {
			return nil, err
		}
		if !q.NoLog {
			s.logRetrieval(q, query, len(hits), hits,
				int(time.Since(started).Milliseconds()), "legacy")
		}
		return hits, nil
	}
	hits, candidates, err := s.searchV2(q)
	chosen := "v2"
	if err != nil || (len(hits) == 0 && query != "") {
		// 기존/동기화 행의 search_text가 비어 있으면 v2는 0건 적중합니다; 먼저 legacy로 폴백하고,
		// 시작 백필이 완료된 후에 v2로 진행합니다. "비어 있지 않은 행이 하나 있다"는 것만으로 판단하면 안 됩니다.
		var legacy []*KBSearchHit
		legacy, err = s.searchLegacy(q)
		if err != nil {
			return nil, err
		}
		hits, candidates, chosen = legacy, len(legacy), "legacy"
	}
	if !q.NoLog {
		s.logRetrieval(q, query, candidates, hits,
			int(time.Since(started).Milliseconds()), chosen)
	}
	return hits, nil
}

func (s *KBStore) searchV2(q KBSearchQuery) ([]*KBSearchHit, int, error) {
	if q.Limit <= 0 {
		q.Limit = 8
	}
	if q.Limit > 30 {
		q.Limit = 30
	}
	query := strings.TrimSpace(q.Query)
	if query == "" && len(q.Tags) == 0 && len(q.Products) == 0 &&
		len(q.VulnClasses) == 0 && len(q.CVEIDs) == 0 {
		return []*KBSearchHit{}, 0, nil
	}

	conds, args := kbBaseConds(q)
	lexical, err := s.kbLexicalCandidates(query, conds, args)
	if err != nil {
		return nil, 0, err
	}
	structured, err := s.kbStructuredCandidates(q, conds, args)
	if err != nil {
		return nil, 0, err
	}
	var usage []*KBEntry
	if query == "" {
		usage, err = s.kbUsageCandidates(conds, args)
		if err != nil {
			return nil, 0, err
		}
	}

	type agg struct {
		entry    *KBEntry
		score    float64
		channels []string
	}
	byID := map[int64]*agg{}
	add := func(list []*KBEntry, weight float64, channel string) {
		for i, e := range list {
			a := byID[e.ID]
			if a == nil {
				a = &agg{entry: e}
				byID[e.ID] = a
			}
			a.score += weight / float64(60+i+1)
			a.channels = append(a.channels, channel)
		}
	}
	add(lexical, 1.0, "lexical")
	add(structured, 1.1, "facet")
	add(usage, 0.3, "usage")

	out := make([]*KBSearchHit, 0, len(byID))
	for _, a := range byID {
		// quality는 소폭 boost만 수행하여 '길게 쓰였지만 쓸모없는' 항목이 위로 올라가지 않게 합니다.
		score := a.score * (0.85 + 0.15*clamp01(a.entry.QualityScore))
		out = append(out, &KBSearchHit{
			KBEntry:  a.entry,
			Score:    score,
			Channels: dedupeStrings(a.channels),
			Snippet:  kbSnippet(a.entry, query),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Score != out[j].Score {
			return out[i].Score > out[j].Score
		}
		if out[i].Uses != out[j].Uses {
			return out[i].Uses > out[j].Uses
		}
		return out[i].ID < out[j].ID
	})
	if len(out) > q.Limit {
		out = out[:q.Limit]
	}
	return out, len(lexical) + len(structured) + len(usage), nil
}

func kbBaseConds(q KBSearchQuery) ([]string, []any) {
	var conds []string
	var args []any
	statuses := []string{KBStatusApproved}
	if q.IncludeDraft {
		statuses = append(statuses, KBStatusDraft)
	}
	if q.IncludeDeprecated {
		statuses = append(statuses, KBStatusDeprecated)
	}
	ph := make([]string, 0, len(statuses))
	for _, st := range statuses {
		args = append(args, st)
		ph = append(ph, fmt.Sprintf("$%d", len(args)))
	}
	conds = append(conds, fmt.Sprintf("k.status IN (%s)", strings.Join(ph, ",")))
	for _, l := range q.Layers {
		if !ValidKBLayer(l) {
			continue
		}
		args = append(args, l)
		conds = append(conds, fmt.Sprintf("k.layer = $%d", len(args)))
	}
	for _, tag := range q.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		raw, _ := json.Marshal([]string{tag})
		args = append(args, raw)
		conds = append(conds, fmt.Sprintf("k.tags @> $%d::jsonb", len(args)))
	}
	return conds, args
}

func (s *KBStore) kbLexicalCandidates(query string, conds []string, args []any) ([]*KBEntry, error) {
	tokens := kbTokenize(query)
	if len(tokens) == 0 {
		return nil, nil
	}
	tsq := strings.Join(tokens, " | ")
	args = append(args, tsq, 300)
	sqlText := fmt.Sprintf(`SELECT %s FROM kb_entries k
WHERE %s AND k.search_text <> ''
  AND to_tsvector('simple', k.search_text) @@ to_tsquery('simple', $%d)
ORDER BY ts_rank_cd(to_tsvector('simple', k.search_text), to_tsquery('simple', $%d)) DESC,
         k.uses DESC, k.updated_at DESC
LIMIT $%d`, kbEntryCols, strings.Join(conds, " AND "), len(args)-1, len(args)-1, len(args))
	return s.scanKBEntries(sqlText, args...)
}

func (s *KBStore) kbStructuredCandidates(q KBSearchQuery, conds []string, args []any) ([]*KBEntry, error) {
	if len(q.Products) == 0 && len(q.VulnClasses) == 0 && len(q.CVEIDs) == 0 && q.MinQuality <= 0 {
		return nil, nil
	}
	conds = append([]string{}, conds...)
	args = append([]any{}, args...)
	addFacet := func(col string, values []string) {
		for _, v := range values {
			v = strings.ToLower(strings.TrimSpace(v))
			if v == "" {
				continue
			}
			raw, _ := json.Marshal([]string{v})
			args = append(args, raw)
			conds = append(conds, fmt.Sprintf("k.%s @> $%d::jsonb", col, len(args)))
		}
	}
	addFacet("products", q.Products)
	addFacet("vuln_classes", q.VulnClasses)
	addFacet("cve_ids", q.CVEIDs)
	if q.MinQuality > 0 {
		args = append(args, q.MinQuality)
		conds = append(conds, fmt.Sprintf("k.quality_score >= $%d", len(args)))
	}
	args = append(args, 100)
	sqlText := fmt.Sprintf(`SELECT %s FROM kb_entries k WHERE %s
ORDER BY k.quality_score DESC, k.uses DESC, k.updated_at DESC LIMIT $%d`,
		kbEntryCols, strings.Join(conds, " AND "), len(args))
	return s.scanKBEntries(sqlText, args...)
}

func (s *KBStore) kbUsageCandidates(conds []string, args []any) ([]*KBEntry, error) {
	conds = append([]string{}, conds...)
	args = append([]any{}, args...)
	args = append(args, 50)
	sqlText := fmt.Sprintf(`SELECT %s FROM kb_entries k WHERE %s
ORDER BY k.uses DESC, k.updated_at DESC LIMIT $%d`,
		kbEntryCols, strings.Join(conds, " AND "), len(args))
	return s.scanKBEntries(sqlText, args...)
}

func (s *KBStore) scanKBEntries(query string, args ...any) ([]*KBEntry, error) {
	rows, err := s.db.Query(query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*KBEntry{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, &e)
	}
	return out, rows.Err()
}

func (s *KBStore) logRetrieval(q KBSearchQuery, query string, candidates int, hits []*KBSearchHit, latencyMS int, mode string) {
	ids := make([]int64, 0, len(hits))
	scores := make([]float64, 0, len(hits))
	for _, h := range hits {
		ids = append(ids, h.ID)
		scores = append(scores, h.Score)
	}
	rawIDs, _ := json.Marshal(ids)
	rawScores, _ := json.Marshal(scores)
	filters, _ := json.Marshal(map[string]any{"tags": q.Tags, "layers": q.Layers,
		"products": q.Products, "vuln_classes": q.VulnClasses, "cve_ids": q.CVEIDs})
	actor := strings.TrimSpace(q.Actor)
	if actor == "" {
		// 귀인 필수: 통계가 정상처럼 보이지만 실제로는 전부 비어 있게 만드는 빈 actor 행을 남기느니 unknown을 기록하세요.
		actor = "unknown"
	}
	if strings.TrimSpace(mode) == "" {
		mode = "v2"
	}
	query = utf8Clean(query)
	filters = jsonbClean(filters)
	if _, err := s.db.Exec(`INSERT INTO kb_retrieval_logs
		(actor, task_id, mode, query, tokens, filters, candidates, returned, top_ids, top_scores, latency_ms)
		VALUES ($1, $2, $11, $3, $4::text[], $5::jsonb, $6, $7,
		        (SELECT ARRAY(SELECT jsonb_array_elements_text($8::jsonb)::bigint)),
		        (SELECT ARRAY(SELECT jsonb_array_elements_text($9::jsonb)::real)), $10)`,
		actor, q.TaskID, query, marshalStringArray(kbTokenize(query)), string(filters),
		candidates, len(hits), string(rawIDs), string(rawScores), latencyMS, mode); err != nil {
		// 검색 자체는 이미 반환되었습니다; 로그 쓰기 실패는 귀인에만 영향을 주며, 역으로 검색을 실패하게 해서는 안 됩니다.
		// 하지만 조용히 삼키면 통계가 “정상처럼 보이지만 실제로는 모두 비어” 보이므로 최소한 서버 측 로그 한 줄은 남깁니다.
		log.Printf("[kb] 검색 로그 쓰기 실패 actor=%q task=%d: %v", actor, q.TaskID, err)
	}
}

// BuildKBSearchText는 검색 가능한 필드를 공백으로 구분된 token으로 압축합니다. 제목/설명/태그는 반복 가중치를 주며,
// commands와 detail은 앞 8000자만 가져와 한 항목의 본문이 인덱스를 너무 크게 만들지 않도록 합니다.
func BuildKBSearchText(in KBEntryInput) string {
	var b strings.Builder
	appendTokens := func(text string, repeat int) {
		for i := 0; i < repeat; i++ {
			for _, t := range kbTokenize(text) {
				b.WriteString(t)
				b.WriteByte(' ')
			}
		}
	}
	appendTokens(in.Title, 3)
	appendTokens(in.Description, 2)
	appendTokens(strings.Join(in.Tags, " "), 2)
	for _, c := range in.Commands {
		appendTokens(c, 1)
	}
	appendTokens(firstRunes(in.Detail, 8000), 1)
	appendTokens(strings.Join(in.Products, " "), 2)
	appendTokens(strings.Join(in.VulnClasses, " "), 2)
	appendTokens(strings.Join(in.Platforms, " "), 1)
	appendTokens(strings.Join(in.CVEIDs, " "), 2)
	return strings.TrimSpace(b.String())
}

// ComputeKBQuality는 휴리스틱 품질 점수(0..1)로, 소폭 정렬에만 사용하며 하드 임계값으로 쓰지 않음.
func ComputeKBQuality(in KBEntryInput, uses int, verifiedAt *time.Time) float64 {
	q := 0.15
	q += clamp01(float64(utf8.RuneCountInString(in.Detail)) / 4000 * 0.20)
	q += clamp01(float64(len(in.Commands)) / 3 * 0.20)
	if strings.TrimSpace(in.Source) != "" {
		q += 0.10
	}
	if in.Confidence == KBConfidenceObserved {
		q += 0.10
	} else {
		q += 0.05
	}
	q += clamp01(float64(uses) / 50 * 0.15)
	if verifiedAt != nil {
		q += 0.10
	}
	if in.Status == KBStatusDeprecated {
		q -= 0.25
	}
	if in.Status == KBStatusDraft {
		q -= 0.05
	}
	return clamp01(q)
}

func normalizeKBFacetList(items []string) []string {
	out := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, v := range items {
		v = strings.ToLower(strings.TrimSpace(utf8Clean(v)))
		if v == "" || seen[v] || utf8.RuneCountInString(v) > 120 {
			continue
		}
		seen[v] = true
		out = append(out, v)
		if len(out) >= 64 {
			break
		}
	}
	sort.Strings(out)
	return out
}

var kbCVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)

func inferKBFacets(in KBEntryInput) ([]string, []string, []string, []string) {
	products := in.Products
	classes := in.VulnClasses
	platforms := in.Platforms
	cves := in.CVEIDs
	text := in.Title + " " + in.Description + " " + in.Detail + " " + strings.Join(in.Commands, " ")
	if len(cves) == 0 {
		for _, m := range kbCVERe.FindAllString(text, 16) {
			cves = append(cves, strings.ToUpper(m))
		}
	}
	return normalizeKBFacetList(products), normalizeKBFacetList(classes),
		normalizeKBFacetList(platforms), normalizeKBFacetList(cves)
}

func kbSnippet(e *KBEntry, query string) string {
	tokens := kbTokenize(query)
	if len(tokens) == 0 {
		return ""
	}
	text := e.Description + "\n" + strings.Join(e.Commands, "\n") + "\n" + e.Detail
	lower := strings.ToLower(text)
	pos := -1
	for _, t := range tokens {
		if i := strings.Index(lower, strings.ToLower(t)); i >= 0 {
			// rune 인덱스로 변환한 뒤 슬라이싱한다: 중국어/emoji를 바이트 단위로 자르면 UTF-8이 잘린다,
			// JSON 인코딩 후 U+FFFD가 됩니다.
			pos = utf8.RuneCountInString(lower[:i])
			break
		}
	}
	if pos < 0 {
		return ""
	}
	runes := []rune(text)
	start := pos - 40
	if start < 0 {
		start = 0
	}
	end := start + 160
	if end > len(runes) {
		end = len(runes)
	}
	return strings.TrimSpace(string(runes[start:end]))
}

func dedupeStrings(items []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(items))
	for _, v := range items {
		if seen[v] {
			continue
		}
		seen[v] = true
		out = append(out, v)
	}
	return out
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func firstRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n])
}

// refreshKBDerived는 Patch 후 search_text/quality/facets를 재계산한다(필드가 변경될 수 있음).
func (s *KBStore) refreshKBDerived(ctx context.Context, id int64) (*KBEntry, error) {
	e, err := s.Get(id)
	if err != nil {
		return nil, err
	}
	in := kbInputFromEntry(e)
	in.Products, in.VulnClasses, in.Platforms, in.CVEIDs = inferKBFacets(in)
	search := BuildKBSearchText(in)
	quality := ComputeKBQuality(in, e.Uses, e.VerifiedAt)
	prodJSON, _ := marshalKBStrings(in.Products)
	classJSON, _ := marshalKBStrings(in.VulnClasses)
	platJSON, _ := marshalKBStrings(in.Platforms)
	cveJSON, _ := marshalKBStrings(in.CVEIDs)
	if _, err := s.db.ExecContext(ctx, `UPDATE kb_entries SET search_text=$2, quality_score=$3,
		products=$4::jsonb, vuln_classes=$5::jsonb, platforms=$6::jsonb, cve_ids=$7::jsonb,
		verified_at=CASE WHEN status='approved' AND verified_at IS NULL THEN now() ELSE verified_at END
		WHERE id=$1`, id, search, quality, prodJSON, classJSON, platJSON, cveJSON); err != nil {
		return nil, err
	}
	return s.Get(id)
}

func kbInputFromEntry(e *KBEntry) KBEntryInput {
	return KBEntryInput{
		Title: e.Title, Description: e.Description, Detail: e.Detail,
		Commands: e.Commands, Tags: e.Tags, Layer: e.Layer, Origin: e.Origin,
		Status: e.Status, Confidence: e.Confidence, Source: e.Source,
		Products: e.Products, VulnClasses: e.VulnClasses, Platforms: e.Platforms,
		CVEIDs: e.CVEIDs, License: e.License,
	}
}

// KBWriteFields는 kb_entries에 쓸 때 필요한 파생 필드를 계산함(동기화/가져오기 경로에서 재사용).
func KBWriteFields(in KBEntryInput) (search string, quality float64, products, vulnClasses, platforms, cveIDs []string) {
	products, vulnClasses, platforms, cveIDs = inferKBFacets(in)
	search = BuildKBSearchText(in)
	quality = ComputeKBQuality(in, 0, nil)
	return
}

// BackfillDerived는 search_text가 빈 기존/동기화 항목만 백필하며, 시작 시 비동기로 호출됩니다.
// v2 이전 기록 행이 검색에서 영구히 보이지 않는 것을 방지합니다.
func (s *KBStore) BackfillDerived(ctx context.Context) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM kb_entries WHERE search_text='' ORDER BY id`)
	if err != nil {
		return 0, err
	}
	var ids []int64
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for _, id := range ids {
		// DB 종료/셧다운 시 가능한 한 빨리 빠져나갑니다: 각 건마다 ctx를 한 번씩 확인해 이미 닫힌 연결에 계속 UPDATE하는 것을 피합니다.
		if err := ctx.Err(); err != nil {
			return n, err
		}
		if _, err := s.refreshKBDerived(ctx, id); err != nil {
			return n, err
		}
		n++
	}
	return n, nil
}

// RebuildDerived는 기존 항목의 search_text/quality/facets를 백필(반복 실행 가능).
func (s *KBStore) RebuildDerived(ctx context.Context, dryRun bool, progress func(done, total int)) (int, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM kb_entries ORDER BY id`)
	if err != nil {
		return 0, err
	}
	ids := []int64{}
	for rows.Next() {
		var id int64
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return 0, err
		}
		ids = append(ids, id)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, err
	}
	n := 0
	for i, id := range ids {
		if err := ctx.Err(); err != nil {
			return n, err
		}
		if !dryRun {
			if _, err := s.refreshKBDerived(ctx, id); err != nil {
				return n, err
			}
		}
		n++
		if progress != nil && (i%200 == 0 || i == len(ids)-1) {
			progress(i+1, len(ids))
		}
	}
	return n, nil
}

// searchLegacy는 v2 이전의 키워드 일차 필터링 + token 중첩 점수 산정이며, mode=legacy에서만 사용됩니다.
// v2 0 히트 폴백(기존 행 search_text가 비어 있을 때)과 함께.
func (s *KBStore) searchLegacy(q KBSearchQuery) ([]*KBSearchHit, error) {
	if q.Limit <= 0 {
		q.Limit = 8
	}
	if q.Limit > 30 {
		q.Limit = 30
	}
	query := strings.TrimSpace(q.Query)
	if query == "" && len(q.Tags) == 0 {
		return []*KBSearchHit{}, nil
	}

	var conds []string
	var args []any

	statuses := []string{KBStatusApproved}
	if q.IncludeDraft {
		statuses = append(statuses, KBStatusDraft)
	}
	if q.IncludeDeprecated {
		statuses = append(statuses, KBStatusDeprecated)
	}
	ph := make([]string, 0, len(statuses))
	for _, st := range statuses {
		args = append(args, st)
		ph = append(ph, fmt.Sprintf("$%d", len(args)))
	}
	conds = append(conds, fmt.Sprintf("k.status IN (%s)", strings.Join(ph, ",")))

	if len(q.Layers) > 0 {
		lph := make([]string, 0, len(q.Layers))
		for _, l := range q.Layers {
			if !ValidKBLayer(l) {
				continue
			}
			args = append(args, l)
			lph = append(lph, fmt.Sprintf("$%d", len(args)))
		}
		if len(lph) > 0 {
			conds = append(conds, fmt.Sprintf("k.layer IN (%s)", strings.Join(lph, ",")))
		}
	}
	for _, tag := range q.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		raw, _ := json.Marshal([]string{tag})
		args = append(args, raw)
		conds = append(conds, fmt.Sprintf("k.tags @> $%d::jsonb", len(args)))
	}
	if query != "" {
		var clause string
		clause, args = kbTextOR("k", query, args)
		if clause != "" {
			conds = append(conds, clause)
		}
	}

	// 대략 필터 상한: 점수를 매기려면 본문을 읽어야 하므로 먼저 후보를 통제 가능한 규모로 줄입니다.
	const prefilter = 300
	args = append(args, prefilter)
	sqlText := fmt.Sprintf(`SELECT %s FROM kb_entries k WHERE %s
ORDER BY (k.uses * 2 + 1) DESC, k.updated_at DESC
LIMIT $%d`, kbEntryCols, strings.Join(conds, " AND "), len(args))

	rows, err := s.db.Query(sqlText, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	qTokens := map[string]struct{}{}
	for _, t := range kbTokenize(query) {
		qTokens[t] = struct{}{}
	}
	if len(qTokens) == 0 {
		// 순수 tag 검색: 점수 없이 사용 횟수/최신성 기준으로 반환.
		out := []*KBSearchHit{}
		for rows.Next() {
			e, err := scanKBEntry(rows)
			if err != nil {
				return nil, err
			}
			out = append(out, &KBSearchHit{KBEntry: &e})
			if len(out) >= q.Limit {
				break
			}
		}
		return out, rows.Err()
	}

	hits := []*KBSearchHit{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, err
		}
		score := kbScore(qTokens, &e)
		if score <= 0 {
			continue
		}
		hits = append(hits, &KBSearchHit{KBEntry: &e, Score: score})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].Score != hits[j].Score {
			return hits[i].Score > hits[j].Score
		}
		if hits[i].Uses != hits[j].Uses {
			return hits[i].Uses > hits[j].Uses
		}
		return hits[i].ID < hits[j].ID
	})
	if len(hits) > q.Limit {
		hits = hits[:q.Limit]
	}
	return hits, nil
}

// kbScore는 token 중복 점수 계산: 제목 가중치 2, 나머지 가중치 1, [0,1]로 정규화.
func kbScore(q map[string]struct{}, e *KBEntry) float64 {
	seen := map[string]bool{}
	hits := 0.0
	for _, t := range kbTokenize(e.Title) {
		if _, ok := q[t]; ok && !seen[t] {
			seen[t] = true
			hits += 2
		}
	}
	body := e.Description + " " + strings.Join(e.Tags, " ")
	if d := e.Detail; d != "" {
		if len(d) > 500 {
			d = d[:500]
		}
		body += " " + d
	}
	for _, t := range kbTokenize(body) {
		if _, ok := q[t]; ok && !seen[t] {
			seen[t] = true
			hits++
		}
	}
	if hits == 0 {
		return 0
	}
	return hits / float64(len(q)*2)
}
