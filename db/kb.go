package db

// 지식 베이스(KB v2).
//
// skills/(패키지와 함께 배포되는 정적 방법론) 및 vuln_cves(외부 CVE 정보)와 상호 보완적입니다:
// 여기에는 '실전에서 축적된 방법과 기법'을 저장합니다. agent는 작업에서 검색(kb_search)하고, 사람은
// 지식 페이지 유지보수. 외부 지식 팩은 기본적으로 draft이며, 수동 채택 후에만 기본 검색에 들어갑니다.
//
// 설계 제약:
//   - 새 지식은 기본 status=draft이며 기본 검색에 참여하지 않습니다. 단일 오류 경험은 이후 모든 작업에
//     검색되면 지식베이스가 스스로 오염되는 셈이므로, 사람이 채택한 뒤에야 approved로 전환된다.
//   - 중복 제거 키는 '정규화 제목'(nkey)이며, 같은 문제를 반복 기록하면 uses만 누적되고 쓰레기는 쌓이지 않습니다.
//   - 검색은 먼저 search_text + FTS/facets로 대략 필터링한 뒤 Go 측에서 RRF 융합을 수행하여 ...을 방지합니다
//     중국어 설치 토큰화 확장; 항목 규모(수백~수천)에서 충분히 빠름.

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgconn"
)

const (
	MaxKBTitleRunes       = 200
	MaxKBDescriptionRunes = 2000
	MaxKBDetailRunes      = 20000
	MaxKBCommands         = 50
	MaxKBCommandRunes     = 2000
	MaxKBTags             = 32
	MaxKBTagRunes         = 48
	// MaxKBPageSize는 한 페이지에 반환되는 항목 수를 제한합니다(프런트엔드 페이지네이션과 API 공용).
	MaxKBPageSize = 200
)

// 지식 계층화. 일반 지식은 general에 저장; 보안 운영은 object/infra/weakness/evidence 기준으로 분류 가능
// 4계층 구성(객체/인프라/약점/증거).
const (
	KBLayerGeneral  = "general"
	KBLayerObject   = "object"
	KBLayerInfra    = "infra"
	KBLayerWeakness = "weakness"
	KBLayerEvidence = "evidence"
)

const (
	KBStatusDraft      = "draft"
	KBStatusApproved   = "approved"
	KBStatusDeprecated = "deprecated"
)

const (
	KBOriginSeed    = "seed"
	KBOriginLearned = "learned"
	KBOriginManual  = "manual"
)

const (
	KBConfidenceObserved = "observed"
	KBConfidenceInferred = "inferred"
)

var (
	ErrKBEntryInvalid      = errors.New("invalid kb entry")
	ErrKBEntryNameConflict = errors.New("kb entry already exists")
	ErrKBEntryNotFound     = errors.New("kb entry not found")
)

// ValidKBLayer는 지식 계층을 검증합니다.
func ValidKBLayer(v string) bool {
	switch v {
	case KBLayerGeneral, KBLayerObject, KBLayerInfra, KBLayerWeakness, KBLayerEvidence:
		return true
	}
	return false
}

// ValidKBStatus는 항목 상태를 검증.
func ValidKBStatus(v string) bool {
	switch v {
	case KBStatusDraft, KBStatusApproved, KBStatusDeprecated:
		return true
	}
	return false
}

// ValidKBOrigin은 출처 유형을 검증합니다.
func ValidKBOrigin(v string) bool {
	switch v {
	case KBOriginSeed, KBOriginLearned, KBOriginManual:
		return true
	}
	return false
}

// ValidKBConfidence는 신뢰도를 검증합니다.
func ValidKBConfidence(v string) bool {
	switch v {
	case KBConfidenceObserved, KBConfidenceInferred:
		return true
	}
	return false
}

// KBEntry는 지식 베이스의 지식 한 항목이다.
type KBEntry struct {
	ID          int64      `json:"id"`
	NKey        string     `json:"-"`
	Title       string     `json:"title"`
	Description string     `json:"description"`
	Detail      string     `json:"detail"`
	Commands    []string   `json:"commands"`
	Tags        []string   `json:"tags"`
	Layer       string     `json:"layer"`
	Origin      string     `json:"origin"`
	Status      string     `json:"status"`
	Confidence  string     `json:"confidence"`
	Source      string     `json:"source"`
	TaskID      *int64     `json:"task_id,omitempty"`
	FindingID   *int64     `json:"finding_id,omitempty"`
	Uses        int        `json:"uses"`
	LastUsedAt  *time.Time `json:"last_used_at,omitempty"`
	CreatedBy   string     `json:"created_by"`
	CreatedAt   time.Time  `json:"created_at"`
	UpdatedAt   time.Time  `json:"updated_at"`
	// v2 구조화 필드: 검색/필터링용; 이전 항목은 비어 있음.
	QualityScore float64    `json:"quality_score,omitempty"`
	Products     []string   `json:"products,omitempty"`
	VulnClasses  []string   `json:"vuln_classes,omitempty"`
	Platforms    []string   `json:"platforms,omitempty"`
	CVEIDs       []string   `json:"cve_ids,omitempty"`
	License      string     `json:"license,omitempty"`
	VerifiedAt   *time.Time `json:"verified_at,omitempty"`
}

// KBEntryInput은 생성/기록 페이로드입니다(정규화 후 사용).
type KBEntryInput struct {
	Title       string
	Description string
	Detail      string
	Commands    []string
	Tags        []string
	Layer       string
	Origin      string
	Status      string
	Confidence  string
	Source      string
	TaskID      *int64
	FindingID   *int64
	CreatedBy   string
	Products    []string
	VulnClasses []string
	Platforms   []string
	CVEIDs      []string
	License     string
}

// KBEntryPatch는 명시적으로 설정된 필드만 변경합니다.
type KBEntryPatch struct {
	Title          *string
	Description    *string
	Detail         *string
	Commands       []string
	SetCommands    bool
	Tags           []string
	SetTags        bool
	Layer          *string
	Status         *string
	Confidence     *string
	Source         *string
	Products       []string
	SetProducts    bool
	VulnClasses    []string
	SetVulnClasses bool
	Platforms      []string
	SetPlatforms   bool
	CVEIDs         []string
	SetCVEIDs      bool
	License        *string
}

// KBFilter는 관리 페이지의 필터 조건(정확 일치 + 제목/본문 퍼지 검색)입니다.
type KBFilter struct {
	Query       string
	Layer       string
	Status      string
	Origin      string
	Tags        []string
	MinQuality  float64
	Products    []string
	VulnClasses []string
}

// KBSearchQuery는 agent 검색에 사용하는 조건입니다.
type KBSearchQuery struct {
	Query             string
	Tags              []string
	Layers            []string
	Limit             int
	IncludeDraft      bool // 기본값 false: 초안은 검색에 참여하지 않음
	IncludeDeprecated bool
	// NoLog가 true이면 검색 로그를 비활성화합니다(평가/읽기 전용 DB용).
	NoLog bool
	// Mode: auto(기본값 v2, 실패 시 legacy 폴백) / v2 / legacy.
	Mode        string
	MinQuality  float64
	Products    []string
	VulnClasses []string
	CVEIDs      []string
	// Actor/TaskID는 검색 로그의 귀속 필수 항목입니다. Actor가 비어 있으면 "unknown"으로 저장됩니다;
	// TaskID=0은 비작업 세션(채팅/평가)을 나타내며, 작업 내 호출은 실제 tasks.id를 전달해야 합니다.
	Actor  string
	TaskID int64
}

// KBSearchHit은 점수가 포함된 검색 결과입니다(요약만 반환하고 본문은 Get으로 가져옵니다).
type KBSearchHit struct {
	*KBEntry
	Score    float64  `json:"score"`
	Snippet  string   `json:"snippet,omitempty"`
	Channels []string `json:"channels,omitempty"`
}

const kbEntryCols = `id, nkey, title, description, detail, commands, tags, layer, origin,
       status, confidence, source, task_id, finding_id, uses, last_used_at,
       created_by, created_at, updated_at, quality_score, products, vuln_classes,
       platforms, cve_ids, license, verified_at`

// KBStore는 지식 베이스 저장소이다. 전역 공유(작업 간)되며, 생성 후 오래 유지된다.
//
// learnedStatus는 agent가 다시 쓰는 항목의 기본 상태입니다: 기본 draft(검토 대기), 운영자는 설정 페이지에서
// approved로 전환(자동 적용). atomic으로 저장하고, 설정 변경 시 핫 업데이트되어 실행 중인 작업에 영향을 주지 않습니다.
type KBStore struct {
	db            *DB
	learnedStatus atomic.Value // string
}

// KB는 지식 베이스 저장소를 반환합니다.
func (d *DB) KB() *KBStore { return &KBStore{db: d} }

// SetLearnedStatus는 에이전트 회신 항목의 기본 상태를 설정합니다(draft/approved).
func (s *KBStore) SetLearnedStatus(status string) {
	if !ValidKBStatus(status) {
		return
	}
	s.learnedStatus.Store(status)
}

func (s *KBStore) defaultLearnedStatus() string {
	if v, ok := s.learnedStatus.Load().(string); ok && v != "" {
		return v
	}
	return KBStatusDraft
}

func scanKBEntry(row interface{ Scan(...any) error }) (KBEntry, error) {
	var e KBEntry
	var cmdRaw, tagRaw, prodRaw, classRaw, platRaw, cveRaw []byte
	if err := row.Scan(&e.ID, &e.NKey, &e.Title, &e.Description, &e.Detail,
		&cmdRaw, &tagRaw, &e.Layer, &e.Origin, &e.Status, &e.Confidence,
		&e.Source, &e.TaskID, &e.FindingID, &e.Uses, &e.LastUsedAt,
		&e.CreatedBy, &e.CreatedAt, &e.UpdatedAt, &e.QualityScore,
		&prodRaw, &classRaw, &platRaw, &cveRaw, &e.License, &e.VerifiedAt); err != nil {
		return e, err
	}
	e.Commands = []string{}
	if len(cmdRaw) > 0 {
		if err := json.Unmarshal(cmdRaw, &e.Commands); err != nil {
			return e, err
		}
	}
	e.Tags = []string{}
	if len(tagRaw) > 0 {
		if err := json.Unmarshal(tagRaw, &e.Tags); err != nil {
			return e, err
		}
	}
	e.Products = jsonStrings(prodRaw)
	e.VulnClasses = jsonStrings(classRaw)
	e.Platforms = jsonStrings(platRaw)
	e.CVEIDs = jsonStrings(cveRaw)
	return e, nil
}

func jsonStrings(raw []byte) []string {
	out := []string{}
	if len(raw) > 0 {
		_ = json.Unmarshal(raw, &out)
	}
	return out
}

func marshalKBStrings(items []string) ([]byte, error) {
	if items == nil {
		items = []string{}
	}
	return json.Marshal(items)
}

// kbNKey는 중복 제거 키입니다: 제목 공백 축약 + 소문자화. 같은 주제라도 표현이 다르면 자동 병합되지 않습니다—
// 서로 다른 경험을 잘못 하나로 합치는 것보다, 두 항목을 남겨 수동으로 병합하게 하는 편이 낫습니다.
func kbNKey(title string) string {
	return strings.ToLower(strings.Join(strings.Fields(title), " "))
}

func kbNormalizeTags(tags []string) ([]string, error) {
	if len(tags) > MaxKBTags {
		return nil, fmt.Errorf("%w: too many tags (max %d)", ErrKBEntryInvalid, MaxKBTags)
	}
	out := make([]string, 0, len(tags))
	seen := map[string]bool{}
	for _, tag := range tags {
		t := strings.ToLower(strings.TrimSpace(tag))
		if t == "" || seen[t] {
			continue
		}
		if utf8.RuneCountInString(t) > MaxKBTagRunes {
			return nil, fmt.Errorf("%w: tag %q too long", ErrKBEntryInvalid, t)
		}
		seen[t] = true
		out = append(out, t)
	}
	sort.Strings(out)
	return out, nil
}

func kbNormalizeCommands(cmds []string) ([]string, error) {
	if len(cmds) > MaxKBCommands {
		return nil, fmt.Errorf("%w: too many commands (max %d)", ErrKBEntryInvalid, MaxKBCommands)
	}
	out := make([]string, 0, len(cmds))
	for _, c := range cmds {
		c = strings.TrimSpace(utf8Clean(c))
		if c == "" {
			continue
		}
		if utf8.RuneCountInString(c) > MaxKBCommandRunes {
			return nil, fmt.Errorf("%w: one command exceeds %d characters", ErrKBEntryInvalid, MaxKBCommandRunes)
		}
		out = append(out, c)
	}
	return out, nil
}

func normalizeKBEntryInput(in KBEntryInput) (KBEntryInput, string, error) {
	in.Title = strings.Join(strings.Fields(utf8Clean(in.Title)), " ")
	in.Description = strings.TrimSpace(utf8Clean(in.Description))
	in.Detail = strings.TrimSpace(utf8Clean(in.Detail))
	in.Source = strings.TrimSpace(utf8Clean(in.Source))
	in.CreatedBy = strings.TrimSpace(utf8Clean(in.CreatedBy))

	switch {
	case in.Title == "":
		return in, "", fmt.Errorf("%w: title is required", ErrKBEntryInvalid)
	case utf8.RuneCountInString(in.Title) > MaxKBTitleRunes:
		return in, "", fmt.Errorf("%w: title exceeds %d characters", ErrKBEntryInvalid, MaxKBTitleRunes)
	case utf8.RuneCountInString(in.Description) > MaxKBDescriptionRunes:
		return in, "", fmt.Errorf("%w: description exceeds %d characters", ErrKBEntryInvalid, MaxKBDescriptionRunes)
	case utf8.RuneCountInString(in.Detail) > MaxKBDetailRunes:
		return in, "", fmt.Errorf("%w: detail exceeds %d characters", ErrKBEntryInvalid, MaxKBDetailRunes)
	}

	var err error
	if in.Commands, err = kbNormalizeCommands(in.Commands); err != nil {
		return in, "", err
	}
	if in.Tags, err = kbNormalizeTags(in.Tags); err != nil {
		return in, "", err
	}

	if in.Layer == "" {
		in.Layer = KBLayerGeneral
	}
	if !ValidKBLayer(in.Layer) {
		return in, "", fmt.Errorf("%w: unknown layer %q", ErrKBEntryInvalid, in.Layer)
	}
	if in.Origin == "" {
		in.Origin = KBOriginManual
	}
	if !ValidKBOrigin(in.Origin) {
		return in, "", fmt.Errorf("%w: unknown origin %q", ErrKBEntryInvalid, in.Origin)
	}
	if in.Status == "" {
		in.Status = KBStatusDraft
	}
	if !ValidKBStatus(in.Status) {
		return in, "", fmt.Errorf("%w: unknown status %q", ErrKBEntryInvalid, in.Status)
	}
	if in.Confidence == "" {
		in.Confidence = KBConfidenceObserved
	}
	if !ValidKBConfidence(in.Confidence) {
		return in, "", fmt.Errorf("%w: unknown confidence %q", ErrKBEntryInvalid, in.Confidence)
	}
	in.Products = normalizeKBFacetList(in.Products)
	in.VulnClasses = normalizeKBFacetList(in.VulnClasses)
	in.Platforms = normalizeKBFacetList(in.Platforms)
	in.CVEIDs = normalizeKBFacetList(in.CVEIDs)
	in.License = strings.TrimSpace(utf8Clean(in.License))
	return in, kbNKey(in.Title), nil
}

func kbUniqueViolation(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "23505"
}

// Create는 지식을 새로 만든다. 같은 제목이 이미 있으면 ErrKBEntryNameConflict를 반환한다.
func (s *KBStore) Create(in KBEntryInput) (*KBEntry, error) {
	in, nkey, err := normalizeKBEntryInput(in)
	if err != nil {
		return nil, err
	}
	cmdJSON, err := marshalKBStrings(in.Commands)
	if err != nil {
		return nil, err
	}
	tagJSON, err := marshalKBStrings(in.Tags)
	if err != nil {
		return nil, err
	}
	in.Products, in.VulnClasses, in.Platforms, in.CVEIDs = inferKBFacets(in)
	searchText := BuildKBSearchText(in)
	prodJSON, _ := marshalKBStrings(in.Products)
	classJSON, _ := marshalKBStrings(in.VulnClasses)
	platJSON, _ := marshalKBStrings(in.Platforms)
	cveJSON, _ := marshalKBStrings(in.CVEIDs)
	quality := ComputeKBQuality(in, 0, nil)
	e, err := scanKBEntry(s.db.QueryRow(`
INSERT INTO kb_entries(title, nkey, description, detail, commands, tags, layer,
                       origin, status, confidence, source, task_id, finding_id, created_by,
                       search_text, products, vuln_classes, platforms, cve_ids, license,
                       quality_score, verified_at)
VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,
        $15,$16::jsonb,$17::jsonb,$18::jsonb,$19::jsonb,$20,$21,
        CASE WHEN $9='approved' THEN now() END)
ON CONFLICT (nkey) DO NOTHING
RETURNING `+kbEntryCols,
		in.Title, nkey, in.Description, in.Detail, cmdJSON, tagJSON, in.Layer,
		in.Origin, in.Status, in.Confidence, in.Source, in.TaskID, in.FindingID, in.CreatedBy,
		searchText, prodJSON, classJSON, platJSON, cveJSON, in.License, quality))
	if err == sql.ErrNoRows {
		return nil, ErrKBEntryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// UpsertLearned는 agent가 학습한 지식을 기록: 같은 제목이 이미 있으면 uses만 누적하고 원래 항목을 반환하며,
// 수동으로 정리한 본문은 덮어쓰지 않습니다. created는 이번에 새로 생성했는지 여부를 나타냅니다.
func (s *KBStore) UpsertLearned(in KBEntryInput) (*KBEntry, bool, error) {
	in.Origin = KBOriginLearned
	if in.Status == "" {
		in.Status = s.defaultLearnedStatus()
	}
	in, nkey, err := normalizeKBEntryInput(in)
	if err != nil {
		return nil, false, err
	}
	cmdJSON, err := marshalKBStrings(in.Commands)
	if err != nil {
		return nil, false, err
	}
	tagJSON, err := marshalKBStrings(in.Tags)
	if err != nil {
		return nil, false, err
	}
	in.Products, in.VulnClasses, in.Platforms, in.CVEIDs = inferKBFacets(in)
	searchText := BuildKBSearchText(in)
	prodJSON, _ := marshalKBStrings(in.Products)
	classJSON, _ := marshalKBStrings(in.VulnClasses)
	platJSON, _ := marshalKBStrings(in.Platforms)
	cveJSON, _ := marshalKBStrings(in.CVEIDs)
	quality := ComputeKBQuality(in, 0, nil)
	var e KBEntry
	var cmdRaw, tagRaw, prodRaw, classRaw, platRaw, cveRaw []byte
	var inserted bool
	err = s.db.QueryRow(`
INSERT INTO kb_entries(title, nkey, description, detail, commands, tags, layer,
                       origin, status, confidence, source, task_id, finding_id, created_by,
                       search_text, products, vuln_classes, platforms, cve_ids, license,
                       quality_score, verified_at)
VALUES ($1,$2,$3,$4,$5::jsonb,$6::jsonb,$7,$8,$9,$10,$11,$12,$13,$14,
        $15,$16::jsonb,$17::jsonb,$18::jsonb,$19::jsonb,$20,$21,
        CASE WHEN $9='approved' THEN now() END)
ON CONFLICT (nkey) DO UPDATE
   SET uses = kb_entries.uses + 1, last_used_at = now()
RETURNING `+kbEntryCols+`, (xmax = 0)`,
		in.Title, nkey, in.Description, in.Detail, cmdJSON, tagJSON, in.Layer,
		in.Origin, in.Status, in.Confidence, in.Source, in.TaskID, in.FindingID, in.CreatedBy,
		searchText, prodJSON, classJSON, platJSON, cveJSON, in.License, quality,
	).Scan(&e.ID, &e.NKey, &e.Title, &e.Description, &e.Detail,
		&cmdRaw, &tagRaw, &e.Layer, &e.Origin, &e.Status, &e.Confidence,
		&e.Source, &e.TaskID, &e.FindingID, &e.Uses, &e.LastUsedAt,
		&e.CreatedBy, &e.CreatedAt, &e.UpdatedAt, &e.QualityScore,
		&prodRaw, &classRaw, &platRaw, &cveRaw, &e.License, &e.VerifiedAt, &inserted)
	if err != nil {
		return nil, false, err
	}
	e.Commands = []string{}
	_ = json.Unmarshal(cmdRaw, &e.Commands)
	e.Tags = []string{}
	_ = json.Unmarshal(tagRaw, &e.Tags)
	e.Products = jsonStrings(prodRaw)
	e.VulnClasses = jsonStrings(classRaw)
	e.Platforms = jsonStrings(platRaw)
	e.CVEIDs = jsonStrings(cveRaw)
	return &e, inserted, nil
}

// Get은 id로 한 건을 가져옵니다. 없으면 ErrKBEntryNotFound를 반환합니다.
func (s *KBStore) Get(id int64) (*KBEntry, error) {
	e, err := scanKBEntry(s.db.QueryRow(`SELECT `+kbEntryCols+` FROM kb_entries WHERE id=$1`, id))
	if err == sql.ErrNoRows {
		return nil, ErrKBEntryNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// GetByNKey는 중복 제거 키로 1건 조회(쓰기 중복 판정용).
func (s *KBStore) GetByNKey(nkey string) (*KBEntry, error) {
	e, err := scanKBEntry(s.db.QueryRow(`SELECT `+kbEntryCols+` FROM kb_entries WHERE nkey=$1`, nkey))
	if err == sql.ErrNoRows {
		return nil, ErrKBEntryNotFound
	}
	if err != nil {
		return nil, err
	}
	return &e, nil
}

// kbTextOR는 쿼리를 token으로 나누어 '임의 단어 하나라도 일치'하는 ILIKE 초벌 필터 조건을 생성합니다.
//
// 전체 문자열 `%q%`로는 매칭할 수 없습니다: 지식 항목의 표현은 쿼리와 거의 글자 단위로 같지 않습니다
// ('ThinkPHP RCE' 조회, 본문에는 'ThinkPHP 라우트 RCE' 작성), 전체 문자열 매칭은 먼저 대략 필터링됨.
// 버리면 이후 점수가 아무리 정확해도 소용없습니다.
func kbTextOR(alias, query string, args []any) (string, []any) {
	tokens := kbTokenize(query)
	if len(tokens) == 0 {
		return "", args
	}
	seen := map[string]bool{}
	ors := make([]string, 0, len(tokens))
	for _, t := range tokens {
		if seen[t] {
			continue
		}
		if len(ors) >= 8 { // 1차 필터 조건은 무한정 늘리지 않는 것이 좋습니다.
			break
		}
		seen[t] = true
		args = append(args, "%"+escapeLike(t)+"%")
		n := len(args)
		ors = append(ors, fmt.Sprintf(
			`(%[1]s.title ILIKE $%[2]d ESCAPE '\' OR %[1]s.description ILIKE $%[2]d ESCAPE '\' OR %[1]s.detail ILIKE $%[2]d ESCAPE '\')`,
			alias, n))
	}
	if len(ors) == 0 {
		return "", args
	}
	return "(" + strings.Join(ors, " OR ") + ")", args
}

// kbWhere는 관리 페이지 필터 조건을 구성합니다(페이징과 카운트에 공유).
func kbWhere(f KBFilter) (string, []any) {
	var conds []string
	var args []any
	add := func(col, val string) {
		if val == "" {
			return
		}
		args = append(args, val)
		conds = append(conds, fmt.Sprintf("k.%s = $%d", col, len(args)))
	}
	add("layer", f.Layer)
	add("status", f.Status)
	add("origin", f.Origin)
	if q := strings.TrimSpace(f.Query); q != "" {
		var clause string
		clause, args = kbTextOR("k", q, args)
		if clause != "" {
			conds = append(conds, clause)
		}
	}
	for _, tag := range f.Tags {
		tag = strings.ToLower(strings.TrimSpace(tag))
		if tag == "" {
			continue
		}
		raw, _ := json.Marshal([]string{tag})
		args = append(args, raw)
		conds = append(conds, fmt.Sprintf("k.tags @> $%d::jsonb", len(args)))
	}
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
	addFacet("products", f.Products)
	addFacet("vuln_classes", f.VulnClasses)
	if f.MinQuality > 0 {
		args = append(args, f.MinQuality)
		conds = append(conds, fmt.Sprintf("k.quality_score >= $%d", len(args)))
	}
	if len(conds) == 0 {
		return "", args
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// List는 관리 페이지의 한 페이지 데이터와 총계를 반환합니다. page는 1부터 시작합니다.
func (s *KBStore) List(f KBFilter, page, pageSize int) ([]*KBEntry, int, error) {
	if page <= 0 {
		page = 1
	}
	if pageSize <= 0 {
		pageSize = 20
	}
	if pageSize > MaxKBPageSize {
		pageSize = MaxKBPageSize
	}
	where, args := kbWhere(f)

	var total int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM kb_entries k`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	if total == 0 || page > (total-1)/pageSize+1 {
		return []*KBEntry{}, total, nil
	}

	pageArgs := append(append([]any{}, args...), pageSize, (page-1)*pageSize)
	q := fmt.Sprintf(`SELECT %s FROM kb_entries k%s
ORDER BY k.updated_at DESC, k.id DESC
LIMIT $%d OFFSET $%d`, kbEntryCols, where, len(args)+1, len(args)+2)
	rows, err := s.db.Query(q, pageArgs...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*KBEntry{}
	for rows.Next() {
		e, err := scanKBEntry(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, &e)
	}
	return out, total, rows.Err()
}

// Facets는 각 구조화 차원의 값 개수를 반환합니다(관리 페이지 필터용). 지정된 상태만 집계하며,
// 빈 상태는 전체를 의미합니다. 결과는 카운트 내림차순, 값 오름차순이며, 차원당 최대 50개 항목입니다.
func (s *KBStore) Facets(status string) (map[string][]KBFacet, error) {
	out := map[string][]KBFacet{}
	for _, col := range []string{"products", "vuln_classes", "platforms", "cve_ids"} {
		args := []any{}
		where := "k." + col + " IS NOT NULL"
		if status != "" && ValidKBStatus(status) {
			args = append(args, status)
			where += fmt.Sprintf(" AND k.status=$%d", len(args))
		}
		q := fmt.Sprintf(`SELECT value, COUNT(*) FROM kb_entries k,
			LATERAL jsonb_array_elements_text(k.%s) AS value
			WHERE %s GROUP BY value ORDER BY COUNT(*) DESC, value ASC LIMIT 50`, col, where)
		rows, err := s.db.Query(q, args...)
		if err != nil {
			return nil, err
		}
		items := []KBFacet{}
		for rows.Next() {
			var f KBFacet
			if err := rows.Scan(&f.Value, &f.Count); err != nil {
				rows.Close()
				return nil, err
			}
			items = append(items, f)
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return nil, err
		}
		rows.Close()
		out[col] = items
	}
	return out, nil
}

// KBFacet은 facet 값 및 해당 항목 수입니다.
type KBFacet struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// KBRetrievalStats는 최근 N일 검색 품질 요약입니다.
type KBRetrievalStats struct {
	Days          int     `json:"days"`
	Total         int     `json:"total"`
	ZeroResult    int     `json:"zero_result"`
	ZeroRate      float64 `json:"zero_result_rate"`
	P95LatencyMS  float64 `json:"p95_latency_ms"`
	Actors        int     `json:"actors"`
	AttributedPct float64 `json:"attributed_rate"`
}

// RetrievalStats는 최근 days일의 검색 로그를 집계합니다.
//
// days는 반드시 텍스트 매개변수로 바인딩해야 합니다: pgx는 int를 int4로 추론하지만 SQL에서는
// `$1::text || ' days'`는 text를 기대하므로, 7을 바로 전달하면 다음을 얻게 된다
// "cannot cast type integer to text"（온라인에서 이 때문에 500이 발생한 적 있음）。여기서는 먼저 문자열로 변환합니다,
// 그리고 SQL 측에서 명시적으로 ::text를 사용해, 두 계층 모두 바인딩 타입이 올바르도록 보장합니다.
func (s *KBStore) RetrievalStats(days int) (*KBRetrievalStats, error) {
	if days <= 0 {
		days = 7
	}
	if days > 90 {
		days = 90
	}
	st := &KBRetrievalStats{Days: days}
	err := s.db.QueryRow(`SELECT count(*),
		count(*) FILTER (WHERE returned=0),
		COALESCE(percentile_cont(0.95) WITHIN GROUP (ORDER BY latency_ms),0),
		count(DISTINCT actor),
		count(*) FILTER (WHERE actor <> '' AND actor <> 'unknown' AND task_id > 0)
		FROM kb_retrieval_logs
		WHERE created_at > now() - ($1::text || ' days')::interval`, strconv.Itoa(days)).
		Scan(&st.Total, &st.ZeroResult, &st.P95LatencyMS, &st.Actors, &st.AttributedPct)
	if err != nil {
		return nil, err
	}
	if st.Total > 0 {
		st.ZeroRate = float64(st.ZeroResult) / float64(st.Total)
		st.AttributedPct = st.AttributedPct / float64(st.Total)
	}
	return st, nil
}

// Patch는 지정 필드를 원자적으로 업데이트합니다.
func (s *KBStore) Patch(id int64, p KBEntryPatch) (*KBEntry, error) {
	if p.Title == nil && p.Description == nil && p.Detail == nil && !p.SetCommands &&
		!p.SetTags && p.Layer == nil && p.Status == nil && p.Confidence == nil && p.Source == nil &&
		!p.SetProducts && !p.SetVulnClasses && !p.SetPlatforms && !p.SetCVEIDs && p.License == nil {
		return nil, fmt.Errorf("%w: no fields supplied", ErrKBEntryInvalid)
	}
	var nkey *string
	if p.Title != nil {
		title := strings.Join(strings.Fields(utf8Clean(*p.Title)), " ")
		if title == "" {
			return nil, fmt.Errorf("%w: title is required", ErrKBEntryInvalid)
		}
		if utf8.RuneCountInString(title) > MaxKBTitleRunes {
			return nil, fmt.Errorf("%w: title exceeds %d characters", ErrKBEntryInvalid, MaxKBTitleRunes)
		}
		key := kbNKey(title)
		p.Title = &title
		nkey = &key
	}
	if p.Layer != nil && !ValidKBLayer(*p.Layer) {
		return nil, fmt.Errorf("%w: unknown layer %q", ErrKBEntryInvalid, *p.Layer)
	}
	if p.Status != nil && !ValidKBStatus(*p.Status) {
		return nil, fmt.Errorf("%w: unknown status %q", ErrKBEntryInvalid, *p.Status)
	}
	if p.Confidence != nil && !ValidKBConfidence(*p.Confidence) {
		return nil, fmt.Errorf("%w: unknown confidence %q", ErrKBEntryInvalid, *p.Confidence)
	}
	var cmds []string
	var err error
	if p.SetCommands {
		if cmds, err = kbNormalizeCommands(p.Commands); err != nil {
			return nil, err
		}
	}
	var tags []string
	if p.SetTags {
		if tags, err = kbNormalizeTags(p.Tags); err != nil {
			return nil, err
		}
	}
	cmdJSON, _ := marshalKBStrings(cmds)
	tagJSON, _ := marshalKBStrings(tags)
	prodJSON, _ := marshalKBStrings(normalizeKBFacetList(p.Products))
	classJSON, _ := marshalKBStrings(normalizeKBFacetList(p.VulnClasses))
	platJSON, _ := marshalKBStrings(normalizeKBFacetList(p.Platforms))
	cveJSON, _ := marshalKBStrings(normalizeKBFacetList(p.CVEIDs))

	e, err := scanKBEntry(s.db.QueryRow(`UPDATE kb_entries
SET title      = CASE WHEN $2 THEN $3::text ELSE title END,
    nkey       = CASE WHEN $2 THEN $4::text ELSE nkey END,
    description= CASE WHEN $5 THEN $6::text ELSE description END,
    detail     = CASE WHEN $7 THEN $8::text ELSE detail END,
    commands   = CASE WHEN $9 THEN $10::jsonb ELSE commands END,
    tags       = CASE WHEN $11 THEN $12::jsonb ELSE tags END,
    layer      = CASE WHEN $13 THEN $14::text ELSE layer END,
    status     = CASE WHEN $15 THEN $16::text ELSE status END,
    confidence = CASE WHEN $17 THEN $18::text ELSE confidence END,
    source     = CASE WHEN $19 THEN $20::text ELSE source END,
    products   = CASE WHEN $21 THEN $22::jsonb ELSE products END,
    vuln_classes = CASE WHEN $23 THEN $24::jsonb ELSE vuln_classes END,
    platforms  = CASE WHEN $25 THEN $26::jsonb ELSE platforms END,
    cve_ids    = CASE WHEN $27 THEN $28::jsonb ELSE cve_ids END,
    license    = CASE WHEN $29 THEN $30::text ELSE license END
WHERE id=$1
RETURNING `+kbEntryCols,
		id,
		p.Title != nil, p.Title, nkey,
		p.Description != nil, p.Description,
		p.Detail != nil, p.Detail,
		p.SetCommands, cmdJSON,
		p.SetTags, tagJSON,
		p.Layer != nil, p.Layer,
		p.Status != nil, p.Status,
		p.Confidence != nil, p.Confidence,
		p.Source != nil, p.Source,
		p.SetProducts, prodJSON,
		p.SetVulnClasses, classJSON,
		p.SetPlatforms, platJSON,
		p.SetCVEIDs, cveJSON,
		p.License != nil, p.License,
	))
	if err == sql.ErrNoRows {
		return nil, ErrKBEntryNotFound
	}
	if kbUniqueViolation(err) {
		return nil, ErrKBEntryNameConflict
	}
	if err != nil {
		return nil, err
	}
	return s.refreshKBDerived(context.Background(), e.ID)
}

// SetStatus: 항목 상태 전환(승인/사용 중지/초안으로 반려).
func (s *KBStore) SetStatus(id int64, status string) (*KBEntry, error) {
	if !ValidKBStatus(status) {
		return nil, fmt.Errorf("%w: unknown status %q", ErrKBEntryInvalid, status)
	}
	return s.Patch(id, KBEntryPatch{Status: &status})
}

// MarkUsed는 한 번의 채택을 기록하며 정렬과 품질 판단에 사용됩니다.
func (s *KBStore) MarkUsed(id int64) error {
	res, err := s.db.Exec(`UPDATE kb_entries SET uses = uses + 1, last_used_at = now() WHERE id=$1`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrKBEntryNotFound
	}
	return nil
}

// Delete는 한 건을 삭제하고 존재 여부를 반환합니다.
func (s *KBStore) Delete(id int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM kb_entries WHERE id=$1`, id)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// CountByStatus는 각 상태별 항목 수를 반환합니다(관리 페이지 통계).
func (s *KBStore) CountByStatus() (map[string]int, error) {
	rows, err := s.db.Query(`SELECT status, COUNT(*) FROM kb_entries GROUP BY status`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int{}
	for rows.Next() {
		var st string
		var n int
		if err := rows.Scan(&st, &n); err != nil {
			return nil, err
		}
		out[st] = n
	}
	return out, rows.Err()
}

// kbTokenize 검색어 분할: 중국어/일본어는 바이그램 단위(한 글자로 「경계/인터페이스」가 뒤섞이는 것 방지),
// 나머지는 연속된 영문자/숫자를 단어로 처리하며, 토큰화 의존성은 도입하지 않습니다.
func kbTokenize(s string) []string {
	out := []string{}
	var cur strings.Builder
	var han []rune
	flushWord := func() {
		if cur.Len() > 0 {
			out = append(out, cur.String())
			cur.Reset()
		}
	}
	// 중국어는 바이그램으로 분할합니다: 단자로 하면 「경계」와 「인터페이스」가 섞여 거친 필터와 점수 산정이 모두 왜곡됩니다;
	// 한 글자 문자열(예: '길')일 때만 한 글자로 폴백합니다. 일본어 가나도 마찬가지입니다.
	flushHan := func() {
		if len(han) == 1 {
			out = append(out, string(han[0]))
		}
		for i := 0; i+1 < len(han); i++ {
			out = append(out, string(han[i:i+2]))
		}
		han = han[:0]
	}
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.Is(unicode.Han, r), unicode.Is(unicode.Hiragana, r), unicode.Is(unicode.Katakana, r):
			flushWord()
			han = append(han, r)
		case unicode.IsLetter(r) || unicode.IsDigit(r):
			flushHan()
			cur.WriteRune(r)
		default:
			flushWord()
			flushHan()
		}
	}
	flushWord()
	flushHan()
	return out
}

// escapeLike는 ILIKE 와일드카드를 이스케이프하여 사용자 입력이 문자 그대로 일치하도록 보장합니다.
func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}
