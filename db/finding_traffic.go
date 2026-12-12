package db

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/notify"
)

var (
	ErrEvidenceConflict = errors.New("트래픽 증거가 변경되었습니다. 새로 고친 후 다시 시도하세요.")
	ErrFindingNotFound  = errors.New("취약점이 존재하지 않습니다")
	ErrEvidenceNotFound = errors.New("트래픽 증거 없음")
)

// This lock covers the evidence filesystem as well as its SQL references. All
// processes sharing the database use it, including readers, exports and GC.
const findingEvidenceLockKey int64 = 7337741004

func (d *DB) WithEvidenceTx(ctx context.Context, fn func(*sql.Tx) error) error {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock($1)`, findingEvidenceLockKey); err != nil {
		return err
	}
	if err = fn(tx); err != nil {
		return err
	}
	return tx.Commit()
}

type TrafficRef struct {
	TrafficID string `json:"traffic_id"`
	Role      string `json:"role"`
	Note      string `json:"note"`
}

func NormalizeTrafficRefs(refs []TrafficRef) ([]TrafficRef, error) {
	out := make([]TrafficRef, 0, len(refs))
	seen := map[string]bool{}
	for _, ref := range refs {
		ref.TrafficID = strings.TrimSpace(ref.TrafficID)
		if ref.TrafficID == "" {
			return nil, errors.New("traffic_id는 비어 있을 수 없습니다")
		}
		if ref.Role == "" {
			ref.Role = "supporting"
		}
		if !ValidTrafficRole(ref.Role) {
			return nil, fmt.Errorf("유효하지 않은 트래픽 용도 %q", ref.Role)
		}
		if !seen[ref.TrafficID] {
			out = append(out, ref)
			seen[ref.TrafficID] = true
		}
	}
	return out, nil
}

func ValidTrafficRole(role string) bool {
	return role == "baseline" || role == "proof" || role == "verification" || role == "supporting"
}

type TrafficEvidenceSnapshot struct {
	ID              string    `json:"id"`
	SourceTrafficID string    `json:"source_traffic_id"`
	CapturedAt      int64     `json:"captured_at"`
	URL             string    `json:"url"`
	Method          string    `json:"method"`
	Status          int       `json:"status"`
	ContentType     string    `json:"content_type"`
	ReqHead         string    `json:"req_head,omitempty"`
	RespHead        string    `json:"resp_head,omitempty"`
	ReqHash         string    `json:"req_hash"`
	RespHash        string    `json:"resp_hash"`
	ReqLen          int64     `json:"req_len"`
	RespLen         int64     `json:"resp_len"`
	CreatedAt       time.Time `json:"created_at"`
}

type FindingTrafficBinding struct {
	ID         int64                   `json:"id,string"`
	FindingID  int64                   `json:"finding_id,string"`
	SnapshotID string                  `json:"snapshot_id"`
	Role       string                  `json:"role"`
	Note       string                  `json:"note"`
	Position   int                     `json:"position"`
	CreatedAt  time.Time               `json:"created_at"`
	Snapshot   TrafficEvidenceSnapshot `json:"snapshot"`
}

type FindingTraffic struct {
	FindingID     int64                   `json:"finding_id,string"`
	Version       int64                   `json:"version"`
	ReportVersion int64                   `json:"report_version"`
	Bindings      []FindingTrafficBinding `json:"bindings"`
	// SkippedRefs는 이번 요청에서 해석할 수 없는 트래픽 참조입니다. 바인딩은 최선 노력 방식입니다: 유효한
	// 평소처럼 연결하고, 유효하지 않은 것은 여기에 기록하며, 기존 바인딩은 영향을 받지 않습니다.
	SkippedRefs []TrafficRef `json:"skipped_traffic_refs,omitempty"`
}

type PreparedTrafficEvidence struct {
	Ref      TrafficRef
	Snapshot TrafficEvidenceSnapshot
}

// Normalize makes the snapshot's text columns safe for PostgreSQL. URL and the
// head blocks come straight off the wire, so a target answering with a non-UTF-8
// header (a GBK `Content-Disposition: filename=…`, a NUL byte) would otherwise
// abort the INSERT and roll back the whole finding — losing a confirmed finding
// over a malformed response header. Applied before hashing so the ID always
// matches the bytes that actually land in the table.
func (s TrafficEvidenceSnapshot) Normalize() TrafficEvidenceSnapshot {
	s.SourceTrafficID = utf8Clean(s.SourceTrafficID)
	s.URL = utf8Clean(s.URL)
	s.Method = utf8Clean(s.Method)
	s.ContentType = utf8Clean(s.ContentType)
	s.ReqHead = utf8Clean(s.ReqHead)
	s.RespHead = utf8Clean(s.RespHead)
	return s
}

func TrafficSnapshotID(snapshot TrafficEvidenceSnapshot) string {
	snapshot = snapshot.Normalize()
	snapshot.ID = ""
	snapshot.CreatedAt = time.Time{}
	raw, _ := json.Marshal(snapshot)
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

// LockTaskEvidenceTx serializes writes with archive queueing (which locks the
// same task row). Once queued, its snapshot must not acquire new evidence.
func LockTaskEvidenceTx(tx *sql.Tx, taskID int64) error {
	if taskID == 0 {
		return nil
	}
	var deleted sql.NullTime
	if err := tx.QueryRow(`SELECT deleted_at FROM tasks WHERE id=$1 FOR UPDATE`, taskID).Scan(&deleted); err != nil {
		return err
	}
	if deleted.Valid {
		return ErrTaskArchiveState
	}
	var state string
	err := tx.QueryRow(`SELECT state FROM task_archives WHERE task_id=$1`, taskID).Scan(&state)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return err
	}
	if err == nil && state != ArchiveFailed {
		return ErrTaskArchiveState
	}
	return nil
}

func LockFindingEvidenceTx(tx *sql.Tx, findingID int64, version *int64) error {
	var taskID sql.NullInt64
	if err := tx.QueryRow(`SELECT task_id FROM findings WHERE id=$1`, findingID).Scan(&taskID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if err := LockTaskEvidenceTx(tx, taskID.Int64); err != nil {
		return err
	}
	var current int64
	if err := tx.QueryRow(`SELECT evidence_version FROM findings WHERE id=$1 FOR UPDATE`, findingID).Scan(&current); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return ErrFindingNotFound
		}
		return err
	}
	if version != nil && *version != current {
		return ErrEvidenceConflict
	}
	return nil
}

func InsertEvidenceSnapshotTx(tx *sql.Tx, s TrafficEvidenceSnapshot) error {
	if s.ID != TrafficSnapshotID(s) {
		return errors.New("증거 스냅샷 메타데이터 해시 불일치")
	}
	// The ID was computed over the normalized form; store those same bytes.
	id := s.ID
	s = s.Normalize()
	s.ID = id
	if s.CreatedAt.IsZero() {
		s.CreatedAt = time.Now().UTC()
	}
	_, err := tx.Exec(`INSERT INTO traffic_evidence_snapshots
(id,source_traffic_id,captured_at,url,method,status,content_type,req_head,resp_head,req_hash,resp_hash,req_len,resp_len,created_at)
VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(id) DO NOTHING`,
		s.ID, s.SourceTrafficID, s.CapturedAt, s.URL, s.Method, s.Status, s.ContentType, s.ReqHead, s.RespHead, s.ReqHash, s.RespHash, s.ReqLen, s.RespLen, s.CreatedAt)
	return err
}

func AddFindingTrafficTx(tx *sql.Tx, findingID int64, prepared []PreparedTrafficEvidence) error {
	var position int
	if err := tx.QueryRow(`SELECT COALESCE(MAX(position)+1,0) FROM finding_traffic_bindings WHERE finding_id=$1`, findingID).Scan(&position); err != nil {
		return err
	}
	changed := false
	for _, item := range prepared {
		if err := InsertEvidenceSnapshotTx(tx, item.Snapshot); err != nil {
			return err
		}
		if _, err := tx.Exec(`UPDATE traffic_evidence_snapshots SET unreferenced_at=NULL WHERE id=$1`, item.Snapshot.ID); err != nil {
			return err
		}
		res, err := tx.Exec(`INSERT INTO finding_traffic_bindings(finding_id,snapshot_id,role,note,position)
VALUES($1,$2,$3,$4,$5) ON CONFLICT(finding_id,snapshot_id) DO NOTHING`, findingID, item.Snapshot.ID, item.Ref.Role, item.Ref.Note, position)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n > 0 {
			changed = true
			position++
		}
	}
	if changed {
		return bumpEvidenceVersionTx(tx, findingID)
	}
	return nil
}

func bumpEvidenceVersionTx(tx *sql.Tx, findingID int64) error {
	_, err := tx.Exec(`UPDATE findings SET evidence_version=evidence_version+1 WHERE id=$1`, findingID)
	return err
}

func FindingTrafficTx(tx *sql.Tx, findingID int64) (*FindingTraffic, error) {
	out := &FindingTraffic{FindingID: findingID, Bindings: []FindingTrafficBinding{}}
	if err := tx.QueryRow(`SELECT evidence_version,report_evidence_version FROM findings WHERE id=$1`, findingID).Scan(&out.Version, &out.ReportVersion); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrFindingNotFound
		}
		return nil, err
	}
	rows, err := tx.Query(`SELECT b.id,b.finding_id,b.snapshot_id,b.role,b.note,b.position,b.created_at,to_jsonb(s)
FROM finding_traffic_bindings b JOIN traffic_evidence_snapshots s ON s.id=b.snapshot_id WHERE b.finding_id=$1 ORDER BY b.position,b.id`, findingID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var b FindingTrafficBinding
		var raw []byte
		if err := rows.Scan(&b.ID, &b.FindingID, &b.SnapshotID, &b.Role, &b.Note, &b.Position, &b.CreatedAt, &raw); err != nil {
			return nil, err
		}
		if err := json.Unmarshal(raw, &b.Snapshot); err != nil {
			return nil, err
		}
		out.Bindings = append(out.Bindings, b)
	}
	return out, rows.Err()
}

func (d *DB) GetFindingTraffic(ctx context.Context, findingID int64) (out *FindingTraffic, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = FindingTrafficTx(tx, findingID); return e })
	return
}

func (d *DB) EditFindingTraffic(ctx context.Context, findingID, bindingID, version int64, role, note *string, remove bool, order []int64) error {
	if role != nil && !ValidTrafficRole(*role) {
		return errors.New("유효하지 않은 트래픽 용도")
	}
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		if err := LockFindingEvidenceTx(tx, findingID, &version); err != nil {
			return err
		}
		if order != nil {
			current, err := FindingTrafficTx(tx, findingID)
			if err != nil {
				return err
			}
			if len(order) != len(current.Bindings) {
				return ErrEvidenceConflict
			}
			ids := map[int64]bool{}
			for _, b := range current.Bindings {
				ids[b.ID] = true
			}
			for position, id := range order {
				if !ids[id] {
					return ErrEvidenceConflict
				}
				delete(ids, id)
				if _, err := tx.Exec(`UPDATE finding_traffic_bindings SET position=$1 WHERE finding_id=$2 AND id=$3`, position, findingID, id); err != nil {
					return err
				}
			}
		} else {
			var res sql.Result
			var err error
			if remove {
				res, err = tx.Exec(`DELETE FROM finding_traffic_bindings WHERE finding_id=$1 AND id=$2`, findingID, bindingID)
			} else {
				res, err = tx.Exec(`UPDATE finding_traffic_bindings SET role=COALESCE($3,role),note=COALESCE($4,note) WHERE finding_id=$1 AND id=$2`, findingID, bindingID, role, note)
			}
			if err != nil {
				return err
			}
			n, err := res.RowsAffected()
			if err != nil {
				return err
			}
			if n == 0 {
				return ErrEvidenceNotFound
			}
		}
		return bumpEvidenceVersionTx(tx, findingID)
	})
}

type RecordFindingInput struct {
	TaskID, ExplorationID, IntentID                      int64
	VulnClass, Name, Severity, Summary, Evidence, Worker string
	AssetIDs                                             []int64
	// VerificationStrategy(v0.4.102): 이 취약점의 검증 전략(http_diff/dual_identity/
	// effect_proof/poc_replay/oracle/manual). finding 노드 payload에 영속화하고,
	// audit_finding이 결정적 재검토를 수행하도록 제공; findings 테이블의 행 구조는 변경하지 않음.
	VerificationStrategy string
	// v0.9 다중 키 중복 제거: 동일한 근본 원인의 서로 다른 활용면/데이터 확장은 동일한 RootCauseKey를 전달해야 합니다;
	// MergeIntoFindingID는 병합 대상을 명시적으로 지정(최고 우선순위); SurfaceNote는 이번 작업을 설명
	// 공격 표면에 대해 업데이트 기록을 작성합니다. Endpoint/HTTPMethod/Parameter는 선택 사항이며 엔드포인트/파라미터 키 생성에 사용됩니다.
	RootCauseKey       string
	MergeIntoFindingID int64
	SurfaceNote        string
	Endpoint           string
	HTTPMethod         string
	Parameter          string
	// CrossTaskNotifyDedup(v0.6.18): 동일 지문 취약점이 다른 작업에 이미 존재하면, 더 이상 이 작업에
	// 의 이 중복 레코드를 푸시 이벤트에 삽입합니다(고객 피드백: 작업 간 중복 취약점이 「계속 알려짐」). 취약점 자체는
	// 평소대로 저장——각 작업의 발견 기록은 서로 독립적이고, 단지 중복해서 알리지 않을 뿐입니다.
	CrossTaskNotifyDedup bool
}

type RecordedFinding struct {
	FindingID int64           `json:"finding_id,string"`
	NodeID    int64           `json:"finding_node_id,string"`
	Traffic   *FindingTraffic `json:"traffic"`
	// Duplicate=true는 이번 보고가 같은 작업 내 기존 동일 지문 취약점에 적중했음을 의미, 증거는 이미 병합됨
	// 원본 레코드에 들어감(새로 생성 아님); 호출자는 이를 근거로 모델에 중복 보고 중지를 안내해야 함.
	Duplicate bool `json:"-"`
	// CrossTaskDupTasks(v0.6.18): 비어 있지 않음 = 동일 지문 취약점이 다른 작업에도 이미 존재함(이번 알림
	// CrossTaskNotifyDedup에 따라 이미 억제됨). 호출자는 이에 따라 응답에서 모델에 '교차 작업 중복'을 알린다.
	CrossTaskDupTasks []int64 `json:"-"`
	// SkippedRefs는 이번 제출에서 해석할 수 없는(트래픽 ID 없음/본문 읽을 수 없음) 참조다.
	// 취약점 자체는 평소처럼 DB에 저장한다——ID 하나를 잘못 추측했다고 이미 확인된 취약점을 버려서는 안 된다——하지만 호출자는
	// 이 ID들을 그대로 모델에 반환해 어떤 증거가 연결되지 않았는지 알게 합니다.
	SkippedRefs []TrafficRef `json:"skipped_traffic_refs,omitempty"`
	// MergeCandidates는 약한 키로 매칭된 '중복 가능' 레코드이며(자동 병합 안 함), 페이지에서 수동 검토용입니다.
	MergeCandidates []int64 `json:"merge_candidates,omitempty"`
}

// FindingFingerprint는 (vulnclass, name, sorted asset_ids)를 정규화하여 보고 지문으로 만듭니다.
// 정규화: 소문자화, 공백 압축; 자산은 id 기준 정렬해 보고 순서 차이를 제거.
// normalizeFindingName은 취약점 이름의 괄호 주석 잡음과 구두점·공백 차이를 제거하여 지문의 일부로 사용합니다.
// 실환경 측정(작업 #11 전달 점검): 같은 취약점을 ‘(전체 증거)/(갱신 증거)/ (SQLite)’로 바꾸면
// 접미사가 지문을 우회하여, 22건의 보고 중 14건이 같은 취약점의 변형 중복—보고서 페이지가 도배되고,
// 고객 입장에서 보이는 느낌이 매우 나쁘다. 표시 이름은 원래대로 두고, fingerprint에만 정규화된 이름을 쓴다.
func normalizeFindingName(name string) string {
	s := findingBrackets.ReplaceAllString(name, " ")
	return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ")
}

var findingBrackets = regexp.MustCompile(`[（(【\[][^）)】\]]*[）)】\]]`)

// findingLocator는 이름/증거에서 “위치 키”(CVE, URL 경로, 포트)를 추출하여 지문에 사용합니다.
// 자산 앵커가 없으면 기존 지문은 「카테고리|이름」으로 퇴화하고, 엔드포인트/파라미터가 다른 동종 취약점이 병합된다;
// 위치 키가 있으면 구분할 수 있고, 동시에 「같은 취약점을 증거만 바꿔 다시 보고」하는 것은 여전히 병합합니다.
var (
	findingCVERe = regexp.MustCompile(`(?i)\bCVE-\d{4}-\d{4,}\b`)
	// 제외 문자는 반각과 전각 문장 부호를 모두 포함합니다. 이전에는 전각 왼쪽 괄호(U+FF08)를 제외하지 않았습니다.
	// 'http://host(설명 텍스트'가 통째로 URL에 삼켜져 파싱이 실패하고 쓰레기 키가 생깁니다.
	findingURLRe  = regexp.MustCompile(`(?i)https?://[^\s"'<>（）()【】\[\]，,。；;]+`)
	findingPathRe = regexp.MustCompile(`(/[a-zA-Z0-9_\-./]{3,})`)
	findingPortRe = regexp.MustCompile(`(?i)(?:端口|port)\s*[:=]?\s*(\d{1,5})`)
)

func findingLocator(in RecordFindingInput) string {
	text := in.Name + " " + in.Summary + " " + in.Evidence
	if m := findingCVERe.FindString(text); m != "" {
		return strings.ToUpper(m)
	}
	if m := findingURLRe.FindString(text); m != "" {
		if u, err := url.Parse(m); err == nil && u.Host != "" {
			return strings.ToLower(u.Host + u.EscapedPath())
		}
		// 파싱 실패 시 원문 소문자로 폴백하지 않음: 그러면 문장 부호가 붙은 조각이 fingerprint에 기록되므로,
		// 같은 취약점이 표현이 다르다는 이유로 다른 지문으로 계산되게 합니다. 경로/포트 특징을 계속 시도합니다.
	}
	if m := findingPathRe.FindString(text); m != "" {
		return strings.ToLower(strings.TrimRight(m, "/."))
	}
	if m := findingPortRe.FindStringSubmatch(text); len(m) == 2 {
		return "port:" + m[1]
	}
	return ""
}

func FindingFingerprint(in RecordFindingInput) string {
	norm := func(s string) string { return strings.Join(strings.Fields(strings.ToLower(strings.TrimSpace(s))), " ") }
	ids := append([]int64{}, in.AssetIDs...)
	sort.Slice(ids, func(i, j int) bool { return ids[i] < ids[j] })
	parts := make([]string, len(ids))
	for i, v := range ids {
		parts[i] = strconv.FormatInt(v, 10)
	}
	loc := findingLocator(in)
	// 자산 앵커가 없고 위치 키도 없음: 지문에 '범주|이름'만 남아, 병합 시 서로 다른 엔드포인트의 실제 발견이
	// 실수로 하나로 병합됨. 빈 문자열 반환 = 중복 제거 미참여(RecordFindingTx가 병합을 건너뜀).
	if len(ids) == 0 && loc == "" {
		return ""
	}
	namePart := normalizeFindingName(in.Name)
	// 동일 CVE의 제목은 자주 문구가 바뀌므로(“Apache RCE”/“Apache RCE 2차 확인”), CVE를 기준으로 하며,
	// 이름은 지문에 포함되지 않아 동일 취약점이 중복 행으로 열리는 것을 방지합니다.
	if strings.HasPrefix(loc, "CVE-") {
		namePart = ""
	}
	raw := norm(in.VulnClass) + "|" + namePart + "|" + strings.Join(parts, ",") + "|" + loc
	sum := sha256.Sum256([]byte(raw))
	return hex.EncodeToString(sum[:16]) // 128-bit면 충분; 긴 인덱스 키 방지
}

// ctx는 호출자가 이번 작업에 사용할 컨텍스트를 넘깁니다(내부에서 context.Background를 취하지 않음):
// 트랜잭션 내 새로 추가된 푸시 이벤트 쓰기도 호출자의 취소 및 타임아웃 제약을 받아야 한다.
func RecordFindingTx(ctx context.Context, tx *sql.Tx, in RecordFindingInput, prepared []PreparedTrafficEvidence) (*RecordedFinding, error) {
	if err := LockTaskEvidenceTx(tx, in.TaskID); err != nil {
		return nil, err
	}
	if in.TaskID > 0 {
		var expID int64
		if err := tx.QueryRow(`SELECT exploration_id FROM tasks WHERE id=$1`, in.TaskID).Scan(&expID); err != nil {
			return nil, err
		}
		if expID != in.ExplorationID {
			return nil, errors.New("취약점이 속한 작업과 탐색 기록이 일치하지 않습니다")
		}
	}
	if in.IntentID > 0 {
		var ok bool
		if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM exploration_nodes WHERE id=$1 AND exploration_id=$2 AND kind='intent')`, in.IntentID, in.ExplorationID).Scan(&ok); err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("intent_id는 반드시 본 작업의 의도여야 합니다(연관 작업 의도는 읽기 전용)")
		}
	}
	// ── 동일 작업 내 지문 중복 제거: 동일한 (vulnclass,name,assets)는 같은 취약점의 중복 보고로 간주하고,
	// 증거는 새 행을 다시 삽입하지 않고 기존 레코드에 병합합니다—"A를 보고한 뒤 A를 다시 보고"하는 것은 쓰기 계층에서
	// 강제로 막고 모델의 자발적 준수에 의존하지 않음.
	// v0.6.22: **더 이상 자산 앵커링을 요구하지 않음**. 실환경 실측(전달 점검 작업 #11): worker가 취약점을 보고
	// 일반적으로 asset_ids를 포함하지 않으며(자산 쓰기 반환 0), 이전 로직은 이 때문에 전체 구간의 중복 제거를 건너뛰어 동일 지문이
	// 한 작업에 4–7줄이 삽입되었습니다. 지문 자체에 자산 집합이 이미 포함되어 있고(빈 집합도 해시에 참여), 동일 지문이면
	// 동일한 (클래스, 이름, 자산 집합) 삼중항; 앵커링이 없을 때의 '다른 포트 동일 이름 취약점' 모호성은 병합 허용
	// (증거는 늘기만 하고 잃지 않음), 반복 도배가 고객에게 주는 피해가 이보다 훨씬 큽니다.
	// resolved/fixed/false_positive/ignored는 이미 종료 상태이거나 수동 결론이므로 병합에 참여하지 않습니다.
	// (수정 후 다시 재현 = 새로 열 가치 있음; 오탐 후 재확인 = 판정 번복).
	// vulnclass 정규화(변형 표기→표준 범주): 쓰기 시 정규화, 집계 뷰 및 지문 중복 제거
	// 모두 표준값을 기반으로 합니다——이제 SQLi와 SQL 인젝션은 같은 카테고리, 같은 지문입니다.
	in.VulnClass = NormalizeVulnClass(in.VulnClass)
	fp := FindingFingerprint(in)
	keys := FindingDedupKeys(in, fp)
	// v0.9: 다중 키 병합. 이름이 빈 샘플은 자동 병합에 참여하지 않음: 빈 이름 + 빈 자산일 때는 범주만,
	// '같은 범주 아래의 실제로 다른 두 발견'을 잘못 병합합니다(v0.6.22 전체 테스트 실측).
	if in.TaskID > 0 && strings.TrimSpace(in.Name) != "" {
		targetID, err := findFindingMergeTargetTx(tx, in, fp, keys)
		if err != nil {
			return nil, err
		}
		if targetID > 0 {
			out, err := mergeReportIntoTargetTx(ctx, tx, targetID, in, prepared, keys)
			if err != nil {
				return nil, err
			}
			return out, nil
		}
	}
	// 강한 키 미스: 여전히 이전 지문으로 폴백(과거 행에는 finding_keys가 없을 수 있음)하고 약한 키 후보를
	// 호출자에게 함께 반환해 「중복 가능」 안내로 쓰게 하며 자동 병합하지 않습니다.
	var mergeCandidates []int64
	payloadMap := map[string]any{"vulnclass": in.VulnClass, "name": in.Name, "severity": in.Severity, "summary": in.Summary, "evidence": map[string]any{"by": in.Worker, "poc": in.Evidence}}
	if s := strings.TrimSpace(in.VerificationStrategy); s != "" {
		payloadMap["verification_strategy"] = s
	}
	payload, _ := json.Marshal(payloadMap)
	out := &RecordedFinding{}
	if err := tx.QueryRow(`INSERT INTO exploration_nodes(exploration_id,kind,payload,priority,state,origin)
VALUES($1,'finding',$2,9,'confirmed',$3) RETURNING id`, in.ExplorationID, string(payload), in.Worker).Scan(&out.NodeID); err != nil {
		return nil, err
	}
	for _, asset := range in.AssetIDs {
		if _, err := tx.Exec(`INSERT INTO exploration_anchors(node_id,asset_id) VALUES($1,$2) ON CONFLICT DO NOTHING`, out.NodeID, asset); err != nil {
			return nil, err
		}
	}
	if in.IntentID > 0 {
		if _, err := tx.Exec(`INSERT INTO exploration_edges(exploration_id,src_id,rel,dst_id) VALUES($1,$2,$3,$4)`, in.ExplorationID, in.IntentID, RelYields, out.NodeID); err != nil {
			return nil, err
		}
	}
	assets := in.AssetIDs
	if assets == nil {
		assets = []int64{}
	}
	raw, _ := json.Marshal(assets)
	rootKey := normalizeRootCauseKey(in.RootCauseKey)
	if err := tx.QueryRow(`INSERT INTO findings(task_id,node_id,vulnclass,name,severity,summary,evidence,worker,asset_ids,fingerprint,root_cause_key)
VALUES(NULLIF($1,0),$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING id`, in.TaskID, out.NodeID, in.VulnClass, in.Name, in.Severity, in.Summary, in.Evidence, in.Worker, string(raw), fp, rootKey).Scan(&out.FindingID); err != nil {
		return nil, err
	}
	if err := insertFindingKeysTx(tx, out.FindingID, keys); err != nil {
		return nil, err
	}
	if err := insertFindingUpdateTx(tx, out.FindingID, "initial", 0, in, in.Summary, in.Evidence, prepared); err != nil {
		return nil, err
	}
	mergeCandidates = weakFindingCandidatesTx(tx, out.FindingID, keys)
	out.MergeCandidates = mergeCandidates
	// **동일 트랜잭션**에서 푸시 이벤트를 하나 등록한다: 커밋 시 「취약점 DB 저장」과 「푸시 작업 존재」를 보장한다
	// 원자적으로 일관되므로, 커밋은 성공했지만 큐에 들어가지 않아 메시지가 영구 유실되는 창은 없다.
	// 여기서의 실패는 저장 지점에 격리되어 취약점 쓰기에 영향을 주지 않는다(함수 주석 참고), 따라서 반환값을 무시한다.
	// v0.6.18 작업 간 중복 제거: 동일 핑거프린트 취약점이 다른 미삭제 작업에 이미 있으면 다시 푸시하지 않음
	// (고객이 작업 간 중복 취약점이 「계속 보고된다」고 피드백); 취약점 기록 자체는 평소처럼 유지됩니다.
	if in.CrossTaskNotifyDedup {
		var dupTasks []int64
		dupRows, dupErr := tx.Query(`SELECT f.task_id FROM findings f
JOIN tasks t ON t.id=f.task_id AND t.deleted_at IS NULL
WHERE f.fingerprint=$1 AND f.task_id<>$2
  AND EXISTS (SELECT 1 FROM findings f2 WHERE f2.task_id=f.task_id AND f2.fingerprint=$1
              AND f2.status IN ('pending','in_progress','confirmed'))
GROUP BY f.task_id ORDER BY f.task_id`, fp, in.TaskID)
		if dupErr == nil {
			for dupRows.Next() {
				var tid int64
				if _ = dupRows.Scan(&tid); tid > 0 {
					dupTasks = append(dupTasks, tid)
				}
			}
			_ = dupRows.Close()
		}
		if len(dupTasks) > 0 {
			out.CrossTaskDupTasks = dupTasks
		}
	}
	if in.CrossTaskNotifyDedup && len(out.CrossTaskDupTasks) > 0 {
		// 푸시 억제: 작업 간 중복은 더 이상 알리지 않음(기록 자체는 유지되며 페이지에서 확인 가능).
	} else {
		RecordNotificationEventTx(ctx, tx, notify.EventFindingCreated, out.FindingID, notify.Snapshot{
			Kind:      notify.EventFindingCreated,
			FindingID: out.FindingID,
			TaskID:    in.TaskID,
			VulnClass: in.VulnClass,
			Name:      in.Name,
			Severity:  in.Severity,
			Summary:   in.Summary,
			AssetIDs:  assets,
		})
	}
	if err := AddFindingTrafficTx(tx, out.FindingID, prepared); err != nil {
		return nil, err
	}
	var err error
	out.Traffic, err = FindingTrafficTx(tx, out.FindingID)
	return out, err
}

// RecordFinding is the atomic legacy/no-recorder path used by tools and tests.
func (s *ExplorationStore) RecordFinding(ctx context.Context, in RecordFindingInput) (out *RecordedFinding, err error) {
	in.ExplorationID = s.expID
	err = s.db.WithEvidenceTx(ctx, func(tx *sql.Tx) error { var e error; out, e = RecordFindingTx(ctx, tx, in, nil); return e })
	return
}

func (d *DB) FindingIDByNodeID(nodeID int64) (id int64, err error) {
	err = d.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
	return
}

// PopulateFindingTrafficIDs only enriches already-visible nodes. It performs no
// discovery or ID guessing, and leaves the legacy node ID unchanged.
func (s *ExplorationStore) PopulateFindingTrafficIDs(nodes []*Node) error {
	byID := map[int64]*Node{}
	var args []any
	var placeholders []string
	for _, n := range nodes {
		if n == nil || n.Kind != KindFinding || byID[n.ID] != nil {
			continue
		}
		byID[n.ID] = n
		args = append(args, n.ID)
		placeholders = append(placeholders, fmt.Sprintf("$%d", len(args)))
	}
	if len(args) == 0 {
		return nil
	}
	rows, err := s.db.Query(`SELECT f.id,f.node_id,(SELECT count(*) FROM finding_traffic_bindings b WHERE b.finding_id=f.id) FROM findings f WHERE f.node_id IN (`+strings.Join(placeholders, ",")+`)`, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var findingID, nodeID int64
		var count int
		if err := rows.Scan(&findingID, &nodeID, &count); err != nil {
			return err
		}
		n := byID[nodeID]
		n.FindingID, n.FindingNodeID, n.TrafficCount = findingID, nodeID, count
	}
	return rows.Err()
}

// SetFindingReportVersionByNodeID는 취약점 보고서를 기록한다. 입력은 탐색 노드 ID일 수도 있고,
// findings 테이블 기본 키 — 두 모델 모두 얻을 수 있음(report_finding 반환 첫 행은 노드 ID, JSON에는
// 레코드 ID), 프로덕션 reporter는 먼저 레코드 ID를 시도한 후 노드 ID로 정정하므로 한 라운드를 그냥 낭비한다.
// 해석 순서: 먼저 node_id로 정확히 매칭하고, 안 되면 입력값을 findings.id로 보고 node_id를 역조회합니다.
func (d *DB) SetFindingReportVersionByNodeID(ctx context.Context, nodeID int64, report string, version *int64) (n int64, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var id int64
		errLookup := tx.QueryRow(`SELECT id FROM findings WHERE node_id=$1`, nodeID).Scan(&id)
		if errors.Is(errLookup, sql.ErrNoRows) {
			// 'findings.id 전달'과 호환: 해당 node_id를 역조회하고 이후 노드 기준으로 계속.
			var realNode sql.NullInt64
			if err := tx.QueryRow(`SELECT id,node_id FROM findings WHERE id=$1`, nodeID).Scan(&id, &realNode); err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return nil
				}
				return err
			}
			if realNode.Valid {
				nodeID = realNode.Int64
			}
		} else if errLookup != nil {
			return errLookup
		}
		if err := LockFindingEvidenceTx(tx, id, version); err != nil {
			return err
		}
		res, err := tx.Exec(`UPDATE findings SET report=$2,report_evidence_version=COALESCE($3::bigint,CASE WHEN evidence_version=0 THEN 0 ELSE -1 END) WHERE id=$1`, id, report, version)
		if err != nil {
			return err
		}
		n, err = res.RowsAffected()
		return err
	})
	return
}
