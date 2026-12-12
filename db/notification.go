package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"
	"time"

	"github.com/chu0119/pojun/notify"
)

// 이 파일은 IM 푸시의 채널 구성 및 이벤트 계층입니다. 전달 작업의 수령과 상태 전환은 다음을 참조
// db/notification_delivery.go。
//
// 두 가지 불변 조건은 이 파일을 수정할 때 반드시 유지해야 합니다:
//
//  1. 취약점을 쓰는 트랜잭션(RecordFindingTx)은 InsertNotificationEventTx를 한 번만 호출해 블라인드 삽입을 수행합니다,
//     알림 관련 테이블을 전혀 읽지 않고, 필터 매칭도 하지 않습니다. 여기에 도입되는 모든 읽기 작업은 ... 때문에 문제를 일으킬 수 있습니다.
//     사용자가 잘못 설정한 필터 조건 때문에 취약점 쓰기 트랜잭션이 오염되거나 중단될 수 있습니다.
//  2. 필터 매칭은 절대 오류를 내지 않음: 설정이 잘못된 경우 일괄 '일치'로 처리(notify.Match 참고). 많이 보내는 쪽을 택함,
//     푸시를 빠뜨리면 안 됩니다.

// ErrNotificationChannelNotFound 채널이 존재하지 않습니다.
var ErrNotificationChannelNotFound = errors.New("알림 채널이 존재하지 않습니다")

// 전달 상태.
const (
	NotifyStatePending = "pending" // 전송 대기
	NotifyStateSending = "sending" // 이미 어떤 dispatcher가 가져갔고 리스가 만료되지 않음
	NotifyStateSent    = "sent"    // 전달됨
	NotifyStateFailed  = "failed"  // 재시도 소진 또는 영구 실패 시 수동으로 다시 보낼 수 있습니다.
	NotifyStateSkipped = "skipped" // 채널이 비활성화되어 더 이상 전송하지 않습니다
)

// 푸시 모드.
const (
	NotifyModeRealtime = "realtime"
	NotifyModeDigest   = "digest"
)

// ValidNotifyMode 화이트리스트로 푸시 모드를 검증(findings.status와 동일한 원리: DB CHECK를 사용하지 않고,
// 추후 확장을 용이하게 하기 위함).
func ValidNotifyMode(m string) bool {
	return m == NotifyModeRealtime || m == NotifyModeDigest
}

// NotificationChannel은 채널 인스턴스 설정입니다. Config와 Filter는 원본 JSON을 그대로 유지하고,
// 파싱은 notify 패키지에 맡깁니다——db 계층은 해당 필드의 의미를 이해하지 못합니다.
type NotificationChannel struct {
	ID     int64           `json:"id"`
	Name   string          `json:"name"`
	Kind   string          `json:"kind"`
	Mode   string          `json:"mode"`
	Config json.RawMessage `json:"config"`
	Filter json.RawMessage `json:"filter"`
	// Enabled를 포인터로 쓰는 것은 「이 필드를 전달하지 않음」과 「명시적으로 false 전달」을 구분하기 위해서입니다——
	// 프런트엔드 토글 컨트롤은 변경된 필드만 제출한다.
	Enabled    *bool     `json:"enabled,omitempty"`
	RatePerMin int       `json:"rate_per_min"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

// IsEnabled는 채널 활성화 여부를 반환합니다. Enabled가 nil(미로드)이면 활성화된 것으로 처리합니다.
func (c *NotificationChannel) IsEnabled() bool { return c.Enabled == nil || *c.Enabled }

// NotificationEvent는 하나의 이벤트 사실이다.
type NotificationEvent struct {
	ID        int64           `json:"id"`
	Kind      string          `json:"kind"`
	FindingID int64           `json:"finding_id"`
	Snapshot  json.RawMessage `json:"snapshot"`
	CreatedAt time.Time       `json:"created_at"`
}

const notificationChannelCols = `id, name, kind, enabled, config, mode, filter, rate_per_min, created_at, updated_at`

func scanNotificationChannel(sc interface{ Scan(...any) error }) (*NotificationChannel, error) {
	var c NotificationChannel
	var enabled bool
	if err := sc.Scan(&c.ID, &c.Name, &c.Kind, &enabled, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin, &c.CreatedAt, &c.UpdatedAt); err != nil {
		return nil, err
	}
	c.Enabled = &enabled
	return &c, nil
}

// ListNotificationChannels는 모든 채널 인스턴스를 반환하며, 활성화된 것이 앞에 오고 같은 등급은 id 순으로 정렬합니다.
// 정렬을 SQL에 넣은 것은 UI와 dispatcher가 동일한 안정 순서를 보도록 하기 위해서입니다.
func (d *DB) ListNotificationChannels(ctx context.Context) ([]*NotificationChannel, error) {
	rows, err := d.QueryContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels
ORDER BY enabled DESC, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		c, err := scanNotificationChannel(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// NotificationChannelByID는 단일 채널을 가져옵니다.
func (d *DB) NotificationChannelByID(ctx context.Context, id int64) (*NotificationChannel, error) {
	row := d.QueryRowContext(ctx, `SELECT `+notificationChannelCols+` FROM notification_channels WHERE id=$1`, id)
	c, err := scanNotificationChannel(row)
	if err == sql.ErrNoRows {
		return nil, ErrNotificationChannelNotFound
	}
	return c, err
}

// SaveNotificationChannel은 채널을 새로 만들거나 업데이트합니다.
//
// 업데이트 시 호출자가 명시적으로 제공한 필드(nil 아님 / 비어 있지 않음)만 덮어쓰므로 프런트엔드는 부분 제출이 가능합니다.
// 수정용 드로어 폼이며, config에서 표시하지 않은 필드를 다시 전송할 필요가 없음 — 다시 전송하면 오히려
// '마스킹 값이 실제 키를 덮어쓰는' 사고.
func (d *DB) SaveNotificationChannel(ctx context.Context, c *NotificationChannel) (int64, error) {
	if c.Mode == "" {
		c.Mode = NotifyModeRealtime
	}
	// 여기서는 의도적으로 0에 아무런 가공을 **하지 않습니다**: 0은 유효한 설정이며 의미는 "속도 제한 없음"입니다.
	//
	// 한때 `if c.RatePerMin <= 0 { c.RatePerMin = 기본값 }`으로 작성했는데, 본래 의도는 '지정되지 않았을 때
	// 안전한 기본값을 준다」는 것이지만 「명시적으로 0으로 설정」도 함께 삼켜 버립니다—문서, UI 힌트와
	// takeTokens는 모두 0을 무제한으로 해석하는데, 여기서만 몰래 20으로 바꿨다(딩톡/위챗워크/Telegram).
	// 또는 100(Feishu)인데, 운영자는 속도 제한을 풀었다고 생각하지만 실제로는 분당 20에 막혀 있고 아무런 안내도 없습니다.
	//
	// "미지정"과 "명시적 0"의 차이는 호출자만 안다(요청 본문에서 필드 생략 vs 명시적으로 0 전달),
	// 따라서 기본값은 필드가 없을 때 server 계층에서 채웁니다. notifyCreateChannel을 참고하세요.
	if c.RatePerMin < 0 {
		return 0, errors.New("속도 제한 값은 음수일 수 없습니다")
	}
	if c.Config == nil {
		c.Config = json.RawMessage(`{}`)
	}
	if c.Filter == nil {
		c.Filter = json.RawMessage(`{}`)
	}
	enabled := c.IsEnabled()

	if c.ID == 0 {
		var id int64
		err := d.QueryRowContext(ctx, `INSERT INTO notification_channels(name,kind,enabled,config,mode,filter,rate_per_min)
VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING id`,
			c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin).Scan(&id)
		return id, err
	}
	res, err := d.ExecContext(ctx, `UPDATE notification_channels
SET name=$2, kind=$3, enabled=$4, config=$5, mode=$6, filter=$7, rate_per_min=$8
WHERE id=$1`,
		c.ID, c.Name, c.Kind, enabled, string(c.Config), c.Mode, string(c.Filter), c.RatePerMin)
	if err != nil {
		return 0, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return 0, ErrNotificationChannelNotFound
	}
	return c.ID, nil
}

// SetNotificationChannelEnabled는 활성화/비활성화를 전환합니다.
//
// 채널을 비활성화할 때 아직 발송되지 않은 전송도 함께 skipped로 표시합니다: 그렇지 않으면 다시 활성화한 후
// 갑자기 「중지 기간 적체」된 오래된 취약점을 받게 되어, 시효가 지났고 신규로 오판하기 쉽습니다.
func (d *DB) SetNotificationChannelEnabled(ctx context.Context, id int64, enabled bool) error {
	return d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE notification_channels SET enabled=$2 WHERE id=$1`, id, enabled)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrNotificationChannelNotFound
		}
		if !enabled {
			if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET state=$2, last_error=$3
WHERE channel_id=$1 AND state IN ($4,$5)`,
				id, NotifyStateSkipped, "채널이 비활성화되었습니다", NotifyStatePending, NotifyStateSending); err != nil {
				return err
			}
		}
		return nil
	})
}

// DeleteNotificationChannel은 채널을 삭제합니다. 해당 전달 이력은 외래 키에 따라 연쇄 삭제됩니다
// (채널 구성이 모두 사라져 이력을 해석할 수 없음).
func (d *DB) DeleteNotificationChannel(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `DELETE FROM notification_channels WHERE id=$1`, id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrNotificationChannelNotFound
	}
	return nil
}

// RecordNotificationEventTx는 호출자의 트랜잭션에서 **best-effort**로 푸시 이벤트 하나를 기록합니다.
//
// 이는 취약점 쓰기 경로에서 유일한 알림 관련 변경입니다: 한 번의 INSERT, 어떤 테이블도 읽지 않고, 채널도 인식하지 않으며,
// 필터링하지 않는다. 트랜잭션 커밋은 '취약점 적재'와 '푸시 작업 존재'의 원자적 일관성을 보장하며,
// 제출은 성공했지만 대기열에 들어가지 않아 메시지가 영구적으로 유실되는 창은 없습니다.
//
// 두 가지 핵심 설계는 모두 즉흥적으로 작성한 것이 아닙니다:
//
//  1. **왜 SAVEPOINT를 쓰는가**: PostgreSQL에서 트랜잭션 내 어느 문장이든 오류가 나면 전체 트랜잭션이
//     aborted 상태에서는 이후 모든 문장(COMMIT 포함)이 일괄 실패합니다. 그래서 「이 INSERT를 무시
//     의 오류, 호출자가 계속 제출하도록」은 PG에서 불가능—오류를 세이브포인트로 격리하지 않는 한
//     이 문장에서는. 저장점이 없으면 '전체 롤백'이라는 선택지밖에 없습니다.
//
//  2. **왜 전체 롤백이 잘못인가**: 푸시는 편의 기능이고, 취약점 기록이야말로 제품 자체다. 하나의 알림
//     테이블 문제(구 DB 미마이그레이션, 디스크 일시 장애)로 고위험 취약점이 DB에 저장되지 않으면 안 됨. 그래서 여기서 격리
//     오류를 내고 로그를 남긴 뒤 false를 반환해 취약점 쓰기가 평소대로 커밋되게 합니다——대가는 이 푸시 한 건을 잃는 것입니다.
//     bool을 반환하고 error를 반환하지 않는 것은 의도된 설계입니다: 호출자는 이를 쓰기 성패에 영향을 주는 오류로 보아서는 안 됩니다.
func RecordNotificationEventTx(ctx context.Context, tx *sql.Tx, kind string, findingID int64, snap notify.Snapshot) bool {
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[notify] 푸시 이벤트 직렬화 실패 finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `SAVEPOINT notify_event`); err != nil {
		log.Printf("[notify] 저장점 생성 실패 finding=%d: %v", findingID, err)
		return false
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3)`,
		kind, findingID, string(raw)); err != nil {
		log.Printf("[notify] 푸시 이벤트 기록 실패 finding=%d (취약점 기록은 영향 없음): %v", findingID, err)
		// 저장점으로 롤백하여 트랜잭션을 aborted 상태에서 복구한다.
		if _, rbErr := tx.ExecContext(ctx, `ROLLBACK TO SAVEPOINT notify_event`); rbErr != nil {
			log.Printf("[notify] 저장점으로 롤백 실패 finding=%d: %v", findingID, rbErr)
		}
		return false
	}
	// 저장점을 해제하여 긴 트랜잭션에서 불필요한 저장점이 쌓이지 않게 합니다.
	_, _ = tx.ExecContext(ctx, `RELEASE SAVEPOINT notify_event`)
	return true
}

// AddNotificationEvent는 InsertNotificationEventTx의 독립 트랜잭션 버전으로, ...에 속하지 않는
// 기존 트랜잭션 내 호출 지점에서 사용됩니다(예: 채널의 「테스트 메시지 전송」, 실제 finding 없음).
func (d *DB) AddNotificationEvent(ctx context.Context, kind string, findingID int64, snap notify.Snapshot) (int64, error) {
	raw, err := json.Marshal(snap)
	if err != nil {
		return 0, fmt.Errorf("알림 이벤트 스냅샷 직렬화 실패: %w", err)
	}
	var id int64
	err = d.QueryRowContext(ctx, `INSERT INTO notification_events(kind,finding_id,snapshot) VALUES($1,$2,$3) RETURNING id`,
		kind, findingID, string(raw)).Scan(&id)
	return id, err
}

// FanOutPendingEvents는 아직 배정되지 않은 취약점 이벤트를 현재 활성화된 채널에 따라 전달 작업으로 전개하고,
// 이번 라운드에서 처리한 이벤트 수와 새로 생성된 전달 수를 반환.
//
// 전체 라운드 작업은 하나의 트랜잭션에서: 이벤트는 FOR UPDATE SKIP LOCKED로 클레임하고, 여러 프로세스가 동시에 실행
// 도 각각 다른 행을 받습니다(프로젝트에서 아카이브 큐 수령에 같은 기법을 사용합니다, 참조
// db/task_archives.go의 completeNextArchiveJob).
//
// 필터 매칭은 의도적으로 SQL이 아닌 Go 쪽에 둡니다: 채널의 필터 조건은 선택적 필드들의 JSONB 집합입니다,
// SQL로 여섯 가지 조합의 매칭을 표현하면 쿼리 유지보수가 어려워지고, 채널 수는 '사람이 직접 설정한 몇 개'이므로,
// 전체를 로드한 뒤 메모리에서 항목별로 비교하는 것이 더 빠르고 테스트하기도 쉽습니다.
//
// 어떤 채널에도 적중하지 않은 이벤트도 fanned_out으로 표시됩니다. 그렇지 않으면 영원히 배정 대기 집합에 남습니다,
// 매 tick마다 다시 스캔된다.
func (d *DB) FanOutPendingEvents(ctx context.Context, limit int) (eventCount, deliveryCount int, err error) {
	if limit <= 0 {
		limit = 200
	}
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return 0, 0, err
	}
	defer tx.Rollback() //nolint:errcheck // 提交成功后是 no-op

	channels, err := listEnabledNotificationChannelsTx(ctx, tx)
	if err != nil {
		return 0, 0, err
	}
	rows, err := tx.QueryContext(ctx, `SELECT id, kind, finding_id, snapshot FROM notification_events
WHERE NOT fanned_out ORDER BY id FOR UPDATE SKIP LOCKED LIMIT $1`, limit)
	if err != nil {
		return 0, 0, err
	}
	var (
		events      []NotificationEvent
		parsedSnaps []notify.Snapshot
	)
	for rows.Next() {
		var ev NotificationEvent
		if err := rows.Scan(&ev.ID, &ev.Kind, &ev.FindingID, &ev.Snapshot); err != nil {
			rows.Close()
			return 0, 0, err
		}
		var snap notify.Snapshot
		// 스냅샷은 우리가 직접 작성하므로 이론상 반드시 파싱할 수 있습니다. 파싱 실패는 전달 흐름을 막지 않으며,
		// 하지만 이 이벤트는 모든 필드가 비어 있어 필터 조건이 있는 모든 채널에서 건너뛰어집니다 — 한 건 덜 보내는 편이 낫습니다
		// 잘못된 행 하나가 전체 큐를 막지도 않습니다.
		_ = json.Unmarshal(ev.Snapshot, &snap)
		// kind는 인라인 값을 기준으로 합니다: 스냅샷에 있는 것은 렌더링용 사본이라 구버전이 썼을 수 있습니다.
		snap.Kind = ev.Kind
		events = append(events, ev)
		parsedSnaps = append(parsedSnaps, snap)
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return 0, 0, err
	}
	if len(events) == 0 {
		return 0, 0, tx.Commit()
	}

	type pending struct {
		eventID   int64
		channelID int64
	}
	var toInsert []pending
	for i, snap := range parsedSnaps {
		for _, ch := range channels {
			if !notify.Match(notify.ParseFilter(ch.Filter), snap) {
				continue
			}
			toInsert = append(toInsert, pending{eventID: events[i].ID, channelID: ch.ID})
		}
	}
	if len(toInsert) > 0 {
		var (
			vals []string
			args []any
		)
		for _, p := range toInsert {
			vals = append(vals, fmt.Sprintf("($%d,$%d)", len(args)+1, len(args)+2))
			args = append(args, p.eventID, p.channelID)
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO notification_deliveries(event_id,channel_id) VALUES `+strings.Join(vals, ","), args...); err != nil {
			return 0, 0, err
		}
	}

	// 이번 라운드 이벤트가 디스패치되었음을 표시합니다. 어떤 채널에도 매칭되지 않은 이벤트도 함께 표시합니다(함수 주석 참고).
	ids := make([]string, 0, len(events))
	markArgs := make([]any, 0, len(events))
	for _, ev := range events {
		markArgs = append(markArgs, ev.ID)
		ids = append(ids, fmt.Sprintf("$%d", len(markArgs)))
	}
	if _, err := tx.ExecContext(ctx, `UPDATE notification_events SET fanned_out=true WHERE id IN (`+strings.Join(ids, ",")+`)`, markArgs...); err != nil {
		return 0, 0, err
	}
	return len(events), len(toInsert), tx.Commit()
}

// listEnabledNotificationChannelsTx는 트랜잭션 내에서 활성화된 채널을 조회함. 수가 매우 적어,
// 페이지네이션도 캐시도 하지 않음 — 캐시는 '설정 변경이 언제 적용되는가'라는 추가 타이밍 문제를 도입한다.
func listEnabledNotificationChannelsTx(ctx context.Context, tx *sql.Tx) ([]*NotificationChannel, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name, kind, config, mode, filter, rate_per_min
FROM notification_channels WHERE enabled ORDER BY id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationChannel{}
	for rows.Next() {
		var c NotificationChannel
		if err := rows.Scan(&c.ID, &c.Name, &c.Kind, &c.Config, &c.Mode, &c.Filter, &c.RatePerMin); err != nil {
			return nil, err
		}
		out = append(out, &c)
	}
	return out, rows.Err()
}

// NotificationAssetNames는 자산 id를 짧은 표시 이름으로 해석하여 푸시 메시지에 사용합니다.
//
// 반환 순서는 입력 인자와 일치하며, 길이는 입력 인자보다 작을 수 있습니다(존재하지 않는 id는 건너뜀). 입력 인자 순서를 유지하는 것은
// 동일한 취약점 메시지의 자산 순서가 여러 번의 전달에서 안정적이도록 하기 위해 — 그렇지 않으면 재시도 후 수신한 메시지에서
// 자산 순서가 바뀌면 '자산이 바뀌었다'로 잘못 읽힙니다.
func (d *DB) NotificationAssetNames(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	ph, args := placeholders(1, ids)
	rows, err := d.QueryContext(ctx, `SELECT id, type, domain, ip, url, app_name, bundle_id FROM assets WHERE id IN (`+ph+`)`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	labels := map[int64]string{}
	for rows.Next() {
		var (
			id                int64
			typ               string
			domain, ip, url   sql.NullString
			appName, bundleID sql.NullString
		)
		if err := rows.Scan(&id, &typ, &domain, &ip, &url, &appName, &bundleID); err != nil {
			return nil, err
		}
		labels[id] = assetDisplayName(typ, domain.String, ip.String, url.String, appName.String, bundleID.String)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	out := make([]string, 0, len(ids))
	seen := map[int64]bool{}
	for _, id := range ids {
		if seen[id] {
			continue
		}
		seen[id] = true
		if label, ok := labels[id]; ok && label != "" {
			out = append(out, label)
		}
	}
	return out, nil
}

// assetDisplayName은 자산 유형에 따라 가장 식별하기 쉬운 표시자를 선택합니다.
// 폴백은 빈 문자열을 반환하고, 호출자가 「이름을 가져올 수 없는 자산」 표시 방식을 결정—이 함수는 자리표시자를 임의 생성하지 않음,
// 그렇지 않으면 「자산#42」 같은 노이즈가 푸시 메시지에 섞여, 독자가 실제 도메인으로 오해합니다.
func assetDisplayName(typ, domain, ip, url, appName, bundleID string) string {
	pick := func(vals ...string) string {
		for _, v := range vals {
			if strings.TrimSpace(v) != "" {
				return v
			}
		}
		return ""
	}
	switch typ {
	case "root_domain", "subdomain":
		return domain
	case "ip":
		return ip
	case "app":
		return pick(appName, bundleID)
	case "service", "endpoint":
		return pick(url, domain, ip)
	default:
		return pick(domain, ip, url, appName)
	}
}

// SetFindingStatusWithNotify는 취약점 처리 상태를 업데이트하고 같은 트랜잭션에서 상태 변경을 한 건 등록합니다.
// 푸시 이벤트.
//
// from=변경 전 상태, found=취약점 존재 여부, notified=이벤트 등록 성공 여부를 반환합니다.
//
// 세 가지 의도된 동작:
//   - 상태가 실제로 변경되지 않으면 이벤트를 등록하지 않습니다. 프런트엔드 드로어가 같은 값을 반복 제출하거나 자동화 스크립트가
//     멱등 재생은 푸시 노이즈를 생성해서는 안 됩니다.
//   - 취약점이 없으면 found=false를 반환하고 아무것도 쓰지 않으며, 호출자가 404로 변환합니다.
//   - 이벤트 등록 실패는 상태 업데이트에 영향을 주지 않음(RecordNotificationEventTx의 세이브포인트 설명 참조),
//     따라서 notified=false 이면 상태는 이미 성공적으로 변경된 것이므로 호출자가 이 때문에 오류를 내면 안 됩니다.
func (d *DB) SetFindingStatusWithNotify(ctx context.Context, id int64, status string) (from string, found bool, notified bool, err error) {
	err = d.WithEvidenceTx(ctx, func(tx *sql.Tx) error {
		var txErr error
		from, found, _, notified, txErr = SetFindingStatusTx(ctx, tx, id, status)
		return txErr
	})
	return from, found, notified, err
}

// SetFindingStatusTx는 **호출자의 트랜잭션** 안에서 취약점 상태를 갱신하고 상태 변경 푸시 이벤트를 등록합니다.
//
// 트랜잭션 레벨 함수로 분리한 것은 모든 상태 변경 경로가 같은 의미 체계를 공유하게 하기 위해서입니다——이전에는 오직
// patchFinding은 알림이 포함된 버전을 사용하며, **재테스트 결론이 「수정됨」일 때**(finding_retests
// 안의 저 `UPDATE findings SET status=...`)는 DB에 직접 쓰므로, 그래서 설정했다
// `on_status_change` 채널은 이런 상태 전환에 대한 푸시를 전혀 받지 못합니다: UI에서 상태가 조용히 바뀌었지만,
// 운영자가 플랫폼을 열어야만 발견함.
//
// from=변경 전 상태, found=취약점 존재 여부, changed=상태가 실제로 변경되었는지 반환,
// notified=이벤트 등록 성공 여부(등록 실패는 상태 갱신에 영향 없음, RecordNotificationEventTx 참고).
func SetFindingStatusTx(ctx context.Context, tx *sql.Tx, id int64, status string) (from string, found bool, changed bool, notified bool, err error) {
	var (
		vulnclass, name, severity, summary string
		taskID                             sql.NullInt64
		assetIDs                           []byte
	)
	scanErr := tx.QueryRowContext(ctx, `SELECT vulnclass, name, severity, summary, task_id, asset_ids, status
FROM findings WHERE id=$1 FOR UPDATE`, id).
		Scan(&vulnclass, &name, &severity, &summary, &taskID, &assetIDs, &from)
	if scanErr == sql.ErrNoRows {
		return "", false, false, false, nil
	}
	if scanErr != nil {
		return "", false, false, false, scanErr
	}
	found = true
	if from == status {
		// 상태가 실제로 변하지 않으면 이벤트를 등록하지 않는다: 같은 값의 중복 제출, 멱등 재생 모두
		// 푸시 노이즈를 발생시킨다.
		return from, true, false, false, nil
	}
	if _, err := tx.ExecContext(ctx, `UPDATE findings SET status=$2 WHERE id=$1`, id, status); err != nil {
		return from, true, false, false, err
	}
	var assets []int64
	_ = json.Unmarshal(assetIDs, &assets)
	notified = RecordNotificationEventTx(ctx, tx, notify.EventFindingStatusChanged, id, notify.Snapshot{
		Kind:       notify.EventFindingStatusChanged,
		FindingID:  id,
		TaskID:     taskID.Int64,
		VulnClass:  vulnclass,
		Name:       name,
		Severity:   severity,
		Summary:    summary,
		AssetIDs:   assets,
		FromStatus: from,
		ToStatus:   status,
	})
	return from, true, true, notified, nil
}

// NotificationStats는 알림 페이지 상단의 개요 카운트입니다.
type NotificationStats struct {
	Channels     int   `json:"channels"`
	ChannelsOn   int   `json:"channels_on"`
	Pending      int   `json:"pending"`
	Failed       int   `json:"failed"`
	SentToday    int   `json:"sent_today"`
	BacklogAgeMS int64 `json:"backlog_age_ms"` // 가장 오래된 발송 대기 전달의 경과 밀리초
}

// NotificationStatsSnapshot은 알림 시스템의 건강도를 요약합니다.
// BacklogAgeMS는 '푸시가 막혔는지'를 판단하는 가장 직접적인 지표입니다. pending 카운트보다 훨씬 유용합니다.
// 적체 3건과 적체 3건의 차이는 3초에서 3시간까지 벌어질 수 있기 때문입니다.
func (d *DB) NotificationStatsSnapshot(ctx context.Context) (*NotificationStats, error) {
	var s NotificationStats
	if err := d.QueryRowContext(ctx, `SELECT
    (SELECT count(*) FROM notification_channels),
    (SELECT count(*) FROM notification_channels WHERE enabled),
    (SELECT count(*) FROM notification_deliveries WHERE state IN ($1,$2)),
    (SELECT count(*) FROM notification_deliveries WHERE state=$3),
    (SELECT count(*) FROM notification_deliveries WHERE state=$4 AND sent_at >= date_trunc('day', now())),
    COALESCE((SELECT EXTRACT(EPOCH FROM (now() - min(created_at))) * 1000 FROM notification_deliveries WHERE state=$1), 0)::bigint`,
		NotifyStatePending, NotifyStateSending, NotifyStateFailed, NotifyStateSent).
		Scan(&s.Channels, &s.ChannelsOn, &s.Pending, &s.Failed, &s.SentToday, &s.BacklogAgeMS); err != nil {
		return nil, err
	}
	return &s, nil
}
