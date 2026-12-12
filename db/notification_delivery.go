package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"strings"
	"time"
)

// 이 파일은 전달 작업의 수령 및 상태 흐름입니다.
//
// 수령에는 ‘리스’를 쓰고 긴 트랜잭션은 쓰지 않는다: 행을 sending으로 설정하고 next_attempt_at을 미래로 밀어
// 리스 만료 시간, 트랜잭션을 커밋한 뒤 네트워크 전송을 수행합니다. 이렇게 하면 전송하는 동안 데이터베이스 잠금을 보유하지 않습니다——
// 네트워크 요청은 수 초 걸릴 수 있으며(클라이언트 타임아웃 15초), 행 잠금을 계속 점유하면 같은 DB의 다른 쓰기 작업을 지연시킵니다.
//
// 대가는 프로세스가 전달 중 크래시하면 행이 sending에 멈춘다는 점입니다. 이는 **자가 치유** 가능합니다: 리스 만료 후
// next_attempt_at이 과거로 떨어지면 다음 차례 수령 시 같은 행을 다시 집어옵니다(수령 조건의
// state IN ('pending','sending')). 재시도 횟수는 가져올 때 이미 +1이므로 크래시가 초래하지 않음
// 무한 재시도——MaxNotifyAttempts회 기회를 다 쓰면 failed 상태로 떨어져 수동 처리를 기다립니다.

// MaxNotifyAttempts는 단일 전달의 최대 시도 횟수(첫 시도 포함)입니다.
// 전달 엔진이 아니라 여기에 정의합니다: 상태 머신 자체의 정책이며, 엔진은 실행자일 뿐입니다.
const MaxNotifyAttempts = 3

// MaxDigestBatchSize는 단일 다이제스트 배치에서 한 번에 최대 몇 개의 전달 항목을 병합하는지를 나타냅니다.
//
// 존재 이유는 리소스다: 한 집계 주기 안에서 수만 개의 취약점이 스캔된다면(충분히 가능—한 번의 전체 스캔
// 할 수 있습니다), 상한을 두지 않으면 가져오기가 모든 행을 메모리에 읽어 하나의 초장문 메시지로 렌더링하며,
// 그런 다음 채널의 길이 상한에 의해 대부분 잘려 나갑니다—메모리를 낭비할 뿐 아니라 잘려 나간 취약점들을 **조용히 잃습니다**.
// 상한을 설정하면 초과분은 큐에 남아 다음 배치가 되고, 다음 주기에 자연스럽게 발송되어 유실되지 않습니다.
//
// 500을 선택한 근거: 메시지로 렌더링한 후 WeCom 4096바이트 상한 안에서 여전히 "읽을 내용이 있는" 규모이기 때문이다;
// 아무리 커져도 잘림이 더 뒤쪽에서 발생할 뿐이다.
const MaxDigestBatchSize = 500

// NotificationDelivery는 하나의 전달 작업으로, 렌더링에 필요한 채널 설정과 이벤트 스냅샷을 포함합니다.
type NotificationDelivery struct {
	ID            int64           `json:"id"`
	EventID       int64           `json:"event_id"`
	ChannelID     int64           `json:"channel_id"`
	State         string          `json:"state"`
	Attempts      int             `json:"attempts"`
	NextAttemptAt time.Time       `json:"next_attempt_at"`
	LastError     string          `json:"last_error"`
	BatchID       *int64          `json:"batch_id,omitempty"`
	CreatedAt     time.Time       `json:"created_at"`
	SentAt        *time.Time      `json:"sent_at,omitempty"`
	Snapshot      json.RawMessage `json:"snapshot,omitempty"`
	// 공동 로드된 렌더링 컨텍스트이며 JSON에는 포함되지 않습니다(server 계층에서 DTO 구성).
	Channel *NotificationChannel `json:"-"`
	// FindingID/EventKind는 이벤트에서 함께 나와, 기록 목록에서 취약점 상세로 바로 이동할 수 있게 한다.
	FindingID int64  `json:"finding_id,string"`
	EventKind string `json:"event_kind"`
	// ChannelName/ChannelKind는 목록 표시용 중복 필드로, 프런트엔드의 2차 조회를 생략합니다.
	ChannelName string `json:"channel_name"`
	ChannelKind string `json:"channel_kind"`
}

const notificationDeliveryCols = `d.id, d.event_id, d.channel_id, d.state, d.attempts, d.next_attempt_at,
       d.last_error, d.batch_id, d.created_at, d.sent_at`

// joinedDeliveryQuery는 전달 행의 통합 읽기 형태: 전달 + 이벤트 스냅샷 + 채널 설정.
// 메시지 하나를 렌더링하려면 세 가지가 모두 필요하며, 따로 조회하면 세 번의 왕복이 발생합니다.
const joinedDeliveryQuery = `SELECT ` + notificationDeliveryCols + `,
       e.snapshot, e.kind, e.finding_id,
       c.id, c.name, c.kind, c.enabled, c.config, c.mode, c.filter, c.rate_per_min
FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id
JOIN notification_channels c ON c.id = d.channel_id`

func scanNotificationDelivery(sc interface{ Scan(...any) error }) (*NotificationDelivery, error) {
	var (
		dl        NotificationDelivery
		lastErr   sql.NullString
		batchID   sql.NullInt64
		sentAt    sql.NullTime
		snapshot  []byte
		eventKind string
		channel   NotificationChannel
		chEnabled bool
	)
	if err := sc.Scan(&dl.ID, &dl.EventID, &dl.ChannelID, &dl.State, &dl.Attempts, &dl.NextAttemptAt,
		&lastErr, &batchID, &dl.CreatedAt, &sentAt,
		&snapshot, &eventKind, &dl.FindingID,
		&channel.ID, &channel.Name, &channel.Kind, &chEnabled, &channel.Config, &channel.Mode, &channel.Filter, &channel.RatePerMin); err != nil {
		return nil, err
	}
	dl.LastError = lastErr.String
	if batchID.Valid {
		dl.BatchID = &batchID.Int64
	}
	if sentAt.Valid {
		dl.SentAt = &sentAt.Time
	}
	dl.Snapshot = json.RawMessage(snapshot)
	dl.EventKind = eventKind
	dl.ChannelName = channel.Name
	dl.ChannelKind = channel.Kind
	channel.Enabled = &chEnabled
	dl.Channel = &channel
	return &dl, nil
}

// claimQuery는 한 번의 클레임을 설명합니다: 먼저 sel로 후보를 골라 잠그고, 그다음 sending으로 설정한 뒤
// 임대를 연장한다. sel의 lease 자리는 호출자가 $n 자리표시자로 두고 직접 인자를 넘긴다.
type claimQuery struct {
	sql  string
	args []any
}

// ClaimRealtimeDeliveries는 특정 채널의 만료된 실시간 발송을 최대 limit건까지 가져옵니다.
//
// 의도적으로 **단일 채널** 단위로 가져오며 '전역으로 한 묶음 받아 골라 발송'하지 않습니다: 속도 제한 게이트는 전달 엔진에서 채널별로
// 유지하려면 이 채널이 이번 라운드에 몇 개 더 보낼 수 있는지 먼저 알아야 하고, 그다음 같은 수의 행을 가져와야만 속도 제한이 소모되지 않습니다
// 재시도 횟수. 반대로 먼저 가져온 뒤 버리면, 레이트 리밋에 막힌 행은 이미 attempts로 한 번 집계된 상태입니다,
// 3회 예산은 순수 대기만으로 소진되어 결국 failed에 빠집니다.
//
// 조건에 「임대가 만료된 sending」이 포함된다——그게 크래시 자가 치유의 지점이다. lease는 단일 실행보다 확실히 커야 한다
// 전달의 최악 소요 시간(채널 HTTP 클라이언트 타임아웃 15초), 그렇지 않으면 같은 행이 두 dispatcher에 의해
// 동시 전달. 동시에 비활성화된 채널을 차단: 비활성화 작업이 기존 전달을 skipped로 표시했으며,
// 여기서 한 번 더 차단해 비활성화와 수령이 동시에 일어날 때 빠져나가는 것을 막는다.
func (d *DB) ClaimRealtimeDeliveries(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	return d.claimDeliveries(ctx, lease, claimQuery{
		sql: `SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now()
  AND c.enabled AND c.mode = $4
ORDER BY dd.next_attempt_at, dd.id
FOR UPDATE OF dd SKIP LOCKED
LIMIT $5`,
		args: []any{channelID, NotifyStatePending, NotifyStateSending, NotifyModeRealtime, limit},
	}, nil)
}

// DigestBatchDue는 해당 채널에 만기 배치가 충분히 쌓였는지 보고합니다: 대기 중인 발송이 있고, **가장 오래된 것**
// 연령이 집계 주기에 도달했습니다.
//
// 판정 기준은 가장 오래된 전달의 경과 시간이며 wall clock이 아닙니다: 이렇게 하면 방금 만든 채널이 정시에 맞춰져서
// 즉시 한 건짜리 「요약」을 내보내므로, 오래 적체된 배치도 한 라운드를 헛되이 기다리지 않습니다.
//
// ClaimDigestBatch와 분리한 이유는 의미가 다르기 때문이다: 이 함수는 '보낼지 말지'만 답한다,
// 반면 수령은 해당 채널의 **모든** 발행 대기분(아직 연령 미달인 것 포함)을 가져가야 함—그렇지 않으면 한 주기
// 여러 메시지로 쪼개지면 요약이 의미를 잃습니다.
func (d *DB) DigestBatchDue(ctx context.Context, channelID int64, minAge time.Duration) (bool, error) {
	var due bool
	err := d.QueryRowContext(ctx, `SELECT EXISTS (
  SELECT 1 FROM notification_deliveries d
  JOIN notification_channels c ON c.id = d.channel_id
  WHERE d.channel_id = $1 AND d.state IN ($2,$3) AND c.enabled
  GROUP BY d.channel_id
  HAVING min(d.created_at) <= now() - make_interval(secs => $4)
)`, channelID, NotifyStatePending, NotifyStateSending, int64(minAge.Seconds())).Scan(&due)
	return due, err
}

// ClaimDigestBatch는 특정 채널의 현재 만료된 발송 대기 딜리버리를 하나의 요약 배치로 가져옵니다,
// 한 배치당 최대 MaxDigestBatchSize개입니다.
//
// 동일 배치의 모든 전달은 batch_id를 공유하며, 집합 내 최소 id를 배치 번호로 사용합니다(안정적이고 읽기 쉬우며,
// 추가 시퀀스 없음). 재시도 시 COALESCE로 원래 배치 번호를 유지하여 '이 N개는 함께 전송됨'을 보존합니다.
// 여러 번 재시도한 뒤에도 여전히 유효합니다.
//
// id 오름차순으로 앞 N건 조회(무작위 아님): 가장 먼저 생성된 전달이 먼저 전송되어 적체 시 발생하지 않음.
// 「새 취약점 먼저 발송, 오래된 취약점은 항상 뒤에」라는 기아.
func (d *DB) ClaimDigestBatch(ctx context.Context, channelID int64, limit int, lease time.Duration) ([]*NotificationDelivery, error) {
	if limit <= 0 {
		return nil, nil
	}
	// limit는 **메모리 상한**이며, 호출자가 MaxDigestBatchSize를 전달합니다; 여기서 한 번 더 제한합니다,
	// 호출자가 더 큰 값을 전달하는 것을 방지합니다.
	//
	// 의도적으로 「레이트 리밋 한도」를 배치 크기로 인정하지 않습니다: 레이트 리밋 단위는 메시지 수—한 배치는
	// 한 메시지가 토큰 하나를 소모하고 server 계층의 takeTokens가 차감—「한 배치에 몇 개를 담는지
	// 취약점」은 서로 다른 두 차원입니다. 한때 rate_per_min이 digest에 적용되도록 매 라운드
	// 요청 예산이 배치 크기로 전달되어, rate=20/min 채널은 배치마다 취약점 1건만 담게 됨,
	// digest는 요약 문구가 붙은 실시간 푸시로 퇴화합니다. 속도 제한을 바꾸려면 takeTokens의 want를 바꾸세요,
	// 여기는 건드리지 마세요.
	if limit > MaxDigestBatchSize {
		limit = MaxDigestBatchSize
	}
	out, err := d.claimDeliveries(ctx, lease, claimQuery{
		sql: `SELECT dd.id FROM notification_deliveries dd
JOIN notification_channels c ON c.id = dd.channel_id
WHERE dd.channel_id = $1 AND dd.state IN ($2,$3) AND dd.next_attempt_at <= now() AND c.enabled
ORDER BY dd.id
FOR UPDATE OF dd SKIP LOCKED
LIMIT $4`,
		args: []any{channelID, NotifyStatePending, NotifyStateSending, limit},
	}, func(tx *sql.Tx, ids []int64) error {
		batchID := ids[0]
		for _, id := range ids {
			if id < batchID {
				batchID = id
			}
		}
		ph, idArgs := placeholders(2, ids)
		_, err := tx.ExecContext(ctx, `UPDATE notification_deliveries SET batch_id = COALESCE(batch_id, $1)
WHERE id IN (`+ph+`)`, append([]any{batchID}, idArgs...)...)
		return err
	})
	return out, err
}

// claimDeliveries는 '선택 + sending 설정으로 리스 연장 + 전체 행 읽기'를 모두 하나의 트랜잭션에서 수행합니다.
// postClaim은 선택적 추가 단계입니다(집계 배치에서 이를 사용해 batch_id를 기록).
func (d *DB) claimDeliveries(ctx context.Context, lease time.Duration, cq claimQuery, postClaim func(*sql.Tx, []int64) error) ([]*NotificationDelivery, error) {
	tx, err := d.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback() //nolint:errcheck // 提交成功后是 no-op

	ids, err := selectForClaim(ctx, tx, cq.sql, cq.args...)
	if err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, tx.Commit()
	}
	// sending을 설정하고 next_attempt_at을 미래로 미룹니다: 이 미래 시점이 바로 리스 만료 시각입니다,
	// 「리스 미만료」와 「재시도 시간 미도래」가 따라서 동일한 조건 표현을 공유하므로 새 컬럼을 추가할 필요가 없음
	ph, idArgs := placeholders(3, ids)
	if _, err := tx.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, attempts=attempts+1, next_attempt_at=now()+make_interval(secs => $2)
WHERE id IN (`+ph+`)`,
		append([]any{NotifyStateSending, lease.Seconds()}, idArgs...)...); err != nil {
		return nil, err
	}
	if postClaim != nil {
		if err := postClaim(tx, ids); err != nil {
			return nil, err
		}
	}
	out, err := loadDeliveriesTx(ctx, tx, ids)
	if err != nil {
		return nil, err
	}
	return out, tx.Commit()
}

func selectForClaim(ctx context.Context, tx *sql.Tx, query string, args ...any) ([]int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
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
	return ids, rows.Err()
}

func loadDeliveriesTx(ctx context.Context, tx *sql.Tx, ids []int64) ([]*NotificationDelivery, error) {
	ph, args := placeholders(1, ids)
	rows, err := tx.QueryContext(ctx, joinedDeliveryQuery+` WHERE d.id IN (`+ph+`) ORDER BY d.id`, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		dl, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, dl)
	}
	return out, rows.Err()
}

// MarkDeliveriesSent는 전달 배치를 배송 완료로 표시합니다.
func (d *DB) MarkDeliveriesSent(ctx context.Context, ids []int64) error {
	ph, args := placeholders(2, ids)
	if len(args) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, sent_at=now(), last_error='' WHERE id IN (`+ph+`)`, append([]any{NotifyStateSent}, args...)...)
	return err
}

// RescheduleDeliveries는 일괄 전달을 pending으로 되돌리고 재시도 시간을 미룹니다.
//
// 새 중간 상태를 도입하지 않고 pending으로 되돌리는 것은 '남은 기회 횟수'를 한 곳에서만
// 표현(MaxNotifyAttempts)으로, 상태 머신의 분기가 재시도 정책에 따라 비대해지는 것을 방지합니다.
func (d *DB) RescheduleDeliveries(ctx context.Context, ids []int64, delay time.Duration, errMsg string) error {
	ph, args := placeholders(4, ids)
	if len(args) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, next_attempt_at=now()+make_interval(secs => $2), last_error=$3
WHERE id IN (`+ph+`)`,
		append([]any{NotifyStatePending, delay.Seconds(), truncateNotifyError(errMsg)}, args...)...)
	return err
}

// DeferDeliveries는 한 배치의 전달을 pending으로 되돌려 즉시 다시 가져올 수 있게 하고, **가져올 때 계산된 그 한 번의 시도를 취소한다**.
//
// 용도는 하나뿐입니다: 집계 메시지를 채널 길이 상한에 맞춰 나눠 보낼 때, 현재 메시지에 들어가지 않은 항목은 다음 배치로 넘겨야 합니다.
// 실패가 아니므로 재시도 예산을 소모해서는 안 된다—수령 시 attempts는 이미 낙관적으로 +1 되었다,
// 여기서는 반드시 다시 줄여야 합니다. 그렇지 않으면 500건의 적체가 구간당 20건씩 25개 구간으로 나뉩니다.
// 끝 항목들은 3번째 구간에서 MaxNotifyAttempts에 의해 failed로 판정됐지만, 한 번도 오류를 낸 적이 없습니다.
//
// GREATEST(...,0)는 '누군가 수동으로 재전송해 attempts를 0으로 만든 뒤 다시 여기로 오는' 상황을 받쳐줍니다,
// 카운트가 음수가 되지 않게 한다.
func (d *DB) DeferDeliveries(ctx context.Context, ids []int64, reason string) error {
	ph, args := placeholders(3, ids)
	if len(args) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$1, attempts=GREATEST(attempts-1, 0), next_attempt_at=now(), last_error=$2
WHERE id IN (`+ph+`)`,
		append([]any{NotifyStatePending, truncateNotifyError(reason)}, args...)...)
	return err
}

// FailDeliveries는 여러 전달을 최종 실패로 표시하며, 전달 이력에서 수동 재전송을 기다립니다.
func (d *DB) FailDeliveries(ctx context.Context, ids []int64, errMsg string) error {
	// 플레이스홀더는 $3부터 시작합니다: $1은 state, $2는 last_error입니다.
	ph, args := placeholders(3, ids)
	if len(args) == 0 {
		return nil
	}
	_, err := d.ExecContext(ctx, `UPDATE notification_deliveries SET state=$1, last_error=$2 WHERE id IN (`+ph+`)`,
		append([]any{NotifyStateFailed, truncateNotifyError(errMsg)}, args...)...)
	return err
}

// RetryNotificationDelivery 수동으로 전달 하나 재발송: pending으로 재설정, 재시도 횟수를 0으로 초기화,
// 즉시 만료. 카운트 초기화는 의도적——사람이 「재전송」을 클릭했다는 것은 이전 실패 원인이 처리되었음을 의미하므로,
// 이전 카운트로 제한하는 것은 이치에 맞지 않습니다.
func (d *DB) RetryNotificationDelivery(ctx context.Context, id int64) error {
	res, err := d.ExecContext(ctx, `UPDATE notification_deliveries
SET state=$2, attempts=0, next_attempt_at=now(), last_error=''
WHERE id=$1 AND state IN ($3,$4)`, id, NotifyStatePending, NotifyStateFailed, NotifyStateSkipped)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("전달 %d이 존재하지 않거나 현재 상태에서는 재전송할 수 없습니다", id)
	}
	return nil
}

// NotificationDeliveryFilter는 전달 이력의 조회 조건입니다.
type NotificationDeliveryFilter struct {
	ChannelID int64
	State     string
	EventKind string
}

func (f NotificationDeliveryFilter) where() (string, []any) {
	var conds []string
	var args []any
	if f.ChannelID > 0 {
		args = append(args, f.ChannelID)
		conds = append(conds, fmt.Sprintf("d.channel_id=$%d", len(args)))
	}
	if f.State != "" {
		args = append(args, f.State)
		conds = append(conds, fmt.Sprintf("d.state=$%d", len(args)))
	}
	if f.EventKind != "" {
		args = append(args, f.EventKind)
		conds = append(conds, fmt.Sprintf("e.kind=$%d", len(args)))
	}
	if len(conds) == 0 {
		return "", nil
	}
	return " WHERE " + strings.Join(conds, " AND "), args
}

// ListNotificationDeliveries는 페이지네이션으로 전송 기록을 반환하며, 최신이 앞에 옵니다.
func (d *DB) ListNotificationDeliveries(ctx context.Context, f NotificationDeliveryFilter, page, pageSize int) ([]*NotificationDelivery, int, error) {
	if page < 1 {
		page = 1
	}
	if pageSize <= 0 || pageSize > 200 {
		pageSize = 50
	}
	where, args := f.where()

	var total int
	if err := d.QueryRowContext(ctx, `SELECT count(*) FROM notification_deliveries d
JOIN notification_events e ON e.id = d.event_id`+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}

	q := fmt.Sprintf("%s%s ORDER BY d.id DESC LIMIT $%d OFFSET $%d",
		joinedDeliveryQuery, where, len(args)+1, len(args)+2)
	rows, err := d.QueryContext(ctx, q, append(args, pageSize, (page-1)*pageSize)...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	out := []*NotificationDelivery{}
	for rows.Next() {
		dl, err := scanNotificationDelivery(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, dl)
	}
	return out, total, rows.Err()
}

// truncateNotifyError는 오류 메시지를 컬럼이 허용하는 길이로 자른다. 채널이 반환하는 응답 본문은 매우 길 수 있다
// (특히 범용 Webhook이 자체 구축 서비스로 갈 때), 자르지 않으면 히스토리 목록의 페이로드가 커집니다.
func truncateNotifyError(msg string) string {
	const max = 500
	if len(msg) <= max {
		return msg
	}
	// 문자 경계로 되돌려 UTF-8 문자가 반쪽만 남아 프런트엔드에 깨진 문자로 표시되는 것을 방지합니다.
	cut := max
	for cut > 0 && !isUTF8Start(msg[cut]) {
		cut--
	}
	return msg[:cut] + "…"
}

func isUTF8Start(b byte) bool { return b&0xC0 != 0x80 }

// placeholders는 start부터 시작하는 $n 자리표시자 문자열과 해당 매개변수를 생성하여 IN (...)에 사용한다.
// 예: start=3, ids=[7,8] → "$3,$4", [7,8].
func placeholders(start int, ids []int64) (string, []any) {
	ph := make([]string, 0, len(ids))
	args := make([]any, 0, len(ids))
	for i, id := range ids {
		ph = append(ph, fmt.Sprintf("$%d", start+i))
		args = append(args, id)
	}
	return strings.Join(ph, ","), args
}
