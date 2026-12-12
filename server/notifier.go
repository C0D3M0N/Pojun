package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sync"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/notify"
)

// 전역 설정 키(settings 키-값 테이블에 존재하며, 테이블 생성 불필요).
const (
	// settingNotifyEnabled는 푸시 총 스위치입니다. 기본 켜짐: 유지보수 기간 원클릭 응급 중지에 사용됩니다,
	// 기능 활성화 조건이 아니라—실제 활성화 조건은 '채널이 설정되어 있는지'입니다.
	settingNotifyEnabled = "notify_enabled"
	// settingNotifyPublicBaseURL은 취약점 상세 백링크를 생성하기 위한 외부 접근 주소이다
	// (예: https://pojun.example.com). 비워 두면 메시지에 백링크 버튼이 포함되지 않습니다.
	// 프로젝트에 재사용 가능한 외부 주소 설정이 없어 여기에 새 항목을 추가한다.
	settingNotifyPublicBaseURL = "notify_public_base_url"
	// settingNotifyDigestMinutes는 다이제스트 모드의 주기(분)입니다.
	settingNotifyDigestMinutes = "notify_digest_interval_min"
)

const (
	// notifyTick은 전달 엔진의 폴링 간격입니다. 3초는 해당 엔진 실시간성의 상한이며,
	// 또한 '취약점 DB 저장'부터 'IM 메시지 도착'까지의 주요 지연 원인임.
	notifyTick = 3 * time.Second
	// notifyLease는 전달을 수령할 때의 리스 기간입니다. 단일 전달의 최악 소요 시간보다 반드시 월등히 커야 합니다.
	// (notify 패키지의 HTTP 클라이언트 타임아웃 15초), 그렇지 않으면 동일한 행이 두 개의
	// dispatcher가 동시에 전달.
	notifyLease = 3 * time.Minute
	// notifyFanOutPerTick은 매 라운드 분배되는 이벤트 수를 제한하여 채널을 처음 활성화할 때
	// 과거 백로그를 한 번에 모두 전달 작업으로 확장합니다.
	notifyFanOutPerTick = 200
	// notifyDefaultDigestMinutes는 요약 주기의 기본값이다.
	notifyDefaultDigestMinutes = 30
	// notifyUnlimitedBurstPerTick은 채널에 속도 제한이 없을 때 라운드당 전송 상한입니다.
	// 존재 목적은 '한 채널을 무제한 트래픽으로 설정 + 한 번에 수천 건의 취약점을 스캔'하는 것이
	// 단일 라운드 루프가 장시간 블로킹으로 늘어짐.
	notifyUnlimitedBurstPerTick = 50
	// notifyMaxSendsPerChannelPerTick은 채널당 틱당 최대 전달 건수다.
	//
	// 이 상한은 **임대 기간**에서 역산됩니다: 가져올 때 행에 부여되는 것은 임대(notifyLease = 3분)이며,
	// 한 라운드에서 순차 전달 항목 수가 많아 최악 소요 시간이 리스를 초과하면, 뒤쪽 몇 개는 전송이 끝나기 전에 리스가 만료됩니다.
	// 단일 프로세스 내에서는 상관없습니다(Run은 단일 goroutine으로 직렬 실행되어 tick이 재진입하지 않음). 하지만 **두
	// 프로세스가 같은 DB에 연결**할 때, 상대 측은 리스가 만료된 행을 다시 가져가 중복 전송하며, 또한
	// attempts가 두 배로 증가하고, 원래 프로세스가 아직 전달 중인데도 실패로 판정한다.
	//
	// 값: 3분 리스 / 30초 단일 타임아웃 = 6은 **리스 기간을 정확히 꽉 채우는** 경우이며 여유가 0,
	// 선택 불가; 5를 사용하면 최악 소요 시간 150초에서 30초 여유가 생깁니다. 이 관계는 다음에 의해
	// TestNotifyTickBudgetFitsWithinLease로 고정 — notifyLease를 변경,
	// notifySendTimeout 또는 이 값 중 어느 하나라도 있으면 해당 어서션이 실패함.
	notifyMaxSendsPerChannelPerTick = 5
	// notifySendTimeout은 단일 전송의 타임아웃입니다. 이는 동시에 앞선 상수의 값을 결정합니다,
	// 둘을 곱한 값은 notifyLease를 초과할 수 없습니다. TestNotifyTickBudgetFitsWithinLease를 참고하십시오.
	notifySendTimeout = 30 * time.Second
)

// notifyBackoff는 실패 재시도의 백오프 시퀀스이며, 인덱스는 이미 시도한 횟수입니다.
// 3회 기회(최초 포함)는 db.MaxNotifyAttempts와 대응하며, 둘은 반드시 함께 변경해야 한다.
var notifyBackoff = []time.Duration{
	time.Second,
	5 * time.Second,
	30 * time.Second,
}

// Notifier는 취약점 푸시의 전달 엔진입니다.
//
// Scheduler와 병렬로 독립 goroutine으로 실행됩니다(server.New 참고). 의도적으로 재사용하지 않습니다.
// Scheduler의 tick: 푸시의 실시간성 요구(3초)와 트리거의 업무 리듬이 서로 다르며,
// 또한 둘의 실패는 서로 영향을 주지 않아야——푸시가 막혀도 agent 트리거에 영향을 주면 안 됨.
type Notifier struct {
	s  *Server
	pg *db.DB

	// mu가 buckets를 보호합니다. 채널 수가 적고 경쟁이 낮아 뮤텍스 하나면 충분하며,
	// 이를 위해 더 세분화된 구조를 도입할 가치는 없습니다.
	mu      sync.Mutex
	buckets map[int64]*notifyBucket
}

// notifyBucket은 단일 채널 토큰 버킷이다.
//
// 토큰 버킷을 쓰고 「매분 카운트 후 0으로 초기화」하는 슬라이딩 윈도는 쓰지 않는 이유는 후자의 경계 효과가 매우 나쁘기 때문입니다:
// 윈도 끝에서 20개를 가득 보내고, 다음 순간에 다시 20개를 보내면 플랫폼 입장에서는 1초 내 40개입니다,
// 요청이 제한됩니다; 토큰 버킷이 일정 속도로 보충되므로 이런 급증을 자연히 피합니다.
type notifyBucket struct {
	tokens   float64
	lastFill time.Time
}

func newNotifier(s *Server) *Notifier {
	return &Notifier{s: s, pg: s.m.pg, buckets: map[int64]*notifyBucket{}}
}

// Run 루프는 ctx가 종료될 때까지 실행됩니다. server.New에서 한 번 시작합니다.
func (n *Notifier) Run(ctx context.Context) {
	if n.pg == nil {
		return
	}
	t := time.NewTicker(notifyTick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			n.step(ctx)
		}
	}
}

// step은 한 라운드 실행: 먼저 새 이벤트를 분배하고, 다음으로 만료된 작업을 전달합니다.
//
// 어느 단계가 실패해도 로그만 남기고 루프를 중단하지 않습니다——알림 시스템의 장애가 프로세스 수준 문제로 확대되어서는 안 됩니다.
// 각 tick은 독립적이며 다음 라운드에서 자연스럽게 재시도됩니다.
func (n *Notifier) step(ctx context.Context) {
	if !n.enabled() {
		return
	}
	if _, _, err := n.pg.FanOutPendingEvents(ctx, notifyFanOutPerTick); err != nil {
		log.Printf("[notify] 이벤트 분배 실패: %v", err)
		return
	}
	channels, err := n.pg.ListNotificationChannels(ctx)
	if err != nil {
		log.Printf("[notify] 채널 읽기 실패: %v", err)
		return
	}
	baseURL := n.publicBaseURL()
	for _, ch := range channels {
		if !ch.IsEnabled() {
			continue
		}
		// 토큰 버킷의 측정 단위는 **메시지 수**(HTTP 요청 수와 동일)이며 취약점 수가 아닙니다.
		// 실시간 모드에서는 둘이 동일합니다(취약점 하나당 메시지 하나). 요약 모드에서는 다음 전체 취약점 배치를 하나로 합칩니다.
		// 메시지 하나이므로 토큰 하나만 소모합니다.
		//
		// 두 모드 모두 먼저 토큰 버킷을 확인한 뒤 할당량에 따라 가져와야 한다—순서를 바꾸면 레이트 리밋에 막히는
		// 전송이 이미 재시도 횟수를 소진했습니다.
		now := time.Now()
		if ch.Mode == db.NotifyModeDigest {
			tokens, claimLimit := digestTickPlan()
			if n.takeTokens(ch.ID, ch.RatePerMin, tokens, now) <= 0 {
				continue
			}
			n.stepDigest(ctx, ch, claimLimit, baseURL)
			continue
		}
		allow := n.takeTokens(ch.ID, ch.RatePerMin, notifyMaxSendsPerChannelPerTick, now)
		if allow <= 0 {
			continue
		}
		n.stepRealtime(ctx, ch, allow, baseURL)
	}
}

// digestTickPlan은 집계 채널의 이번 라운드 토큰 소비량과 배치 크기 상한을 반환합니다.
//
// 두 반환값은 **서로 다른 두 차원**이며, 이것이 바로 별도 함수로 만드는 이유입니다:
//
//   - tokens는 메시지 수입니다. 취약점 한 묶음을 하나의 메시지로 합쳐 HTTP 요청을 한 번 보내므로 항상 1입니다.
//     따라서 rate_per_min은 여전히 digest에 적용됩니다(분당 최대 이 수의 요약 메시지).
//   - claimLimit은 이 배치에서 최대로 담을 취약점 수입니다. 메모리 상한에만 제약되며 요청 예산과는 무관합니다.
//
// 한때 rate_per_min이 digest에 적용되도록 매 라운드 요청 예산을
// (notifyMaxSendsPerChannelPerTick, 임대에서 역산된 값)를 그대로 배치 크기로 전달한다.
// 결과적으로 rate_per_min=20 채널은 3초 tick에서 토큰 1개만 보충되어, 각 요약마다
// 메시지에 취약점 1개만 담음——digest가 '요약 문구가 딸린 실시간 푸시'로 퇴화하여, 독자는 일련의
// "최근 30분 동안 취약점 1개 추가", 반면 db.MaxDigestBatchSize는 결코 도달할 수 없음.
//
// 이 증상은 엔드투엔드 테스트에서 발견하기 어렵습니다(기존 테스트 케이스는 모두 충분히 큰 limit를 수동으로 전달합니다).
// stepDigest는 step의 쿼터 계산을 우회하므로, 결정을 여기에 모아
// TestDigestTickPlanDecouplesBatchSizeFromSendBudget를 직접 고정합니다.
func digestTickPlan() (tokens, claimLimit int) {
	return 1, db.MaxDigestBatchSize
}

// stepRealtime은 특정 채널의 실시간 작업을 가져와 전송하며, 취약점 하나당 메시지 하나입니다.
func (n *Notifier) stepRealtime(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	deliveries, err := n.pg.ClaimRealtimeDeliveries(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] 실시간 전달 가져오기 실패 channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("채널 유형 %q이(가) 등록되지 않았습니다", ch.Kind))
		return
	}
	for _, dl := range deliveries {
		msg, err := n.renderSingle(ctx, dl, baseURL)
		if err != nil {
			// 렌더링 실패는 로컬 데이터 문제라 재시도해도 나아지지 않음.
			_ = n.pg.FailDeliveries(ctx, []int64{dl.ID}, err.Error())
			continue
		}
		n.send(ctx, channel, cfg, msg, []*db.NotificationDelivery{dl})
	}
}

// stepDigest는 배치 만료 시 특정 채널의 발송 대기 전달을 하나의 메시지로 집계해 발송한다.
func (n *Notifier) stepDigest(ctx context.Context, ch *db.NotificationChannel, allow int, baseURL string) {
	window := n.digestInterval()
	due, err := n.pg.DigestBatchDue(ctx, ch.ID, window)
	if err != nil {
		log.Printf("[notify] 집계 배치 판정 실패 channel=%d: %v", ch.ID, err)
		return
	}
	if !due {
		return
	}
	deliveries, err := n.pg.ClaimDigestBatch(ctx, ch.ID, allow, notifyLease)
	if err != nil {
		log.Printf("[notify] 요약 배치 수신 실패 channel=%d: %v", ch.ID, err)
		return
	}
	if len(deliveries) == 0 {
		return
	}
	channel, cfg, ok := n.adapt(ch)
	if !ok {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), fmt.Sprintf("채널 유형 %q이(가) 등록되지 않았습니다", ch.Kind))
		return
	}
	msg, included, err := n.renderBatch(ctx, deliveries, baseURL, int(window.Minutes()))
	if err != nil {
		_ = n.pg.FailDeliveries(ctx, deliveryIDs(deliveries), err.Error())
		return
	}
	// 스냅샷이 깨져 메시지에 들어가지 못한 전달들은 명시적으로 실패 처리해야 한다. 그렇게 하지 않으면 그것들은 남게 된다
	// included 밖이며 메시지에도 실패 목록에도 들어가지 않습니다——전송 성공 시 이들의 상태는
	// 이후 일괄 마킹이 누락되면, 리스가 만료되어 반복적으로 획득될 때까지 영원히 sending에 머뭅니다.
	if skipped := excludeDeliveries(deliveries, included); len(skipped) > 0 {
		reason := "이벤트 스냅샷을 파싱할 수 없어 이 취약점을 메시지로 렌더링할 수 없습니다"
		if fErr := n.pg.FailDeliveries(ctx, deliveryIDs(skipped), reason); fErr != nil {
			log.Printf("[notify] 불량 스냅샷 표시 전달 실패 channel=%s ids=%v: %v", ch.Kind, deliveryIDs(skipped), fErr)
		}
		log.Printf("[notify] 스냅샷을 파싱할 수 없는 전달 channel=%d %d개를 건너뜁니다", len(skipped), ch.ID)
	}
	// 메시지에 들어간 항목만 send에 전달: included[i]는 msg.Items[i]와 엄격하게 대응하며,
	// send는 이 대응 관계에 의존해 '채널 보고가 앞의 K개를 담았다'를 올바른 전달 행에 반영합니다.
	n.send(ctx, channel, cfg, msg, included)
}

// send로 전송하고 결과에 따라 상태를 전환합니다.
//
// 같은 배치 전달(요약 모드에서는 수십 건일 수 있음)은 하나의 전송 결과를 공유합니다: 전달되거나, 배치 전체를 재시도합니다.
// 항목별로 재시도하지 않습니다——집계 메시지는 하나이며, 일부만 다시 보내면 배치 의미가 어긋납니다.
//
// 유일한 예외는 **채널 길이 상한으로 인한 분할**이다: 채널 응답에는 실제로 앞 K개만 담겼고,
// 그러면 K+1번째 항목부터는 다음 배치로 남겨야 하며, 함께 성공으로 표시되어서는 안 됩니다. 그렇지 않으면 잘린
// 그 취약점들은 메시지에도, 실패 목록에도 없이 완전히 사라진다.
func (n *Notifier) send(ctx context.Context, channel notify.Channel, cfg map[string]any, msg notify.Message, deliveries []*db.NotificationDelivery) {
	// 단일 전달에 상한을 두어, 한 채널이 막혀 이번 라운드의 나머지 채널까지 모두 지연시키는 일을 피합니다.
	sendCtx, cancel := context.WithTimeout(ctx, notifySendTimeout)
	defer cancel()
	delivered, err := channel.Send(sendCtx, cfg, msg)
	if err == nil && delivered > 0 {
		if delivered > len(deliveries) {
			// 채널이 보고한 건수는 전달 수를 넘을 수 없습니다; 실제로 그런 일이 생기면 렌더링 계층이 계산을 잘못한 것입니다,
			// 모두 전달된 것으로 처리하고 문제를 기록해 두는 편이 기록을 엉망으로 만드는 것보다 낫다.
			log.Printf("[notify] 채널 보고 도달 건수 %d이(가) 전달 건수 %d을(를) 초과함 channel=%s, 전체 전달로 처리",
				delivered, len(deliveries), channel.Kind())
			delivered = len(deliveries)
		}
		sent, rest := deliveries[:delivered], deliveries[delivered:]
		if err := n.pg.MarkDeliveriesSent(ctx, deliveryIDs(sent)); err != nil {
			log.Printf("[notify] 전달됨 표시 실패 channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(sent), err)
		}
		if len(rest) > 0 {
			// 이 메시지는 채널 길이 상한에 도달했습니다: 남은 것은 즉시 큐로 돌아가며, 다음 tick에서 이어서 발송됩니다.
			// DeferDeliveries를 사용하고 RescheduleDeliveries가 아닙니다 — 이는 실패가 아니며,
			// 재시도 예산을 소모해서는 안 됩니다(수령 시 이미 낙관적으로 +1 되었고, 그곳에서 다시 차감됩니다).
			if err := n.pg.DeferDeliveries(ctx, deliveryIDs(rest),
				fmt.Sprintf("이 메시지는 채널 길이 한도에 도달해 처음 %d개만 전송되었으며 나머지는 다음 배치로 보류됩니다", delivered)); err != nil {
				log.Printf("[notify] 분할 재전송 큐 등록 실패 channel=%s ids=%v: %v", channel.Kind(), deliveryIDs(rest), err)
			}
		}
		return
	}
	if err == nil {
		// 채널이 오류도 없고 몇 건 전달됐는지도 말하지 않았습니다. 실패로 처리합니다(백오프 적용),
		// 이 전달 건이 반복적으로 수령되면서 영원히 완료 표시되지 않는 일을 방지합니다.
		err = fmt.Errorf("채널이 전달 건수를 보고하지 않음(delivered=%d)", delivered)
	}

	// 실패 처리는 **항목별로** 결정하며, 전체 배치의 최대 시도 횟수로 판단하지 않는다.
	//
	// 예전에는 `if maxAttempts(deliveries) >= MaxNotifyAttempts` 로 배치 전체를 실패 처리했지만, 배치 내에서는
	// 각 항목의 시도 횟수는 같지 않습니다: 이미 두 번 재시도한 오래된 전달(attempts=2)은 같은 배치에서
	// 새로운 전달(attempts=1)까지 함께 failed로 끌어내려 — 새 취약점은 재시도 한 번도 못 쓰고 영구적으로 유실됩니다,
	// '오래된 행이 새 행을 끌어내리지 않게 한다'는 원래 의도와 정반대입니다.
	permanent := notify.IsPermanent(err)
	var failIDs, exhaustedIDs []int64
	byDelay := map[time.Duration][]int64{}
	for _, dl := range deliveries {
		switch {
		case permanent:
			failIDs = append(failIDs, dl.ID)
		case dl.Attempts >= db.MaxNotifyAttempts:
			exhaustedIDs = append(exhaustedIDs, dl.ID)
		default:
			delay := notifyBackoff[min(dl.Attempts, len(notifyBackoff)-1)]
			byDelay[delay] = append(byDelay[delay], dl.ID)
		}
	}

	if len(failIDs) > 0 {
		if fErr := n.pg.FailDeliveries(ctx, failIDs, err.Error()); fErr != nil {
			log.Printf("[notify] 실패 상태 표시 중 오류 channel=%s ids=%v: %v", channel.Kind(), failIDs, fErr)
		}
	}
	if len(exhaustedIDs) > 0 {
		reason := fmt.Sprintf("%d회 재시도 후에도 실패했습니다: %s", db.MaxNotifyAttempts, err)
		if fErr := n.pg.FailDeliveries(ctx, exhaustedIDs, reason); fErr != nil {
			log.Printf("[notify] 실패 상태 표시 중 오류 channel=%s ids=%v: %v", channel.Kind(), exhaustedIDs, fErr)
		}
	}
	// 지연별로 그룹화해 재정렬: 백오프는 3단계뿐이라 그룹 수가 원래 작으니, 항목마다 따로 보낼 필요 없음
	// UPDATE(그러면 500건 배치에서 500번의 왕복이 생깁니다).
	for delay, group := range byDelay {
		if rErr := n.pg.RescheduleDeliveries(ctx, group, delay, err.Error()); rErr != nil {
			log.Printf("[notify] 재정렬 전달 실패 channel=%s ids=%v: %v", channel.Kind(), group, rErr)
		}
	}
	if len(failIDs)+len(exhaustedIDs) > 0 {
		log.Printf("[notify] 전달 실패 channel=%d kind=%s 영구 실패=%d 재시도 소진=%d 재시도 대기=%d: %s",
			deliveries[0].ChannelID, channel.Kind(), len(failIDs), len(exhaustedIDs), len(byDelay), err)
	}
}

// excludeDeliveries는 all 중 keep에 없는 항목을 반환합니다(포인터 동일성으로 비교).
// 「메시지에 들어가지 못한」 전달을 찾는 데 사용——이들은 명시적으로 처리되어야 하며, 회색 지대에 남아서는 안 됩니다.
func excludeDeliveries(all, keep []*db.NotificationDelivery) []*db.NotificationDelivery {
	inKeep := make(map[*db.NotificationDelivery]bool, len(keep))
	for _, dl := range keep {
		inKeep[dl] = true
	}
	var out []*db.NotificationDelivery
	for _, dl := range all {
		if !inKeep[dl] {
			out = append(out, dl)
		}
	}
	return out
}

// adapt는 채널 구현을 가져와 해당 구성을 파싱합니다.
// ok=false를 반환하면 유형이 등록되지 않은 것이므로, 전달은 무한 재시도 대신 즉시 실패로 처리해야 합니다.
func (n *Notifier) adapt(ch *db.NotificationChannel) (notify.Channel, map[string]any, bool) {
	channel, ok := notify.Get(ch.Kind)
	if !ok {
		return nil, nil, false
	}
	var cfg map[string]any
	if len(ch.Config) > 0 {
		// 구성 파싱 실패 시 빈 map 제공: 채널 자체의 Validate가 「어느 필드가 빠졌는지」 알려줌,
		// 그 오류가 JSON 파싱 오류보다 사용자의 수정에 더 도움이 된다.
		_ = json.Unmarshal(ch.Config, &cfg)
	}
	if cfg == nil {
		cfg = map[string]any{}
	}
	return channel, cfg, true
}

// renderSingle은 단일 취약점 메시지를 렌더링한다.
func (n *Notifier) renderSingle(ctx context.Context, dl *db.NotificationDelivery, baseURL string) (notify.Message, error) {
	snap, err := parseSnapshot(dl)
	if err != nil {
		return notify.Message{}, err
	}
	item, err := n.itemFor(ctx, snap, baseURL)
	if err != nil {
		return notify.Message{}, err
	}
	return notify.Message{Items: []notify.Item{item}, HomeURL: baseURL}, nil
}

// renderBatch는 요약 메시지를 렌더링. 스냅샷을 하나씩 파싱하며, 한 건이 깨지면 그 한 건만 건너뜀,
// 전체 배치 요약이 통째로 사라지지 않도록 하세요.
//
// 반환값 included와 msg.Items는 **엄격히 일대일 대응**합니다(i번째 전달 ↔ i번째 항목).
// 이 대응 관계는 필수 요구 사항이다: 호출자는 「채널 응답이 앞의 K개를 담았다」에 따라 앞의 K개 전달을 결정한다
// 전달됨으로 표시합니다. 여기서 나쁜 스냅샷을 건너뛰면서 건너뛴 전달을 included에서 제거하지 않으면,
// 인덱스가 어긋납니다—실패해야 할 불량 항목은 전달됨으로 표시되고, 정상 항목은 미전달로 오판됩니다.
// 망가진 것들은 호출자가 명시적으로 실패로 표시합니다. stepDigest 참고.
func (n *Notifier) renderBatch(ctx context.Context, deliveries []*db.NotificationDelivery, baseURL string, windowMinutes int) (notify.Message, []*db.NotificationDelivery, error) {
	items := make([]notify.Item, 0, len(deliveries))
	included := make([]*db.NotificationDelivery, 0, len(deliveries))
	for _, dl := range deliveries {
		snap, err := parseSnapshot(dl)
		if err != nil {
			// 잘못된 스냅샷은 메시지에도 included에도 들어가지 않으며, 처리는 호출자가 담당합니다
			// (명시적으로 실패를 표시하고, '전달됨'에 섞여 넘어가지 않도록 합니다).
			log.Printf("[notify] 집계 배치에서 구문 분석할 수 없는 스냅샷을 건너뜀 delivery=%d: %v", dl.ID, err)
			continue
		}
		item, err := n.itemFor(ctx, snap, baseURL)
		if err != nil {
			return notify.Message{}, nil, err
		}
		items = append(items, item)
		included = append(included, dl)
	}
	if len(items) == 0 {
		return notify.Message{}, nil, fmt.Errorf("집계 배치 %d건의 전달을 모두 파싱할 수 없습니다", len(deliveries))
	}
	return notify.Message{
		Items:         items,
		Batch:         true,
		WindowMinutes: windowMinutes,
		HomeURL:       baseURL,
	}, included, nil
}

// itemFor는 이벤트 스냅샷을 푸시할 항목으로 렌더링하며, 자산 이름과 상세 역링크도 함께 파싱한다.
func (n *Notifier) itemFor(ctx context.Context, snap notify.Snapshot, baseURL string) (notify.Item, error) {
	assets, err := n.pg.NotificationAssetNames(ctx, snap.AssetIDs)
	if err != nil {
		// 자산 이름 조회 실패가 푸시를 막아서는 안 됩니다: 이름을 읽지 못하는 것이 알림을 받지 못하는 것보다 훨씬 가볍습니다,
		// 메시지에서 자산 한 줄이 빠질 뿐이다.
		log.Printf("[notify] 자산 이름 파싱 실패 finding=%d: %v", snap.FindingID, err)
	}
	item := notify.Item{
		FindingID:  snap.FindingID,
		Name:       snap.Name,
		VulnClass:  snap.VulnClass,
		Severity:   snap.Severity,
		Summary:    snap.Summary,
		Assets:     assets,
		FromStatus: snap.FromStatus,
		ToStatus:   snap.ToStatus,
	}
	if baseURL != "" {
		// 상세 페이지 라우트는 web/src/app/(main)/function/findings/detail/page.tsx를 참고하세요.
		// query 매개변수 id에서 취약점 id를 읽습니다.
		item.DetailURL = fmt.Sprintf("%s/function/findings/detail?id=%d", baseURL, snap.FindingID)
	}
	return item, nil
}

// takeTokens는 채널 토큰 버킷에서 **최대 want개**의 토큰을 가져가고, 실제로 가져온 수를 반환합니다.
//
// 토큰 하나 = 메시지 하나(HTTP 요청 한 번). 실시간 모드에서는 호출자가 원하는 만큼 전달하며;
// 요약 모드에서는 전체 취약점 배치에 대해 메시지를 하나만 보내며, 1을 전달합니다.
//
// 버킷 용량은 해당 채널의 분당 상한이며, 일정한 속도로 보충됩니다. ratePerMin<=0은 속도 제한 없음을 의미합니다,
// 유한하지만 충분히 큰 값을 반환해, 단일 라운드 루프가 무한 적체로 지연되는 것을 방지합니다.
//
// want 이 상한은 필수다: 그것이 없으면 버킷을 통째로 비울 수밖에 없고, 호출자 자신에게도 라운드별 상한이 있으며,
// 다 더 가져온 토큰은 쓰지도 못하고 다음 보충 전에 사라짐—쌓인 버스트 용량은 영원히 도달할 수 없음,
// 「이번 라운드에 보낼 전달이 없음」조차도 그대로 1건 차감합니다.
func (n *Notifier) takeTokens(channelID int64, ratePerMin, want int, now time.Time) int {
	if want <= 0 {
		return 0
	}
	if ratePerMin <= 0 {
		return min(want, notifyUnlimitedBurstPerTick)
	}
	n.mu.Lock()
	defer n.mu.Unlock()
	b := n.buckets[channelID]
	if b == nil {
		b = &notifyBucket{tokens: float64(ratePerMin), lastFill: now}
		n.buckets[channelID] = b
	}
	// 실제 경과 시간에 따라 보충하며, 속도는 ratePerMin/60(초당)임.
	if elapsed := now.Sub(b.lastFill).Seconds(); elapsed > 0 {
		b.tokens = minF(float64(ratePerMin), b.tokens+elapsed*float64(ratePerMin)/60)
		b.lastFill = now
	}
	// 아주 작은 epsilon을 더한 후 반올림하세요: 토큰 수는 부동 소수점 누적으로 계산되며, 두 번에 나눠 채울 때
	// 0.5 + 0.5는 0.9999999999가 될 수 있어, 그대로 int()하면 0으로 잘림—
	// 수학적으로 이미 가득 찬 버킷에서 토큰을 꺼낼 수 없습니다. 1e-9은 토큰 하나보다 훨씬 작아 실제 부족분을 놓치지 않습니다.
	take := min(int(b.tokens+1e-9), want)
	if take <= 0 {
		return 0
	}
	b.tokens -= float64(take)
	return take
}

// enabled는 전체 스위치를 읽는다.
func (n *Notifier) enabled() bool {
	return n.pg.GetBool(settingNotifyEnabled, true)
}

// publicBaseURL은 콜백 링크용 외부 주소를 반환하며 끝의 슬래시를 제거합니다.
func (n *Notifier) publicBaseURL() string {
	v, ok, err := n.pg.GetSetting(settingNotifyPublicBaseURL)
	if err != nil || !ok {
		return ""
	}
	return trimTrailingSlash(v)
}

// digestInterval은 집계 주기를 반환하며, 잘못되었거나 설정되지 않은 경우 기본값으로 폴백합니다.
func (n *Notifier) digestInterval() time.Duration {
	v, ok, err := n.pg.GetSetting(settingNotifyDigestMinutes)
	if err != nil || !ok {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	m := 0
	if _, err := fmt.Sscanf(v, "%d", &m); err != nil || m <= 0 {
		return time.Duration(notifyDefaultDigestMinutes) * time.Minute
	}
	return time.Duration(m) * time.Minute
}

// parseSnapshot은 전달 이벤트에 대응하는 스냅샷을 파싱합니다.
func parseSnapshot(dl *db.NotificationDelivery) (notify.Snapshot, error) {
	var snap notify.Snapshot
	if len(dl.Snapshot) == 0 {
		return snap, fmt.Errorf("전달된 %d의 이벤트 스냅샷이 비어 있습니다", dl.ID)
	}
	if err := json.Unmarshal(dl.Snapshot, &snap); err != nil {
		return snap, fmt.Errorf("전달된 %d의 이벤트 스냅샷 파싱 실패: %w", dl.ID, err)
	}
	if snap.Kind == "" {
		// 이벤트 유형은 이벤트 행을 기준으로 하며, 스냅샷의 값은 구버전이 썼을 수 있습니다.
		snap.Kind = dl.EventKind
	}
	return snap, nil
}

func deliveryIDs(deliveries []*db.NotificationDelivery) []int64 {
	out := make([]int64, 0, len(deliveries))
	for _, dl := range deliveries {
		out = append(out, dl.ID)
	}
	return out
}

func trimTrailingSlash(s string) string {
	for len(s) > 0 && s[len(s)-1] == '/' {
		s = s[:len(s)-1]
	}
	return s
}

func minF(a, b float64) float64 {
	if a < b {
		return a
	}
	return b
}
