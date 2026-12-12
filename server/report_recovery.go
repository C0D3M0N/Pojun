package server

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"time"
)

// 빈 보고서 보충 작성(v0.4.63: 시작 스캔 + 상시 점검).
//
// 운영망에서 두 번 겪었습니다: reporter가 보고서를 작성 중일 때 백엔드가 재시작(원클릭 업데이트/배포)되어 세션이 중단되었습니다,
// finding의 보고는 비어 있음—작업 #5의 finding#24가 그렇다(로그 '실행이 중단됨: 백엔드 프로세스
// 종료 중；모델 출력 단계에서 멈춤」）。트리거 방식 reporter는 report_finding 시점에만 대기열에 들어가며，
// 재시작 후에는 이 취약점의 보고서가 아직 빠졌다는 것을 아무도 기억하지 못한다; 실행 중 reporter가 크래시하거나 모델이 빈 응답을 하면 역시 비어 있게 된다.
//
// 시작 45초 후 한 번 스캔하고, 이후 15분마다 한 라운드; 「보고서가 비어 있고 작업이 삭제되지 않았으며 생성 후 20분 초과」
// finding을 하나씩 새 세션으로 reporter를 다시 호출하고, 같은 finding은 지수 백오프ebizitza(1/2/4/8h)로
// 호출은 최대 reportRecoverMaxTries회(settings에 횟수와 마지막 시간 기록), 재시작 폭풍 방지
// 화면 도배; 한도 초과 후 자동 재시도를 멈추고 한 번 경고합니다(v0.4.63).

// reportRecoverMaxTries는 단일 finding 자동 보완 작성의 최대 시도 횟수입니다.
const reportRecoverMaxTries = 6

func (s *Server) recoverEmptyFindingReports() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// 엔진이 작업을 복구하고 스케줄러가 준비될 때까지 기다리며, 시작과 자원을 두고 경쟁하지 마세요. Shutdown이 ctx를 취소하면 즉시 종료합니다.
	select {
	case <-s.ctx.Done():
		return
	case <-time.After(45 * time.Second):
	}
	for {
		s.recoverEmptyReportsOnce()
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(15 * time.Minute):
			// 상시 점검: 시작 시에만 보완하는 것이 아니라 — reporter는 실행 중 충돌할 수 있고, 모델은 빈 답변을 낼 수 있으며, 사용자가 보고서를 삭제할 수 있습니다,
			// 15분마다 폴백(같은 finding은 1시간 내 재호출 안 함).
		}
	}
}

func (s *Server) recoverEmptyReportsOnce() {
	rows, err := s.m.pg.Query(`
SELECT f.id, f.node_id, f.severity, left(f.name, 80), f.task_id
FROM findings f JOIN tasks t ON t.id = f.task_id
WHERE length(f.report) = 0 AND t.deleted_at IS NULL
  AND f.created_at > now() - interval '7 days'
  -- 실제로 끊긴 것만 보충: 20분 이내의 신규 취약점은 트리거 방식 reporter가 작성 중일 수 있으므로 중복 호출하지 말 것
  AND f.created_at < now() - interval '20 minutes'
ORDER BY f.created_at DESC LIMIT 20`)
	if err != nil {
		log.Printf("[reporter] 빈 보고서 보완 작성: 조회 실패: %v", err)
		return
	}
	type item struct {
		findingID int64
		// nodeID는 NULL일 수 있습니다: 탐색 노드가 삭제되면 findings.node_id가 비워집니다(ON DELETE SET NULL).
		// 이런 취약점도 보고서는 보완해야 하지만, 호출 시 노드 ID를 붙이지 않을 뿐이다.
		nodeID   sql.NullInt64
		taskID   int64
		severity string
		name     string
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.findingID, &it.nodeID, &it.severity, &it.name, &it.taskID); err != nil {
			log.Printf("[reporter] 빈 보고서 보충 작성: 스캔 줄 실패: %v", err)
			continue
		}
		items = append(items, it)
	}
	_ = rows.Close()
	triggered := 0
	for _, it := range items {
		nodeID := it.nodeID.Int64
		key := fmt.Sprintf("report_recover_%d", it.findingID)
		triesKey := fmt.Sprintf("report_recover_tries_%d", it.findingID)
		tries := 0
		if v, ok, _ := s.m.pg.GetSetting(triesKey); ok {
			tries, _ = strconv.Atoi(v)
		}
		// v0.4.63: 시도 상한 + 지수 백오프. 실서비스 실측(finding#143): 잘못된 LLM 설정 기간에
		// 매시간 한 번씩 기동되어 연속 ~20회 모두 token만 낭비했지만, 모델이 수정된 뒤에는 스스로 채워졌습니다.
		// 최대 6회 + 1/2/4/8h 백오프; 초과 후 자동 보충 쓰기를 중지하고 한 번 경고한 뒤 수동 처리로 넘긴다.
		if tries >= reportRecoverMaxTries {
			if tries == reportRecoverMaxTries {
				log.Printf("[reporter] finding #%d 자동 보완 작성이 %d회 상한에 도달하여 자동 재시도를 중지합니다(보고서가 여전히 비어 있으니 모델 구성을 수동으로 확인하거나 직접 보완 작성하세요)", it.findingID, tries)
				_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1)) // 한 번만 경고
			}
			continue
		}
		backoff := time.Hour << uint(min(tries, 3)) // 1h → 2h → 4h → 8h 상한
		if v, ok, _ := s.m.pg.GetSetting(key); ok {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < backoff {
				continue
			}
		}
		_ = s.m.pg.SetSetting(key, strconv.FormatInt(time.Now().Unix(), 10))
		_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1))
		where := fmt.Sprintf("finding #%d", it.findingID)
		if nodeID > 0 {
			where = fmt.Sprintf("finding #%d, 탐색 노드 %d", it.findingID, nodeID)
		}
		msg := fmt.Sprintf("【보고서 보완 작성】취약점 %s(%s)의 보고서가 아직 비어 있습니다—지난 작성이 중단되었습니다(백엔드 재시작/세션 충돌)."+
			"기존 증거/트래픽을 확인하고 update_finding_report(finding_id=%d, report=<전체 Markdown>)를 호출해 작성을 완료하세요;"+
			"증거가 부족해도 끝까지 작성하고 「미검증 범위」에 사실대로 표시해야 합니다.",
			it.severity, where, it.findingID)
		triggered++
		log.Printf("[reporter] 빈 보고서 보충 작성: finding #%d(node %d)", it.findingID, nodeID)
		// 공개 버전 StartTriggeredRun에는 findingNodeID 매개변수가 없다: finding 앵커링은 이미 message에 기록되어 있다
		// (update_finding_report는 finding_id만 인식), 트리거형 reporter는 finding_id 기준으로 작성하면 된다.
		s.StartTriggeredRun("reporter", fmt.Sprintf("보고서 보완 작성 · finding#%d", it.findingID), msg, it.taskID, false, "", "")
	}
	if len(items) > 0 {
		log.Printf("[reporter] 빈 보고서 점검: 후보 %d건, 이번 호출 %d건", len(items), triggered)
	}
}
