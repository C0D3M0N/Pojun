package server

import (
	"fmt"
	"strings"
	"time"

	pgdb "github.com/chu0119/pojun/db"
)

// oastFindingDraft는 port_oast의 콜백 히트 훅으로, 콜백이 저장되면 Pojun 레코드 하나를 자동 생성한다.
// 발견 초안(findings 테이블, status=pending)으로, 「대역 외 적중」이 취약점 대장과
// 보고 체인이며, oast_interactions에만 머물며 agent가 보고를 떠올리기를 기다리는 것이 아닙니다.
//
// 설계 요점:
//   - 동일 token에는 초안을 하나만 생성하고(첫 번째 콜백), 이후 콜백은 OASTFirstFindingID를 통해 연결한다
//     동일 항목으로, 스캐너/다중 재연결 도배를 방지. 각 콜백 자체는 여전히 전체 기록됨
//     oast_interactions(증거 체인 append-only).
//   - 초안은 사실만 기술합니다(token, 시간, 출처 IP, UA, 적중 규칙). 취약점 분류는 「기타」를 사용하고,
//     등급은 low——아웃오브밴드 콜백은 '요청이 발생했다'는 것을 증명하지만, 분류(SSRF/XXE/RCE)는 agent가 필요하다
//     인젝션 지점과 연관된 후에야 결론이 나므로 초안 상태(pending)로 남겨 planner/사람이 처리하도록 한다.
//   - task_id<=0(작업 소속 없는 시스템 테스트)은 interaction만 기록하고 초안은 만들지 않습니다.
func (m *Manager) oastFindingDraft(it pgdb.OASTInteraction) (int64, error) {
	// 콜백 1건이 곧 취약점은 아니므로, 자동 finding 초안 생성은 설정으로
	// 끌 수 있다. 꺼져 있어도 oast_interactions 기록은 그대로 남는다.
	if !m.pg.GetBool("oast_auto_finding_enabled", true) {
		return 0, nil
	}
	// 기존 초안 → 재사용(멱등).
	if existing, err := m.pg.OASTFirstFindingID(it.Token); err != nil {
		return 0, err
	} else if existing > 0 {
		return existing, nil
	}
	if it.TaskID <= 0 {
		return 0, nil
	}

	// 일치 규칙: 경로 콜백 /t/<token> 또는 호스트명 콜백 <token>.zone.
	rule := "경로 콜백 /t/" + it.Token
	if it.Host != "" && strings.HasPrefix(it.Host, it.Token+".") {
		rule = "호스트 이름 콜백 " + it.Host
	}
	received := it.Received
	if received.IsZero() {
		received = time.Now()
	}
	summary := fmt.Sprintf("대역 외 콜백 적중: token %s이(가) %s에서 %s로부터 %s 요청을 수신했습니다",
		it.Token, received.Format(time.RFC3339), it.Peer, it.Method)
	evidence := fmt.Sprintf("token: %s\n"+
		"콜백 시간: %s\n"+
		"출발지 IP: %s\n"+
		"적중 규칙: %s\n"+
		"메서드: %s\n"+
		"Host: %s\n"+
		"Path: %s\n"+
		"User-Agent: %s\n"+
		"Body(잘린 미리보기):\n%s",
		it.Token, received.Format(time.RFC3339), it.Peer, rule,
		it.Method, it.Host, it.Path, it.UserAgent, truncateFindingBody(it.Body))
	return m.pg.AddFinding(it.TaskID, 0, "기타", "OAST 대역 외 콜백 적중", "low",
		summary, evidence, "oast", nil)
}

// truncateFindingBody는 초안 evidence의 본문 미리보기 길이를 제어합니다(전체 본문은
// oast_interactions, token으로 역조회 가능).
func truncateFindingBody(s string) string {
	const max = 2048
	if len(s) <= max {
		return s
	}
	return s[:max] + "\n…(잘림, 전체 본문은 oast_interactions 참조)"
}
