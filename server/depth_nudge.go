package server

import (
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 심층 방어 공백 알림(v0.4.63).
//
// 실서비스 회고(작업 #8): 두 시간 만에 자산이 34에서 241로 늘었지만 high/critical finding은 여전히 0——
// planner는 「표면 넓히기」에는 부지런하지만, 「검증된 단서를 L3 증거로 끝까지 파고드는 일」에는 부족합니다. 목표에 적힌 것은
// 「서버 제어 / 데이터 탈취 / 권한 획득」, 표면만 갖춰서는 절대 달성할 수 없음.
//
// 이것은 프롬프트만으로 완전히 제어할 수 없습니다(약한 모델은 여전히 정찰 쪽으로 치우침). 따라서 엔진 측에 결정론적 검사를 한 겹 추가합니다:
// 자산이 이미 많고 고위험 finding이 0일 때, planner에 곧바로 「새 공격면 확장 중단, 1-2개 선택
// '검증된 단서 관통'의 트리거. 작업당 3시간 이내 최대 한 번으로, 도배를 방지합니다.
const (
	depthNudgeMinAssets = 50
	depthNudgeThrottle  = 3 * time.Hour
)

// needsDepthNudge는 순수 판단 기준입니다: 자산이 많지만 고위험 산출이 0입니다.
func needsDepthNudge(assets, highFindings int) bool {
	return assets >= depthNudgeMinAssets && highFindings == 0
}

// nudgeDepthGaps는 의도 종료 후 호출됩니다(커버리지 알림과 같은 시점).
func (e *Engine) nudgeDepthGaps(t *Task) {
	if e.m.pg == nil || t == nil || t.Store == nil {
		return
	}
	if !e.m.pg.GetBool("depth_nudge_enabled", true) {
		return
	}
	tid := t.ID
	var assets int
	_ = e.m.pg.QueryRow(`SELECT count(*) FROM task_asset_links WHERE task_id=$1`, tid).Scan(&assets)
	var high int
	_ = e.m.pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND severity IN ('critical','high')`, tid).Scan(&high)
	if !needsDepthNudge(assets, high) {
		return
	}
	goals, err := t.Store.ListByKind(db.KindGoal, 1000)
	if err != nil || len(goals) == 0 {
		return
	}
	key := fmt.Sprintf("depth_nudge_%s", tid)
	if v, ok, _ := e.m.pg.GetSetting(key); ok {
		if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < depthNudgeThrottle {
			return
		}
	}
	_ = e.m.pg.SetSetting(key, strconv.FormatInt(time.Now().Unix(), 10))
	msg := fmt.Sprintf("심층 격차: 이 작업에는 %d개의 자산이 등록되었지만 high/critical 취약점은 여전히 0개이며, 대상의 제어/데이터 탈취/권한 획득 모두 아직 L3 증거가 없습니다."+
		"이번 라운드에서는 **새 영역 확장을 중단**하고(새 방향은 최대 1개만 유지), 기존의 무단 접근, 설정 유출, 취약한 비밀번호, 오브젝트 스토리지, 디버그/관리 인터페이스 단서 중 1–2개를 골라 끝까지 공략하세요:"+
		"데이터 샘플 확보 / 백엔드 로그인 성공 / 명령 출력 확인 / 업로드 파일 접근 가능 중 하나를 얻으면 finding으로 작성하세요(요청-응답 또는 명령 출력 증거 포함);"+
		"확인된 단서가 모두 실제로 더 진전될 수 없을 때에만 범위 확장이 허용되며, 먼저 fact를 보내 각 항목이 왜 진전될 수 없는지 설명해야 합니다.", assets)
	t.trigMu.Lock()
	t.pendingTriggers = append(t.pendingTriggers, agent.TriggerEvent{Kind: "depth_gap", Detail: msg})
	t.trigMu.Unlock()
	log.Printf("[depth] task %s 심층 격차 알림: 자산 %d, 고위험 0, 수렴 관통 요구", tid, assets)
	t.Notify()
}
