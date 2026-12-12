package server

import (
	"fmt"
	"log"
	"strconv"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// 纵深缺口提醒（v0.4.63）。
//
// 现网复盘（任务 #8）：两小时内资产从 34 涨到 241，但 high/critical finding 仍是 0——
// planner 在「铺面」上很勤奋，在「把已验证线索打穿成 L3 证据」上不足。目标里写的是
// 「控制服务器 / 拖数据 / 拿权限」，只铺面永远达不成。
//
// 这不是提示词能完全约束的（弱模型仍会偏侦察），所以在引擎侧补一层确定性检查：
// 资产已经很多、高危 finding 为 0 时，直接给 planner 发一条「停止铺新面、选 1-2 条
// 已验证线索打穿」的触发。每任务 3 小时内最多一次，避免刷屏。
const (
	depthNudgeMinAssets = 50
	depthNudgeThrottle  = 3 * time.Hour
)

// needsDepthNudge 是纯判据：资产多而高危产出为 0。
func needsDepthNudge(assets, highFindings int) bool {
	return assets >= depthNudgeMinAssets && highFindings == 0
}

// nudgeDepthGaps 在意图结束后调用（与覆盖提醒同一时机）。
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
