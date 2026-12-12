package server

import (
	"fmt"
	"log"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

// autopilot 目标续杯（v0.6.7）。
//
// 现网问题（2026-11-07 任务 #5）：8 条目标被 planner 逐个 prove_goal 后，
// goal_met 触发 settle，任务 2 小时就 done——虽然还有 47 个范围内资产没测、
// 4 条 high 漏洞只做到「验证存在」没有取数/影响证明。自主推进的本意是
// 「一直打到没得打」，而不是「把这批固定目标打完就收」。
//
// 续杯规则（全部满足才续）：
//  1. 任务开着 autopilot，且 `autopilot_extend_waves`（默认 3，0=关闭）没用完；
//  2. deadline 还没到（留 5 分钟余量）；
//  3. 确有活可干：范围内还有未测资产，或已登记 high/critical 漏洞。
//
// 续杯动作：自动追加 1–2 条下一层目标（覆盖未测资产 / 高危利用链与影响证明），
// 挂到任务根下并唤醒 planner；本轮不取消在跑 worker、不 settle。
const (
	settingAutopilotExtendWaves  = "autopilot_extend_waves"
	defaultAutopilotExtendWaves  = 10
	autopilotExtendDeadlineGrace = 5 * time.Minute
)

func (e *Engine) maybeExtendAutopilot(t *Task) bool {
	if t == nil || !t.AutopilotEnabled() || e.m.pg == nil {
		return false
	}
	pg := e.m.pg
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	waves, ok := settingInt(pg, settingAutopilotExtendWaves)
	if !ok {
		waves = defaultAutopilotExtendWaves
	}
	if waves <= 0 || waves > 10 {
		if waves <= 0 {
			return false
		}
		waves = 10
	}
	waveKey := fmt.Sprintf("autopilot_wave_%d", taskID)
	used, _ := settingInt(pg, waveKey)
	if used >= waves {
		return false
	}
	if dl := t.lifecycleSnapshot().DeadlineAt; dl > 0 && time.Now().Add(autopilotExtendDeadlineGrace).Unix() >= dl {
		return false
	}

	untested := 0
	var matrix *agent.CoverageMatrix
	if e.m.assets != nil {
		matrix = agent.CoverageMatrixForTask(e.m.assets, t.Store, taskID)
		if matrix != nil {
			untested = matrix.UntestedAssets
		} else if _, total, err := e.m.assets.ListUntestedAssetsWithSources(taskID, "", 1, 0); err == nil {
			untested = total
		}
	}
	var highFindings int
	_ = pg.QueryRow(`SELECT count(*) FROM findings WHERE task_id=$1 AND severity IN ('critical','high')`, taskID).Scan(&highFindings)
	if untested == 0 && highFindings == 0 {
		return false
	}

	// 进度闸：上一波续杯之后没有新增 fact/finding，说明「续了也没产出」，不再续——
	// 这是「不达目的不罢休」与「无限空转」的分界线（用户既要不设预算，也不要原地打转）。
	var facts, findings int
	_ = pg.QueryRow(`SELECT
	  (SELECT count(*) FROM exploration_nodes WHERE kind='fact' AND exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)),
	  (SELECT count(*) FROM findings WHERE task_id=$1)`, taskID).Scan(&facts, &findings)
	markKey := fmt.Sprintf("autopilot_ext_mark_%d", taskID)
	mark := fmt.Sprintf("f%d|n%d", facts, findings)
	// 进度闸只在「没有未测资产」时启用：只要范围内还有没测过的资产，就属于
	// 「还有一点能做的」——用户要求继续做（哪怕上一波没产出，也只说明打法不对，
	// 应该换打法而不是收工）。高危漏洞本身不会因时间消失，所以不能单靠它续杯。
	if used > 0 && untested == 0 {
		if prev, ok, _ := pg.GetSetting(markKey); ok && prev == mark {
			return false
		}
	}
	_ = pg.SetSetting(markKey, mark)

	// 续杯阶梯：每次续杯推进一层，避免反复加同一条「高危利用链」目标后又被判完成。
	ladder := []string{
		"등록된 고위험/심각 취약점에 대해 익스플로잇 체인과 영향 범위 증명을 완료합니다: 비즈니스를 손상시키지 않는 전제에서 데이터 조회/권한 상승/횡적 도달성 검증을 수행하고, 각 항목마다 영향 증명(요청-응답 또는 명령 출력 + 영향 설명)을 보강합니다.",
		"이미 열린 데이터 플레인을 최대로 활용: 접근 가능함이 입증된 인터페이스에 대해 페이지네이션/시간 창/내보내기 전체 증거 수집(읽기 전용, 속도 제한, 배치별 디스크 저장 및 해시 등록)",
		"동종 확산: 검증된 메커니즘을 같은 클러스터/같은 프레임워크/같은 배치의 다른 자산(같은 C 대역, 같은 배포 도메인, 같은 백오피스 템플릿)에 적용하고, 하나씩 검증해 보고서를 작성하세요",
		"미커버 범위 제로화: 범위 내 아직 테스트하지 않은 자산에 대해 취약점 매트릭스에 따라 범주별 보충 테스트(미인증/권한 우회/SQLi/XSS/SSRF/업로드/명령 실행/취약한 비밀번호/CVE/로직)",
		"확인된 진입점의 한 층 더 깊게 분석: 현재 권한/자격 증명에서 횡적 이동, 지속성 도달 가능성 및 더 높은 가치의 데이터를 시도(권한 범위 내, 읽기 전용 우선)",
	}
	stage := ladder[len(ladder)-1]
	if used < len(ladder) {
		stage = ladder[used]
	}
	// v0.4.100：续到「未覆盖面清零」这一波时，用覆盖率矩阵点名最该补的格子，
	// 不再只给一句模板话。
	if used == 3 && matrix != nil && len(matrix.TopGaps) > 0 {
		g := matrix.TopGaps[0]
		samples := strings.Join(g.Samples, "、")
		if samples == "" {
			samples = "list_untested_assets 참조"
		}
		stage = fmt.Sprintf("미커버 범위 제로화: %s 계열 자산의 [%s]를 우선 보완하세요(%d개 미검증, 샘플: %s); 해당 플레이북으로 자산별 검증하고, 해당 없으면 fact로 설명하세요.",
			g.AssetType, agent.DimensionLabel(g.Dimension), g.Untested, samples)
	}
	txt := fmt.Sprintf("%s(리필 %d번째 웨이브: 등록된 고위험 %d건, 미테스트 자산 %d개)", stage, used+1, highFindings, untested)
	texts := []string{txt}

	of, _ := t.Store.OriginFactID()
	added := 0
	for _, txt := range texts {
		id, err := t.Store.AddGoal(map[string]any{"text": txt}, "autopilot")
		if err != nil {
			log.Printf("[autopilot] task %d 리필 대상 쓰기 실패: %v", taskID, err)
			continue
		}
		if of > 0 && id > 0 {
			_ = t.Store.Link(of, db.RelSpawns, id)
		}
		added++
	}
	if added == 0 {
		return false
	}
	_ = pg.SetSetting(waveKey, fmt.Sprintf("%d", used+1))
	_ = pg.InsertAutopilotEvent(t.ID, "extend_goals",
		fmt.Sprintf("목표 달성 후 이어서 %d/%d 웨이브: 미측정 자산 %d, 고위험 취약점 %d, 다음 계층 목표 %d개 추가",
			used+1, waves, untested, highFindings, added))
	t.NotifyGoal(texts)
	log.Printf("[autopilot] task %d 목표 달성 → %d/%d번째 웨이브 계속(미테스트 자산 %d, 고위험 %d, 신규 목표 %d건)",
		taskID, used+1, waves, untested, highFindings, added)
	return true
}

// autopilotRelentlessFromPG 读「不达目的不罢休」开关（默认开）。
// 开：worker 不设单轮墙钟预算、不挂无增量收场、不注入意图 token 预算提醒；
// autopilot 的 auto_rounds 收尾也被抑制，goal_met 时只要还有活就自动续杯。
func autopilotRelentlessFromPG(pg interface {
	GetSetting(string) (string, bool, error)
}) bool {
	if pg == nil {
		return true
	}
	v, ok, err := pg.GetSetting("autopilot_relentless")
	if err != nil || !ok {
		return true
	}
	return v != "false" && v != "0"
}

// autopilotIntentMaxHoursFromPG 读单意图兜底墙钟（小时，默认 0=不限）。
// relentless 取消了所有“没进展”闸门；需要限时的任务可在设置里显式配置。
func autopilotIntentMaxHoursFromPG(pg interface {
	GetSetting(string) (string, bool, error)
}) int {
	if pg == nil {
		return 0
	}
	v, ok, err := pg.GetSetting("autopilot_intent_max_hours")
	if err != nil || !ok {
		return 0
	}
	n, err := strconv.Atoi(strings.TrimSpace(v))
	if err != nil || n < 0 {
		return 0
	}
	if n > 24 {
		return 24
	}
	return n
}

// autopilotExtendWavesFromPG 读续杯波次上限（默认 10，0=关闭）。
func autopilotExtendWavesFromPG(pg *db.DB) int {
	if n, ok := settingInt(pg, settingAutopilotExtendWaves); ok {
		if n < 0 {
			return 0
		}
		if n > 10 {
			return 10
		}
		return n
	}
	return defaultAutopilotExtendWaves
}

// autopilotExtendWave 读当前已用波次（供管理面/调试）。
func (e *Engine) autopilotExtendWave(taskID int64) int {
	n, _ := settingInt(e.m.pg, fmt.Sprintf("autopilot_wave_%d", taskID))
	return n
}
