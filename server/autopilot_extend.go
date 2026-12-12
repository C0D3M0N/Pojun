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

// autopilot 목표 리필(v0.6.7).
//
// 운영망 문제(2026-11-07 작업 #5): 8개 목표가 planner에 의해 하나씩 prove_goal된 후,
// goal_met이 settle을 트리거해 작업이 2시간 만에 done——아직 범위 내 자산 47개가 테스트되지 않았고,
// 4개의 high 취약점은 '존재 검증'까지만 했고 데이터 추출/영향 증명은 없음. 자율 진행의 본래 의도는
// 「더 공격할 것이 없을 때까지 계속 공격하는」 것이지, 「이 고정 대상 묶음을 다 공격하면 끝내는」 것이 아닙니다.
//
// 리필 규칙(모두 충족해야 계속):
//  1. 작업에 autopilot이 켜져 있고 `autopilot_extend_waves`(기본 3, 0=끔)를 아직 다 쓰지 않았을 때;
//  2. deadline이 아직 도래하지 않음(5분 여유);
//  3. 실제로 할 일이 있음: 범위 내에 아직 테스트하지 않은 자산이 있거나 high/critical 취약점이 등록되어 있음.
//
// 리필 동작: 다음 계층 목표 1–2개를 자동 추가(미테스트 자산 / 고위험 익스플로잇 체인과 영향 증명 커버),
// 작업 루트 아래에 붙이고 planner를 깨웁니다; 이번 라운드에서는 실행 중인 worker를 취소하지 않으며 settle하지 않습니다.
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

	// 진행 게이트: 이전 웨이브 리필 후 새 fact/finding이 없으면 '리필해도 산출물이 없다'는 의미이므로 더 이상 리필하지 않음——
	// 이것은 「목적을 이룰 때까지 멈추지 않음」과 「무한 공회전」의 경계선이다(사용자는 예산을 두지 않으면서도 제자리걸음을 원치 않는다).
	var facts, findings int
	_ = pg.QueryRow(`SELECT
	  (SELECT count(*) FROM exploration_nodes WHERE kind='fact' AND exploration_id=(SELECT exploration_id FROM tasks WHERE id=$1)),
	  (SELECT count(*) FROM findings WHERE task_id=$1)`, taskID).Scan(&facts, &findings)
	markKey := fmt.Sprintf("autopilot_ext_mark_%d", taskID)
	mark := fmt.Sprintf("f%d|n%d", facts, findings)
	// 진행 게이트는 '미검사 자산이 없음'일 때만 활성화됩니다: 범위 내에 아직 검사하지 않은 자산이 하나라도 있으면 이에 해당합니다
	// 「조금 더 할 수 있다」 — 사용자가 계속 진행을 요구함(설령 이전 웨이브에 산출이 없었더라도, 이는 공법이 틀렸다는 것만 의미하며,
	// 전략을 바꿔야지 끝낼 때가 아닙니다). 고위험 취약점은 시간이 지나도 사라지지 않으므로 그것만으로 계속 이어갈 수는 없습니다.
	if used > 0 && untested == 0 {
		if prev, ok, _ := pg.GetSetting(markKey); ok && prev == mark {
			return false
		}
	}
	_ = pg.SetSetting(markKey, mark)

	// 리필 단계: 리필할 때마다 한 단계씩 진행하여, 동일한 '고위험 익스플로잇 체인' 대상을 반복 추가한 뒤 다시 완료로 판정되는 것을 방지합니다.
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
	// v0.4.100: '미커버 영역 제로화' 이번 웨이브까지 이어갈 때, 커버리지 매트릭스로 가장 보강해야 할 칸을 지목하고,
	// 더 이상 한 줄짜리 템플릿 문구만 제공하지 않습니다.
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

// autopilotRelentlessFromPG는 「목표를 이룰 때까지 멈추지 않음」 스위치를 읽습니다(기본 켜짐).
// 켜기: worker는 한 라운드 wall-clock 예산을 두지 않고, 증분 없는 마무리를 붙이지 않으며, 의도 token 예산 알림을 주입하지 않습니다;
// autopilot의 auto_rounds 마무리도 억제되며, goal_met일 때 할 일이 남아 있으면 자동으로 이어서 수행합니다.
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

// autopilotIntentMaxHoursFromPG는 단일 의도 조회의 폴백 wall clock(시간, 기본값 0=무제한)입니다.
// relentless는 모든 “진전 없음” 게이트를 없앴습니다; 시간 제한이 필요한 작업은 설정에서 명시적으로 구성할 수 있습니다.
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

// autopilotExtendWavesFromPG는 리필 웨이브 상한을 읽는다(기본값 10, 0=비활성화).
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

// autopilotExtendWave는 현재 사용된 웨이브를 읽습니다(관리면/디버깅용).
func (e *Engine) autopilotExtendWave(taskID int64) int {
	n, _ := settingInt(e.m.pg, fmt.Sprintf("autopilot_wave_%d", taskID))
	return n
}
