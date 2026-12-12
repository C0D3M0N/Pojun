package server

// 자율 진행(Autopilot): 한 번의 클릭으로 작업을 시스템에 맡겨 스스로 완료할 때까지 진행합니다.
//
// 세 기둥(설계는 계획 파일 / docs 참조):
//  1. (공개 버전은 승인을 자동으로 통과시키지 않습니다: 승인 게이트와 차단 규칙은 평소대로 적용되며, 프롬프트는 agent가 수동 승인이 필요한 동작을 우회하도록 요구합니다);
//  2. 정체 워치독: 이 파일은 60초마다 '자율 진행 중' 작업을 스캔하고, 장시간 진행이 없으면 planner를 깨워 재계획합니다,
//     연속 무진행 시 deadline을 연장합니다(횟수는 DB에 기록되고 상한 있음);
//  3. 완료 우선: auto_finish의 idle/coverage 판정 기준은 autopilot 작업에 적용되지 않음(auto_finish.go 참고),
//     goal_met과 auto_rounds(비용 하드 상한)만 종료할 수 있습니다.
//
// 핵심 사실(함정 회피):
//   - engine.LastActivity는 planner 하트비트(≥600s 주기)로 갱신되므로 정체 판단에 사용할 수 없음;
//     여기서는 「그래프상 사실/취약점 개수」로 진행 지문을 만듭니다(auto_finish의 idle 기준과 일치).
//   - 정체 깨우기는 독립적인 trigger kind(autopilot_stall)를 써야 하며, hint를 재사용할 수 없습니다——
//     hint는 freshDirection에 의해 새 방향으로 간주되어 idle 카운트를 초기화하고, 거꾸로 마무리 판정을 오염시킵니다.
//   - 억제된 마무리 사유는 Task에서 지워야 하며 이번 라운드가 계획을 계속하도록 해야 합니다. 그렇지 않으면 plannerLoop가
//     「보류된 마무리 있음」 분기에서 무조건 return하면 전체 작업이 막힙니다.

import (
	"context"
	"fmt"
	"log"
	"time"

	"github.com/chu0119/pojun/db"
)

const (
	settingAutopilotDefault       = "autopilot_default"
	settingAutopilotStallMinutes  = "autopilot_stall_minutes"
	settingAutopilotMaxExtensions = "autopilot_max_extensions"

	defaultAutopilotStallMinutes = 8
	// v0.6.12: 기본 10(원래 2). relentless 모드의 의미는 「할 일이 남아 있는 한 계속한다」,
	// deadline 연장 횟수가 2에 머물면 장기 작업은 중간에 timeout으로 정리됩니다. 상한은 여전히
	// ExtendTaskDeadline 가드, 설정 페이지에서 0–10 조정 가능.
	defaultAutopilotMaxExtensions = 10

	// 한 번 연장 시 최소 15분; 원 예산의 절반만큼 연장; 1회 상한 6시간, 한 번에 새벽까지 끌지 않도록 방지.
	autopilotExtendFloor = 15 * time.Minute
	autopilotExtendCap   = 6 * time.Hour

	// 진전 없는 정체 각성이 연속 몇 번 발생한 후 예산 연장을 한 번 트리거한다.
	autopilotNudgesBeforeExtend = 2
)

type autopilotConfig struct {
	Default       bool
	StallMinutes  int
	MaxExtensions int
}

// autopilotConfigFromPG는 전역 설정을 읽어 안전 범위로 클램프하며, DB 읽기에 실패하면 기본값을 사용하고,
// 설정 조회 실패 때문에 워치독이 절대 멈춰서는 안 됩니다.
func autopilotConfigFromPG(pg *db.DB) autopilotConfig {
	c := autopilotConfig{
		Default:       true,
		StallMinutes:  defaultAutopilotStallMinutes,
		MaxExtensions: defaultAutopilotMaxExtensions,
	}
	if pg == nil {
		return c
	}
	c.Default = pg.GetBool(settingAutopilotDefault, true)
	if n, ok := settingInt(pg, settingAutopilotStallMinutes); ok {
		c.StallMinutes = clampInt(n, 3, 120)
	}
	if n, ok := settingInt(pg, settingAutopilotMaxExtensions); ok {
		c.MaxExtensions = clampInt(n, 0, 10)
	}
	return c
}

// autopilotTrack은 단일 태스크의 워치독 메모리 상태입니다(재시작 시 초기화, 허용 가능).
type autopilotTrack struct {
	lastProgressAt time.Time
	lastNudgeAt    time.Time
	nudges         int
	baseline       int64 // facts+findings 지문
}

// trackFor는 특정 작업의 와치독 상태를 가져오거나 생성합니다(tick 코루틴에서만 접근하므로 추가 잠금 불필요).
func (e *Engine) trackFor(taskID string) *autopilotTrack {
	v, _ := e.autoTrack.LoadOrStore(taskID, &autopilotTrack{})
	return v.(*autopilotTrack)
}

// startAutopilotLoop가 워치독을 시작합니다. 전체 프로세스에 하나이며, server의 s.ctx를 따라 종료됩니다.
func (e *Engine) startAutopilotLoop(ctx context.Context) {
	const tick = 60 * time.Second
	t := time.NewTicker(tick)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			e.autopilotTick(now)
		}
	}
}

// autopilotTick은 전체 스캔 한 번입니다. now는 주입 가능하여 단위 테스트에 편리합니다.
func (e *Engine) autopilotTick(now time.Time) {
	pg := e.m.pg
	if pg == nil {
		return
	}
	states, err := pg.AutopilotTaskStates()
	if err != nil {
		log.Printf("[autopilot] 스캔 작업 실패: %v", err)
		return
	}
	cfg := autopilotConfigFromPG(pg)
	stall := time.Duration(cfg.StallMinutes) * time.Minute

	for id, st := range states {
		t, ok := e.m.Task(id)
		if !ok || t == nil || !t.AutopilotEnabled() {
			e.autoTrack.Delete(id)
			continue
		}
		// 예산이 절반 미만으로 남았을 때 **미리** 연장: 실행 중인 run의 TaskClock은 시작 시 스냅샷이므로,
		// 실제로 기한이 되면 연장해도 MaxDuration이 거의 0에 가깝게 클램프된 worker 무리는 구할 수 없습니다(그들은 평소처럼
		// 마무리 진입). 조기 연장 횟수 역시 autopilot_extensions 가드의 적용을 받습니다.
		// v0.7.6: 임계값을 10%에서 50%로 올리고, 단일 연장을 반예산에서 전체 예산으로 변경 — 30분 작업
		// 15분마다 실행 중인 긴 체인을 끊었고, 실측 결과 다수의 '실행 시간 초과(exhausted)'가 발생했습니다.
		if st.Unmet() && cfg.MaxExtensions > 0 && t.TimeoutSeconds > 0 {
			if dl := e.taskDeadline(t); dl > 0 {
				budget := time.Duration(t.TimeoutSeconds) * time.Second
				if time.Until(time.Unix(dl, 0)) < budget/2 {
					e.tryAutopilotExtend(t, cfg)
				}
			}
		}
		// v0.6.23: 실행 중인 의도/LLM 호출이 있으면 더 이상 일괄 건너뛰지 않음—느린 모델이나 멈춘 worker는 가능
		// 장시간 '실행 중이나 쓰기 반영 0' 상태에서 기존 로직은 정체를 영원히 판정하지 않아, 작업이 UI에서 영구 정지처럼 보임
		// (전달 점검 실측: 무료 모델에서 두 의도가 20+분 동안 새 write-back 0건, 새 dispatch 0건).
		// 현재: 실행 중인 작업이 없으면 stall 창으로 판정; 실행 중이면 창을 2배로 완화(nmap 수준을 존중
		// 긴 스캔), planner는 상황을 읽기만 하면서 추가 파견/교정하고 worker를 중단시키지 않습니다.
		if !e.Started(id) || e.IsDeleting(id) || e.isSettling(id) {
			continue
		}
		inflight := e.inflightCount(id) > 0 || e.ActiveLLMCalls(id) > 0
		if !st.Unmet() { // 모든 목표 달성: watchdog 종료
			e.autoTrack.Delete(id)
			continue
		}
		// 진행 지문 = 사실 + 취약점 + 자산. 순수 사실 수는 '재진술/분해'로 부풀려질 수 있음; 새 자산과 새
		// 취약점이야말로 실제 진전입니다(v0.7.0).
		progress := st.Facts + st.Findings + st.Assets
		tr := e.trackFor(id)
		if tr.lastProgressAt.IsZero() || progress > tr.baseline {
			tr.baseline = progress
			tr.lastProgressAt = now
			tr.nudges = 0
			continue
		}
		if now.Sub(tr.lastProgressAt) < stall {
			continue
		}
		// v0.6.23: worker가 실행 중일 때 정체 창을 2배로 넓힘—실행 중인 긴 스캔을 오판하지 않도록;
		// 하지만 '실행 중인데 두 윈도 넘게 쓰기 반환이 전무'하면 공회전/정지 상태이므로 반드시 planner를 깨워야 한다.
		if inflight && now.Sub(tr.lastProgressAt) < 2*stall {
			continue
		}
		if !tr.lastNudgeAt.IsZero() && now.Sub(tr.lastNudgeAt) < stall {
			continue // 쿨다운: 정체 창당 한 번만 깨움
		}

		detail := fmt.Sprintf("%d분 동안 새 사실/새 취약점/새 자산이 없었고, 목표가 아직 모두 달성되지 않았습니다(%d/%d). 즉시 다음 단계를 배정하거나 방향을 전환하세요; 「탐색 완료/정보 부족」으로 끝내지 마세요.",
			int(now.Sub(tr.lastProgressAt).Minutes()), st.GoalsMet, st.GoalsTotal)
		if inflight {
			detail = fmt.Sprintf("%d분 동안 새로운 사실/새 취약점/새 자산이 없습니다(worker는 계속 실행 중이지만 출력이 기록되지 않음). 목표가 아직 모두 달성되지 않았습니다(%d/%d). 실행 중인 의도가 공회전하는지 확인하세요: 즉시 방향을 보충하거나 실행 중인 의도를 교정하거나 다음 단계를 할당하세요; '탐색 완료/정보 부족'으로 마무리하지 마세요.",
				int(now.Sub(tr.lastProgressAt).Minutes()), st.GoalsMet, st.GoalsTotal)
		}
		t.NotifyAutopilotStall(detail)
		tr.lastNudgeAt = now
		tr.nudges++
		_ = pg.InsertAutopilotEvent(id, "stall_nudge", detail)
		e.emitActivity(t, db.Activity{Worker: "autopilot", Kind: "text",
			Summary: "자율 진행: 정체가 감지되어 planner를 깨워 재계획했습니다"})
		log.Printf("[autopilot] task %s이(가) %s 동안 진행 없이 정체 → planner를 깨움(%d번째)",
			id, now.Sub(tr.lastProgressAt).Round(time.Minute), tr.nudges)

		// 연속 깨우기에도 진전이 없으면 → 예산 연장(상한 있음, 횟수는 DB에 기록, 1회당 상한 있음).
		if tr.nudges >= autopilotNudgesBeforeExtend {
			if e.tryAutopilotExtend(t, cfg) {
				tr.lastProgressAt = now // 새 예산에 전체 윈도우를 부여
				tr.nudges = 0
			}
		}
	}
}

// tryAutopilotExtend는 작업의 절대 deadline을 뒤로 미룹니다. true 반환은 연장되었음을 의미합니다.
//
// 시간 예산이 있고 deadline이 확정된 작업에만 적용: deadline이 없는 작업은 원래
// 시간 초과, 연장 불필요. 횟수는 DB의 autopilot_extensions가 보호하므로 재시작을 넘어도 무한히 연장되지 않습니다.
func (e *Engine) tryAutopilotExtend(t *Task, cfg autopilotConfig) bool {
	if t == nil || cfg.MaxExtensions <= 0 || t.TimeoutSeconds <= 0 {
		return false
	}
	old := e.taskDeadline(t)
	if old <= 0 {
		return false
	}
	// v0.7.6: 전체 작업 예산에 따라 연장합니다(이전 구현은 절반 사용). 절반 예산은 긴 체인 한 번을 커버하기에 겨우 충분합니다
	// 중반부에서 작업이 금방 다시 경계에 닿고; 전체 예산은 리필된 worker가 익스플로잇 체인을 끝까지 실행할 완전한 창을 갖게 합니다.
	ext := time.Duration(t.TimeoutSeconds) * time.Second
	if ext < autopilotExtendFloor {
		ext = autopilotExtendFloor
	}
	if ext > autopilotExtendCap {
		ext = autopilotExtendCap
	}
	id, err := parseTaskID(t.ID)
	if err != nil {
		return false
	}
	dl, used, ok, err := e.m.pg.ExtendTaskDeadline(id, int(ext.Seconds()), cfg.MaxExtensions)
	if err != nil {
		log.Printf("[autopilot] task %s deadline 연장 실패: %v", t.ID, err)
		return false
	}
	if !ok {
		return false
	}
	e.deadline.Store(t.ID, dl.Unix())
	t.updateLifecycle(func(s *taskLifecycleState) { s.DeadlineAt = dl.Unix() })
	detail := fmt.Sprintf("목표가 달성되지 않고 연속해서 진행이 없어 deadline이 %s 자동 연장됨(%d/%d번째) → %s",
		ext.Round(time.Minute), used, cfg.MaxExtensions, dl.Format("15:04:05"))
	_ = e.m.pg.InsertAutopilotEvent(t.ID, "deadline_extended", detail)
	e.emitActivity(t, db.Activity{Worker: "autopilot", Kind: "text", Summary: "자율 진행:" + detail})
	log.Printf("[autopilot] task %s %s", t.ID, detail)
	return true
}

// suppressAutopilotSettle은 특정 종료 사유가 자동 진행에 의해 억제되어야 하는지 판단한다.
// 「진전 없음」류 판정만 억제하고, goal_met / timeout(연장 소진)은 그대로 둡니다.
func suppressAutopilotSettle(t *Task, reason string) bool {
	if t == nil || !t.AutopilotEnabled() {
		return false
	}
	switch reason {
	case "auto_idle", "auto_coverage", "auto_rounds":
		// auto_rounds는 '계획 라운드 수 상한'이라는 비용 하드 상한입니다. 목적을 달성할 때까지 멈추지 않는 모드에서도 똑같이
		// 끝내면 안 됩니다 — 사용자는 예산/현금화 상한이 없다고 분명히 요구했으며, 완전히 소진될 때만 끝나야 합니다.
		return true
	}
	return false
}
