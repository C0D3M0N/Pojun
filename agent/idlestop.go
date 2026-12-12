package agent

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/harness"
	"github.com/Autumn-27/norma/llm"
)

// 증분 없는 자동 마무리(idle-stop): worker가 연속 여러 라운드 동안 아무것도 기록하지 않으면,
// wall-clock 예산이 소진되어 강제로 끊기기를 기다리는 대신, 이번 run을 능동적으로 종료합니다.
//
// ## 왜 필요한가
//
// 현재는 '목표 한정 → 시간 제한 → 시간 도달 시 강제 요약 → planner 재할당'입니다. 이 구조에는 세 가지
// 실제 테스트에서 나온 문제:
//
//  1. **마무리는 수동적입니다**: worker는 '그만둘 때가 됐다'를 모르고, '시간이 얼마 안 남았으니 빨리 써야 한다'만 압니다.
//     온라인 실측에서 의도 summary는 평균 737자, 최장 2267자——가진 것을 모두 쏟아냄,
//     데드라인이 그렇게 하도록 강제하기 때문입니다.
//  2. **소진이 완료보다 훨씬 많음**: 온라인 의도 종료 상태 분포는 done 18 / exhausted 99 /
//     blocked 82. exhausted는 done의 5.5배로, 대부분의 프로브가 **중단된 것**을 의미,
//     끝까지 실행된 것이 아닙니다.
//  3. **연쇄 양성 피드백**: planner가 exhausted를 보았을 때의 지시는 「돌파에 근접했지만 예산에 막힘 →
//     『이전 진행 상황에서 이어 계속』을 파견한다」. 하지만 「돌파구 접근」은 planner가 판단하며, planner는 볼 수 있는 것만 본다
//     한 줄 summary와 trace—summary가 길수록 planner는 ‘거의 다 왔으니 한 번 더’라고 더 느낍니다
//     기회». 긴 summary → 추가 파견 → 더 긴 의도 → 더 긴 summary.
//
// 온라인 실측에서 3대 연속 체인을 확인했다: #635 → #578 → #660, 요약은 '연속 두 번이 백엔드에 의해
// 재시작으로 중단된 #635/#578은 ZStack 관리 API 자격 증명이라는 핵심 체인 공략을 계속한다(#635는 이전 라운드에 이미
// 56라운드/28분까지 실행)」.
//
// ## 판단 기준: 소요 시간이 아니라 산출률
//
// 「연속 N 라운드 동안 fact/asset/finding을 전혀 기록하지 않음」을 종료 기준으로 삼고, 소요 시간은 사용하지 않습니다.
// 소요 시간은 노이즈입니다—한 worker가 연속 10라운드 동안 같은 포트들을 스캔하면서 결과를 기록하지 않으면 산출물이 없는 것이지만, 하나의
// worker는 매 라운드마다 새 자산을 기록하므로, 30분 동안 계속 실행되어도 중단되어서는 안 됩니다.
//
// 산출률은 '이 방향에 아직 가치가 있는지'와 직접 대응하지만, 소요 시간은 그렇지 않습니다.
//
// ## 어느 훅에 연결되는가 (2026-10-21 수정)
//
// 원래는 **Stop** hook에만 걸려 있었고, 주석에는 「harness.HookRunner.Stop이 각
// assistant 턴 이후에 호출됨」——**이 전제는 틀렸습니다**. SDK는 실제로 오직
// `len(toolUses) == 0`(모델이 해당 턴에 도구를 하나도 호출하지 않음)일 때만 Stop을 호출합니다
// (harness/query.go:466). 그래서:
//
//	계속 일하는 worker(매 라운드 도구를 호출) → Stop은 절대 호출되지 않음
//	→ 공회전 판정 기준이 유명무실해집니다
//
// 온라인 실측: 작업 5의 5개 의도가 34~58 라운드를 돌았고, **한 번의 쓰기 반영도 없었지만**, 계속
// 종료되지 않음; journal에 「증분 없음 자동 종료」 항목이 하나도 없습니다.
//
// 이제 **두 곳 모두 걸림**:
//   - **PreToolUse**(harness/tools.go:78, 도구 호출 전마다 호출)—주요 판단 기준.
//     임계값에 도달하면 **이번 도구 호출을 차단**하고 「확인된 내용을 기록하고 중단하세요」를 반환
//     모델(steer_work의 교정 메커니즘과 같은 패턴: block=true + message).
//     계속 작업하는 worker가 바로 이 경로를 타므로, 그것은 제어할 수 있습니다.
//   - **Stop**(모델이 해당 턴에 도구를 호출하지 않았을 때) — 유지하며, '모델이 그저 말하고 싶은 경우'를 포괄합니다.
//
// ## 왜 '깊이 우선'에 영향을 주지 않는가
//
// 깊이 우선(고가치 진입점을 발견하면 깊게 뚫는다)과 「제한 시간」은 직접 충돌한다. 여기의
// 판정 기준은 이 충돌을 우회한다: **해당 방향이 더 이상 산출하지 않을 때만 수집한다**. 지속적으로 산출하는
// worker는 이 메커니즘에 의해 중단되지 않습니다. 심층 탐색은 영향을 받지 않으며, 중단되는 것은 공회전뿐입니다.

// idleStopDefaults는 증분 없는 종료 처리를 위한 기본 매개변수입니다.
const (
	// idleStopRounds는 '연속 몇 라운드 동안 write-back이 없으면 종료'입니다.
	//
	// 3라운드의 유래: worker의 정상 리듬은 '탐지 → 쓰기 저장 → 탐지 → 쓰기 저장'입니다. 간혹
	// 1-2회차는 탐지만 하고 기록하지 않는 것이 정상(예: 다단계 익스플로잇 체인의 중간 단계 준비).
	// 연속 3라운드 동안 아무런 쓰기 반환도 없으면, 이 방향이 이미 경계에 닿았거나 잘못 벗어났다고 대체로 판단할 수 있습니다.
	//
	// 1을 선택하지 않음: 단일 라운드에서 다시 쓰지 않는 경우가 너무 흔하고(다시 쓰기 전에 결론을 먼저 정리해야 함), 정상 worker를 잘못 종료합니다.
	// 5는 선택하지 않음: 측정해 보니 공회전하는 worker 하나가 5라운드 동안 몇 분의 LLM 시간을 소모할 수 있으며, 이 시간에
	// 사용 가능한 산출물을 전혀 생성하지 않는다.
	idleStopRounds = 3

	// idleStopMinElapsed는 '적어도 얼마나 오래 실행된 후에야 무증분 종료를 허용할지'입니다.
	//
	// 존재 의의: worker가 막 시작한 첫 몇 라운드는 준비 작업(작업 디렉터리 생성, 초기 읽기
	// 사실, 대상 정보 가져오기), 이러한 라운드에서 기록하지 않는 것은 정상입니다. 시작 유예 기간을 부여하면,
	// 시작하자마자 공회전으로 판정되는 것을 피합니다. v0.4.105부터 기준선은 300s입니다: 가치 점수가 높은 방향은
	// 동적으로 연장하며, 저가치 방향은 여전히 3라운드에서 먼저 SOFT_WARN할 수 있고, 유예 기간을 줄여 시간을 벌지 않는다.
	idleStopMinElapsed = 5 * time.Minute

	// idleStopPreventRounds는 '알림 후에도 쓰기 반영이 없을' 때 얼마나 지나야 실제로 종료되는지입니다.
	//
	// nudge 라운드 수와 분리(issue #2의 핵심 요구): 3라운드 동안 쓰기 반환이 없으면 먼저 알림(모델에 쓰기 반환을 주도록
	// 기회), 안내 후 2라운드를 더 주고; 그래도 쓰기 반환이 없으면 이번 라운드를 끝냅니다—예전처럼 매번 도구
	// 호출은 모두 blocked인데 run이 끝나지 않고, 모델과 hook이 매 라운드 논쟁하며 token을 태웁니다(실서비스 실측
	// 단일 인텐트가 '연속 20 라운드'까지 차단된 뒤에야 종료됐고, journal에는 2583개의 종료 로그가 있습니다).
	idleStopPreventRounds = 5

	// v0.4.105 가치 점수 임계값(P1-2). 가치 점수는 '최근 도구 동작의 산출 기대값'이며,
	// 모델 자기 보고가 아님: 쓰기 반영/심층 검증/고가치 자산 적중은 가점, 도구 실패/연속 공회전은 감쇠.
	//
	//   score >= 2.0 → 임계값을 3에서 5라운드로 연장(심층 분석 중, 시간을 줌)
	//   score >= 5.0 → 임계값을 7라운드로 연장(고가치 체인, 돌파 전에 끊지 마세요)
	//   실패율 >= 60%이고 score < 1.0 → 임계값을 2라운드로 축소(도구/환경이 나빠지고 있으니 우선 수습)
	idleStopValueExtend  = 2.0
	idleStopValueHigh    = 5.0
	idleStopValueLow     = 1.0
	idleStopLowFailRatio = 0.6
	idleStopLowFailMin   = 3
	idleStopHighRounds   = 5
	idleStopMaxRounds    = 7
)

// idleStopper는 한 번의 worker run 내에서 '연속으로 write-back이 없는 라운드 수'를 추적하고, 임계값에 도달하면 종료를 요구한다.
//
// 카운트 기준: **Stop 콜백 한 번이 한 라운드**. Stop은 각 assistant 턴 뒤에 호출되며,
// 따라서 1라운드 ≈ '모델 사고 + 도구 호출 한 배치' 1회입니다.
type idleStopper struct {
	// writes는 현재 run의 쓰기 횟수 카운터를 가리킵니다(ToolSet.Writes의 소스).
	writes func() WriteCounts

	// rounds는 연속으로 write-back이 없는 라운드 수다.
	rounds int
	// lastWrites는 직전에 본 쓰기 반영 총량으로, 「이번 라운드에 새로 추가됐는지」를 판단하는 데 쓴다.
	lastWrites int
	// start는 이번 run의 시작점이며, 시작 유예 기간에 사용됩니다.
	start time.Time
	// stopped 플래그는 이미 마무리를 요청했는지 여부(한 번만 요청).
	stopped bool
	// nudged 기록은 '다시 쓰고 그만두라'는 힌트를 이미 줬는지 여부다. 한 번 힌트를 준 뒤에도 멈추지 않으면,
	// 다음 차례에야 실제로 마무리된다. idleStopHooks.nudged와 같은 일을 세는 두 개의 카운트—stopper
	// 여기의 이 항목은 '쓰기 반영 후 리셋'에 사용됩니다(복구 후 한 번 더 알림 허용).
	nudged bool
	// nudgedRound는 첫 nudge 시점의 rounds 스냅샷입니다. 같은 라운드의 동시 도구 호출(한 번의 assistant
	// 한 턴에 여러 tool_use를 보내는 것은 정상이며 권장되는 행동)은 차례로 PreToolUse의 nudge/prevent로 들어간다
	// 분기——prevent는 **nudge 이후 최소 한 라운드 더 진행했음을 추가로 요구**해야 하며, 그렇지 않으면 두 번째 도구 호출이
	// 「첫 알림」에서 곧바로 「여러 번 알림, 이번 라운드 종료」로 넘어가 worker가 다시 기록할 기회 없이 종료됨
	// (issue #8 실제 확인: 확정된 RCE 결과를 기록 중이던 회차가 이렇게 중단되어 결과가 영구 손실됨).
	nudgedRound int
	// mu는 동시 접근을 보호합니다(Stop은 도구 실행과 동시에 일어날 수 있음).
	mu sync.Mutex
	// reason은 종료 사유를 기록하며 로그/DB 저장에 사용됩니다.
	reason string
	// value는 이번 run의 가치 점수(v0.4.105)입니다: 유휴 임계값을 늘릴지 줄일지 결정합니다.
	value valueTracker
}

// valueTracker는 최근 도구 동작을 감쇠가 적용된 가치 점수로 환산합니다.
//
// 그것은 모델이 무엇을 말했는지(모델은 스스로 '곧 돌파한다'고 말할 수 있음) 의도적으로 보지 않고, 검증 가능한 신호만 봅니다:
//   - 쓰기 반영: record_fact / report_finding / save_evidence / insert_assets;
//   - 심층 검증: audit_finding, verification_strategy가 있는 finding;
//   - 고가치 적중: 고권한/데이터 플레인/민감 포트의 자산 또는 진입점;
//   - 도구 성공률: 연속 실패는 환경/경로가 망가졌다는 뜻이므로 계속 token을 태우는 건 의미 없다.
//
// 점수는 도구 실행 때마다 10%씩 감소(observe 내)하므로 "최근 산출 기대"를 측정,
// 전체 산출물은 아니다.
type valueTracker struct {
	score         float64
	success       int
	failure       int
	depthProgress int
	highValueHits int
}

func (v *valueTracker) observe(name string, input []byte, isErr bool) {
	v.decay()
	if isErr {
		v.failure++
		v.score -= 0.6
	} else {
		v.success++
		v.score += 0.05
		switch name {
		case "record_fact":
			v.score += 1.2
		case "report_finding":
			v.score += 2.4
			low := strings.ToLower(string(input))
			if strings.Contains(low, "critical") || strings.Contains(low, `"high"`) {
				v.score += 0.8
			}
			if strings.Contains(low, "verification_strategy") {
				v.score += 0.8
				v.depthProgress++
			}
		case "save_evidence":
			v.score += 0.9
		case "insert_assets":
			v.score += 0.7
			if n := highValueAssetHits(input); n > 0 {
				v.score += float64(n) * 0.4
				v.highValueHits += n
			}
		case "audit_finding":
			v.score += 2.5
			v.depthProgress++
		case "search_experience":
			v.score += 0.5
		case "http_request", "session_login", "Bash", "WebFetch":
			v.score += 0.1
		case "graph_overview", "list_facts", "list_findings", "node_detail", "get_worker_output", "get_worker_trace":
			v.score += 0.05
		}
		// 탐지 입력에 고권한/데이터 플레인 진입점이 나타나면 약간의 긍정 신호를 준다. "새 적중"의 앞부분에서만
		// 5회 가점—그렇지 않으면 같은 admin 경로들을 반복 스캔해 키워드로 가치 점수를 부풀리게 되어, 마침
		// 가장 먼저 정리해야 할 공회전 스캔을 보호했다.
		if v.highValueHits < 5 && name != "insert_assets" && name != "report_finding" && inputHighValue(string(input)) {
			v.score += 0.4
			v.highValueHits++
		}
	}
	if v.score < 0 {
		v.score = 0
	}
	if v.score > 20 {
		v.score = 20
	}
}

func (v *valueTracker) decay() { v.score *= 0.9 }

func (v *valueTracker) failRatio() float64 {
	total := v.success + v.failure
	if total == 0 {
		return 0
	}
	return float64(v.failure) / float64(total)
}

// highValueAssetHits는 insert_assets의 입력 인자에서 고가치 자산(고권한/데이터 플레인/민감 포트)을 셉니다.
func highValueAssetHits(input []byte) int {
	low := strings.ToLower(string(input))
	if !inputHighValue(low) {
		return 0
	}
	if strings.Contains(low, "admin") || strings.Contains(low, "manage") ||
		strings.Contains(low, "export") || strings.Contains(low, "upload") {
		return 2
	}
	return 1
}

func inputHighValue(input string) bool {
	low := strings.ToLower(input)
	for _, kw := range []string{
		"admin", "manage", "internal", "export", "upload", "token", "jwt",
		"secret", "actuator", "swagger", "graphql", "debug", "/api/",
		":3306", ":6379", ":9200", ":27017", ":8080", ":8443",
	} {
		if strings.Contains(low, kw) {
			return true
		}
	}
	return false
}

func newIdleStopper(writes func() WriteCounts) *idleStopper {
	return &idleStopper{writes: writes, start: time.Now()}
}

// check는 이번 라운드 상황을 기록하고, 필요 시 prevent=true를 반환해 종료를 요구합니다.
//
// messages 매개변수는 사용하지 않음——판단 기준은 쓰기 반영 증분만 보고, 모델이 말한 내용은 보지 않음. 텍스트를 보면 두 가지
// 단점: 모델이 스스로 「이미 탐색을 마쳤다」고 선언해 판정 기준을 속일 수 있다; 반면 진지하게 수행 중인
// 다단계 익스플로잇 체인의 worker는 말을 많이 해서 '아직 산출 중'으로 오판됩니다.
//
// 한 라운드의 기준: **도구 실행 1회**(PreToolUse 허용 → PostToolUse 1회 기록).
// 초기 버전은 「한 라운드」를 assistant 턴으로 정의했지만, SDK는 「해당 라운드에서 도구를 호출하지 않았을 때」에만
// Stop을 호출해도, 그 기준은 계속 작업하는 worker에서는 영원히 진행될 수 없습니다(파일 헤더 주석 참고).
func (s *idleStopper) check() (prevent bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 먼저 새 write-back이 있는지 봅니다—있으면 0으로 초기화(이번 라운드는 산출물).
	if s.refreshLocked() {
		return false, ""
	}
	// 이번 라운드 경과, 카운트 +1.
	s.rounds++
	s.value.decay()
	// 시작 유예 기간 내에는 종료하지 않는다.
	if time.Since(s.start) < idleStopMinElapsed {
		return false, ""
	}
	if s.rounds < s.thresholdLocked() {
		return false, ""
	}
	// 이미 임계값에 도달함: 계속 prevent를 반환합니다.
	if s.stopped {
		return true, s.reason
	}
	s.stopped = true
	s.reason = s.reasonLocked()
	return true, s.reason
}

// peek는 '현재 이미 마무리할 정도로 공회전했는지'를 판단하며, **카운트를 진행하지 않습니다**.
//
// 별도의 peek가 필요한 이유: check()의 의미는 「호출 즉시 한 라운드 진행」입니다(Stop 경로는 이것에 의존
// 진행). 그리고 PreToolUse는 도구 실행 전에도 호출됩니다——만약 이것도 check()를 사용한다면,
// 같은 라운드에서 두 번 진행됩니다(PreToolUse에서 한 번, 뒤이은 Stop에서 또 한 번). 임계값은
// '연속 3회'를 '연속 1.5회'로 줄임, 너무 공격적이라 write-back 준비 중인 worker를 잘못 종료시킬 수 있음.
func (s *idleStopper) peek() (prevent bool, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() {
		return false, ""
	}
	if s.stopped {
		return true, s.reason
	}
	if time.Since(s.start) < idleStopMinElapsed {
		return false, ""
	}
	if s.rounds < s.thresholdLocked() {
		return false, ""
	}
	return true, s.reasonLocked()
}

// advance는 한 라운드 경과를 기록한다(도구 실행 1회).
//
// 카운트는 PostToolUse가 진행—이는 **매 라운드 도구를 호출하는 worker**가 유일하게 지나는 경로입니다.
// Stop 경로에는 추가 진행이 한 번 더 있습니다(check 참조), 둘은 상호 배타적입니다: 한 턴은 도구를 호출했거나
// (PostToolUse가 진행하고 Stop이 호출되지 않음), 또는 호출되지 않음(Stop이 진행), 중복 집계되지 않습니다.
func (s *idleStopper) advance() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refreshLocked() {
		// 이번 라운드에 산출물이 있음 → refreshLocked는 이미 0으로 초기화되어 더 이상 +1하지 않습니다.
		return
	}
	s.rounds++
}

// observeTool은 도구 실행 한 번의 산출 신호(성공/실패, 쓰기 반영, 심층 검증, 고가치 적중)를 기록합니다.
// rounds와 분리: 쓰기 계열 도구도 관찰되지만 공회전 카운트를 진행시키지는 않습니다.
func (s *idleStopper) observeTool(name string, input []byte, isErr bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.value.observe(name, input, isErr)
}

// thresholdLocked는 가치 점수에 따라 ‘몇 라운드 연속 쓰기 없음이어야 SOFT_WARN에 들어가는지’를 결정합니다.
// 고가치 방향은 동적으로 연장하고, 도구가 계속 실패하는 저가치 방향은 단축합니다. 호출자가 s.mu를 보유합니다.
func (s *idleStopper) thresholdLocked() int {
	th := idleStopRounds
	switch {
	case s.value.score >= idleStopValueHigh:
		th = idleStopMaxRounds
	case s.value.score >= idleStopValueExtend:
		th = idleStopHighRounds
	}
	if s.value.failure >= idleStopLowFailMin && s.value.failRatio() >= idleStopLowFailRatio && s.value.score < idleStopValueLow {
		if th > 2 {
			th = 2
		}
	}
	return th
}

// preventRoundsLocked는 '힌트 후에도 여전히 쓰기 반영이 없는' 실제 마무리 라운드입니다. 고가치 방향이 연장된 후,
// prevent는 반드시 함께 뒤로 이동해야 한다(최소 nudge+2). 그렇지 않으면 nudge와 종료가 같은 라운드에 발생한다.
func (s *idleStopper) preventRoundsLocked() int {
	if th := s.thresholdLocked(); th+2 > idleStopPreventRounds {
		return th + 2
	}
	return idleStopPreventRounds
}

func (s *idleStopper) reasonLocked() string {
	return fmt.Sprintf("연속 %d회 쓰기 없음(이번 회차 쓰기 %d건, 산출률 0으로 회귀; 가치 점수 %.1f, 도구 성공 %d/실패 %d, 심층 탐색 %d, 고가치 적중 %d)",
		s.rounds, s.totalLocked(), s.value.score, s.value.success, s.value.failure, s.value.depthProgress, s.value.highValueHits)
}

// refreshLocked은 새 쓰기 반영이 있을 때 카운트를 0으로 초기화하고, '이번 라운드에 산출물이 있었는지'를 반환합니다.
// 호출자는 반드시 s.mu를 보유해야 합니다.
func (s *idleStopper) refreshLocked() bool {
	total := s.totalLocked()
	if total > s.lastWrites {
		s.lastWrites = total
		s.rounds = 0
		s.stopped = false
		s.nudged = false
		s.nudgedRound = 0
		return true
	}
	return false
}

// totalLocked는 현재 누적 쓰기 수를 읽습니다. 호출자는 s.mu를 반드시 보유해야 합니다.
func (s *idleStopper) totalLocked() int {
	if s.writes == nil {
		return 0
	}
	return s.writes().Total()
}

// markNudged는 이번 nudge 시점의 rounds 스냅샷을 기록합니다(호출자가 idleStopHooks.mu 보유).
func (s *idleStopper) markNudged() {
	s.mu.Lock()
	s.nudgedRound = s.rounds
	s.mu.Unlock()
}

// advancedSinceNudge는 nudge 이후 도구 실행이 최소 한 라운드 더 진행되었는지 판단합니다.
// 같은 라운드에서 동시에 발행된 다른 도구 호출은 rounds가 변경되지 않습니다—이들은 여전히 프롬프트 등급에 속해야 합니다,
// 바로 마무리로 승격할 수는 없다.
func (s *idleStopper) advancedSinceNudge() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rounds > s.nudgedRound
}

// currentRounds / preventRounds는 동시성 안전한 읽기 전용 스냅샷입니다(PreToolUse 및 PostToolUse
// 동시 실행 가능성이 있어 s.rounds를 직접 읽으면 advance와 경쟁한다).
func (s *idleStopper) currentRounds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.rounds
}

func (s *idleStopper) preventRounds() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.preventRoundsLocked()
}

// idleStopHooks는 idleStopper를 harness의 hook 체인에 연결합니다.
//
// 이는 **측면 관찰 + 마무리 요청**의 조합입니다:
//   - PreToolUse/PostToolUse: inner에 그대로 전달합니다(로그 계층은 가로채지 않음).
//   - Stop: inner의 Stop 이후에 확인합니다; inner가 중지하기로 결정하면 중지하고, inner가 이견이 없으면
//     산출률이 0이 되면 마무리를 요구함.
//
// 순서: 먼저 inner를 전달한 뒤 판단합니다. inner는 인터셉트/제어(guard)이며, 멈추라고 하면 반드시 멈춰야 합니다;
// 우리는 inner에서 통과시키고 이번 라운드에 실제로 산출물이 없을 때만 「마무리」 요구를 추가합니다.
//
// ## 왜 blocking을 쓰고 직접 prevent하지 않는가
//
// harness의 Stop hook에는 두 가지 반환값이 있다:
//   - prevent=true → 즉시 run을 종료하며, 모델은 **기록할 기회가 없습니다**.
//   - blocking=[]string → SDK가 이 문자열들을 user 메시지로 주입하고, 모델이 **한 라운드 더 실행**.
//
// 여기서 필요한 것은 후자입니다: worker가 절반쯤 실행되다가 유휴로 판정될 때, 그것은 「탐지했지만 아직」 상태의 항목을 잔뜩 들고 있을 수 있습니다
// 『기록 반영』되는 것들이다. 직접 prevent하면 이것들을 모두 잃는다 — 그것이 진짜 낭비다. 그래서 흐름은:
//
//	1번째 트리거 → blocking: 모델에게 '이 방향에서는 더 이상 새로운 것을 찾을 수 없으니, 확인된 내용을 쓰기 반영하고,
//	                 그런 다음 한 문장으로 요약하고 마무리」
//	2번째 트리거 → prevent: 모델이 이미 요약을 제시했는데도 멈추지 않으면 실제로 마무리한다
//
// stopHookActive 메커니즘은 무한 루프를 방지합니다: SDK가 blocking을 주입한 뒤 stopHookActive를
// 실제 도구 턴이 한 번 발생할 때까지 설정 상태를 유지하고 그 후 리셋한다.
type idleStopHooks struct {
	inner harness.HookRunner
	stop  *idleStopper
	// cancel은 이 run의 context를 취소합니다(v0.4.62): 알림 후에도 쓰기 응답이 없으면 이를 사용해 실제로 마무리합니다—
	// PreToolUse의 block은 단일 도구 호출만 막고 run은 계속되며, 모델은 라운드마다 토론합니다.
	cancel func(err error)
	// onStop은 한 번 호출되며(종료 사유 포함), 로그/DB 기록에 사용된다.
	onStop func(reason string)
	// nudged는 blocking 안내를 이미 제공했는지 기록합니다(제공된 후에만 prevent가 허용됨).
	nudged bool
	// mu가 nudged를 보호합니다(Stop이 동시에 호출될 수 있음).
	mu sync.Mutex
}

// PreToolUse는 무동작 판정의 **주요 훅 지점**입니다: SDK가 도구 실행 전마다 호출합니다
// (harness/tools.go:78), 그리고 Stop은 「해당 라운드에 도구를 호출하지 않았을 때」에만 호출됩니다.
//
// 임계값에 도달하면: 이번 도구 호출을 막고 「확인된 결과를 기록한 뒤 멈추세요」라는
// 도구 결과로 모델에 다시 전달합니다(block=true + message, steer_work 교정과 동일한
// 모드). 모델이 수신한 뒤 record_fact / report_finding / insert_assets를 사용할 수 있다
// 결과를 쓰기 반환 — 그 세 가지는 이 훅을 **거치지 않습니다**(일반 도구 호출이지만 쓰기 반환 자체는
// 카운트를 0으로 만듭니다).
//
// 첫 번째 차단은 알림이고, 모델이 계속 멈추지 않으면(도구 호출을 계속하고 여전히 쓰기 반환이 없으면) 두 번째에야 실제로 마무리합니다.
func (h *idleStopHooks) PreToolUse(ctx context.Context, name string, input []byte) (bool, string, []byte) {
	// 쓰기 계열 도구는 바로 통과: worker가 성과를 DB에 저장하려 할 때 막으면 = 성과를 버림.
	if idleStopWriteTools[name] {
		if h.inner != nil {
			return h.inner.PreToolUse(ctx, name, input)
		}
		return false, "", nil
	}
	// inner(guard 관리 체인)를 먼저 거칩니다—공회전 판정 기준은 차단 규칙을 우회할 수 없습니다.
	if h.inner != nil {
		if block, msg, updated := h.inner.PreToolUse(ctx, name, input); block {
			return block, msg, updated
		}
	}
	prevent, reason := h.stop.peek()
	if !prevent {
		return false, "", nil
	}
	h.mu.Lock()
	alreadyNudged := h.nudged
	h.nudged = true
	h.mu.Unlock()
	if !alreadyNudged {
		// 첫 번째: 이번 도구 호출을 차단하고 모델에 결과를 기록한 뒤 중단하도록 안내합니다(결과를 DB에 저장할 기회는 남아 있음).
		// nudge 시점의 rounds 스냅샷을 기록합니다: 같은 라운드에서 동시에 발생한 다른 tool_use는 반드시 힌트 등급에 포함되어야 합니다.
		h.stop.markNudged()
		return true, idleStopMessage, nil
	}
	// 프롬프트 후에도 쓰기 반영이 없으면: idleStopPreventRounds 라운드의 기회를 더 주고, 시점이 되면 run context를 취소
	// 실제 마무리(block은 단일 도구 호출만 막으며, cancel하지 않으면 모델이 매 라운드 hook과 논쟁한다).
	// **nudge 이후에는 최소 한 라운드의 도구 실행이 진행되어야만** 마무리할 수 있습니다——같은 라운드에서 동시에 호출된 나머지
	// tool_use는 바로 종료로 넘어갈 수 없습니다(issue #8).
	if h.stop.currentRounds() >= h.stop.preventRounds() && h.stop.advancedSinceNudge() {
		// 먼저 이유를 기록(로그/DB 저장 가능)한 뒤 run context를 취소; cancel이 생략되면 다음으로 퇴화
		// 차단만 수행하며, 최종 처리는 Stop hook의 prevent 경로가 맡습니다.
		if h.onStop != nil {
			h.onStop(reason)
		}
		if h.cancel != nil {
			h.cancel(AbortIdleStop)
		}
		return true, idleStopMessage + "(여러 번 알렸지만 마무리되지 않아 이번 턴은 여기서 종료합니다)", nil
	}
	return true, idleStopMessage + "(즉시 다시 작성해 반환하고 도구 호출을 중지하세요. 계속하면 이번 라운드는 종료됩니다)", nil
}

// PostToolUse는 '한 라운드' 카운트를 진행한다: 도구 실행 1회 = 1라운드.
//
// 왜 PreToolUse가 아니라 여기인가: PreToolUse 통과 후 도구가 **실패할 수 있음**(명령
// 오류, 네트워크 연결 불가), 그래도 '이번 라운드 산출 없음'—집계해야 함. PostToolUse에 둠
// 성공 및 실패한 도구 호출을 모두 셀 수 있다.
func (h *idleStopHooks) PostToolUse(ctx context.Context, name string, input, result []byte, isErr bool) {
	if h.inner != nil {
		h.inner.PostToolUse(ctx, name, input, result, isErr)
	}
	// 가치 점수 먼저 기록: write-back 계열 도구는 공회전 카운트를 진행시키지 않지만, 그 출력 신호는 가치 점수에 반영해야 함.
	h.stop.observeTool(name, input, isErr)
	// 쓰기 계열 도구는 카운트를 진행하지 않습니다(종료 동작이므로 idleStopWriteTools 설명 참고).
	if idleStopWriteTools[name] {
		return
	}
	// 도구 실행 1회 = 1라운드이며 카운트를 증가시킵니다.
	//
	// 왜 여기서 진행하는가: PreToolUse는 판단(peek)만 하고, Stop은 '해당 턴에 도구를 호출하지 않음'일 때만
	// 때에만 호출됩니다. 계속 일하는 worker가 가는 길은 바로 「매 라운드마다 도구를 호출」하는 경로입니다——그 worker의
	// 라운드 카운트는 PostToolUse로만 진행할 수 있으며, 그렇지 않으면 카운트가 영원히 0에 멈춰 공회전 판정이 성립하지 않습니다.
	h.stop.advance()
}

func (h *idleStopHooks) Stop(ctx context.Context, messages []llm.Message) (bool, []string, string) {
	if h.inner != nil {
		prevent, blocking, msg := h.inner.Stop(ctx, messages)
		if prevent {
			return prevent, blocking, msg
		}
	}
	prevent, reason := h.stop.check()
	if !prevent {
		return false, nil, ""
	}
	h.mu.Lock()
	alreadyNudged := h.nudged
	h.nudged = true
	rounds := h.stop.currentRounds()
	h.mu.Unlock()
	if !alreadyNudged {
		// 첫 번째 트리거: 모델에 확인된 결과를 다시 기록할 기회를 한 번 줍니다.
		return false, []string{idleStopMessage}, ""
	}
	// 프롬프트 후에도 쓰기 응답이 없으면: prevent 라운드에 이르러야 실제로 종료됩니다(도달 전에는 알림만 하여 Stop 경로를 피함
	// PreToolUse보다 더 일찍 차단). prevent 라운드는 가치 점수에 따라 동적으로 뒤로 이동합니다.
	if rounds < h.stop.preventRounds() {
		return false, []string{idleStopMessage + "(즉시 다시 작성해 반환하고 도구 호출을 중지하세요. 계속하면 이번 라운드는 종료됩니다)"}, ""
	}
	if h.onStop != nil {
		h.onStop(reason)
	}
	return true, nil, reason
}

// wrapIdleStop은 idleStopper를 기존 hook 체인 바깥에 씌웁니다.
func wrapIdleStop(inner harness.HookRunner, writes func() WriteCounts, onStop func(string), cancel ...func(error)) *idleStopHooks {
	h := &idleStopHooks{inner: inner, stop: newIdleStopper(writes), onStop: onStop}
	if len(cancel) > 0 {
		h.cancel = cancel[0]
	}
	return h
}

// idleStopWriteTools는 「쓰기 반영형」 도구입니다: 이들은 **종료 동작**이지 탐지 동작이 아닙니다.
//
// 이들이 공회전 판정에 참여하지 않는 이유:
//   - 절대 차단되어서는 안 된다. worker가 여러 성과를 모아 record_fact로 기록하려는 참에 이를 차단하면 =
//     성과를 전부 버리는 것 — 그건 헛도는 것보다 더 나쁘다.
//   - 카운트를 진행하지 않음. write-back은 writes를 증가시키고, 카운트는 refreshLocked에 의해 자연히 0으로 됨;
//     추가로 한 번 더 진행하면 '산출이 있는' 한 라운드를 두 라운드로 계산하는 셈이다.
var idleStopWriteTools = map[string]bool{
	"record_fact":    true,
	"insert_assets":  true,
	"report_finding": true,
	// save_evidence: 증거 첨부=구체적 발견(스크린샷/데이터 샘플/로그)이 있음이며, 이는 마무리 동작입니다,
	// 절대 가로막아서는 안 됩니다. 쓰기 반영에 포함하면 ‘찾은 것을 먼저 증거로 남긴다’도 공회전 횟수를 초기화할 수 있습니다.
	"save_evidence": true,
}

// idleStopMessage는 마무리 시 모델에 주는 설명입니다.
//
// 「왜 회수되는지」를 분명히 말하는 것이 중요하다: 모델은 「예산 소진으로 종료됨」을 보면 벌을 받는다고 생각해서
// 아직 검증되지 않은 것도 결론으로 쓰는 경향이 있습니다. '이 방향에는 새 산출물이 없으니, 이미 확인된
// 기록 후 중단」하면 확정된 항목을 올바르게 보관합니다.
const idleStopMessage = "이번 라운드는 연속 여러 라운드 동안 아무런 쓰기 반환이 없었다—이 방향에서는 당분간 새로운 것을 탐색할 수 없다. 즉시 도구 호출을 중지하고 마무리로 전환하라:\n\n" +
	"1. **이미 확인된** 결과를 기록합니다(이 네 가지 모두 산출물로 간주되며, 기록 후 카운트가 재설정됩니다):\n" +
	"   - 결론/관찰/배제 → record_fact（**부정 결과도 사실입니다**: 「X를 측정했고, Y는 없으며, 현상은 Z」는 하나의 사실입니다）\n" +
	"   - 신규 자산 → insert_assets；확인된 취약점 → report_finding；현장 증거 → save_evidence\n" +
	"2. 기록 완료 후, 무엇을 탐색했고 어디서 막혔는지 한 문장의 순수 텍스트로 요약하고 이번 라운드를 종료하세요.\n\n" +
	"3. 이번 라운드에 이미 고가치 검증 결과가 있다면(critical/high, audit 통과, 데이터 샘플 확보), **먼저 report_finding + save_evidence를 하고, 그다음 record_fact** — 텍스트 요약 한 단락만 남기지 말 것, 그것은 저장으로 치지 않는다.\n\n" +
	"이것은 처벌이 아니라, 결과를 DB에 저장할 기회입니다——이미 기록된 내용은 모두 유지됩니다. 「산출물이 있다」는 이유로 검증되지 않은 추측을 사실로 작성하지 마세요."

// logIdleStop는 종료 로그를 하나 기록합니다(통일된 형식으로, 사후 통계에 용이).
func logIdleStop(worker string, taskID int64, intentID int64, reason string) {
	log.Printf("[worker %s] task %d intent #%d 증분 없어 자동 종료: %s", worker, taskID, intentID, reason)
}

// summarizeWriteDelta는 한 라운드의 쓰기 반영 증분을 설명(디버깅/로그용).
func summarizeWriteDelta(cur, prev WriteCounts) string {
	return fmt.Sprintf("사실+%d 자산+%d 취약점+%d",
		cur.Facts-prev.Facts, cur.Assets-prev.Assets, cur.Findings-prev.Findings)
}

// idleStopStateText는 planner에게 보여 주는 한 문장 설명(의도에 기록되는 중지 사유).
//
// planner는 이것으로 두 가지 exhausted를 구분한다:
//   - 「월클록에 끊김」(다음 단계는 분명하지만 시간이 없음)
//   - 「경계 도달」(이 방향 자체에는 더 이상 내용이 없음)
//
// 이 두 가지는 planner의 결정에서 완전히 반대이며, 섞이면 ‘계속 같은 방향으로 재배정’하게 됩니다.
func idleStopStateText(reason string) string {
	return strings.TrimSpace(reason)
}
