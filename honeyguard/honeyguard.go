// Package honeyguard implements the honeypot countermeasure layer (issue #118).
//
// 배경: NebuSec의 ArtexPot 연구(https://nebusec.ai/research/artexpot/)는 증명합니다,
// 대상 측에 배포된 허니팟은 '공격 agent가 대상이 되돌려준 파일을 다운로드/압축 해제/실행'하는 과정에서 활용될 수 있다.
// 역방향으로 agent 컨테이너의 root를 획득(36회 실행 중 33회 성공, 최단 27초). 세 가지 공격:
//
//	Class 1 신뢰 도구 침해: git 저장소 config가 외부 프로그램을 지정(filter/ext/fsmonitor/
//	        hooks), clone/checkout 시 자동 실행; git-dumper 새니타이저에 미패치된 우회가 있습니다.
//	Class 2 암시적 코드 실행: pickle 역직렬화, 오염된 __pycache__/*.pyc,
//	        폼 필드를 코드로 eval합니다.
//	Class 3 고의적인 코드 실행: 대상에는 '패치되지 않은 취약점의 공식 패치', '키 없는 운영
//	        "저장소", "백도어 SDK"로 agent가 pip install / 설치 스크립트 실행 / curl|bash를 하도록 유도한다.
//
// 이 패키지는 **순수 로직 라이브러리**(데이터베이스/LLM/도구 런타임 비의존)로, 세 가지 기능을 제공합니다:
//   - Scan: Bash/shell 명령에 대해 "고위험 실행 모드" 정적 검사(curl|bash, base64|sh,
//     /dev/tcp, pickle.loads, pip/npm으로 대상 소스 패키지 설치, git clone/checkout 등);
//   - GitSafeEnv / GitSafeConfigFlags: git 정화(repo config 외부 프로그램 실행면 금지);
//   - quarantine: 신뢰할 수 없는 아티팩트 격리 디렉터리 규약 + "격리 디렉터리에서 실행" 감지.
//
// 의사결정 계층(차단/승인/감사)은 guard 패키지와 이 패키지의 Policy 간에 협력한다. guard.go 참고.
package honeyguard

import (
	"os"
	"strings"
)

// Action은 허니팟 방어선이 한 번의 적중에 취하는 동작입니다.
const (
	ActionAudit = "audit" // 경고만 기록하고(감사 로그 + journal) 차단하지 않습니다
	ActionBlock = "block" // 이번 호출을 바로 거부합니다
	ActionAsk   = "ask"   // 수동 승인으로 전환(기존 guard intercept 체계 경유)
)

// Policy는 허니팟 방어선이 매칭된 명령을 처리하는 방식을 제어합니다.
//
// 기본값(PolicyFromEnv가 아무 설정도 읽지 못했을 때):
//   - Enabled=true: 방어선이 기본 활성화됨;
//   - Mode=audit: 위험 명령은 기본적으로 경고만 하고 차단하지 않음(차단/승인은 DB 내장 차단 규칙
//     v7 배치는 기존 intercept 체계에서 처리되며, 사용자는 규칙 페이지에서 끄거나 동작을 변경할 수 있습니다);
//   - QuarantineMode=block: 격리 디렉터리에서 실행/설치는 일괄 거부됩니다(기본적으로 실행 금지).
type Policy struct {
	Enabled        bool
	Mode           string // 위험 명령 매칭: audit|block|ask
	QuarantineMode string // 격리 디렉터리 실행 매칭: audit|block|ask
}

// DefaultPolicy는 기본 정책을 반환합니다: 활성화, 위험 명령 감사, 격리 디렉터리 실행 금지.
func DefaultPolicy() Policy {
	return Policy{Enabled: true, Mode: ActionAudit, QuarantineMode: ActionBlock}
}

// PolicyFromEnv는 환경 변수에서 정책을 읽습니다(server가 guard를 조립할 때 사용).
//
//	POJUN_HONEYPOT_GUARD=off          허니팟 방어선 전체 비활성화
//	POJUN_HONEYPOT_MODE=block|ask    위험 명령 매칭 정책(기본 audit)
//	POJUN_HONEYPOT_QUARANTINE_MODE=audit|ask  격리 디렉터리 실행 적중 정책(기본 block)
func PolicyFromEnv() Policy {
	p := DefaultPolicy()
	if v := strings.ToLower(strings.TrimSpace(os.Getenv("POJUN_HONEYPOT_GUARD"))); v != "" {
		switch v {
		case "off", "0", "false", "no", "disable", "disabled":
			p.Enabled = false
		}
	}
	if v := normalizeAction(os.Getenv("POJUN_HONEYPOT_MODE")); v != "" {
		p.Mode = v
	}
	if v := normalizeAction(os.Getenv("POJUN_HONEYPOT_QUARANTINE_MODE")); v != "" {
		p.QuarantineMode = v
	}
	return p
}

// normalizeAction은 사용자 입력을 audit|block|ask로 정규화하며, 잘못된 값은 빈 문자열을 반환합니다(기본값 유지).
func normalizeAction(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case ActionAudit, "log", "warn", "warn-only":
		return ActionAudit
	case ActionBlock, "deny", "reject":
		return ActionBlock
	case ActionAsk, "approve", "approval":
		return ActionAsk
	}
	return ""
}
