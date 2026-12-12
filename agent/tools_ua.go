package agent

import (
	"fmt"
	"strings"

	"github.com/chu0119/pojun/opsec"
)

// toolUserAgentMaxBytes는 선택적 user_agent 매개변수의 상한입니다.
//
// 실제 모바일 webview UA는 약 540바이트까지 가능; 1024는 일반적인 HTTP 헤더의 8KB보다 여전히 훨씬 작음
// 상한이며, http_probe의 최대 40개 URL 명령에도 여유를 둡니다.
const toolUserAgentMaxBytes = 1024

// DefaultTargetUserAgent는 네이티브 HTTP 실행기입니다(http_request / session_login)
// user_agent를 명시적으로 전달하지 않을 때 사용하는 플랫폼 기본 UA. 권위 값은 opsec.DefaultUserAgent에 있음
// (OPSEC 2차: 프롬프트/실행기/guard 주입 세 계층이 동일 출처), 이 상수는 그 별칭이다;
// tools_http.go는 여전히 동일 값 리터럴을 유지합니다(js_audit UA 테스트가 소스 코드에서 해당 리터럴을 직접 다시 읽어 수행
// 교차 단언), TestDefaultTargetUserAgentMatchesToolsHTTP가 여러 곳이 조용히 어긋나지 않도록 보장함.
const DefaultTargetUserAgent = opsec.DefaultUserAgent

// normalizeToolUserAgent는 curl 계열 도구의 선택적 user_agent를 정규화하고 검증합니다.
//
// 두 가지 상태 의미:
//   - 생략 / 빈 문자열 / 공백만 → ("", nil) 반환, 호출자는 어떤 매개변수도 주입해서는 안 됩니다;
//   - 비어 있지 않음 → 앞뒤 공백을 제거한 뒤 모두 출력 가능한 ASCII(0x20-0x7E)여야 하며, 초과하지 않아야 함
//     toolUserAgentMaxBytes 바이트.
//
// 인쇄 가능한 ASCII만 허용하는 이유:
//   - curl -A는 CR/LF를 새 요청 헤더로 취급합니다(CWE-113); Go net/http는 전송 시점에
//     잘못된 헤더 값을 거부하지만, 이 네 도구는 shell-out이라 그 보호를 받을 수 없으므로 직접 거부해야 합니다.
//   - js_audit의 Python urllib이 latin-1로 요청 헤더를 인코딩: 비 ASCII는 오류만 발생
//     UnicodeEncodeError가 발생하거나 바이트를 다른 값으로 바꾸면, 네 도구가 같은 의미를 유지할 수 없습니다.
//   - ASCII-only로 ESC(0x1B) 등 제어 문자가 로그와 transcript에 들어가는 것도 막습니다.
//
// 유일한 정규화는 앞뒤 공백 제거이며, 나머지 바이트는 원본 그대로 유지합니다. 오류 메시지는 위치와 바이트 값만 제공하며,
// UA 원문을 표시하지 않아 악성 내용이 로그에 기록되는 것을 방지.
func normalizeToolUserAgent(raw string) (string, error) {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return "", nil
	}
	if len(ua) > toolUserAgentMaxBytes {
		return "", fmt.Errorf("user_agent가 너무 깁니다: %d바이트, 최대 %d바이트", len(ua), toolUserAgentMaxBytes)
	}
	for i := 0; i < len(ua); i++ {
		if b := ua[i]; b < 0x20 || b > 0x7e {
			return "", fmt.Errorf(
				"user_agent의 %d번째 바이트는 0x%02X(0-based): 인쇄 가능한 ASCII(0x20-0x7E)만 허용되며 CR/LF/NUL 등 제어 문자 및 비ASCII는 금지됩니다",
				i, b)
		}
	}
	return ua, nil
}

// normalizeHeaderValue는 curl -H의 부가 값을 검증합니다(v0.4.97, issue #52):
// normalizeToolUserAgent와 동일한 문자 집합 규칙(인쇄 가능한 ASCII, ≤1024 바이트)이며, 추가로 거부합니다
// @로 시작하는 값 — curl -H @file은 로컬 파일의 줄을 요청 헤더로 대상에 보냄(로컬 파일
// 읽기 유출).
func normalizeHeaderValue(raw string) (string, error) {
	ua := strings.TrimSpace(raw)
	if ua == "" {
		return "", nil
	}
	if strings.HasPrefix(ua, "@") {
		return "", fmt.Errorf("header 값이 @로 시작함: curl은 로컬 파일의 행을 요청 헤더로 대상에 보냅니다(로컬 파일 읽기 외부 유출). 키-값 쌍을 직접 전달하세요")
	}
	return normalizeToolUserAgent(ua)
}
