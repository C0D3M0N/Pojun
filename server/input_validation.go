package server

import (
	"fmt"
	"sort"
	"strings"
)

// 여기는 DB CHECK 제약의 사전 검증임.
//
// 왜 데이터베이스 오류를 기다리지 않고 사전 검증을 해야 할까요: DB 제약 조건 위반은 500 + SQLSTATE 23514로 발생합니다
// 형태로 사용자에게 던지면, 프런트엔드에서는 「서버 내부 오류」로 보이고 「입력한 format이 잘못됨」으로는 보이지 않습니다.
// 계약 테스트도 이 점을 직접 드러냈습니다—POST /api/llm/profiles와 POST /api/mcp가 빈
// 매개변수에서는 5xx를 반환하지만, 4xx가 바로 호출자가 처리할 수 있는 답이다.
//
// 합법 값은 db/schema.sql의 CHECK와 일치해야 한다:
//   llm_profiles_format_check     CHECK (format IN ('openai','anthropic','openai-responses'))
//   mcp_servers_transport_check   CHECK (transport IN ('stdio','http','sse'))

// validLLMProfileFormats는 llm_profiles_format_check와 일치합니다.
var validLLMProfileFormats = map[string]bool{
	"openai":           true,
	"anthropic":        true,
	"openai-responses": true,
}

// validMCPTransports는 mcp_servers_transport_check와 일치한다.
var validMCPTransports = map[string]bool{
	"stdio": true,
	"http":  true,
	"sse":   true,
}

// checkEnum이 빈 문자열을 반환하면 통과, 그렇지 않으면 사용자에게 바로 표시할 수 있는 중국어 사유를 반환한다.
func checkEnum(field, value string, allowed map[string]bool) string {
	v := strings.TrimSpace(value)
	if v == "" {
		return fmt.Sprintf("%s은(는) 비워 둘 수 없습니다", field)
	}
	if !allowed[v] {
		keys := make([]string, 0, len(allowed))
		for k := range allowed {
			keys = append(keys, k)
		}
		// 고정된 순서로, 매번 오류 메시지가 달라지지 않도록 합니다.
		sort.Strings(keys)
		return fmt.Sprintf("%s 값이 유효하지 않음: %q, 사용 가능한 값: %s", field, value, strings.Join(keys, ", "))
	}
	return ""
}
