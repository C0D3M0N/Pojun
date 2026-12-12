package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"unicode"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/intercept"
)

// 응답 diff 도구: 두 HTTP 응답의 **구조적 차이**를 계산한다.
//
// ## 왜 필요한가
//
// vuln-hunting의 세 가지 핵심 차원은 모두 같은 동작에 의존합니다 — **비교**:
//
//   - **권한 우회**: A 신분으로 객체 X에 접근하고, B 신분으로 객체 X에 접근하여 응답 차이를 비교합니다
//     (A가 200 + 데이터를 받고, B가 403/빈 응답을 받으면 → 권한 외 접근 성립)
//   - **열거 가능**: id=1..N에 대해 하나씩 요청하여 '존재'와 '존재하지 않음' 응답 차이를 비교
//     (상태 코드/길이/JSON 키 집합이 다름 → 열거 가능)
//   - **상태 머신**: 같은 인터페이스를 서로 다른 상태에서 호출해 응답 차이를 비교(사전 상태 미검증)
//
// 현재는 모델이 매번 **python으로 diff를 직접 작성**해야 한다——JSON 키 순서, 빈 값,
// 중첩 구조, 타임스탬프 같은 노이즈는 모두 걸러야 합니다), token도 낭비되고 작성된 내용은 재사용할 수 없습니다.
//
// ## 두 가지 사용법
//
//   A) **파일 모드**: 모델은 이미 curl로 두 응답을 파일로 저장함(작업 디렉터리 아래 상대 경로),
//      도구는 **파일을 직접 읽어 diff를 계산**합니다 — 네트워크 연결, 스크립트 작성, 요청 전송을 하지 않습니다.
//   B) **URL 모드**: 아직 응답을 가져오지 않음. 도구는 **이번 run의 작업 디렉터리**에 차분 스크립트를 작성하고,
//      「두 응답 구간 가져오기 + 차분 수행」 명령을 반환해 Bash에서 실행하도록 함.
//      Bash를 사용하는 것은 의도적입니다: 요청이 기록 프록시와 승인 제어를 거치고 흔적을 남깁니다——플랫폼의 다른
//      외부 통신 동작은 동일한 의미 체계를 따릅니다. 도구가 직접 요청을 보내면 전체 제어 체인을 우회합니다.
//
// ## 판정 기준
//
// 차이는 **그 자체로 취약점이 아닙니다**—타임스탬프, 요청 id, 무작위 nonce, 길이의 미세한 차이는 모두 노이즈입니다.
// 도구는 **노이즈를 걸러내고 구조적 차이만 남겨** 모델이 '이 차이가 의미 있는지' 판단하게 합니다.
//
// 걸러내는 항목(명확한 노이즈 목록):
//   - 키 **순서**가 다름(JSON 의미상 동일)
//   - 값은 **비구조 위치**에서만 다릅니다: 타임스탬프, trace id, 요청 id, 랜덤 문자열
//   - 키의 **추가/삭제**는 유지됩니다(가장 정보량이 많은 차이 — 필드가 하나 더 있다는 것은 종종 권한 초과를 의미합니다)
//
// 필터링하지 않는 것: 상태 코드, JSON 키 집합, 값의 타입, 응답 본문 전체 길이.

// diffArgs는 도구 입력 인자입니다.
type diffArgs struct {
	FileA     string `json:"file_a"`
	FileB     string `json:"file_b"`
	URLA      string `json:"url_a"`
	URLB      string `json:"url_b"`
	HeaderA   string `json:"header_a"`
	HeaderB   string `json:"header_b"`
	UserAgent string `json:"user_agent"`
	StatusA   int    `json:"status_a"`
	StatusB   int    `json:"status_b"`
}

// responseDiff는 두 응답 사이의 구조적 차이입니다.
type responseDiff struct {
	// StatusA / StatusB는 두 응답의 HTTP 상태 코드입니다 (0 = 알 수 없음).
	StatusA int `json:"status_a"`
	StatusB int `json:"status_b"`
	// StatusKnown이 true이면 상태 코드를 실제로 받은 것임('양쪽 모두 안 줌'이 아님).
	// false일 때 SameStatus는 무의미 — 0==0으로 '상태 코드 동일'을 가장할 수 없음.
	StatusKnown bool `json:"status_known"`
	// SameStatus가 true이면 상태 코드가 같음을 뜻합니다(StatusKnown이 true일 때만 의미가 있습니다).
	SameStatus bool `json:"same_status"`
	// LenA / LenB는 응답 본문 바이트 수입니다.
	LenA int `json:"len_a"`
	LenB int `json:"len_b"`
	// KeysOnlyInA / KeysOnlyInB는 한쪽에만 나타나는 JSON 최상위 키입니다.
	KeysOnlyInA []string `json:"keys_only_in_a"`
	KeysOnlyInB []string `json:"keys_only_in_b"`
	// SameShape가 true이면 양쪽의 JSON 최상위 키 집합이 완전히 동일함(구조 일치)을 의미합니다.
	SameShape bool `json:"same_shape"`
	// ValueDiffs는 같은 이름 필드 중 값이 다른 항목입니다(값 자체는 잘림).
	ValueDiffs []ValueDiff `json:"value_diffs"`
	// NoiseKeys는 노이즈(값이 타임스탬프/id/랜덤 문자열처럼 보임)로 판정되어 건너뛴 필드입니다.
	NoiseKeys []string `json:"noise_keys"`
	// Enumerable가 true라는 것은 이 차이 집합이 **「열거 가능」 판단을 지원**한다는 뜻입니다—
	// 상태 코드가 다르거나 키 집합이 다르며, 단순 길이 차이가 아닙니다.
	Enumerable bool `json:"enumerable"`
	// Note는 모델에게 주는 한 문장 힌트입니다(무엇을 봐야 하는지).
	Note string `json:"note"`
}

// ValueDiff는 동일 이름 필드의 값 차이입니다.
type ValueDiff struct {
	Key string `json:"key"`
	// KindA / KindB는 값의 타입 이름이다(string/number/bool/null/object/array).
	KindA string `json:"kind_a"`
	KindB string `json:"kind_b"`
	// PreviewA / PreviewB는 잘린 값 미리보기입니다(v0.4.37부터 원값을 유지하고 민감 필드를 더 이상 가리지 않음).
	PreviewA string `json:"preview_a"`
	PreviewB string `json:"preview_b"`
	// Sensitive 표시 필드명이 자격 증명처럼 보임(힌트만 제공, 값은 더 이상 마스킹하지 않음).
	Sensitive bool `json:"sensitive"`
}

// diffResponse는 두 응답의 구조적 차이를 계산합니다.
func diffResponse(statusA, statusB int, bodyA, bodyB string) responseDiff {
	d := responseDiff{
		StatusA: statusA, StatusB: statusB,
		StatusKnown: statusA != 0 || statusB != 0,
		SameStatus:  statusA == statusB,
		LenA:        len(bodyA), LenB: len(bodyB),
	}
	objA, okA := parseJSONObject(bodyA)
	objB, okB := parseJSONObject(bodyB)

	if okA && okB {
		keysA := sortedKeys(objA)
		keysB := sortedKeys(objB)
		setA := map[string]bool{}
		for _, k := range keysA {
			setA[k] = true
		}
		setB := map[string]bool{}
		for _, k := range keysB {
			setB[k] = true
		}
		for _, k := range keysA {
			if !setB[k] {
				d.KeysOnlyInA = append(d.KeysOnlyInA, k)
			}
		}
		for _, k := range keysB {
			if !setA[k] {
				d.KeysOnlyInB = append(d.KeysOnlyInB, k)
			}
		}
		d.SameShape = len(d.KeysOnlyInA) == 0 && len(d.KeysOnlyInB) == 0

		// 각 키의 값을 비교합니다.
		for _, k := range keysA {
			if !setB[k] {
				continue
			}
			va, vb := objA[k], objB[k]
			if sameJSONValue(va, vb) {
				continue
			}
			if looksLikeNoise(va) && looksLikeNoise(vb) {
				d.NoiseKeys = append(d.NoiseKeys, k)
				continue
			}
			vd := ValueDiff{
				Key:       k,
				KindA:     jsonKind(va),
				KindB:     jsonKind(vb),
				PreviewA:  valuePreview(va),
				PreviewB:  valuePreview(vb),
				Sensitive: isSensitiveKey(k),
			}
			d.ValueDiffs = append(d.ValueDiffs, vd)
		}
	} else {
		// 비 JSON(HTML/텍스트): 길이와 동일 여부만 비교할 수 있다.
		d.SameShape = strings.TrimSpace(bodyA) == strings.TrimSpace(bodyB)
	}

	sort.Strings(d.KeysOnlyInA)
	sort.Strings(d.KeysOnlyInB)
	sort.Strings(d.NoiseKeys)

	// 열거 가능 판정: 상태 코드가 다르거나 키 집합이 다르면 해당 — 단순 길이의 미세한 차이는 포함하지 않음.
	// 상태 코드를 알 수 없을 때는 판정에 참여하지 않습니다(0==0으로 '상태 코드 동일'을 가장할 수 없습니다).
	d.Enumerable = (d.StatusKnown && !d.SameStatus) ||
		len(d.KeysOnlyInA) > 0 || len(d.KeysOnlyInB) > 0

	switch {
	case !d.StatusKnown:
		d.Note = "**상태 코드 알 수 없음**(제공되지 않았고 응답에 HTTP 헤더가 없음) — 먼저 키 집합 차이를 확인하세요;" +
			"열거 가능 여부를 판단하려면 상태 코드를 포함하거나 curl -i로 전체 응답을 저장하세요."
	case !d.SameStatus:
		d.Note = "상태 코드가 다름——하나는 200이고 다른 하나는 403/404이며, **동일한 신원**으로 접근한 경우," +
			"이 객체가 현재 신원에 대해 가시성이 다름을 나타냅니다(수평 권한 우회 또는 열거 가능)."
	case len(d.KeysOnlyInA) > 0 || len(d.KeysOnlyInB) > 0:
		d.Note = "키 집합이 다릅니다——추가로 나온 필드는 흔히 **보아서는 안 되는 필드**(권한을 초과해 얻은 데이터)입니다." +
			"추가된 키가 무엇인지 확인하세요."
	case len(d.ValueDiffs) > 0:
		d.Note = "구조는 같지만 값이 다름 — 차이가 나는 필드가 권한/상태 유형(role/status/owner/level)이라면," +
			"동일 인터페이스가 서로 다른 객체에 다른 내용을 반환함(권한 우회)을 설명합니다. 값이 비즈니스 데이터 자체라면 정상임을 설명합니다."
	default:
		d.Note = "구조적 차이 없음(차이는 모두 노이즈 필드에 있음) — 두 요청의 응답은 의미상 동등합니다."
	}
	return d
}

// parseJSONObject는 body를 JSON 객체로 파싱하려고 시도합니다.
func parseJSONObject(body string) (map[string]any, bool) {
	body = strings.TrimSpace(body)
	if body == "" || (body[0] != '{' && body[0] != '[') {
		return nil, false
	}
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		return nil, false
	}
	return m, true
}

// sortedKeys는 정렬된 키를 반환.
func sortedKeys(m map[string]any) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// sameJSONValue는 두 JSON 값이 같은지 판단한다.
//
// **타입 민감**: 숫자 1과 문자열 "1"은 서로 같지 않음(fmt.Sprintf 비교는 이들을 같다고 판정하며,
// 그건 틀렸습니다—모델은 '필드 타입이 바뀌었다'는 구조적 차이를 놓칩니다). 객체/배열은 DeepEqual 사용
// (map의 fmt 출력 순서는 무작위라 바이트 단위 비교는 오판할 수 있음).
func sameJSONValue(a, b any) bool {
	if jsonKind(a) != jsonKind(b) {
		return false
	}
	switch av := a.(type) {
	case float64:
		bv, ok := b.(float64)
		return ok && av == bv
	case nil:
		return true
	case string:
		bv, ok := b.(string)
		return ok && av == bv
	case bool:
		bv, ok := b.(bool)
		return ok && av == bv
	default:
		return reflect.DeepEqual(a, b)
	}
}

// noiseValuePatterns는「값이 노이즈처럼 보이는지」에 대한 판단 기준입니다.
//
// 일치 대상은 **값의 형태**이지 키 이름이 아님 — 타임스탬프/id 같은 필드의 키 이름은 제각각이기 때문입니다.
// (created_at / ts / requestId / _id / trace…), 키 이름으로 필터링하면 누락됩니다.
var noiseValuePatterns = []string{
	`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}`, // ISO 타임스탬프
	`^\d{10,13}$`, // 밀리초/초 단위 타임스탬프
	`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`, // UUID
	`^[0-9a-f]{16,}$`,            // 긴 16진수(trace id / hash)
	`^[A-Za-z0-9+/]{20,}={0,2}$`, // base64 문자열
}

// noiseValueRe는 noiseValuePatterns로 컴파일됩니다(패키지 수준 초기화, 매 호출마다 재컴파일 방지).
var noiseValueRe = func() []*regexp.Regexp {
	out := make([]*regexp.Regexp, 0, len(noiseValuePatterns))
	for _, p := range noiseValuePatterns {
		if re, err := regexp.Compile(p); err == nil {
			out = append(out, re)
		}
	}
	return out
}()

// looksLikeNoise는 값이 「노이즈처럼 보이는지」 판단한다.
//
// **양쪽 모두** 노이즈처럼 보여야만 노이즈 차이로 간주한다(한쪽만 노이즈처럼 보이면 다른 쪽 값은 의미가 있다는 뜻이다).
func looksLikeNoise(v any) bool {
	s, ok := v.(string)
	if !ok {
		return false
	}
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	for _, re := range noiseValueRe {
		if re.MatchString(s) {
			return true
		}
	}
	return false
}

// sensitiveWords는 '이 단어 자체만으로 자격 증명으로 판정하기에 충분하다'는 의미입니다.
//
// 의도적으로 `key`와 `session`을 **포함하지 않습니다**:
//   - 맨 `key`는 대개 비즈니스 필드입니다(cache_key / sort_key / object_key / key_id).
//   - 순수 `session`도 마찬가지(session_count / session_duration)
//
// 오판의 대가는 **해로운** 것입니다: 실제 값이 지워지면 모델은 차이 내용을 보지 못해 판단할 수 없습니다.
// 이 두 단어는 아래의 한정 규칙으로 처리합니다(api_key / session_id).
var sensitiveWords = map[string]bool{
	"token": true, "jwt": true, "password": true, "passwd": true, "pwd": true,
	"passphrase": true, "secret": true, "credential": true, "credentials": true,
	"cookie": true, "authorization": true,
	// 전체 대문자 붙여쓰기 형태(APIKEY / SECRETKEY) — 분사하면 하나의 단어입니다.
	"apikey": true, "secretkey": true, "privatekey": true, "accesskey": true,
	"authkey": true, "sessionkey": true, "clientsecret": true,
}

// keyQualifiers는 'key 앞에 이 단어들이 있어야 자격 증명으로 인정'하는 한정어입니다.
var keyQualifiers = map[string]bool{
	"api": true, "secret": true, "private": true, "access": true,
	"encryption": true, "signing": true, "master": true, "client": true,
	"app": true, "csrf": true, "xsrf": true, "auth": true,
}

// sensitiveSuffixes는 'session/auth 뒤에 이 단어들이 붙어야 자격 증명으로 인정'하는 접미사입니다.
// session_count / session_duration은 여기에 없음 — 그것은 비즈니스 카운트이지 자격 증명이 아니다.
var sensitiveSuffixes = map[string]bool{
	"id": true, "key": true, "token": true, "value": true,
	"secret": true, "header": true, "credential": true,
}

// isSensitiveKey는 키 이름이 자격 증명류인지 판단한다.
func isSensitiveKey(k string) bool {
	words := splitKeyWords(k)
	for i, w := range words {
		if sensitiveWords[w] {
			return true
		}
		if w == "key" && i > 0 && keyQualifiers[words[i-1]] {
			return true
		}
		if (w == "session" || w == "auth") && i+1 < len(words) && sensitiveSuffixes[words[i+1]] {
			return true
		}
	}
	return false
}

// splitKeyWords는 키 이름을 소문자 단어로 분리합니다.
//
// 토큰화 지점은 세 가지이며 하나도 빠질 수 없습니다:
//   - 구분자: access_token → [access, token]
//   - 카멜 케이스 분리: accessToken → [access, token]
//   - 대문자 문자열 뒤에 소문자가 붙는 경우: APIKey → [api, key]
//
// 끝의 숫자는 제거됩니다(token2 → token) — 많은 백엔드가 필드에 일련번호를 붙입니다.
func splitKeyWords(k string) []string {
	var parts []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			parts = append(parts, strings.TrimRight(string(cur), "0123456789"))
			cur = cur[:0]
		}
	}
	runes := []rune(k)
	for i, ch := range runes {
		if ch == '_' || ch == '-' || ch == '.' || ch == ' ' {
			flush()
			continue
		}
		if unicode.IsUpper(ch) && len(cur) > 0 {
			prev := cur[len(cur)-1]
			var next rune
			if i+1 < len(runes) {
				next = runes[i+1]
			}
			// 대문자 연속 뒤에 소문자가 오면 → 현재 글자 앞에서 분리(APIKey → API | Key)
			if unicode.IsUpper(prev) && unicode.IsLower(next) {
				flush()
			} else if !unicode.IsUpper(prev) {
				// 일반 카멜 케이스(accessToken → access | Token)
				flush()
			}
		}
		cur = append(cur, ch)
	}
	flush()
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if p == "" {
			continue
		}
		out = append(out, strings.ToLower(p))
	}
	return out
}

// jsonKind는 JSON 값의 타입 이름을 반환합니다.
func jsonKind(v any) string {
	switch v.(type) {
	case string:
		return "string"
	case float64:
		return "number"
	case bool:
		return "bool"
	case nil:
		return "null"
	case map[string]any:
		return "object"
	case []any:
		return "array"
	default:
		return "unknown"
	}
}

// valuePreview 생성 값의 미리보기(60자로 잘림).
func valuePreview(v any) string {
	s := fmt.Sprintf("%v", v)
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// diffResponses는 diff 명령을 하나 조립하거나(또는 직접 diff를 계산해) 모델에 넘깁니다.
//
// **명령만 조립/파일만 읽기, 직접 요청 안 보냄** — scan_with_nuclei, auth_request와 동일
// 모드입니다. 요청은 항상 Bash에서 발행되므로 트래픽 기록, 승인 제어, 감사가 모두 자동으로 적용됩니다;
// 플랫폼이 직접 요청을 보내면 전체 통제 체인을 우회함.
//
// 두 가지 모드:
//
//	a) 파일 모드(file_a/file_b): 도구가 파일을 읽어 직접 계산—네트워크 없음, 스크립트 없음.
//	b) URL 모드(url_a/url_b): 도구가 작업 디렉터리에 diff 스크립트를 작성하고 한 줄을 반환
//	   「두 응답 가져오기 + 차분 수행」 명령.
func (t *ToolSet) diffResponses() actool.CoreTool {
	return readTool(
		"diff_responses",
		"두 HTTP 응답의 **구조적 차이**를 비교합니다(권한 우회/열거 가능/상태 머신 세 가지 판단의 공통 기반).\n"+
			"사용법은 둘 중 하나를 선택하세요:\n"+
			"  A) 두 응답을 파일로 저장했습니다 → file_a / file_b(작업 디렉터리 내 상대 경로,"+
			"절대 경로도 허용됩니다; curl -i로 저장한 전체 응답은 HTTP 헤더를 자동으로 제거하고 상태 코드를 추출합니다)\n"+
			"  B) 아직 가져오지 않음 → url_a / url_b 제공(+ 선택 header_a/header_b), 도구가 생성합니다"+
			"「응답 두 개를 가져와 차이를 계산하는」 명령을 Bash에 전달해 실행\n"+
			"출력: 상태 코드 동일 여부, JSON 최상위 키 집합의 차집합(**한쪽에만 있는 키가 흔히 권한을 초과해 얻은 필드입니다**),"+
			"동일 이름 필드의 값 차이(타임스탬프/id처럼 보이는 값은 노이즈로 표시해 건너뛰었고, 자격 증명류 필드 값은 마스킹됨),"+
			"그리고 「이 차이 집합이 열거 가능성을 뒷받침하는지」에 대한 판단.\n"+
			"**차이 자체는 취약점이 아닙니다**——도구가 타임스탬프/trace id/랜덤 문자열 같은 노이즈를 이미 걸러냈으므로, 남은 것은 의미를 고려해 판단해야 합니다.",
		obj(map[string]any{
			"file_a":     str("응답 A의 파일 경로 (이미 가져온 응답 본문; 상대 경로는 이번 run의 작업 디렉터리 기준)"),
			"file_b":     str("응답 B의 파일 경로"),
			"url_a":      str("응답 A의 URL (응답을 가져오지 않았을 때 사용)"),
			"url_b":      str("응답 B의 URL"),
			"header_a":   str("요청 A의 인증 헤더 (예: 'Authorization: Bearer xxx', 선택)"),
			"header_b":   str("요청 B의 인증 헤더 (선택)"),
			"user_agent": str("사용자 정의 User-Agent(선택 사항이며, 생략하면 curl 기본 UA를 사용합니다. URL 모드(url_a/url_b)에서만 적용되며, A, B 두 요청에 동시에 적용됩니다. 양쪽에 서로 다른 UA가 필요하면 header_a/header_b로 각각 User-Agent를 전달하세요——-H가 -A보다 우선합니다. User-Agent 헤더만 덮어쓰고 다른 헤더는 변경하지 않습니다. 인쇄 가능한 ASCII만 사용 가능하며, 1024바이트 이하)"),
			"status_a":   intp("응답 A의 상태 코드 (알면 입력, 선택)"),
			"status_b":   intp("응답 B의 상태 코드 (선택)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a diffArgs
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("파라미터 파싱 실패: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}

			hasFiles := strings.TrimSpace(a.FileA) != "" && strings.TrimSpace(a.FileB) != ""
			hasURLs := strings.TrimSpace(a.URLA) != "" && strings.TrimSpace(a.URLB) != ""
			if !hasFiles && !hasURLs {
				return actool.Errorf("file_a+file_b(응답 파일 이미 있음) 또는 url_a+url_b(아직 가져오지 않음)를 제공해야 함"), nil
			}

			workDir := intercept.ReviewWorkingDirectory(ctx)

			if hasFiles {
				// 파일이 이미 준비되어 있음: 파일을 직접 읽어 diff를 계산합니다(네트워크 없음, 스크립트 작성 없음).
				bodyA, statusA, err := readResponseFile(workDir, a.FileA)
				if err != nil {
					return actool.Errorf("응답 A 읽기 실패: " + err.Error()), nil
				}
				bodyB, statusB, err := readResponseFile(workDir, a.FileB)
				if err != nil {
					return actool.Errorf("응답 B 읽기 실패: " + err.Error()), nil
				}
				// 모델이 상태 코드를 명시적으로 주면 그것을 기준으로 합니다(파일 헤더의 값은 중간 계층에서 변경되었을 수 있음).
				if a.StatusA != 0 {
					statusA = a.StatusA
				}
				if a.StatusB != 0 {
					statusB = a.StatusB
				}
				d := diffResponse(statusA, statusB, bodyA, bodyB)
				return jsonResult(map[string]any{
					"diff":   d,
					"source": fmt.Sprintf("읽은 파일 %s / %s", a.FileA, a.FileB),
					"note": "출력은 JSON입니다: 상태 코드, 키 집합 차집합, 값 차이(노이즈 필터링됨, 자격 증명 마스킹됨)," +
						"열거 가능성 지원 여부. **차이 자체는 취약점이 아님**—의미를 함께 고려해 판단" +
						"(여분의 키는 흔히 권한을 초과해 획득한 데이터입니다).",
				})
			}

			// 아직 응답을 받지 못함: 차분 스크립트를 둘 작업 디렉터리가 필요합니다.
			if workDir == "" {
				return actool.Errorf("이번 run에는 작업 디렉터리가 바인딩되지 않아 diff 스크립트를 작성할 수 없습니다—" +
					"파일 모드로 전환하세요(먼저 Bash로 두 응답을 가져와 파일로 저장한 후 file_a/file_b 제공)"), nil
			}
			if err := os.MkdirAll(workDir, 0o755); err != nil {
				return actool.Errorf("작업 디렉터리 생성 실패: " + err.Error()), nil
			}
			scriptPath, err := WriteDiffScript(workDir)
			if err != nil {
				return actool.Errorf("diff 스크립트 작성 실패: " + err.Error()), nil
			}
			a.UserAgent = ua
			cmd := buildDiffScript(a, scriptPath, workDir)
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"script_path":   scriptPath,
				"note": "Bash 도구로 위 명령을 실행하세요(응답을 두 번 받아 구조적 차이를 비교합니다). 출력은 JSON입니다." +
					"**차이 자체는 취약점이 아닙니다** — 의미를 함께 고려해 판단하세요.",
			})
		},
	)
}

// maxResponseFileBytes는 diff 파일 모드의 단일 파일 읽기 상한(16MB)입니다.
const maxResponseFileBytes = 16 << 20

// readResponseFile은 응답 파일 하나를 읽고 (응답 본문, 상태 코드)를 반환합니다.
//
// 내결함성: 파일이 `curl -i`로 저장된 전체 응답(HTTP 헤더 포함)이면 헤더를 제거하고,
// 상태 줄에서 상태 코드를 가져옴. 모델이 상태 코드를 명시적으로 주면 그것을 기준으로 함.
func readResponseFile(workDir, p string) (string, int, error) {
	p = strings.TrimSpace(p)
	if p == "" {
		return "", 0, fmt.Errorf("경로가 비어 있음")
	}
	full := p
	if !filepath.IsAbs(p) {
		if workDir == "" {
			return "", 0, fmt.Errorf("작업 디렉터리가 바인딩되지 않아 상대 경로 %q를 확인할 수 없습니다. 절대 경로를 제공하세요", p)
		}
		full = filepath.Join(workDir, p)
	}
	// 먼저 Stat로 유형을 판별한 후 엽니다: 쓰기 끝이 없는 FIFO를 open(2)하면 쓰기 끝이 나타날 때까지 블록됩니다,
	// Stat은 결코 실행될 수 없습니다——교착 방지 검사는 열기 전에 반드시 일어나야 합니다.
	if st, err := os.Stat(full); err == nil && !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%q는 일반 파일이 아니므로 읽기를 거부합니다", p)
	}
	f, err := os.Open(full)
	if err != nil {
		return "", 0, err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return "", 0, err
	}
	if !st.Mode().IsRegular() {
		return "", 0, fmt.Errorf("%q는 일반 파일이 아니므로 읽기를 거부합니다", p)
	}
	if st.Size() > maxResponseFileBytes {
		return "", 0, fmt.Errorf("응답 파일이 너무 큽니다(%d바이트, 상한 %d): 관련 부분을 잘라낸 후 비교하세요", st.Size(), maxResponseFileBytes)
	}
	b, err := io.ReadAll(io.LimitReader(f, maxResponseFileBytes+1))
	if err != nil {
		return "", 0, err
	}
	if len(b) > maxResponseFileBytes {
		return "", 0, fmt.Errorf("응답 파일이 %d바이트 제한을 초과했습니다", maxResponseFileBytes)
	}
	body, status := stripHTTPHeader(string(b))
	return body, status, nil
}

// stripHTTPHeader는 응답 파일 앞부분의 HTTP 헤더를 제거하고 (응답 본문, 상태 코드)를 반환합니다.
//
// 상태 코드를 가져올 수 없으면 0(= 알 수 없음)을 반환하고 추측하지 않음.
func stripHTTPHeader(raw string) (string, int) {
	trimmed := strings.TrimLeft(raw, " \t\r\n")
	if !strings.HasPrefix(trimmed, "HTTP/") {
		return raw, 0
	}
	// 상태 줄: HTTP/1.1 200 OK
	firstNL := strings.IndexAny(trimmed, "\r\n")
	if firstNL < 0 {
		return raw, 0
	}
	statusLine := trimmed[:firstNL]
	fields := strings.Fields(statusLine)
	status := 0
	if len(fields) >= 2 {
		if n, err := strconv.Atoi(fields[1]); err == nil {
			status = n
		}
	}
	rest := trimmed[firstNL:]
	// 헤더와 본문의 구분(빈 줄) 찾기
	for _, sep := range []string{"\r\n\r\n", "\n\n", "\r\r"} {
		if i := strings.Index(rest, sep); i >= 0 {
			return rest[i+len(sep):], status
		}
	}
	return raw, status
}

// diffScriptName은 Agent 작업 디렉터리에 있는 diff 스크립트의 파일명입니다.
//
// 스크립트는 플랫폼이 런타임에 작성하며(WriteDiffScript 참고), agent는 실행만 합니다.
const diffScriptName = "resp_diff.py"

// buildDiffScript는 「두 응답 구간 가져오기 + 차분 수행」 shell 명령을 생성한다.
//
// 세 가지 핵심 사항:
//   - 응답 본문은 **작업 디렉터리** 아래 파일에 기록합니다(/tmp가 아닙니다—플랫폼 규칙: 중간 산출물은 /tmp에 두지 않음).
//   - 상태 코드는 curl의 -w '%{http_code}'로 얻어 스크립트 인자로 전달됨.
//   - URL/인증 헤더 모두 POSIX 작은따옴표 이스케이프 처리 — 인증 헤더에는 따옴표가 자주 들어갑니다.
func buildDiffScript(a diffArgs, scriptPath, workDir string) string {
	// issue #52: header 값은 normalizeHeaderValue를 거침(인쇄 가능 ASCII + @ 접두사 거부),
	// CRLF 헤더 주입과 curl @file 로컬 파일 읽기 유출을 방지합니다.
	if a.HeaderA != "" {
		if _, err := normalizeHeaderValue(a.HeaderA); err != nil {
			return "echo ERROR: header_a " + fmt.Sprintf("%q", err.Error())
		}
	}
	if a.HeaderB != "" {
		if _, err := normalizeHeaderValue(a.HeaderB); err != nil {
			return "echo ERROR: header_b " + fmt.Sprintf("%q", err.Error())
		}
	}
	bodyA := filepath.Join(workDir, "resp_a_body")
	bodyB := filepath.Join(workDir, "resp_b_body")
	fetch := func(url, header, out string) string {
		parts := []string{"curl", "-sS", "--max-time", "20"}
		if a.UserAgent != "" {
			parts = append(parts, "-A", quoteShell(a.UserAgent))
		}
		parts = append(parts, "-o", quoteShell(out), "-w", "%{http_code}", quoteShell(url))
		if strings.TrimSpace(header) != "" {
			parts = append(parts, "-H", quoteShell(header))
		}
		return strings.Join(parts, " ")
	}
	return fmt.Sprintf(
		"S=$(%s) ; T=$(%s) ; python3 %s %s %s \"$S\" \"$T\"",
		fetch(a.URLA, a.HeaderA, bodyA),
		fetch(a.URLB, a.HeaderB, bodyB),
		quoteShell(scriptPath), quoteShell(bodyA), quoteShell(bodyB))
}

// quoteShell은 POSIX 작은따옴표로 값을 감쌉니다(내부 작은따옴표는 '\\”로 이스케이프).
func quoteShell(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteDiffScript는 diff 스크립트를 작업 디렉터리에 쓰고 스크립트 경로를 반환합니다.
//
// 스크립트는 표준 라이브러리 json을 사용하며(서드파티 의존성 없음), Go 쪽 diffResponse와 같은 일을 합니다:
// 상태 코드/키 집합 차집합/값 차이를 계산하고, 노이즈 필드를 걸러내며 자격 증명류 필드의 값을 지웁니다.
//
// 두 구현은 반드시 동등해야 함—agent/tools_diff_test.go에 실제 python을 실행하는 대조 테스트가 있음.
func WriteDiffScript(dir string) (string, error) {
	path := filepath.Join(dir, diffScriptName)
	if err := os.WriteFile(path, []byte(diffScriptSource), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// diffScriptSource는 차분 스크립트의 소스 코드(Go 측 로직과 동등).
const diffScriptSource = `#!/usr/bin/env python3
"""응답 구조화 차분(diff_responses 도구의 실행 측).

사용법: resp_diff.py <파일A> <파일B> [상태 코드 A] [상태 코드 B]
파일 내용은 응답 본문(또는 curl -i의 전체 응답, 자동으로 헤더 제거); 상태 코드 선택 사항.
출력 JSON: 상태 코드, 키 집합 차집합, 값 차이(타임스탬프/id 유형 노이즈 필터링, 자격 증명 유형 필드 마스킹), 열거 가능 여부.
"""
import json, re, sys

NOISE = [
    re.compile(r"^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}"),
    re.compile(r"^\d{10,13}$"),
    re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
    re.compile(r"^[0-9a-f]{16,}$"),
    re.compile(r"^[A-Za-z0-9+/]{20,}={0,2}$"),
]
SENSITIVE_WORDS = {
    "token", "jwt", "password", "passwd", "pwd", "passphrase", "secret",
    "credential", "credentials", "cookie", "authorization",
    "apikey", "secretkey", "privatekey", "accesskey", "authkey",
    "sessionkey", "clientsecret",
}
KEY_QUALIFIERS = {
    "api", "secret", "private", "access", "encryption", "signing",
    "master", "client", "app", "csrf", "xsrf", "auth",
}
SENSITIVE_SUFFIXES = {
    "id", "key", "token", "value", "secret", "header", "credential",
}


def split_words(k):
    """키 이름을 소문자 단어로 분할: 구분자 / 카멜 케이스 전환 / 대문자 뒤 소문자 연결 모두 분기점입니다."""
    parts, cur = [], []

    def flush():
        if cur:
            parts.append("".join(cur).rstrip("0123456789"))
            del cur[:]

    runes = list(k)
    for i, ch in enumerate(runes):
        if ch in "_-. ":
            flush()
            continue
        if ch.isupper() and cur:
            prev = cur[-1]
            nxt = runes[i + 1] if i + 1 < len(runes) else ""
            if prev.isupper() and nxt.islower():
                flush()
            elif not prev.isupper():
                flush()
        cur.append(ch)
    flush()
    return [p.lower() for p in parts if p]


def is_sensitive_key(k):
    words = split_words(k)
    for i, w in enumerate(words):
        if w in SENSITIVE_WORDS:
            return True
        if w == "key" and i > 0 and words[i - 1] in KEY_QUALIFIERS:
            return True
        if w in ("session", "auth") and i + 1 < len(words) and words[i + 1] in SENSITIVE_SUFFIXES:
            return True
    return False


def load(p):
    try:
        with open(p, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def strip_http_header(raw):
    t = raw.lstrip(" \t\r\n")
    if not t.startswith("HTTP/"):
        return raw, 0
    i = t.find("\n")
    if i < 0:
        return raw, 0
    fields = t[:i].split()
    status = 0
    if len(fields) >= 2:
        try:
            status = int(fields[1])
        except ValueError:
            status = 0
    rest = t[i:]
    for sep in ("\r\n\r\n", "\n\n", "\r\r"):
        j = rest.find(sep)
        if j >= 0:
            return rest[j + len(sep):], status
    return raw, status


def as_obj(s):
    s = s.strip()
    if not s or s[0] not in "{[":
        return None
    try:
        v = json.loads(s)
    except ValueError:
        return None
    return v if isinstance(v, dict) else None


def kind(v):
    if v is None: return "null"
    if isinstance(v, bool): return "bool"
    if isinstance(v, (int, float)): return "number"
    if isinstance(v, str): return "string"
    if isinstance(v, dict): return "object"
    if isinstance(v, list): return "array"
    return "unknown"


def same_value(a, b):
    if kind(a) != kind(b):
        return False
    if kind(a) == "number":
        return float(a) == float(b)
    return a == b


def is_noise(v):
    if not isinstance(v, str):
        return False
    s = v.strip()
    if not s:
        return False
    return any(r.match(s) for r in NOISE)


def preview(v, limit=60):
    s = str(v)
    return s if len(s) <= limit else s[:limit] + "…"


def main():
    if len(sys.argv) < 3:
        print(json.dumps({"error": "사용법: resp_diff.py <파일A> <파일B> [상태 코드 A] [상태 코드 B]"}))
        return 1
    sa = int(sys.argv[3]) if len(sys.argv) > 3 else 0
    sb = int(sys.argv[4]) if len(sys.argv) > 4 else 0
    raw_a, raw_b = load(sys.argv[1]), load(sys.argv[2])
    a, st_a = strip_http_header(raw_a)
    b, st_b = strip_http_header(raw_b)
    if sa == 0:
        sa = st_a
    if sb == 0:
        sb = st_b
    status_known = sa != 0 or sb != 0
    out = {
        "status_a": sa, "status_b": sb,
        "status_known": status_known,
        "same_status": sa == sb,
        "len_a": len(a), "len_b": len(b),
        "keys_only_in_a": [], "keys_only_in_b": [],
        "same_shape": False, "value_diffs": [], "noise_keys": [],
    }
    oa, ob = as_obj(a), as_obj(b)
    if oa is not None and ob is not None:
        ka, kb = set(oa), set(ob)
        out["keys_only_in_a"] = sorted(ka - kb)
        out["keys_only_in_b"] = sorted(kb - ka)
        out["same_shape"] = not out["keys_only_in_a"] and not out["keys_only_in_b"]
        for k in sorted(ka & kb):
            va, vb = oa[k], ob[k]
            if same_value(va, vb):
                continue
            if is_noise(va) and is_noise(vb):
                out["noise_keys"].append(k)
                continue
            d = {"key": k, "kind_a": kind(va), "kind_b": kind(vb),
                 "preview_a": preview(va), "preview_b": preview(vb),
                 "sensitive": is_sensitive_key(k)}
            out["value_diffs"].append(d)
    else:
        out["same_shape"] = a.strip() == b.strip()
    out["enumerable"] = ((status_known and not out["same_status"])
                         or bool(out["keys_only_in_a"]) or bool(out["keys_only_in_b"]))
    if not status_known:
        out["note"] = "상태 코드를 알 수 없음 — 먼저 키 집합 차이를 확인하세요; 열거 가능 여부를 판단하려면 상태 코드를 포함하거나 curl -i로 전체 응답을 저장하세요"
    elif not out["same_status"]:
        out["note"] = "상태 코드가 다름 — 동일 신원이 다른 객체에 접근한 경우 권한 초과 또는 열거 가능성일 수 있습니다"
    elif out["keys_only_in_a"] or out["keys_only_in_b"]:
        out["note"] = "키 집합이 다름 — 추가된 필드는 흔히 보지 말아야 할 데이터(권한 초과)입니다"
    elif out["value_diffs"]:
        out["note"] = "구조는 같고 값이 다름 — 차이 필드가 권한/상태 유형인지 확인하세요"
    else:
        out["note"] = "구조적 차이 없음"
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
`
