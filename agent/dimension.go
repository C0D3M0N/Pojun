package agent

import (
	"encoding/json"
	"strings"
)

// 의도 차원(v0.7.0): '동일 자산×동일 수법 제로 산출'의 결정적 중복 제거용입니다.
// planner는 dimension을 명시적으로 줄 수도 있고 summary에서 추론할 수도 있으며, 둘 다 여기로 정규화됩니다.
const (
	dimRecon      = "recon"
	dimAuthz      = "authz"
	dimInjection  = "injection"
	dimUpload     = "upload"
	dimSSRF       = "ssrf"
	dimRCE        = "rce"
	dimCredReuse  = "cred-reuse"
	dimDataExport = "data-export"
	dimPayment    = "payment"
	dimPrivesc    = "privesc"
	dimLateral    = "lateral"
)

var dimensionAliases = map[string]string{
	"recon": "recon", "reconnaissance": "recon", "정찰": "recon", "정보 수집": "recon",
	"authz": "authz", "authorization": "authz", "idor": "authz", "권한 초과": "authz", "권한": "authz",
	"injection": "injection", "sqli": "injection", "xss": "injection", "ssti": "injection", "주입": "injection",
	"upload": "upload", "업로드": "upload", "파일 업로드": "upload",
	"ssrf": "ssrf", "ssrf-probe": "ssrf",
	"rce": "rce", "command": "rce", "exec": "rce", "명령 실행": "rce", "코드 실행": "rce",
	"cred-reuse": "cred-reuse", "cred": "cred-reuse", "credential": "cred-reuse", "자격 증명": "cred-reuse", "비밀번호 재사용": "cred-reuse",
	"data-export": "data-export", "data": "data-export", "export": "data-export", "데이터 가져오기": "data-export", "데이터 내보내기": "data-export",
	"payment": "payment", "pay": "payment", "결제": "payment", "자금": "payment", "주문": "payment",
	"privesc": "privesc", "privilege": "privesc", "권한 상승": "privesc",
	"lateral": "lateral", "횡적": "lateral",
}

// dimensionInferRules는 우선순위가 높은 것부터 낮은 순으로 summary를 매칭합니다.
var dimensionInferRules = []struct {
	dim string
	kws []string
}{
	{dimPayment, []string{"결제", "가격 변경", "콜백", "정산", "자금", "환불", "payment", "checkout", "주문 상태"}},
	{dimCredReuse, []string{"자격 증명", "비밀번호", "비밀번호", "재사용", "ak/sk", "accesskey", "token", "credential", "login as"}},
	{dimPrivesc, []string{"권한 상승", "root", "sudo", "suid", "시스템 권한", "privesc"}},
	{dimLateral, []string{"횡적", "내부망", "점프 호스트", "lateral", "pivot"}},
	{dimUpload, []string{"업로드", "upload", "파일 포함", "파싱"}},
	{dimRCE, []string{"명령 실행", "코드 실행", "rce", "getshell", "webshell", "역직렬화", "템플릿 주입", "ssti"}},
	{dimSSRF, []string{"ssrf", "메타데이터", "metadata", "내부망 탐지", "역방향 연결"}},
	{dimInjection, []string{"주입", "sqli", "sql", "xss", "월권 파라미터", "injection"}},
	{dimDataExport, []string{"데이터 가져오기", "내보내기", "일괄 데이터", "미승인 읽기", "데이터 플레인", "export", "dump"}},
	{dimAuthz, []string{"권한 초과", "idor", "권한 우회", "권한 없는 접근", "authz"}},
	{dimRecon, []string{"정찰", "열거", "스캔", "지문", "디렉터리", "서브도메인", "포트", "recon"}},
}

func normalizeDimension(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" {
		return ""
	}
	if d, ok := dimensionAliases[s]; ok {
		return d
	}
	// "authz/로그인 후 권한 상승" 같은 복합 값을 허용합니다: 인식 가능한 첫 번째 token을 사용합니다.
	for _, part := range strings.FieldsFunc(s, func(r rune) bool { return r == '/' || r == ',' || r == '|' || r == ' ' }) {
		if d, ok := dimensionAliases[strings.TrimSpace(part)]; ok {
			return d
		}
	}
	return ""
}

func inferDimension(text string) string {
	low := strings.ToLower(text)
	for _, rule := range dimensionInferRules {
		for _, kw := range rule.kws {
			if strings.Contains(low, kw) {
				return rule.dim
			}
		}
	}
	return ""
}

// intentDimension은 의도의 최종 차원을 반환합니다: 명시값이 우선이고, 그렇지 않으면 summary에서 추론합니다.
func intentDimension(explicit, summary string) string {
	if d := normalizeDimension(explicit); d != "" {
		return d
	}
	return inferDimension(summary)
}

// IntentDimension is the exported form used by server-side reflection/coverage
// code that already imports agent.
func IntentDimension(explicit, summary string) string { return intentDimension(explicit, summary) }

// dimOther is for findings/facts that can't be attributed to a known dimension.
const dimOther = "other"

var dimensionOrder = []string{
	dimRecon, dimAuthz, dimInjection, dimUpload, dimSSRF, dimRCE,
	dimCredReuse, dimDataExport, dimPayment, dimPrivesc, dimLateral,
}

var dimensionLabels = map[string]string{
	dimRecon:      "정찰/열거",
	dimAuthz:      "권한 초과/미인가",
	dimInjection:  "주입",
	dimUpload:     "업로드/파싱",
	dimSSRF:       "SSRF/역방향 연결",
	dimRCE:        "명령 실행/역직렬화",
	dimCredReuse:  "자격 증명 재사용",
	dimDataExport: "데이터 내보내기",
	dimPayment:    "결제/주문",
	dimPrivesc:    "권한 상승",
	dimLateral:    "횡적",
	dimOther:      "미분류",
}

var dimensionTips = map[string]string{
	dimRecon:      "자산에 대해 DNS/포트/지문/디렉터리 및 인터페이스 발견을 수행하고 결과를 자산에 기록합니다.",
	dimAuthz:      "A/B 이중 신원으로 대조하세요: 토큰 없음, 빈 토큰, 객체 id 변경, 일반 사용자의 관리 인터페이스 접근.",
	dimInjection:  "파라미터 위치/JSON 필드/cookie에 읽기 전용 인젝션 탐지 수행(sqlmap level2 risk1 또는 동등한 수동 payload).",
	dimUpload:     "업로드 진입점을 찾아 유형/확장자/내용/경로 우회를 테스트하세요(능력만 검증하고 백도어는 설치하지 않음).",
	dimSSRF:       "URL 매개변수, 이미지 프록시, webhook, 내보내기 콜백을 점검하고 콜백 연결로 검증하세요.",
	dimRCE:        "컴포넌트 지문으로 CVE를 조회한 후 실제 트리거하며, 컴포넌트 단서가 없으면 해당 없음으로 기록합니다.",
	dimCredReuse:  "확보한 자격 증명으로 동일 클러스터/동일 템플릿의 로그인과 인터페이스를 시도하고, 먼저 잠금 정책을 확인합니다.",
	dimDataExport: "이미 도달 가능함이 증명된 인터페이스에 대해 최소한의 읽기 전용 개수 증명을 수행하고, 필드와 건수를 기록합니다.",
	dimPayment:    "금액/수량/쿠폰/주문 귀속/콜백 서명 검증/환불 멱등성을 테스트하려면 샌드박스나 테스트 가맹점을 사용하세요.",
	dimPrivesc:    "현재 권한에서 권한 상승 경로를 시도하고, 사전 조건과 검증 결과를 기록합니다.",
	dimLateral:    "현재 거점에서 측면 도달성을 시도하되, 소유가 입증된 네트워크 세그먼트만 공격하세요.",
	dimOther:      "분류할 수 없는 발견 사항은 수동으로 검토하세요.",
}

// DimensionOrder returns the canonical display/aggregation order.
func DimensionOrder() []string {
	out := make([]string, len(dimensionOrder))
	copy(out, dimensionOrder)
	return out
}

func DimensionLabel(d string) string {
	if s, ok := dimensionLabels[d]; ok {
		return s
	}
	if d == "" {
		return dimensionLabels[dimOther]
	}
	return d
}

func DimensionTip(d string) string { return dimensionTips[d] }

func DimensionKnown(d string) bool {
	_, ok := dimensionLabels[d]
	return ok
}

// IsExploitDimension은 해당 차원이 「익스플로잇/심층 탐색」 유형인지 판단합니다: 이런 인텐트는 종종 필요합니다
// 수십 번의 연속 요청과 다단계 체인(자격 증명 획득→로그인→권한 상승→데이터 조회)에서는 lease wall clock을 늘려야 합니다.
func IsExploitDimension(dim string) bool {
	switch dim {
	case dimInjection, dimUpload, dimSSRF, dimRCE, dimCredReuse, dimDataExport, dimPayment, dimPrivesc, dimLateral:
		return true
	}
	return false
}

// ExploitDimensionFromPayload는 의도 노드 payload(JSON)에서 dimension/summary를 가져와 판정합니다.
// payload 파싱 실패 시 false를 반환합니다(보수적: 완화하지 않음).
func ExploitDimensionFromPayload(payload json.RawMessage) bool {
	if len(payload) == 0 {
		return false
	}
	var m map[string]any
	if json.Unmarshal(payload, &m) != nil {
		return false
	}
	explicit, _ := m["dimension"].(string)
	summary, _ := m["summary"].(string)
	if summary == "" {
		summary, _ = m["title"].(string)
	}
	return IsExploitDimension(intentDimension(explicit, summary))
}
