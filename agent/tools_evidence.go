package agent

// 전체 검증 증거 심사(v0.9.30)
//
// 목표는 '증거를 작성했는지 여부'가 아니라 '그 증거가 피해 결론을 뒷받침할 수 있고 SRC 검수를 통과할 수 있는지'입니다.
// 여기서는 순수 텍스트 규칙으로 설명 가능한 목록 검사를 한 번 수행합니다: 보고 시 report_finding 영수증에 자동으로 첨부됩니다,
// worker/reporter가 evidence_check를 능동적으로 호출해 재검증할 수도 있습니다.
//
// 규칙은 알림과 점수만 매기고 수집을 차단하지 않음—차단하면 실제 취약점이 밖으로 밀려남; 다만 high/critical
// 핵심 증거가 없으면 누락을 명확히 나열하고, 자동 이어가기 의도가 그 누락을 안고 채우도록 한다.

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

type EvidenceCheck struct {
	ID       string `json:"id"`
	Label    string `json:"label"`
	OK       bool   `json:"ok"`
	Required bool   `json:"required"`
	Detail   string `json:"detail,omitempty"`
}

type EvidenceReview struct {
	Score       int             `json:"score"`
	SRCReady    bool            `json:"src_ready"`
	Checks      []EvidenceCheck `json:"checks"`
	Missing     []string        `json:"missing,omitempty"`
	Suggestions []string        `json:"suggestions,omitempty"`
}

var (
	evRawRequestRE = regexp.MustCompile(`(?mi)^\s*(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+\S+`)
	evResponseRE   = regexp.MustCompile(`(?i)(HTTP/\d(?:\.\d)?|Status:\s*\d{3}|状态码\s*[:：]?\s*\d{3}|"status"\s*:\s*\d{2,3})`)
	evURLRE        = regexp.MustCompile(`https?://[^\s"'<>]+`)
	evIPRE         = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	evTimeRE       = regexp.MustCompile(`(20\d{2}[-/]\d{1,2}[-/]\d{1,2}|\d{1,2}:\d{2}:\d{2})`)
	evMaskRE       = regexp.MustCompile(`(\*{3,}|\[redacted\]|已脱敏|打码|masked|x{4,})`)
	evCountRE      = regexp.MustCompile(`(?i)(?:共|总计|合计|total|count|rows?|records?)?\s*(\d{2,})\s*(?:条|行|个|records?|rows?|users?|orders?|items?)`)
	evCmdExecRE    = regexp.MustCompile(`(?i)(uid=\d+|whoami|hostname|/etc/passwd|nt authority\\system|root@|administrator|命令执行回显|id\s*[:=]\s*\d+)`)
	// 기계 검증 표시(v0.4.92): validate_finding이 출력하는 PASS 표시이며 token은 8자리 hex다.
	evMachineVerifyRE = regexp.MustCompile(`validate:[0-9a-f]{8}:pass`)
)

func hasAny(s string, words ...string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}

func countSignal(s string) (int, bool) {
	m := evCountRE.FindStringSubmatch(s)
	if len(m) < 2 {
		return 0, false
	}
	n, err := strconv.Atoi(m[1])
	if err != nil {
		return 0, false
	}
	return n, true
}

// ReviewEvidence는 취약점 증거 일부에 대해 SRC 무결성 검사를 수행합니다. severity는 대소문자를 구분하지 않습니다;
// vulnclass는 해당 범주에서 무엇을 증명해야 하는지 판단하는 데 사용됩니다(데이터 읽기 / 쓰기 작업 / 권한 / 명령 실행).
func ReviewEvidence(severity, vulnclass, evidence string) EvidenceReview {
	sev := strings.ToLower(strings.TrimSpace(severity))
	vc := strings.ToLower(strings.TrimSpace(vulnclass))
	text := strings.TrimSpace(evidence)
	lower := strings.ToLower(text)

	rawReq := evRawRequestRE.MatchString(text) || strings.Contains(lower, "curl ")
	resp := evResponseRE.MatchString(text)
	identity := hasAny(lower, "cookie:", "authorization:", "token", "session", "계정", "사용자 이름", "uid=", "role", "신원", "로그인 상태")
	repro := hasAny(lower, "curl ", "sqlmap", "nuclei", "python ", "python3 ", "재현 단계", "재현 명령")
	if !repro {
		repro = regexp.MustCompile(`(?m)^\s*\d+[.)、]\s*`).MatchString(text)
	}
	target := evURLRE.MatchString(text) || evIPRE.MatchString(text) || hasAny(lower, "대상", "host", "도메인")
	stamp := evTimeRE.MatchString(text)
	noMask := !evMaskRE.MatchString(text)
	artifact := regexp.MustCompile(`artifact:\d+|save_evidence|sha256`).MatchString(lower)
	traffic := hasAny(lower, "traffic_refs", "traffic_id", "baseline", "proof", "트래픽 #", "트래픽#")

	num, hasCount := countSignal(lower)
	fullExport := hasAny(lower, "전체", "전체 내보내기", "페이지네이션으로 전체 조회", "모든 레코드", "총 개수", "total", "인터페이스 내보내기")
	dataVolume := (hasCount && num >= 10) || fullExport
	sensitive := hasAny(lower, "신분증", "휴대폰 번호", "휴대폰", "이메일", "주소", "주문", "잔액", "비밀번호", "token", "키", "은행 카드", "email", "phone", "id_card", "password", "secret", "user_id", "사용자 데이터")
	impactRead := dataVolume && sensitive
	writeTest := hasAny(lower, "테스트 작성", "쓰기", "추가", "생성", "수정", "업데이트", "삭제", "다시 읽기", "before", "after", "테스트 대상", "테스트 주문", "create", "update", "delete", "insert")
	writeReadback := hasAny(lower, "다시 읽기", "다시 조회", "readback", "read back", "비교 결과 일치", "일치", "before", "after")
	permission := hasAny(lower, "권한 초과", "수평", "수직", "권한 없음", "익명", "일반 사용자", "낮은 권한", "관리자", "admin", "idor", "권한 매트릭스", "ID 매트릭스", "두 계정", "두 가지 신원", "다른 사용자")
	cmdExec := evCmdExecRE.MatchString(lower)
	impact := impactRead || (writeTest && writeReadback) || permission || cmdExec

	// 기계 검증 마커: validate_finding이 출력하는 PASS 마커(token은 8자리 hex).
	machineVerify := evMachineVerifyRE.MatchString(evidence)

	mk := func(id, label string, ok bool, required bool, detail string) EvidenceCheck {
		return EvidenceCheck{ID: id, Label: label, OK: ok, Required: required, Detail: detail}
	}
	checks := []EvidenceCheck{
		mk("raw_request", "원본 요청/명령(메서드/경로/헤더 또는 실제 명령)", rawReq || cmdExec, true, "실제 요청 라인과 핵심 요청 헤더, 또는 실제 실행한 명령을 첨부하세요. 원문이 없으면 확인할 수 없습니다"),
		mk("response", "원본 응답/명령 출력", resp || cmdExec, true, "실제 응답 상태 코드와 핵심 본문 또는 명령 출력을 붙여넣으세요. “반환 성공”만 쓰면 안 됩니다."),
		mk("identity", "신원 및 권한 컨텍스트", identity, sev == "critical" || sev == "high", "사용할 계정/역할/Cookie/token을 명시하세요. 권한 초과 유형은 반드시 두 개의 신원이 필요합니다"),
		mk("reproduction", "재현 가능한 명령 또는 단계별 절차", repro, true, "curl/sqlmap/nuclei 명령 또는 번호가 매겨진 단계를 제시하여 다른 사람이 그대로 재현할 수 있게 하세요"),
		mk("target", "대상 주소/호스트", target, true, "전체 URL, Host 또는 IP를 명시"),
		mk("timestamp", "검증 시간", stamp, false, "검증 시간을 기록해 재검증 및 증거 유효성 판단에 활용"),
		mk("no_mask", "데이터 마스킹 안 됨(원본 값 유지)", noMask, true, "증거에는 ***, [redacted], 비식별화, 마스킹된 값이 없어야 합니다. 퍼스트파티 SRC 제출에는 원본 값이 필요합니다."),
		mk("impact", "실제 피해 증명(읽기/쓰기/권한/명령)", impact, sev == "critical" || sev == "high", "최소한 한 가지 실제 영향을 증명하세요: 데이터 읽기, 쓰기 테스트 후 재읽기, 권한 차이 또는 명령 에코"),
		mk("data_volume", "데이터 양과 민감 필드", impactRead, strings.Contains(vc, "유출") || strings.Contains(vc, "권한 초과") || strings.Contains(vc, "주입") || strings.Contains(vc, "데이터") || strings.Contains(vc, "idor"), "중복 제거 레코드가 최소 10건이거나 전체/총계여야 하며, 민감 필드를 나열하세요. 1건만 가져오는 것은 증명이 아닙니다"),
		mk("write_test", "쓰기 작업 테스트(자체 생성 객체+재읽기+정리)", writeTest && writeReadback, strings.Contains(vc, "업로드") || strings.Contains(vc, "쓰기") || strings.Contains(vc, "로직") || strings.Contains(vc, "결제") || strings.Contains(vc, "변조"), "쓰기 테스트는 자체 생성한 테스트 객체만 변경할 수 있으며, 변경 전후 값을 기록하고 다시 읽어야 합니다. 운영 비즈니스 데이터는 변경할 수 없습니다"),
		mk("permission", "권한 매트릭스/월권 대조", permission, strings.Contains(vc, "권한 초과") || strings.Contains(vc, "권한 없음") || strings.Contains(vc, "권한") || strings.Contains(vc, "idor"), "익명/일반 사용자/관리자 등 역할별로 동일 인터페이스의 응답 차이를 나열"),
		mk("artifact", "증거 첨부 파일/해시", artifact, false, "대용량 데이터 세트/스크린샷은 save_evidence로 등록하고 sha256과 artifact id를 기록합니다"),
		mk("traffic", "트래픽 증거 바인딩(baseline/proof)", traffic, false, "HTTP 취약점은 실제 트래픽인 baseline과 proof 두 개를 바인딩하도록 권장합니다"),
		// 기계 검증 항목(v0.4.92): evidence에 validate_finding의 PASS 마커(validate:<token>:pass)가 포함됨.
		// 필수 통과가 아니라 가점만 — validator의 적용 범위가 제한적이므로(v1은 RCE/XSS/SSRF만) 기준으로 삼을 수 없습니다.
		mk("machine_verify", "프로그래밍 방식 검증 표시(validate_finding PASS)", machineVerify, false, "validate_finding 도구로 프로그래밍 방식 검증을 실행하고, 출력된 validate:<token>:pass 마커를 evidence에 인용하세요"),
	}

	requiredCount, passedRequired := 0, 0
	missing := make([]string, 0, 4)
	suggestions := make([]string, 0, 4)
	for _, c := range checks {
		if c.Required {
			requiredCount++
			if c.OK {
				passedRequired++
			} else {
				missing = append(missing, c.Label)
			}
		}
	}
	score := 0
	if len(checks) > 0 {
		passed := 0
		for _, c := range checks {
			if c.OK {
				passed++
			}
		}
		score = passed * 100 / len(checks)
	}
	// 필수 항목이 모두 통과하고 총점이 55 이상이어야 SRC-ready입니다. 저위험이라도 원본 요청/응답,
	// 재현 단계와 대상 주소; high/critical에는 신원, 영향 증명 등 필수 통과 항목이 추가로 있습니다.
	srcReady := requiredCount > 0 && passedRequired == requiredCount && score >= 55
	if !noMask {
		suggestions = append(suggestions, "마스킹/비식별화된 필드를 원래 값으로 복원; 자사 SRC 제출에는 완전한 증거가 필요하며, 비식별화는 증거 불충분으로 판정됩니다.")
	}
	if !impactRead && !cmdExec && !permission && !(writeTest && writeReadback) {
		suggestions = append(suggestions, "실제 영향 검증을 한 번 보완하세요: ≥10건 또는 전체 데이터 읽기, 쓰기 테스트 후 재조회, 두 신원의 권한 대조, 또는 명령 실행 출력 확인.")
	}
	if !artifact && (impactRead || writeTest) {
		suggestions = append(suggestions, "전체 데이터셋/샘플을 디스크에 기록하고 save_evidence로 등록하세요(kind=data, note에는 레코드 수와 필드 기재). 보고서에는 artifact id를 인용하세요.")
	}
	if !traffic && (rawReq || resp) {
		suggestions = append(suggestions, "traffic_refs로 baseline(정상 요청)과 proof(익스플로잇 요청)를 바인딩해 검토를 용이하게 하세요.")
	}
	return EvidenceReview{Score: score, SRCReady: srcReady, Checks: checks, Missing: missing, Suggestions: suggestions}
}

// evidenceCheck는 agent가 직접 재검토할 때 쓰는 읽기 전용 도구입니다: 증거 텍스트 한 부분을 바로 검토할 수 있고,
// finding_node_id를 전달해 등록된 취약점 노드의 payload(summary/evidence.poc)를 읽을 수도 있다.
func (t *ToolSet) evidenceCheck() actool.CoreTool {
	return readTool("evidence_check",
		"취약점 증거가 피해 결론을 뒷받침하고 SRC 검수를 통과할 수 있는지 검토합니다(원본 요청/응답, 재현 명령, 신원, 데이터 양/민감 필드, 권한 또는 쓰기 테스트, 마스킹 여부, 첨부/트래픽 바인딩). 보고 전에 한 번 실행하고 missing에 따라 보완하세요. high/critical은 핵심 항목 누락 시 종료하지 않는 것이 좋습니다.",
		obj(map[string]any{
			"evidence":        str("검토할 증거 텍스트(선택 사항; finding_node_id와 택일하거나 함께 제공, 함께 제공 시 evidence 기준)"),
			"finding_node_id": idp("선택 사항: 등록된 취약점의 탐색 노드 ID; 해당 payload의 summary/evidence.poc/vulnclass/severity 읽기"),
			"severity":        str("critical|high|medium|low(선택 사항, 기본값은 노드에서 읽거나 medium)"),
			"vulnclass":       str("취약점 분류(선택 사항, 해당 분류에서 반드시 보완해야 할 항목 판단에 사용)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Evidence      string `json:"evidence"`
				FindingNodeID int64  `json:"finding_node_id"`
				Severity      string `json:"severity"`
				VulnClass     string `json:"vulnclass"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			source := "input"
			if strings.TrimSpace(a.Evidence) == "" && a.FindingNodeID > 0 {
				if t.ts == nil {
					return actool.Errorf("현재 agent에는 작업 탐색 그래프 컨텍스트가 없습니다. 증거 텍스트를 evidence 매개변수에 직접 전달하세요"), nil
				}
				n, err := t.ts.GetNode(a.FindingNodeID)
				if err != nil || n == nil {
					return actool.Errorf("finding_node_id가 존재하지 않거나 읽을 수 없습니다"), nil
				}
				var p struct {
					VulnClass string `json:"vulnclass"`
					Name      string `json:"name"`
					Severity  string `json:"severity"`
					Summary   string `json:"summary"`
					Evidence  struct {
						PoC string `json:"poc"`
					} `json:"evidence"`
				}
				_ = json.Unmarshal(n.Payload, &p)
				if a.VulnClass == "" {
					a.VulnClass = p.VulnClass
				}
				if a.Severity == "" {
					a.Severity = p.Severity
				}
				if strings.TrimSpace(a.Evidence) == "" {
					a.Evidence = strings.TrimSpace(p.Summary + "\n" + p.Evidence.PoC)
				}
				source = fmt.Sprintf("finding_node:%d", a.FindingNodeID)
			}
			if strings.TrimSpace(a.Evidence) == "" {
				return actool.Errorf("evidence 텍스트 또는 finding_node_id가 필요합니다"), nil
			}
			if a.Severity == "" {
				a.Severity = "medium"
			}
			review := ReviewEvidence(a.Severity, a.VulnClass, a.Evidence)
			return jsonResult(map[string]any{"source": source, "review": review})
		})
}
