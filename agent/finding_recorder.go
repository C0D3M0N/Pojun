package agent

import (
	"context"
	"strings"
	"unicode/utf8"

	"github.com/chu0119/pojun/db"
)

// validateFindingEvidence 高严重度证据门槛（v0.4.5，借鉴 Shannon 的 L3 门槛）：
// critical/high 必须有达到最低篇幅的可核验证据，挡住"一句话上报严重漏洞"。
// medium/low 不设门槛——低危经常只有一句说明，过度校验会阻碍正常上报。
// 返回空串表示通过，否则是回灌给模型的中文纠正提示（模型可在同会话补证据或降级）。
func validateFindingEvidence(severity, evidence string) string {
	n := utf8.RuneCountInString(strings.TrimSpace(evidence))
	switch strings.ToLower(strings.TrimSpace(severity)) {
	case "critical":
		if n < 200 {
			return "증거가 critical 등급을 뒷받침하기에 충분하지 않습니다: evidence에는 최소 200자 분량의 검증 가능한 원본 증거(요청/응답 원문, 명령 출력, 에코 출력 조각)가 필요합니다. 증거를 보완한 뒤 report_finding을 다시 호출하세요. 실제로 L2(입력이 백엔드 로직에 영향을 주었으나 실제 영향은 확보하지 못함)에만 도달했다면 severity를 medium으로 낮추고 악용 조건을 명시하세요."
		}
	case "high":
		if n < 120 {
			return "증거가 high 등급을 뒷받침하기에 불충분합니다: evidence에는 최소 120자 분량의 검증 가능한 원시 증거(요청/응답 원문, 명령 출력 또는 에코 조각)가 필요합니다. 보완한 뒤 report_finding을 다시 호출하세요; 단지 간접 추론이라면 severity를 medium으로 낮추고 명시하세요."
		}
	}
	return ""
}

// ═══ v0.4.52：机械验证凭据（借鉴 raptor 认识论闸门 + CVEngine triage 三重夹逼）═══

// EvidenceGrade 是证据的确定性等级（floor：由工具输出决定，AI 不能高于它）。
type EvidenceGrade int

const (
	EvidenceNone     EvidenceGrade = iota // 没有机械验证凭据
	EvidenceVersion                       // 只有版本/banner 匹配（不可靠：发行版 backport 不改版本号）
	EvidenceBehavior                      // 有行为级验证（nuclei 命中/HTTP 200+特征/CVSS 触发）
	EvidenceReplay                        // 有可复现回放（curl 命令+响应、截图、流量 ID）
)

// hasMechanicalVerification 检查 evidence 是否包含可机械复现的验证凭据。
// 凭据定义（借鉴 raptor [GATES] 的 "tool output is the verdict"）：
//  1. 包含 HTTP 状态码+响应特征（如 "200"、"403"、"HTTP/1.1 200 OK"）
//  2. 包含 curl/httpx/nuclei/sqlmap 命令输出（工具名+关键输出行）
//  3. 包含 base64/hex/hash/JSON 结构化数据
//  4. 包含文件路径+文件大小/MD5（下载类证据）
//
// 这些是确定性信号——LLM 编造 evidence 时很难同时伪造所有形态。
func hasMechanicalVerification(evidence string) bool {
	lower := strings.ToLower(evidence)
	signals := []string{
		"http/1.", "http/2", // HTTP 原始响应头
		"curl -", "curl ", // curl 命令
		"sqlmap",                                                   // sqlmap 输出
		"nuclei",                                                   // nuclei 模板命中
		"status: 200", "status: 403", "status: 301", "status: 302", // 状态码
		"\"code\":", "\"status\":", // JSON 响应字段
		"location:", "set-cookie:", "content-type:", // HTTP 响应头字段
	}
	for _, sig := range signals {
		if strings.Contains(lower, sig) {
			return true
		}
	}
	return false
}

// hasVersionOnlyEvidence 检查是否只有版本匹配（借鉴 CVEngine match_policy 的
// "version ≠ vulnerability" 规则——发行版 backport 不改版本号）。
func hasVersionOnlyEvidence(evidence string) bool {
	lower := strings.ToLower(evidence)
	versionSignals := []string{"version", "banner", "server:", "x-powered-by", "powered-by"}
	hasVersion := false
	hasExploit := false
	for _, sig := range versionSignals {
		if strings.Contains(lower, sig) {
			hasVersion = true
			break
		}
	}
	exploitSignals := []string{"curl -", "200", "403", "http/1.", "response", "output"}
	for _, sig := range exploitSignals {
		if strings.Contains(lower, sig) {
			hasExploit = true
			break
		}
	}
	return hasVersion && !hasExploit
}

// validateMechanicalEvidence 机械验证凭据校验（v0.4.52，借鉴 raptor 认识论闸门）：
// critical/high 漏洞必须附可机械复现的验证凭据（HTTP 响应/curl 输出/工具输出）。
// 纯版本匹配不能作为漏洞证据（CVEngine match_policy：发行版 backport 不改版本号）。
// 返回空串表示通过，否则是回灌给模型的纠正提示。
func validateMechanicalEvidence(severity, evidence string) string {
	if strings.TrimSpace(evidence) == "" {
		return "" // 空 evidence 由 validateFindingEvidence 处理
	}
	lower := strings.ToLower(severity)
	if lower != "critical" && lower != "high" {
		return "" // medium/low 不做机械验证校验
	}
	if hasMechanicalVerification(evidence) {
		return "" // 有机械验证凭据，通过
	}
	if hasVersionOnlyEvidence(evidence) {
		return "증거는 버전/banner 매칭뿐이고 동작 수준 검증은 없습니다——배포판 backport 패치는 버전 번호를 변경하지 않으므로 버전 매칭 ≠ 취약점." +
			"http_probe 또는 curl로 대상에 실제 요청을 보내고, HTTP 상태 코드/응답 특징/명령 출력을 evidence에 작성하세요." +
			"버전 일치만 있고 검증이 없다면 medium으로 낮추고 「버전 일치, 동작 미검증」이라고 명시하세요."
	}
	return "critical/high 증거에 기계적으로 재현 가능한 검증 증빙(HTTP 상태 코드/curl 명령 출력/도구 적중 결과)이 없습니다." +
		"도구로 대상을 실제 트리거하여 반환된 상태 코드/응답 헤더/핵심 필드를 evidence에 기록하세요——" +
		"「존재할 수 있음」은 finding이 아니고, 「실제로 획득함」이어야 합니다. 또는 medium으로 낮춥니다."
}

// FindingRecorder is injected by the host; agents never synthesize or copy
// evidence bodies themselves. Its implementation owns the atomic write.
type FindingRecorder interface {
	Record(context.Context, db.RecordFindingInput, []db.TrafficRef) (*db.RecordedFinding, error)
}

const findingTrafficGuidance = "\n\n**취약점 트래픽 증거(선택 사항)**: report_finding을 호출해 취약점을 보고할 때, 확인했고 취약점 결론을 뒷받침함을 확인한 HTTP 요청/응답이 있으면 traffic_refs를 사용해 재현 순서대로 실제 ID를 바인딩할 수 있습니다. 도메인과 시간은 후보 필터링에만 사용하며 연관성을 추정하지 않습니다. TCP 등 비HTTP 취약점, 수집되지 않았거나 정확히 일치하는 항목이 없을 때는 생략하거나 []를 전달하고, evidence에 명령 출력, 로그 등 다른 검증 가능한 증거를 보존하며 바인딩하지 않은 이유를 설명하는 것을 권장합니다. ID를 추측하지 말고, 단지 패킷을 보충하기 위해 반복 탐색하지 마세요."

func (t *ToolSet) SetFindingRecorder(r FindingRecorder)   { t.findingRecorder = r }
func (w *Worker) SetFindingRecorder(r FindingRecorder)    { w.findingRecorder = r }
func (p *Planner) SetFindingRecorder(r FindingRecorder)   { p.findingRecorder = r }
func (m *MainAgent) SetFindingRecorder(r FindingRecorder) { m.findingRecorder = r }
