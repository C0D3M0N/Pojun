// Package notify는 취약점 발견의 IM / 이메일 푸시 채널 어댑터 계층을 구현한다.
//
// 계층: 이 패키지는 **리프 패키지**로, 표준 라이브러리만 의존합니다. 데이터베이스도, server도 모릅니다. 채널 설정
// map[string]any로 전달(notification_channels.config JSONB 컬럼에 대응),
// 푸시할 내용은 Message로 전달됩니다. 이렇게 분리하는 이점은 서명 계산, UTF-8 절단, 필터 매칭 같은
// 정말 오류가 나기 쉬운 부분은 PostgreSQL과 분리해 단위 테스트할 수 있고, 호스트는 server 측에서 오케스트레이션만 하면 됩니다.
//
// 동시성 규약: Channel 구현은 **무상태**여야 합니다. 같은 Channel 인스턴스가 여러 채널 구성에서
// (심지어 같은 채널의 여러 봇 인스턴스도) 동시 재사용되며, 모든 자격 증명은 일률적으로 cfg 파라미터로 전달됩니다,
// webhook URL 같은 것을 구현 자체의 필드에 캐시하는 것은 허용되지 않습니다.
package notify

// 채널 유형 식별자. 값은 동시에 notification_channels.kind 의 유효한 집합이며, server 측에서
// 화이트리스트 검증(findings.status와 같은 방식, DB CHECK를 사용하지 않아 이후 채널 추가가 용이함).
const (
	KindDingTalk = "dingtalk" // 딩톡 사용자 지정 로봇
	KindFeishu   = "feishu"   // Feishu(Lark 포함) 커스텀 봇
	KindWeCom    = "wecom"    // WeCom 그룹 봇
	KindWebhook  = "webhook"  // 범용 Webhook: 사용자 지정 메서드/헤더/JSON 템플릿
	KindTelegram = "telegram" // Telegram Bot API
	KindEmail    = "email"    // SMTP 메일
)

// 이벤트 유형, notification_events.kind에 대응.
const (
	EventFindingCreated       = "finding_created"
	EventFindingStatusChanged = "finding_status_changed"
)

// InitKind는 config에서 kind가 비어 있을 때의 기본값입니다.
const InitKind = KindDingTalk

// severityRank는 취약점 등급을 비교 가능한 서수로 매핑합니다. 알 수 없는 등급은 0을 반환하므로 어떤
// min_severity 설정은 알 수 없는 등급을 모두 걸러냅니다——의심스러우면 보내지 않아 오탐 폭주를 피합니다.
var severityRank = map[string]int{
	"low":      1,
	"medium":   2,
	"high":     3,
	"critical": 4,
}

// SeverityRank는 등급의 서수를 반환하고, 알 수 없는 등급은 0을 반환합니다.
func SeverityRank(severity string) int { return severityRank[severity] }

// SeverityLabel은 emoji가 포함된 중국어 등급명을 반환하며, 메시지 제목과 카드 색상에 사용됩니다.
// 알 수 없는 레벨은 그대로 에코하고 추측하지 않습니다.
func SeverityLabel(severity string) string {
	switch severity {
	case "critical":
		return "🔴 심각"
	case "high":
		return "🟠 고위험"
	case "medium":
		return "🟡 중위험"
	case "low":
		return "🔵 저위험"
	default:
		return severity
	}
}

// StatusLabel은 처리 상태를 중국어로 변환해 상태 변경 메시지에 사용합니다.
func StatusLabel(status string) string {
	switch status {
	case "pending":
		return "처리 대기"
	case "in_progress":
		return "처리 중"
	case "confirmed":
		return "확인됨"
	case "resolved":
		return "처리됨"
	case "fixed":
		return "수정 완료"
	case "false_positive":
		return "오탐"
	case "ignored":
		return "무시"
	case "duplicate":
		return "중복"
	case "risk_accepted":
		return "위험 수용"
	default:
		return status
	}
}

// AtLeast는 severity가 min 임계값에 도달했는지 판단한다. min이 비어 있으면 임계값을 두지 않고 모두 통과시킨다.
// 알 수 없는 severity의 순서 값은 0이므로 비어 있지 않은 모든 min에 의해 거부됩니다(severityRank 주석 참고).
func AtLeast(severity, min string) bool {
	if min == "" {
		return true
	}
	return SeverityRank(severity) >= SeverityRank(min)
}
