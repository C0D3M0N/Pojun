package notify

import (
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

// Filter는 notification_channels.filter JSONB 컬럼의 계약입니다: 채널 인스턴스의 필터 조건.
// 모든 필드는 선택 사항이며, 기본값은 「필터링 없음」입니다. 이것이 바로 잘못된 구성에 대한 폴백 의미이며, ParseFilter를 참고하세요.
type Filter struct {
	// MinSeverity는 최소 심각도 기준(low/medium/high/critical)이며, 비어 있음=기준 없음.
	MinSeverity string `json:"min_severity"`
	// TaskIDs / AssetIDs 가 빈 배열이면 제한 없음; 비어 있지 않으면 이벤트와 교집합이 있어야 합니다.
	TaskIDs  []int64 `json:"task_ids"`
	AssetIDs []int64 `json:"asset_ids"`
	// VulnClassInclude가 비어 있으면 전부 수용; 비어 있지 않으면 vulnclass가 그중 하나의 키워드와 일치해야 합니다.
	// VulnClassExclude가 키워드 중 하나라도 일치하면 제외합니다(제외가 포함보다 우선).
	// 매칭 방식은 대소문자 구분 없는 부분 문자열로, 정규식보다 안전합니다: 사용자가 정규식을 잘못 설정해도 채널이 조용히 실패하지 않습니다.
	VulnClassInclude []string `json:"vulnclass_include"`
	VulnClassExclude []string `json:"vulnclass_exclude"`
	// OnStatusChange는 해당 채널이 취약점 상태 변경 이벤트를 받을지 결정합니다(realtime 모드에서만 의미 있음).
	OnStatusChange bool `json:"on_status_change"`
}

// ParseFilter는 채널 필터 구성을 파싱합니다.
//
// **절대 error를 반환하지 않습니다.** 이는 의도된 설계 선택입니다: 필터 조건 구성이 비정상이면 항상 제로값으로 대체합니다
// Filter(= 필터링 없음 = 모두 적중), 왜냐하면 취약점 알림 시스템에서는 **한 건 더 푸시하는 것이 훨씬 낫기 때문
// 고위험 한 건을 조용히 누락**. 파싱 실패를 「푸시 안 함」으로 바꾸면 사용자에게 다 설정된 것처럼 보이게 하는 셈입니다,
// 실제로 아무것도 전송하지 않는 채널—이것이 최악의 실패 모드입니다.
func ParseFilter(raw []byte) Filter {
	var f Filter
	if len(raw) == 0 {
		return f
	}
	// 파싱 실패 시 f는 영값을 유지하며, 즉 필터링하지 않습니다.
	_ = json.Unmarshal(raw, &f)
	return f
}

// ValidMinSeverity는 s가 유효한 심각도 임계값인지 보고합니다(빈 문자열이면 임계값 없음).
func ValidMinSeverity(s string) bool {
	if s == "" {
		return true
	}
	_, ok := severityRank[s]
	return ok
}

// Validate는 필터 설정에서 **값이 제한된** 필드를 검증하며, 채널 저장 시 호출됩니다.
//
// 왜 쓰기 시점에 막아야 하는가: Match는 알 수 없는 임계값에 대해 `rank >= 0`으로 판정하며, 항상 참이다——
// 즉, min_severity에 오타가 하나 있으면("hgih"), 필터는 **조용히 무효화되어**
// 「전체 푸시」. 이는 이 패키지의 「누락하느니 더 푸시하는 편이 낫다」는 트레이드오프 방향과 일치합니다(누락되지 않음).
// 하지만 결과적으로 사용자는 등급별 푸시를 한다고 생각하지만 실제로는 모든 취약점을 그룹에 쏟아붓고,
// 게다가 그가 잘못 설정했다는 어떤 징후도 없습니다. 이런 「조용한 다운그레이드」는 바로 진입점에서 막아야 합니다.
//
// Validate는 **쓰기** 경로에만 사용됩니다. 읽기 경로는 여전히 ParseFilter의 관대한 의미론을 따르며,
// 이렇게 하면 기존 이력 데이터에 있는 잘못된 값 때문에 채널 전체를 읽지 못하는 일이 없습니다.
func (f Filter) Validate() error {
	if !ValidMinSeverity(f.MinSeverity) {
		return fmt.Errorf("최소 레벨 %q이(가) 유효하지 않음. 선택: low / medium / high / critical, 또는 비워 두면 무제한", f.MinSeverity)
	}
	return nil
}

// Match는 이벤트가 해당 필터 조건을 가진 채널로 전달되어야 하는지 판정합니다.
//
// **절대 error를 반환하지 않음**, 이유는 ParseFilter와 같다: 모든 내부 예외는 「적중」으로 처리한다.
// 판정 순서: 이벤트 유형 → 등급 기준 → 작업/자산 범위 → 취약점 유형 키워드.
func Match(f Filter, s Snapshot) bool {
	// 상태 변경 이벤트는 명시적으로 켠 채널만 수신한다. 기본은 꺼짐인데, 대다수 사용자가
	// '푸시'는 '새 취약점 발견'을 의미하며, 각 상태 전환을 나열식으로 추적하는 것이 아닙니다.
	if s.Kind == EventFindingStatusChanged && !f.OnStatusChange {
		return false
	}
	if !AtLeast(s.Severity, f.MinSeverity) {
		return false
	}
	if len(f.TaskIDs) > 0 && !slices.Contains(f.TaskIDs, s.TaskID) {
		return false
	}
	if len(f.AssetIDs) > 0 && !intersectsInt(f.AssetIDs, s.AssetIDs) {
		return false
	}
	// 제외 우선: 제외 키워드 중 하나라도 일치하면 포함 목록에도 동시에 일치하더라도 제외됩니다.
	if len(f.VulnClassExclude) > 0 && containsAnyFold(s.VulnClass, f.VulnClassExclude) {
		return false
	}
	if len(f.VulnClassInclude) > 0 && !containsAnyFold(s.VulnClass, f.VulnClassInclude) {
		return false
	}
	return true
}

func intersectsInt(a, b []int64) bool {
	// 작은 집합은 선형 스캔이면 충분합니다. 양쪽 모두 '사람이 직접 선택한 수십 개' 규모입니다,
	// map 생성 비용이 이득보다 크다.
	for _, v := range b {
		if slices.Contains(a, v) {
			return true
		}
	}
	return false
}

// containsAnyFold는 s가 keywords의 어떤 키워드라도 포함하는지 보고합니다(대소문자 구분 없음).
func containsAnyFold(s string, keywords []string) bool {
	lower := strings.ToLower(s)
	for _, kw := range keywords {
		kw = strings.ToLower(strings.TrimSpace(kw))
		if kw != "" && strings.Contains(lower, kw) {
			return true
		}
	}
	return false
}
