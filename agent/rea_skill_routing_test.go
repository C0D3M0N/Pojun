package agent

import (
	"strings"
	"testing"
)

// rea 스킬 라인(issue #119)의 라우팅 꼬리 게이트: skillRoutingGuidance는 worker의
// 「시작 전에 맞는 방법론을 먼저 로드」 하드 테일(prompt_chain.go에 skill_routing 섹션으로 등록),
// 새 skill은 반드시 여기에 시나리오 가이드가 있어야 하며, 그렇지 않으면 약한 모델이 바이너리/App 시나리오를 맞혔을 때 떠올리지 못합니다
// 스킬을 로드함 — skill_index는 이름만 나열하고, 시나리오 키워드가 있어야 '열기'를 트리거함.
func TestSkillRoutingGuidesReaSkills(t *testing.T) {
	for _, want := range []string{
		`Skill("rea-binary-reversing")`,
		`Skill("rea-app-behavior-analysis")`,
		`Skill("rea-vuln-verification")`,
	} {
		if !strings.Contains(skillRoutingGuidance, want) {
			t.Errorf("skillRoutingGuidance 缺少路由条目 %s——命中场景时不会引导加载", want)
		}
	}
	// 시나리오 트리거 단서도 있어야 합니다(바이너리/펌웨어, 동적 동작, 리버싱 후 검증).
	for _, kw := range []string{"ELF", "固件", "Hook", "最小 PoC", "签名复算"} {
		if !strings.Contains(skillRoutingGuidance, kw) {
			t.Errorf("skillRoutingGuidance 缺少场景线索 %q", kw)
		}
	}
}

// rea 라우팅 항목과 apk-reverse/binary-mobile-reversing의 경계:
// 모바일 Java/리소스 계층은 기존 스킬을 사용하고, 네이티브 바이너리는 rea-binary-reversing을 사용합니다—
// 꼬리에는 기존 항목을 반드시 유지하고 rea 항목은 「비 APK」로 표시해, 시나리오가 겹친 뒤 약한 모델이 둘 중 하나를 고르는 일을 피해야 합니다.
func TestReaRoutingCoexistsWithMobileRouting(t *testing.T) {
	for _, want := range []string{
		`Skill("binary-mobile-reversing")`,
		`Skill("apk-reverse")`,
		"非 APK",
	} {
		if !strings.Contains(skillRoutingGuidance, want) {
			t.Errorf("skillRoutingGuidance 缺少 %q（rea 与移动端技能的边界被破坏）", want)
		}
	}
}
