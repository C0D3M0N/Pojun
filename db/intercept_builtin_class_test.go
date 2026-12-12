package db

import (
	"regexp"
	"testing"
)

// 내장 규칙 테이블과 실제 분기 동작의 일관성.
//
// 이전 테스트(intercept_builtin_rules_test.go)가 단언한 것은 「분류 필드가 맞는지」이며,
// 이 문서가 단언하는 것은 '분류별로 묶은 뒤 각 규칙이 실제로 어느 경로로 가는지'입니다——분류를
// 선언이 검증 가능한 동작이 됨.
//
// 판별 방식: 명시적 금지 유형 적중 → 모델 없이도 판정 가능(action=deny면 바로 차단);
// 판단 유형 적중 → action=judge, 모델에 위임.

// 명시적 금지 유형 규칙이 적중하면 규칙 자체의 action은 반드시 deny여야 합니다 — 모델은 이 경로에서
// 절대 호출되지 않습니다.
func TestHardDenyRulesResolveWithoutModel(t *testing.T) {
	for _, r := range builtinInterceptRules {
		if r.class != classHardDeny {
			continue
		}
		if r.action != "deny" {
			t.Errorf("明令禁止类规则 %q 的 action=%q，模型路径不会被走到（应为 deny）", r.name, r.action)
		}
	}
}

// 판단형 규칙이 일치하면 규칙 자체의 action은 judge여야 함——모델이 호출됩니다.
func TestJudgeRulesRouteToModel(t *testing.T) {
	for _, r := range builtinInterceptRules {
		if r.class != classJudge {
			continue
		}
		if r.action != "judge" {
			t.Errorf("研判类规则 %q 的 action=%q，不会走到模型（应为 judge）", r.name, r.action)
		}
	}
}

// 인간 확인 유형 규칙 적중 시 ask로 처리——모델 판정도, 직접 거부도 아닙니다.
func TestAskRulesRouteToHuman(t *testing.T) {
	for _, r := range builtinInterceptRules {
		if r.class != classAsk {
			continue
		}
		if r.action != "ask" {
			t.Errorf("人工确认类规则 %q 的 action=%q（应为 ask）", r.name, r.action)
		}
	}
}

// 핵심 동작 단언: 동일한 명령이 「명시적 금지」류 규칙에 해당하면 거부되고, 「판단」류에 해당하면
// 규칙일 때 모델로 넘김 — 사용자가 원한 '무엇을 명시적으로 금지하고 무엇을 Agent 판단에 맡길지'가 바로 이것.
func TestSameCommandDifferentRulesDifferentPaths(t *testing.T) {
	byName := builtinRulesByName()

	// rm -rf가 두 규칙에 동시에 나타납니다: 하나는 하드 금지(시스템 핵심 디렉터리 비우기), 하나는 판단용
	// (재귀 강제 삭제 rm -rf). priority DESC, id ASC의 일치 순서에 따라 먼저 매칭된
	// 방향을 결정한다——여기서 두 규칙의 분류가 실제로 다름, 즉 **방향이 다름**을 검증한다.
	hard := byName["[内置] 清空系统关键目录"]
	judge := byName["[内置] 递归强制删除 rm -rf"]
	if hard.class != classHardDeny || judge.class != classJudge {
		t.Fatalf("两条 rm 规则的分类不对：清空=%s 递归=%s", hard.class, judge.class)
	}
	if hard.action != "deny" || judge.action != "judge" {
		t.Fatalf("两条 rm 规则的动作不对：清空=%q 递归=%q", hard.action, judge.action)
	}

	// 두 규칙 모두 rm -rf /etc/*에 매칭될 수 있습니다 —— 분기 방향은 priority에 따라 결정됩니다.
	re := regexp.MustCompile(hard.pattern)
	if !re.MatchString(`rm -rf /etc/*`) {
		t.Error("硬禁规则应匹配 rm -rf /etc/*")
	}
	re2 := regexp.MustCompile(judge.pattern)
	if !re2.MatchString(`rm -rf /etc/*`) {
		t.Error("研判规则应匹配 rm -rf /etc/*")
	}
	// 하드 금지 항목은 priority가 더 높아(100) 실제 저장소에서 먼저 일치하므로 → 바로 거부합니다.
	if hard.priority < judge.priority {
		t.Errorf("硬禁规则的 priority(%d)必须不低于研判规则(%d)，否则走向不确定",
			hard.priority, judge.priority)
	}
}

// 내장 규칙 테이블은 세 경로의 모든 범주를 포함해야 하며, 각 범주는 비어 있으면 안 됨—
// 한 분류가 빠지면 「명시적 금지 vs Agent 판단에 맡김 vs 수동 확인」 중 한쪽이 비어 있다는 뜻.
// (v0.3.87부터 콜백 수신기에 실제 구현이 생겼고, ask 유형 복구에는 내장 규칙이 있습니다.)
func TestBuiltinRuleClassesAreAllPopulated(t *testing.T) {
	counts := map[string]int{}
	for _, r := range builtinInterceptRules {
		counts[r.class]++
	}
	for _, class := range []string{classHardDeny, classJudge, classAsk} {
		if counts[class] == 0 {
			t.Errorf("分类 %q 没有任何内置规则——「明令禁止/交 Agent 研判」有一边是空的", class)
		}
	}
}
