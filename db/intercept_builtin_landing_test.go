package db

import (
	"testing"
)

// 실제 DB 검증: seed + 마이그레이션 후 내장 규칙의 **DB 내** 실제 상태.
//
// 이 테스트는 '새로 설치한 뒤 규칙이 어떤 모습인지'의 직접 증거입니다—위의 분류 테스트가 단언하는 것은
// 코드 내 정의 테이블이며, 이 어서션은 **DB에 저장된 후의 결과**를 검사합니다. 둘이 불일치하면 seed 또는
// 마이그레이션에 문제가 생겼습니다(예: 인자 순서가 어긋나 pattern이 빈 문자열로 기록됨).
//
// 실제 PG가 필요하다(DB가 없으면 다른 db 테스트와 함께 skip한다).
func TestSeededBuiltinRulesLandInDatabase(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	rules, err := d.ListInterceptRules()
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]InterceptRule{}
	for _, r := range rules {
		byName[r.Name] = r
	}

	// 각 내장 규칙은 반드시 DB에 저장되어야 하며, 동작/타임아웃이 정의 표와 일치해야 합니다.
	for _, def := range builtinInterceptRules {
		got, ok := byName[def.name]
		if !ok {
			t.Errorf("内置规则 %q 未落库", def.name)
			continue
		}
		if got.Action != def.action {
			t.Errorf("规则 %q 落库 action=%q，应为 %q", def.name, got.Action, def.action)
		}
		if got.TimeoutEnabled != def.timeoutEnabled {
			t.Errorf("规则 %q 落库 timeout_enabled=%v，应为 %v",
				def.name, got.TimeoutEnabled, def.timeoutEnabled)
		}
		if got.TimeoutSeconds != def.timeoutSeconds {
			t.Errorf("规则 %q 落库 timeout_seconds=%d，应为 %d",
				def.name, got.TimeoutSeconds, def.timeoutSeconds)
		}
		if got.TimeoutAction != def.timeoutAction {
			t.Errorf("规则 %q 落库 timeout_action=%q，应为 %q",
				def.name, got.TimeoutAction, def.timeoutAction)
		}
		// pattern도 빈 문자열일 수 없습니다—매개변수 오배치 같은 버그가 바로 빈 문자열로 써서 생깁니다.
		if got.Pattern == "" {
			t.Errorf("规则 %q 落库后 pattern 为空", def.name)
		}
	}

	// 명시적 금지 / 판단 / 수동 확인 세 유형 모두 라이브러리에 실제 항목이 있어야 합니다(v0.3.87부터 ask 복구).
	counts := map[string]int{}
	for _, r := range rules {
		for _, def := range builtinInterceptRules {
			if def.name == r.Name {
				counts[def.class]++
				break
			}
		}
	}
	for _, class := range []string{classHardDeny, classJudge, classAsk} {
		if counts[class] == 0 {
			t.Errorf("库里没有分类 %q 的内置规则", class)
		}
	}
	t.Logf("落库的内置规则分类统计: 明令禁止=%d 研判=%d 人工确认=%d",
		counts[classHardDeny], counts[classJudge], counts[classAsk])
}

// 업그레이드 경로 회귀: v0.3.86 신규 설치(v4 flag 설정됨, 규칙은 디렉터리에서 제거됨) → v0.3.87
// 업그레이드——V4 seed는 「시작/정지 재연결 수신기」 규칙을 이름별로 다시 시딩해야 합니다(Kali 실측 결함).
// 여기서 해당 시퀀스를 모의함: flag 설정 → 규칙 행 삭제 → V4 seed 실행 → 규칙 복원 단언.
func TestListenerRuleRepairedOnUpgrade(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Fatal(err)
	}
	flag := "intercept_default_rules_v4_listener"
	if err := d.SetSetting(flag, "done"); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`DELETE FROM intercept_rules WHERE name=$1`, "[内置] 启停回连接收器"); err != nil {
		t.Fatal(err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		t.Fatal(err)
	}
	var action string
	err = d.QueryRow(`SELECT action FROM intercept_rules WHERE name=$1`, "[内置] 启停回连接收器").Scan(&action)
	if err != nil {
		t.Fatalf("升级后 listener 规则应被补种: %v", err)
	}
	if action != "ask" {
		t.Fatalf("listener 规则 action=%q，应为 ask", action)
	}
}
