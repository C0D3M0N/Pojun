package server

import "testing"

// 규칙의 timeout_action은 allow|deny로 검증되어야 합니다.
//
// 2026-10-22부터 규칙의 timeout_enabled/seconds/action이 **실제로 적용**됨(규칙
// 자체 선언이 전역 judge 설정보다 우선합니다). 이로써 timeout_action은 "DB에 저장된 하나의
// 문자열」이 「타임아웃 후 통과시킬지 거부할지 결정하는 실제 스위치」로 —
// `dec.TimeoutAction == "allow"` 판정은 "allow"가 아닌 모든 값을 거부로 간주합니다,
// 그런데 화면에는 그 엉망으로 쓴 문자열이 표시됩니다. 사용자는 「시간 초과 후 → 대충 써넣은 값」을 보지만, 실제로는
// 동작은 「거부」인데, 맞지 않습니다.
func TestValidateInterceptRuleReqTimeoutAction(t *testing.T) {
	base := interceptRuleReq{
		Name:           "测试规则",
		MatchTarget:    "tool_input",
		MatchType:      "regex",
		Pattern:        "abc",
		Action:         "judge",
		Message:        "x",
		TimeoutEnabled: true,
		TimeoutSeconds: 90,
	}

	cases := []struct {
		name    string
		action  string
		wantErr bool
	}{
		{"allow 合法", "allow", false},
		{"deny 合法", "deny", false},
		{"空串非法", "", true},
		{"乱写非法", "maybe", true},
		{"大小写不同非法", "ALLOW", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			req := base
			req.TimeoutAction = c.action
			err := validateInterceptRuleReq(req)
			if c.wantErr && err == nil {
				t.Errorf("timeout_action=%q 应报错，实际通过了", c.action)
			}
			if !c.wantErr && err != nil {
				t.Errorf("timeout_action=%q 不该报错: %v", c.action, err)
			}
		})
	}
}

// 타임아웃을 활성화할 때 timeout_seconds는 양수여야 합니다——0이면 HandleAsk가 「60s 기본값」을 사용합니다.
// 의 암시적 경로, UI에는 0으로 표시되지만 실제는 60이라 일치하지 않습니다.
func TestValidateInterceptRuleReqTimeoutSeconds(t *testing.T) {
	req := interceptRuleReq{
		Name:           "测试规则",
		MatchTarget:    "tool_input",
		MatchType:      "regex",
		Pattern:        "abc",
		Action:         "judge",
		Message:        "x",
		TimeoutEnabled: true,
		TimeoutSeconds: 0,
		TimeoutAction:  "allow",
	}
	if err := validateInterceptRuleReq(req); err == nil {
		t.Error("启用超时时 timeout_seconds=0 应报错")
	}

	// 타임아웃이 비활성화된 경우 seconds가 0인 것은 허용됩니다(그때는 적용되지 않음).
	req.TimeoutEnabled = false
	if err := validateInterceptRuleReq(req); err != nil {
		t.Errorf("未启用超时时不应因 seconds=0 报错: %v", err)
	}
}
