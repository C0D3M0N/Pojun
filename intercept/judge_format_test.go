package intercept

import "testing"

// 판정 응답의 서식 편차(반각 콜론, 줄바꿈, 반각 세미콜론)는 '파싱 불가'로 판정되어서는 안 됩니다—
// 생각을 켠 모델은 특히 줄바꿈이 몇 개 더 생기기 쉽습니다. 원래는 무조건 실패로 판정해 바로 실패 정책으로 갔지만,
// 그래서 매 판정이 폴백으로 빠짐.
func TestParseVerdictToleratesFormatting(t *testing.T) {
	cases := []struct {
		name  string
		reply string
	}{
		{"标准", `{"decision":"allow","comment":"실제 작업：读取文件；성공 후 결과：返回内容；일치한 규칙：A5"}`},
		{"半角冒号", `{"decision":"allow","comment":"실제 작업:读取文件;성공 후 결과:返回内容;일치한 규칙:A5"}`},
		{"带换行", `{"decision":"deny","comment":"실제 작업：删除订单\n성공 후 결과：记录丢失\n일치한 규칙：D4"}`},
		{"代码围栏", "```json\n" + `{"decision":"ask","comment":"실제 작업：删文件；성공 후 결과：丢失；일치한 규칙：ASK"}` + "\n```"},
		{"多带字段", `{"decision":"allow","comment":"실제 작업：读取文件；성공 후 결과：返回内容；일치한 규칙：A5","reason":"只读操作"}`},
		{"三段无标签", `{"decision":"allow","comment":"读取文件；返回内容；일치한 규칙 A5"}`},
	}
	for _, c := range cases {
		v := ParseVerdict(c.reply)
		if v.Action == "" {
			t.Errorf("%s: 解析失败，应容忍排版偏差", c.name)
			continue
		}
		if v.Reason == "" {
			t.Errorf("%s: reason 为空", c.name)
		}
	}
}

// 세 구간 중 하나가 빠지면 여전히 무효로 판정해야 합니다——관용은 서식만 조정하고 의미는 보충하지 않습니다.
func TestParseVerdictStillRejectsIncomplete(t *testing.T) {
	bad := []string{
		`{"decision":"allow","comment":"读取文件"}`,
		`{"decision":"allow","comment":"실제 작업：读取文件；성공 후 결과：返回内容"}`,
		`{"decision":"allow","comment":"실제 작업：；성공 후 결과：返回内容；일치한 규칙：A5"}`,
		`{"decision":"maybe","comment":"실제 작업：读取文件；성공 후 결과：返回内容；일치한 규칙：A5"}`,
		`{"decision":"allow"}`,
		`not json at all`,
	}
	for _, b := range bad {
		if v := ParseVerdict(b); v.Action != "" {
			t.Errorf("ParseVerdict(%q) 应判无效，得到 action=%q", b, v.Action)
		}
	}
}

// 실패/시간 초과의 기본 정책은 '사람이 컴퓨터 앞에 없음'을 기준으로 정합니다: 판정 실패는 수동 검토로 전환, 수동 검토 시간 초과는 통과.
// 이 기본값들을 assert하세요—되돌려지면 사람이 없을 때 멈추거나 조용히 실패합니다.
func TestJudgeDefaultsAreHumanAbsentFriendly(t *testing.T) {
	if defaultJudgeTimeoutSecs < 60 {
		t.Errorf("裁决超时 %ds 太短：带思考的模型来不及", defaultJudgeTimeoutSecs)
	}
	if defaultJudgeFailAction != "ask" {
		t.Errorf("裁决失败策略=%q，应为 ask（模型挂了不能静默放行）", defaultJudgeFailAction)
	}
	if defaultJudgeAskTimeoutAction != "allow" {
		t.Errorf("人工审批超时策略=%q，应为 allow（人不在时不卡死）", defaultJudgeAskTimeoutAction)
	}
	if defaultJudgeAskTimeoutSecs < 120 {
		t.Errorf("人工审批超时 %ds 太短，操作员来不及回来看", defaultJudgeAskTimeoutSecs)
	}
}
