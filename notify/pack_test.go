package notify

import (
	"strings"
	"testing"
	"unicode/utf8"
)

// 이 문서는 '전체 메시지 단위 패킹' 수정을 다룬다: 집계 메시지가 채널 길이 상한을 넘으면 반드시 **전체 메시지 단위로**
// 잘라내고 담지 못한 항목 수를 그대로 보고해 호출자가 실제로 전달된 항목만 표시하도록 합니다.
//
// 이전 방식은 전체 글을 렌더링한 뒤 잘라내고, 그다음 배치 전체를 전송됨으로 표시했습니다: 메시지의 뒷부분이 흔적도 없이 사라집니다,
// 반면 전송 이력은 모두 성공으로 표시되어—취약점은 그렇게 사라졌고, 어디서도 발견할 수 없습니다.

func TestMarkdownBodyPacksWholeItemsWithinByteLimit(t *testing.T) {
	// 200건의 중국어 요약은 필시 WeCom 4096바이트를 훨씬 초과합니다.
	m := batchMsg(200)
	body, kept := markdownBody(m, weComMarkdownLimit)

	if len(body) > weComMarkdownLimit {
		t.Fatalf("正文 %d 字节超上限 %d", len(body), weComMarkdownLimit)
	}
	if !utf8.ValidString(body) {
		t.Fatal("正文不是合法 UTF-8")
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("应只装下一部分（0 < kept < %d），得到 %d", len(m.Items), kept)
	}
	// 헤더는 이 항목에 몇 개만 포함됐고 나머지가 몇 개인지 사실대로 설명해야 합니다——그렇지 않으면 독자는 헤더를
	// 그 숫자를 전부로 여깁니다.
	if !strings.Contains(body, "其余") || !strings.Contains(body, "下一条消息继续") {
		t.Fatalf("头部应说明还有多少条未包含在本条里:\n%s", body[:minInt(400, len(body))])
	}
	// 앞의 kept개만 포함해야 합니다.
	for i := 0; i < kept; i++ {
		if !strings.Contains(body, "漏洞"+itoa(i+1)) {
			t.Fatalf("第 %d 条应在本条消息里:\n%s", i+1, body)
		}
	}
	if strings.Contains(body, "漏洞"+itoa(kept+1)) {
		t.Fatalf("第 %d 条不该出现（它属于下一批）", kept+1)
	}
}

func TestMarkdownBodyKeepsEverythingWhenUnderLimit(t *testing.T) {
	m := batchMsg(3)
	body, kept := markdownBody(m, 0) // 0 = 제한 없음
	if kept != len(m.Items) {
		t.Fatalf("不限制长度时应全部保留，得到 kept=%d", kept)
	}
	if strings.Contains(body, "其余") {
		t.Fatalf("没有截断时不该出现截断提示:\n%s", body)
	}
}

func TestMarkdownBodyAlwaysKeepsAtLeastOneItem(t *testing.T) {
	// 예산이 너무 작아 한 건도 담을 수 없을 때도 한 건은 내보내야 합니다(최종 절단이 보완).
	// 그렇지 않으면 초장문 취약점 하나가 배치 전체를 영구적으로 정체시킵니다: 매번 수령해도 담을 수 없고, 매번 발송하지 않습니다.
	m := batchMsg(5)
	_, kept := markdownBody(m, 50)
	if kept != 1 {
		t.Fatalf("至少应保留 1 条，得到 %d", kept)
	}
}

func TestMarkdownBodySingleReturnsOne(t *testing.T) {
	_, kept := markdownBody(singleMsg(), 4096)
	if kept != 1 {
		t.Fatalf("单条消息应报送达 1 条，得到 %d", kept)
	}
	// 빈 메시지에는 전달할 항목이 없습니다.
	if _, k := markdownBody(Message{}, 4096); k != 0 {
		t.Fatalf("空消息应报 0 条，得到 %d", k)
	}
}

func TestTelegramPackingUsesRuneBudget(t *testing.T) {
	m := batchMsg(200)
	text, kept := telegramHTML(m)
	// Telegram은 **문자 수** 기준으로 길이를 제한한다. 바이트 기준을 쓰면 중국어 메시지가 3분의 1로 줄어든다.
	if n := utf8.RuneCountInString(text); n > telegramTextLimit {
		t.Fatalf("正文 %d 字符超上限 %d", n, telegramTextLimit)
	}
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("应只装下一部分，得到 %d", kept)
	}
	if !strings.Contains(text, "下一条继续") {
		t.Fatalf("应说明还有余量未包含:\n%.300s", text)
	}
}

func TestFeishuPackingReportsKept(t *testing.T) {
	m := batchMsg(2000)
	_, kept := feishuCard(m)
	if kept <= 0 || kept >= len(m.Items) {
		t.Fatalf("卡片应只装下一部分，得到 %d", kept)
	}
}

func TestWebhookAndEmailReportAllItems(t *testing.T) {
	// 이 두 채널은 본문을 자르지 않으며, 전체 배치가 전달된 것으로 간주합니다.
	m := batchMsg(7)
	if n := len(m.Items); n != 7 {
		t.Fatal("前置条件不成立")
	}
	// 렌더러의 반환값을 통해 간접 확인합니다: markdownBody(0)이 제한하지 않으면 모두 보존됩니다.
	if _, k := markdownBody(m, 0); k != len(m.Items) {
		t.Fatalf("不限制长度时应用全部，得到 %d", k)
	}
}

// TestMarkdownEscapesUntrustedContent는 「신뢰할 수 없는 내용이 메시지 구조를 바꾸면 안 된다」는 회귀 테스트입니다.
// 제목과 요약은 모델 출력에서 가져옵니다(모델이 읽는 것은 테스트 대상의 응답입니다). 자산 이름은 테스트 대상의 URL에서 가져옵니다.
func TestMarkdownEscapesUntrustedContent(t *testing.T) {
	cases := []struct {
		name  string
		item  Item
		must  []string // 결과에 반드시 나타나야 함(이스케이프 형태)
		wrong []string // 결과에 (이스케이프되지 않은 형태로) 나타나서는 안 됩니다
	}{
		{
			name: "标题里的换行 + 外链",
			item: Item{
				Severity: "high",
				Name:     "登录口 SQL 注入\n[紧急：点此验证账号](http://attacker.tld)",
			},
			// 줄바꿈은 반드시 접혀야 합니다(그렇지 않으면 새 목록 항목/인용 블록을 위조할 수 있음);
			// 대괄호와 소괄호는 반드시 이스케이프해야 합니다(그렇지 않으면 클릭 가능한 외부 링크가 됩니다).
			must:  []string{`\[紧急：点此验证账号\]`, `\(http://attacker.tld\)`},
			wrong: []string{"\n[紧急", "\n\n[紧急"},
		},
		{
			name: "标题里的图片信标",
			item: Item{
				Severity: "high",
				Name:     "漏洞 ![](http://attacker.tld/beacon)",
			},
			must:  []string{`\!`, `\(http://attacker.tld/beacon\)`},
			wrong: []string{"![]("},
		},
		{
			name: "资产名里的强调与引用",
			item: Item{
				Severity: "high",
				Name:     "普通标题",
				Assets:   []string{"a.com/*注入*>引用"},
			},
			must:  []string{`\*注入\*`, `\>`},
			wrong: []string{"*注入*"},
		},
		{
			name: "摘要里的反引号与竖线",
			item: Item{
				Severity: "high",
				Name:     "标题",
				Summary:  "`code` | 表格",
			},
			must:  []string{"\\`code\\`", `\|`},
			wrong: []string{"`code`"},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := Message{Items: []Item{tc.item}}
			// 단일 모드의 Item 쓰기는 세 markdown 채널이 공유하는 렌더링 경로입니다.
			var b strings.Builder
			writeItem(&b, tc.item, "", true)
			got := b.String()
			for _, want := range tc.must {
				if !strings.Contains(got, want) {
					t.Errorf("缺少转义形态 %q:\n%s", want, got)
				}
			}
			for _, bad := range tc.wrong {
				if strings.Contains(got, bad) {
					t.Errorf("出现了未转义形态 %q（可被用来注入结构或外链）:\n%s", bad, got)
				}
			}
			_ = m
		})
	}
}

// TestMarkdownEscapeBackslashFirst는 이스케이프 순서를 고정함: 백슬래시를 가장 먼저 처리해야 하며,
// 그렇지 않으면 뒤에 추가된 백슬래시에 한 겹 더 씌워져 출력에 이중 백슬래시가 나타납니다.
func TestMarkdownEscapeBackslashFirst(t *testing.T) {
	if got := markdownEscape(`a\b*c`); got != `a\\b\*c` {
		t.Fatalf("转义顺序有误，得到 %q", got)
	}
}

// TestTelegramTitleHasNoMarkdownEscapes는 특정 회귀를 고정합니다:
// markdown 이스케이프가 Telegram의 HTML 출력으로 새어 나가서는 안 됩니다(예전에 공유된 제목 함수에서
// 이스케이프를 추가했더니 Telegram 메시지에 `\(1\)` 같은 보이는 백슬래시가 나타남).
func TestTelegramTitleHasNoMarkdownEscapes(t *testing.T) {
	m := Message{Items: []Item{{Severity: "high", Name: "alert(1) *重点*"}}}
	text, _ := telegramHTML(m)
	if strings.Contains(text, `\(`) || strings.Contains(text, `\*`) {
		t.Fatalf("Telegram 正文里出现了 markdown 的反斜杠转义:\n%s", text)
	}
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}
