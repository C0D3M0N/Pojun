package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
)

// telegramTextLimit은 Telegram sendMessage의 text 필드 상한(문자 수)입니다.
const telegramTextLimit = 4096

// telegramChannel은 Telegram Bot API를 구현한다.
//
// 플랫폼 특성:
//   - 인증은 전부 URL path 안에 있음(/bot<token>/sendMessage), 서명 추가 불필요.
//   - MarkdownV2 대신 HTML 파싱 모드 사용: MarkdownV2는 `_*[]()~`>#+-=|{}.!` 이스케이프를 요구함
//     총 18자이며, 하나라도 빠지면 메시지 전체가 거부됩니다; HTML은 & < > 세 개만 이스케이프하면 됩니다.
//   - 비즈니스 오류도 HTTP 200 안에 숨어 있으므로 ok 필드로 판단합니다.
type telegramChannel struct{}

func (telegramChannel) Kind() string { return KindTelegram }

// Telegram 1:1 채팅은 약 1건/초, 그룹은 20건/분입니다. 보수적인 값을 사용합니다.
func (telegramChannel) DefaultRatePerMin() int { return 20 }

// Bot Token은 완전한 자격 증명이고, chat_id는 수신자일 뿐 비밀은 아니다(Token 없이 chat_id만으로는 메시지를 보낼 수 없다).
func (telegramChannel) SecretKeys() []string { return []string{"bot_token"} }

// base_url은 Token이 어느 API 엔드포인트(예: 자체 리버스 프록시)로 전송되는지 결정하며, 이를 바꾸면 Token을 다시 명시해야 합니다.
func (telegramChannel) DestinationKeys() []string { return []string{"base_url"} }

func (telegramChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "bot_token") == "" {
		return errors.New("Bot Token이 없습니다")
	}
	if cfgString(cfg, "chat_id") == "" {
		return errors.New("Chat ID 누락")
	}
	if base := cfgString(cfg, "base_url"); base != "" {
		if err := validateHTTPURL(base); err != nil {
			return fmt.Errorf("API 주소가 유효하지 않음: %w", err)
		}
	}
	return nil
}

func (c telegramChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := telegramEndpoint(cfg)
	if err != nil {
		return 0, Permanent(err)
	}
	text, kept := telegramHTML(m)
	payload := map[string]any{
		"chat_id":                  cfgString(cfg, "chat_id"),
		"text":                     text,
		"parse_mode":               "HTML",
		"disable_web_page_preview": false,
	}
	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		OK          bool   `json:"ok"`
		ErrorCode   int    `json:"error_code"`
		Description string `json:"description"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("Telegram 응답 파싱 실패: %w (%s)", err, snippet(raw))
	}
	if res.OK {
		return kept, nil
	}
	// 429는 요청 제한이며, 백오프 후 재시도가 유효합니다; 나머지(400 파라미터 오류, 401 token 오류, 403 차단됨,
	// 404 chat 없음)은 모두 설정 문제이며 재시도로 해결되지 않습니다.
	if res.ErrorCode == 429 {
		return 0, fmt.Errorf("Telegram 속도 제한: %s", res.Description)
	}
	return 0, Permanent(fmt.Errorf("Telegram에서 오류 %d 반환: %s", res.ErrorCode, res.Description))
}

// telegramEndpoint가 sendMessage 주소를 조합한다. base_url이 비어 있으면 공식 API를 사용하며,
// 비어 있지 않으면 자체 구축 Bot API 리버스 프록시에 사용됩니다(국내 네트워크에서 흔한 요구 사항).
func telegramEndpoint(cfg map[string]any) (string, error) {
	base := cfgString(cfg, "base_url")
	if base == "" {
		base = "https://api.telegram.org"
	}
	base = strings.TrimSuffix(base, "/")
	token := cfgString(cfg, "bot_token")
	raw := base + "/bot" + token + "/sendMessage"
	u, err := url.Parse(raw)
	if err != nil {
		// err를 그대로 전달하지 않음: 주소에 Bot Token이 포함되어 있고, 이때 addr조차 다시 표시하면 안 됨.
		return "", fmt.Errorf("API 주소 연결에 실패했습니다 (API 주소: %s)", redactRequestTarget(base))
	}
	return u.String(), nil
}

// telegramHTML은 HTML 본문을 렌더링하고, 본문과 실제 기록된 항목 수를 반환한다(Channel.Send 참조).
func telegramHTML(m Message) (string, int) {
	var b strings.Builder
	b.WriteString("<b>" + telegramEscape(markdownTitle(m)) + "</b>\n")
	if m.Batch {
		// Telegram의 상한은 **문자 수**이므로 패킹도 문자 단위로 계산합니다(runeSize).
		footer := ""
		if m.HomeURL != "" {
			footer = fmt.Sprintf("\n\n<a href=\"%s\">플랫폼에서 전체 보기</a>", telegramEscapeAttr(m.HomeURL))
		}
		kept := packItemCount(m.Items, telegramTextLimit, telegramReservedRunes, footer, runeSize, func(it Item, idx int) string {
			return telegramBatchLine(it, idx+1)
		})
		items := m.Items[:kept]
		b.Reset()
		b.WriteString("<b>" + telegramEscape(telegramBatchTitle(m, items, len(m.Items))) + "</b>")
		for i, it := range items {
			b.WriteString("\n" + telegramEscape(telegramBatchLine(it, i+1)))
		}
		b.WriteString(footer)
		return TruncateHTML(b.String(), telegramTextLimit), kept
	}
	if len(m.Items) == 0 {
		return b.String(), 0
	}
	it := m.Items[0]
	if it.IsStatusChange() {
		b.WriteString(fmt.Sprintf("\n<b>상태 변경</b>: %s → %s",
			telegramEscape(StatusLabel(it.FromStatus)), telegramEscape(StatusLabel(it.ToStatus))))
	}
	if it.VulnClass != "" && it.VulnClass != it.Title() {
		b.WriteString("\n<b>유형</b>：" + telegramEscape(it.VulnClass))
	}
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		b.WriteString("\n<b>자산</b>：" + telegramEscape(a))
	}
	if s := OneLine(it.Summary, maxSummaryRunes); s != "" {
		b.WriteString("\n<b>요약</b>:" + telegramEscape(s))
	}
	if it.DetailURL != "" {
		b.WriteString(fmt.Sprintf("\n\n<a href=\"%s\">상세 보기</a>", telegramEscapeAttr(it.DetailURL)))
	}
	return TruncateHTML(b.String(), telegramTextLimit), 1
}

// telegramReservedRunes는 메시지 제목과 발생할 수 있는 잘림 안내에 예약됩니다(문자 기준).
const telegramReservedRunes = 160

// telegramBatchLine은 요약에서 한 항목을 렌더링합니다(이스케이프되지 않으며, 호출자가 일괄 이스케이프합니다).
func telegramBatchLine(it Item, idx int) string {
	if a := assetLine(it.Assets, maxAssetsShown); a != "" {
		return fmt.Sprintf("%d. %s · %s — %s", idx, SeverityLabel(it.Severity), it.Title(), a)
	}
	return fmt.Sprintf("%d. %s · %s", idx, SeverityLabel(it.Severity), it.Title())
}

// telegramBatchTitle은 요약 메시지의 제목 줄을 렌더링합니다. 개수는 **이 항목에 실제로 포함된** 개수를 사용하며,
// 이번 배치의 총수가 아니라—그렇지 않으면 독자는 메시지 헤더에 적힌 숫자가 전부라고 오해할 수 있습니다.
func telegramBatchTitle(m Message, items []Item, total int) string {
	title := fmt.Sprintf("취약점 요약 · 총 %d건", total)
	if extra := total - len(items); extra > 0 {
		title += fmt.Sprintf("(앞 %d개 표시, 나머지 %d개는 다음에서 계속)", len(items), extra)
	}
	if m.WindowMinutes > 0 {
		title = fmt.Sprintf("최근 %d분 · %s", m.WindowMinutes, title)
	}
	return title
}

// telegramEscape는 HTML 텍스트 내용을 이스케이프합니다.
// Telegram은 이 세 가지 엔터티만 인식하므로, 이스케이프 후 &amp; 등 기존 엔터티는 두 번 이스케이프된다—이것이 바로
// 기대 동작: 표시하려는 것은 원시 문자이며, 사용자가 HTML을 주입하게 하는 것이 아니다.
func telegramEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	return s
}

// telegramEscapeAttr은 HTML 속성 값을 이스케이프합니다. 텍스트 이스케이프 외에 따옴표도 처리해야 합니다—
// URL에 따옴표가 있으면 href 속성이 일찍 닫혀 뒤 내용이 주입 지점이 됩니다.
func telegramEscapeAttr(s string) string {
	s = telegramEscape(s)
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}
