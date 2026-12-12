package notify

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"time"
)

// dingTalkChannel은 DingTalk 사용자 지정 봇을 구현합니다.
//
// 플랫폼 특성(여기서의 구현 선택을 결정함):
//   - 단일 봇은 분당 20건으로 제한되며, 초과분은 조용히 폐기됨(HTTP는 여전히 200일 수 있음),
//     따라서 레이트 리밋은 클라이언트에서 해야 한다. DefaultRatePerMin 참고.
//   - 보안 설정 세 가지 중 택일: 서명 / 사용자 지정 키워드 / IP 화이트리스트. 서명은 유일하게 의존하지 않는
//     메시지 내용 방식이라 서명 추가만 지원합니다(세 가지 모두 끈 순수 webhook도 지원).
//   - 성공/실패 모두 HTTP 200을 반환하고 body의 errcode로 구분 — errcode를 확인하지 않음
//     전달 실패를 성공으로 기록합니다.
type dingTalkChannel struct{}

func (dingTalkChannel) Kind() string { return KindDingTalk }

func (dingTalkChannel) DefaultRatePerMin() int { return 20 }

// 딩톡의 Webhook 주소에 access_token이 포함되어 있고 그 자체가 자격 증명이므로 전체를 마스킹합니다.
func (dingTalkChannel) SecretKeys() []string { return []string{"webhook", "secret"} }

// 대상은 DingTalk의 Webhook 주소 자체입니다; 주소를 변경할 때는 새 주소에 대해 서명 키를 다시 명시해야 합니다.
func (dingTalkChannel) DestinationKeys() []string { return []string{"webhook"} }

func (dingTalkChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook 주소 누락")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 주소가 유효하지 않습니다: %w", err)
	}
	return nil
}

// Send는 메시지를 한 번 전달합니다. 회신 링크가 있고 단일 건일 때는 ActionCard(버튼 포함)를 사용하고, 그렇지 않으면 markdown을 사용합니다.
func (c dingTalkChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	hook := cfgString(cfg, "webhook")
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	endpoint, err := dingTalkSignedURL(hook, cfgString(cfg, "secret"), time.Now())
	if err != nil {
		return 0, Permanent(err)
	}

	title := markdownTitle(m)
	// DingTalk markdown 본문에는 명확한 바이트 상한이 없지만, 증거 필드가 비정상적으로 팽창하지 않도록 여전히 상한 보호를 합니다.
	text, kept := markdownBody(m, 20000)

	var payload any
	if !m.Batch && len(m.Items) == 1 && m.Items[0].DetailURL != "" {
		payload = map[string]any{
			"msgtype": "actionCard",
			"actionCard": map[string]any{
				"title":          title,
				"text":           text,
				"btnOrientation": "0",
				"singleTitle":    "상세 보기",
				"singleURL":      m.Items[0].DetailURL,
			},
		}
	} else {
		payload = map[string]any{
			"msgtype":  "markdown",
			"markdown": map[string]any{"title": title, "text": text},
		}
	}

	raw, err := doJSON(ctx, "POST", endpoint, nil, payload)
	if err != nil {
		return 0, err
	}
	// 딩톡은 비즈니스 오류를 200 응답 안에 숨깁니다.
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("DingTalk 응답 파싱 실패: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 301000은 서명 검증 실패, 310000은 키워드 불일치—둘 다 설정 오류,
		// 재시도는 자동 복구되지 않습니다.
		return 0, Permanent(fmt.Errorf("딩톡 오류 반환 %d: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}

// dingTalkSignedURL은 공식 서명 규칙에 따라 webhook에 timestamp와 sign 파라미터를 추가한다.
//
// 규칙: 서명 대상 문자열 = timestamp + "\n" + secret, HMAC-SHA256의 **키도 secret**입니다,
// 결과는 base64 후 URL 인코딩됩니다. timestamp는 밀리초입니다. secret이 비어 있으면 그대로 반환하며,
// 서명이 켜지지 않은 봇을 지원하기 위함입니다.
func dingTalkSignedURL(hook, secret string, now time.Time) (string, error) {
	if secret == "" {
		return hook, nil
	}
	ts := strconv.FormatInt(now.UnixMilli(), 10)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "\n" + secret))
	sign := base64.StdEncoding.EncodeToString(mac.Sum(nil))

	u, err := url.Parse(hook)
	if err != nil {
		// err를 그대로 전달하지 않습니다: url.Parse 오류 텍스트에 전체 주소(access_token 포함)가 들어 있습니다.
		return "", fmt.Errorf("Webhook 주소 파싱 실패: %s", redactRequestTarget(hook))
	}
	q := u.Query()
	q.Set("timestamp", ts)
	q.Set("sign", sign)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// validateHTTPURL은 주소가 사용 가능하고 프로토콜이 지원되는지 검증하며, 리터럴 IP 대상에 대해 내부망 판단을 수행한다.
//
// 두 가지 유의점:
//
//  1. **오류 메시지는 반드시 마스킹해야 합니다**. url.Parse 자체는 *url.Error를 반환하며, 그 Error()에는
//     **전체 원본 주소**이며, 이 기능에서 이들 업체의 주소에는 자격 증명이 포함되어 있습니다(딩톡 access_token,
//     WeCom key, Telegram의 bot token, Feishu hook id). 예전에는 여기서 바로 `return err`,
//     그리하여 '주소 형식이 잘못됨' 오류가 자격 증명을 유출시켜 테스트 인터페이스의 400 응답으로 흘러가고,
//     매 전달마다 DB에 기록되는 last_error, 서버 로그 및 전달 이력 인터페이스.
//
//  2. **리터럴 IP는 바로 내부망으로 판정**, 도메인은 다이얼 단계에서 판정하도록 남김(blockInternalDial이 최종
//     적용 지점이며 DNS 리바인딩도 커버한다). 여기서 한 번 하는 것은 설정 저장 시 바로 힌트를 얻기 위해서다,
//     첫 전달 실패를 기다리는 대신.
//
// 프로토콜 제한은 방어적이다: file:///gopher:// 같은 것은 http.Client가 예상치 못한 결과를 만들 수 있다
// 동작(이미 scheme 검사에 의해 차단되었지만, 이 부분을 허용할 이유가 없음).
func validateHTTPURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("주소를 확인할 수 없습니다(%s)", redactRequestTarget(raw))
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("http/https만 지원하며, %q을(를) 수신했습니다", u.Scheme)
	}
	if u.Host == "" {
		return errors.New("호스트 이름 누락")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && isBlockedDialIP(ip) && !allowLocalTargets() {
		return fmt.Errorf("로컬/링크 로컬 주소 %s로의 전송을 거부합니다(로컬 서비스로 꼭 전송해야 하는 경우 %s=1로 설정하세요)", ip, AllowLocalTargetsEnv)
	}
	return nil
}
