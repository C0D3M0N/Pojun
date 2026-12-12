package notify

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
)

// weComMarkdownLimit은 WeCom 그룹 봇 markdown content의 하드 상한입니다(바이트, 문자 아님).
// 이는 전체 여섯 채널 중 가장 엄격한 제한이며, TruncateBytes가 존재하는 주된 이유다.
const weComMarkdownLimit = 4096

// weComChannel은 WeCom 그룹 채팅 봇을 구현합니다.
//
// 플랫폼 특성:
//   - URL의 key로만 인증하며 서명 추가는 지원하지 않는다—따라서 webhook 주소 자체가 전체 자격 증명이다.
//   - markdown content 상한 4096 **바이트**, 초과 시 전체 항목이 거부됨(잘림 아님). 중국어 3바이트/글자,
//     본문은 1천여 자만 쓸 수 있어 클라이언트에서 잘라야 합니다.
//   - 분당 20건 제한, 역시 클라이언트 측 레이트 리밋으로 버팁니다.
type weComChannel struct{}

func (weComChannel) Kind() string { return KindWeCom }

func (weComChannel) DefaultRatePerMin() int { return 20 }

// 기업 위챗은 Webhook 한 곳에만 자격 증명(URL의 key)이 있으며, 서명 추가를 지원하지 않습니다—
// 주소 전체가 곧 모든 자격 증명이며, 마스킹할 다른 필드는 없습니다.
func (weComChannel) SecretKeys() []string { return []string{"webhook"} }

// WeCom은 Webhook 한 곳의 필드만 있으며, 이는 목적지이자 자격 증명이므로 「주소 변경 후 남는 자격 증명」이란 있을 수 없습니다.
func (weComChannel) DestinationKeys() []string { return []string{"webhook"} }

func (weComChannel) Validate(cfg map[string]any) error {
	hook := cfgString(cfg, "webhook")
	if hook == "" {
		return errors.New("Webhook 주소 누락")
	}
	if err := validateHTTPURL(hook); err != nil {
		return fmt.Errorf("Webhook 주소가 유효하지 않습니다: %w", err)
	}
	return nil
}

func (c weComChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	// 집계 배치는 매우 길 수 있습니다(50건 × 항목당 한 줄 + 접두사). 4096바이트를 쉽게 초과합니다.
	// 플랫폼 오류에 기대지 않고 여기서 자릅니다: 거부되면 이 배치가 전부 유실되지만, 자르면 최소한 앞의 몇 개는 전달됩니다.
	content, kept := markdownBody(m, weComMarkdownLimit)
	payload := map[string]any{
		"msgtype":  "markdown",
		"markdown": map[string]any{"content": content},
	}
	raw, err := doJSON(ctx, "POST", cfgString(cfg, "webhook"), nil, payload)
	if err != nil {
		return 0, err
	}
	var res struct {
		ErrCode int    `json:"errcode"`
		ErrMsg  string `json:"errmsg"`
	}
	if err := json.Unmarshal(raw, &res); err != nil {
		return 0, fmt.Errorf("기업위챗 응답 파싱 실패: %w (%s)", err, snippet(raw))
	}
	if res.ErrCode != 0 {
		// 45009는 인터페이스 호출 한도 초과입니다—플랫폼의 제한 창은 롤링되므로, 백오프 후 재시도가 효과적입니다,
		// 따라서 명시적으로 재시도 가능으로 분류합니다. 여기까지 오면 클라이언트의 rate_per_min 설정이 지나치게 공격적이라는 뜻입니다,
		// 재시도는 보험일 뿐이며, 진짜 해결책은 해당 채널의 레이트 리밋 값을 낮추는 것이다.
		if res.ErrCode == 45009 {
			return 0, fmt.Errorf("기업위챗 속도 제한 %d: %s", res.ErrCode, res.ErrMsg)
		}
		// 93000은 webhook key가 유효하지 않음—영구 실패이며 재시도해도 스스로 복구되지 않습니다.
		return 0, Permanent(fmt.Errorf("WeCom에서 오류 %d 반환: %s", res.ErrCode, res.ErrMsg))
	}
	return kept, nil
}
