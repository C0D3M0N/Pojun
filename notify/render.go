package notify

import (
	"strings"
	"unicode/utf8"
)

const ellipsis = "…"

// TruncateBytes는 s를 max 바이트를 넘지 않도록 자르고, 결과가 유효한 UTF-8이며 문자를 잘라내지 않도록 보장합니다.
//
// 왜 반드시 문자 경계로 잘라야 하는가: WeCom 그룹 봇의 markdown에는 4096 **바이트** 하드 상한이 있습니다(아니라
// 문자 수), 중국어 한 글자는 3바이트입니다. 바이트 단위로 직접 슬라이스하면 한자를 반으로 잘라 잘못된
// UTF-8——플랫폼 측은 전체를 거부하거나 깨진 네모 상자로 표시합니다. 여기서의 방식은 먼저 예산 위치에서
// 가장 가까운 rune 시작 바이트로 되돌립니다(utf8.RuneStart가 연속 바이트 0b10xxxxxx인지 판정).
//
// max<=0은 제한 없음을 의미한다. 자른 뒤 말줄임표를 덧붙이되, max가 말줄임표를 담을 수 없을 만큼 작은 경우는 제외한다.
func TruncateBytes(s string, max int) string {
	if max <= 0 || len(s) <= max {
		return s
	}
	budget := max - len(ellipsis)
	suffix := ellipsis
	if budget < 0 {
		// max가 말줄임표보다도 짧을 때: 말줄임표를 포기하고 순수하게 잘라내기만 하여, 결과가 오히려 max를 초과하는 것을 방지한다.
		budget = max
		suffix = ""
	}
	cut := budget
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut] + suffix
}

// OneLine은 여러 줄 텍스트를 한 줄로 압축합니다: 모든 공백을 접고 문자 수에 따라 자릅니다.
// IM 메시지의 제목 줄에 사용——요약에는 종종 줄바꿈이 있어 표/제목에 그대로 넣으면 레이아웃이 깨집니다.
// max<=0은 길이를 제한하지 않음을 의미합니다.
func OneLine(s string, max int) string {
	s = strings.Join(strings.Fields(s), " ")
	return TruncateRunes(s, max)
}

// TruncateRunes는 s를 max개 문자(바이트 아님)를 넘지 않도록 자르고, 초과하면 말줄임표를 덧붙입니다.
// max<=0은 제한 없음을 의미한다.
//
// TruncateBytes와의 차이는 플랫폼 기준에 있습니다: WeCom은 바이트 단위로 길이를 제한하고, Telegram은 문자 수로 길이를 제한합니다.
// 잘못된 기준을 쓰면 오류는 나지 않고, 메시지가 예상보다 훨씬 짧게 잘릴 뿐이다(중국어 1자 = 3바이트,
// 바이트 기준으로 4096을 자르면 약 1365자만 남음), 따라서 두 함수 모두 반드시 유지하고 채널별로 선택해 사용해야 한다.
func TruncateRunes(s string, max int) string {
	if max <= 0 {
		return s
	}
	runes := []rune(s)
	if len(runes) <= max {
		return s
	}
	if max <= 1 {
		return string(runes[:max])
	}
	return string(runes[:max-1]) + ellipsis
}

// TruncateHTML은 HTML 조각을 문자 수에 따라 자르며, 반쯤 잘린 태그가 생기지 않도록 보장합니다.
//
// HTML을 직접 문자 단위로 자르면 `<a href="htt` 같은 잘린 태그가 생겨 플랫폼 파서는 둘 중 하나를
// 오류를 내고 전체를 거부하거나, 뒤따르는 본문을 속성 값으로 통째로 삼킵니다. 여기서는 먼저 문자 단위로 잘라내는 방식입니다,
// 그런 다음 끝부분에 닫히지 않은 `<`가 있는지 다시 확인하고, 있으면 그 앞으로 물러난다.
//
// 태그 짝 맞추기(</b> 보완 등)는 하지 않습니다: Telegram의 HTML 파서가 닫히지 않은 태그를 자동으로 닫습니다,
// 반면 직접 균형 맞춤을 구현하려면 속성 내 따옴표, 주석, 자체 닫힘 태그를 처리해야 해 복잡도와 이득이 비례하지 않습니다.
func TruncateHTML(s string, max int) string {
	if max <= 0 || len([]rune(s)) <= max {
		return s
	}
	cut := TruncateRunes(s, max)
	// 꼬리가 `<`로 시작하는 잔여 조각이면(마지막 `<` 뒤에 `>`가 없음), `<` 이전으로 되돌립니다.
	if lt := strings.LastIndex(cut, "<"); lt >= 0 && !strings.Contains(cut[lt:], ">") {
		cut = cut[:lt]
	}
	// 끝부분이 잘린 HTML 엔티티(예: `&amp;`가 `&amp`로 잘림)라면 마찬가지로 되돌려야 함.
	// 엔티티 조각은 엔티티만 인식하는 파서에서 **메시지 전체**가 반려되게 할 수 있습니다—하나가 초과하는
	// 길이 상한 요약 메시지는 흔하니, 그 때문에 알림 전체를 잃을 이유는 없습니다.
	if amp := strings.LastIndex(cut, "&"); amp >= 0 && !strings.Contains(cut[amp:], ";") {
		cut = cut[:amp]
	}
	return cut
}

// packItemCount는 예산 안에 **온전히** 담을 수 있는 항목 수를 계산해, 요약 메시지가 항목 단위로 묶을 수 있게 함.
//
// 왜 전체 글을 렌더링한 뒤 자르지 않고 항목 전체 단위로 처리해야 하는가: 자르면 후반부 항목이 갑자기 사라지고,
// 그러나 해당 전송 기록은 여전히 전달됨으로 표시됩니다—메시지에서도, 전송 이력에서도 알 수 없습니다.
// 취약점이 그대로 사라집니다. 전체 항목으로 패키징한 뒤 설치할 수 없는 항목은 DB에 남아 다음 배치가 됩니다,
// 호출자가 받는 kept는 이 메시지가 실제로 전달된 개수.
//
// 매개변수: maxSize<=0이면 제한 없음; reserve는 메시지 헤더/트레일러에 예약할 양입니다;
// size가 측정을 담당(플랫폼마다 기준이 다름: WeCom/DingTalk은 바이트, Telegram은 문자 수——
// 잘못된 기준을 쓰면 오류가 나지 않고, 중국어 메시지가 상한보다 훨씬 작게 압축될 뿐입니다);
// render는 idx번째 항목을 실제 텍스트로 렌더링하며, 길이는 내용에 따라 달라 추정할 수 없습니다.
//
// 최소 1개 반환(항목이 남아 있는 한). 단일 항목이 극단적으로 길어도 이 항목을 보내야 하며, 호출자의
// 최종 절단 폴백을 둔다. 그렇지 않으면 아주 긴 취약점 하나가 전체 배치를 영원히 막는다.
func packItemCount(items []Item, maxSize, reserve int, footer string, size func(string) int, render func(Item, int) string) int {
	if maxSize <= 0 {
		return len(items)
	}
	budget := maxSize - reserve - size(footer)
	if budget < 0 {
		budget = 0
	}
	used := 0
	for i, it := range items {
		used += size(render(it, i))
		if used > budget && i > 0 {
			return i
		}
	}
	return len(items)
}

// byteSize / runeSize는 packItemCount의 두 가지 계량 기준이며, 호출부에서 혼동을 피하도록 이름을 붙였다
// func(s string) int 클로저가 그대로 나타나며, 그렇지 않으면 어떤 기준을 쓰는지 한눈에 알기 어렵다.
func byteSize(s string) int { return len(s) }
func runeSize(s string) int { return utf8.RuneCountInString(s) }

// assetLine은 자산 목록을 한 줄 표시 텍스트로 렌더링하며, limit개를 초과하면 나머지는 생략하고 총수를 표시.
// 하나의 취약점이 수십 개 자산에 연결될 수 있어, 전부 나열하면 메시지가 넘칩니다.
func assetLine(assets []string, limit int) string {
	if len(assets) == 0 {
		return ""
	}
	if limit <= 0 || len(assets) <= limit {
		return strings.Join(assets, "、")
	}
	return strings.Join(assets[:limit], "、") + " 등 " + itoa(len(assets)) + " 개"
}

// itoa는 strconv.Itoa의 짧은 별칭으로, 표시 텍스트를 이어 붙이는 데만 사용해 곳곳에서 strconv를 import하는 것을 피한다.
func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
