package report

import (
	"strings"
	"unicode/utf8"
)

// cleanText는 모든 출처의 텍스트를 UTF-8 산출물(Markdown / OOXML)에 안전하게 기록할 수 있게 합니다:
//   - 잘못된 UTF-8 바이트 시퀀스는 U+FFFD로 대체해, 다운스트림에서 인코딩을 추측할 때 전체가 깨지는 것을 방지;
//   - XML 1.0에서 허용하지 않는 제어 문자(\x00-\x08, \x0B, \x0C, \x0E-\x1F, \x7F)를 제거하고,
//     그렇지 않으면 Word가 「내용에 문제가 있음」 경고를 표시하거나 글자를 조용히 누락합니다.
//
// 탭/줄바꿈/캐리지 리턴 보존. 멱등.
func cleanText(s string) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "\uFFFD")
	}
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\t' || r == '\n' || r == '\r':
			return r
		case r < 0x20 || r == 0x7f:
			return -1
		}
		return r
	}, s)
}

// truncateUTF8은 s를 maxBytes 바이트를 넘지 않도록 자르며, 멀티바이트 문자를 끊지 않습니다.
// 바이트 단위로 자르면 한자의 UTF-8 시퀀스가 둘로 쪼개져 잘못된 UTF-8이 되며—zip은 따라서
// UTF-8 플래그를 두지 않으면 Windows/WinRAR는 CP437/GBK로 디코딩되어 글자가 깨짐(실측 86/192건 매칭).
func truncateUTF8(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}
