package server

import (
	"net/url"
	"strings"
)

// attachmentDisposition은 구형 클라이언트가 파싱할 수 있고 중국어 이름을 올바르게 전달할 수 있는
// Content-Disposition 헤더. filename=에는 ASCII 폴백 값만 넣습니다(비 ASCII는 _로 변환),
// 원래 이름은 RFC 5987의 filename*(UTF-8 퍼센트 인코딩)을 사용해 다운로드 이름이 깨져 표시되지 않도록 합니다.
func attachmentDisposition(name string) string {
	if name == "" {
		name = "download"
	}
	ascii := strings.Map(func(r rune) rune {
		if r < 0x20 || r > 0x7e || r == '"' || r == '\\' {
			return '_'
		}
		return r
	}, name)
	if ascii == "" || ascii == "_" {
		ascii = "download"
	}
	if ascii == name {
		return `attachment; filename="` + ascii + `"`
	}
	return `attachment; filename="` + ascii + `"; filename*=UTF-8''` + url.PathEscape(name)
}
