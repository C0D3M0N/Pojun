package report

import "embed"

// 공문서 세 글꼴은 바이너리와 함께 배포되며(go:embed): Word로 내보낼 때 문서에 자동 임베드됩니다(odttf),
// 수신자가 폰트를 설치하지 않아도 GB/T 9704에 따라 올바르게 렌더링된다. 폰트 파일명은 ASCII 사용 — go:embed
// 의 중국어 경로는 크로스 플랫폼 빌드/git 체크아웃 시 신뢰할 수 없음; TTF 내부 family 이름(docx에서 참조됨)
// 仍是 仿宋_GB2312 / 楷体_GB2312 / 方正小标宋_GBK（fc-scan 实测）。
// 저작권 안내: 세 가지 글꼴은 사용자가 제공한 공문 표준 글꼴 패키지이며, 본 플랫폼에서 내보낸 보고서와 함께만 배포됩니다.
//
//go:embed fonts/fangsong_gb2312.ttf fonts/kaiti_gb2312.ttf fonts/fzxiaobiaosong_gbk.ttf
var gongwenFontFS embed.FS

// embedGongwenFonts는 공문 세 글꼴을 문서에 연결한다. 단일 글꼴 로드 실패는 건너뛰기만 하고 오류를 내지 않는다—
// 글꼴이 없으면 '참조 글꼴 이름'으로 폴백(수신자에 글꼴이 설치되어 있으면 여전히 정상), 전체 내보내기가 실패해서는 안 됨.
func embedGongwenFonts(d *Docx) {
	for _, e := range []struct{ name, file string }{
		{"모방송_GB2312", "fonts/fangsong_gb2312.ttf"},
		{"카이체_GB2312", "fonts/kaiti_gb2312.ttf"},
		{"FangZheng XiaoBiaoSong_GBK", "fonts/fzxiaobiaosong_gbk.ttf"},
	} {
		if b, err := gongwenFontFS.ReadFile(e.file); err == nil {
			d.EmbedFont(e.name, b)
		}
	}
}
