// Package report의 docx 하위 모듈: 직접 작성한 최소 OOXML(.docx) 생성기.
// 타사 문서 라이브러리를 도입하지 않음——.docx는 본질적으로 zip + XML이며, 보고서에 필요한 요소(제목 계층/
// 단락/목록/표/페이지네이션)은 짧은 생성기 하나로 커버할 수 있고, 그 대가로: 새 의존성 없음, 단일 바이너리 철학
// 깨지지 않고 출력 구조를 완전히 제어할 수 있습니다(내장 중국어 보고서 템플릿의 글꼴/글자 크기/표 테두리는 모두 styles.xml에 있습니다).
package report

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"fmt"
	"io"
	"strings"
	"time"
)

// Docx는 조립 중인 문서입니다; 메서드는 순서대로 요소를 추가합니다.
type Docx struct {
	buf        bytes.Buffer
	headerText string      // 머리글 텍스트(SetHeaderText; 비어 있음 = 기본 '침투 테스트 보고서')
	fonts      []docxFont  // 포함된 글꼴(EmbedFont; Encode 시 odttf로 난독화해 패키징)
	images     []docxImage // 보고서 삽입 이미지(Image; Encode 시 word/media에 패키징)
	// artifactImage는 Markdown의 ![설명](artifact:<id>)를 파싱합니다(host 주입:
	// 작업 증거 첨부 파일 저장소에서 이미지 바이트와 캡션을 가져옵니다). nil = 인라인 이미지를 지원하지 않습니다.
	artifactImage func(id int64) (data []byte, caption string, ok bool)
}

// docxFont: 포함할 글꼴 하나 — OOXML 글꼴 이름 + TTF 원시 바이트.
type docxFont struct {
	name string
	ttf  []byte
}

// EmbedFont는 TTF 하나를 문서에 등록하고, Encode 시 난독화해 패키징한다. 공문서 세 글꼴
// （仿宋_GB2312/楷体_GB2312/方正小标宋_GBK）在新版 Windows、Linux 均不自带，
// 임베드하지 않으면 Word가 조용히 fallback해 SimSun이 됩니다—행 상자와 글리프가 모두 바뀝니다(사용자 실측 「줄 간격이 전부 맞지 않음」
// 의 나머지 절반의 근본 원인). 임베드 후 수신자는 글꼴을 설치하지 않고도 그대로 렌더링할 수 있습니다.
func (d *Docx) EmbedFont(name string, ttf []byte) {
	d.fonts = append(d.fonts, docxFont{name: name, ttf: ttf})
}

// obfuscateFont는 ECMA-376 odttf 난독화 데이터와 fontKey를 생성: 무작위 GUID, TTF 처음 32
// 바이트와 GUID의 16바이트는 인덱스 15-(i%16)에 따라 역순 순환 XOR합니다(docx4j / OpenXML SDK
// 같은 알고리즘); Word/WPS에서 열면 fontKey로 역해석합니다. 반환되는 fontKey는 {XXXXXXXX-...} 형식입니다.
func obfuscateFont(ttf []byte) (data []byte, key string) {
	var g [16]byte
	_, _ = rand.Read(g[:])
	g[6] = g[6]&0x0f | 0x40 // version 4
	g[8] = g[8]&0x3f | 0x80 // variant 10
	key = fmt.Sprintf("{%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
		g[0], g[1], g[2], g[3], g[4], g[5], g[6], g[7], g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15])
	out := make([]byte, len(ttf))
	copy(out, ttf)
	for i := 0; i < 32 && i < len(out); i++ {
		out[i] ^= g[15-i%16]
	}
	return out, key
}

// NewDocx는 빈 문서를 생성합니다(자동 표지 추가 후의 첫 제목도 호출자가 제어).
func NewDocx() *Docx { return &Docx{} }

// SetArtifactImageResolver는 증거 첨부 이미지 리졸버를 주입합니다(v0.5.0).
func (d *Docx) SetArtifactImageResolver(fn func(id int64) ([]byte, string, bool)) {
	d.artifactImage = fn
}

var xmlEsc = strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")

// esc는 XML을 이스케이프하고 입력을 정리한다: 잘못된 UTF-8과 XML 1.0에서 금지된 제어 문자는 Word를
// "내용에 문제가 있음"을 보고하거나 전체 렌더링이 비정상이면 쓰기 전에 처리해야 합니다(cleanText 참조).
func esc(s string) string { return xmlEsc.Replace(cleanText(s)) }

// H1/H2/H3 제목.
func (d *Docx) H1(text string) { d.heading(text, 1) }
func (d *Docx) H2(text string) { d.heading(text, 2) }
func (d *Docx) H3(text string) { d.heading(text, 3) }

func (d *Docx) heading(text string, level int) {
	fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, level, esc(text))
}

// headingColored는 제목 색상이 있는 제목(심각도 색상 지정: critical 빨강/high 주황/medium 앰버/low 파랑).
func (d *Docx) headingColored(text string, level int, hex string) {
	fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:pStyle w:val="Heading%d"/></w:pPr><w:r><w:rPr><w:color w:val="%s"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, level, hex, esc(text))
}

// H4 4단계 제목(취약점 상세 내 하위 절: 보고서 본문의 ##를 여기로 내리며, 더 이상 평탄화하지 않음).
func (d *Docx) H4(text string) { d.heading(text, 4) }

// Run 리치 텍스트 조각(PRich용).
type Run struct {
	Text string
	Bold bool
	Code bool // 인라인 코드(`x`): Consolas 글꼴로 구분
}

// PRich 리치 텍스트 문단: **굵게** 수준을 지원합니다(Markdown 리치 렌더링 A5의 기반).  여러 문단으로 분할.
func (d *Docx) PRich(text string) {
	for _, line := range strings.Split(text, "\n") {
		d.buf.WriteString(`<w:p>`)
		d.buf.WriteString(runsXML(parseRich(line)))
		d.buf.WriteString(`</w:p>`)
	}
}

// parseRich는 **굵게**에 더해 `인라인 코드`도 지원(Consolas 글꼴로 구분, v0.4.0):
// reporter 본문에 `POST /path`, `totalRows` 표시가 많아 백틱을 그대로 출력하면 읽기 어렵습니다.
func parseRich(line string) []Run {
	var out []Run
	rest := line
	for {
		i := strings.Index(rest, "`")
		if i < 0 {
			break
		}
		if i > 0 {
			out = append(out, parseBold(rest[:i])...)
		}
		rest = rest[i+1:]
		j := strings.Index(rest, "`")
		if j < 0 {
			out = append(out, Run{Text: "`"})
			break
		}
		out = append(out, Run{Text: rest[:j], Code: true})
		rest = rest[j+1:]
	}
	if len(rest) > 0 || len(out) == 0 {
		out = append(out, parseBold(rest)...)
	}
	return out
}

// parseBold는 한 줄을 **bold** 기준으로 Run 시퀀스로 분할. 짝이 맞지 않는 **는 리터럴로 처리.
func parseBold(line string) []Run {
	var runs []Run
	rest := line
	bold := false
	for {
		i := strings.Index(rest, "**")
		if i < 0 {
			break
		}
		if i > 0 {
			runs = append(runs, Run{Text: rest[:i], Bold: bold})
		}
		rest = rest[i+2:]
		bold = !bold
	}
	if rest != "" || len(runs) == 0 {
		runs = append(runs, Run{Text: rest, Bold: bold})
	}
	return runs
}

func runsXML(runs []Run) string {
	var b strings.Builder
	for _, r := range runs {
		var props []string
		if r.Bold {
			props = append(props, "<w:b/>")
		}
		if r.Code {
			props = append(props, `<w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/>`)
		}
		rpr := ""
		if len(props) > 0 {
			rpr = "<w:rPr>" + strings.Join(props, "") + "</w:rPr>"
		}
		fmt.Fprintf(&b, `<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r>`, rpr, esc(r.Text))
	}
	return b.String()
}

// P 본문 단락(\n으로 여러 단락 분할 지원).
func (d *Docx) P(text string) {
	for _, line := range strings.Split(text, "\n") {
		fmt.Fprintf(&d.buf, `<w:p><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, esc(line))
	}
}

// Code 등폭 코드 블록(증거/PoC용): 배경 음영+왼쪽 세로줄, Consolas, 공백 유지.
// 전체를 하나의 단락으로 병합합니다(줄 사이에 w:br 사용) — 줄마다 단락으로 만들면 긴 JSON이 수백 개로 쪼개집니다
// 독립 문단이 시각적으로 한 덩어리로 뒤엉킴(Kali 사용자 실측에서 「전부 한곳에 몰림」의 주된 원인 중 하나).
func (d *Docx) Code(text string) {
	lines := strings.Split(strings.ReplaceAll(text, "\r\n", "\n"), "\n")
	var b strings.Builder
	b.WriteString(`<w:p><w:pPr><w:pStyle w:val="Code"/></w:pPr>`)
	for i, line := range lines {
		if i > 0 {
			b.WriteString(`<w:r><w:br/></w:r>`)
		}
		fmt.Fprintf(&b, `<w:r><w:t xml:space="preserve">%s</w:t></w:r>`, esc(line))
	}
	b.WriteString(`</w:p>`)
	d.buf.WriteString(b.String())
}

// Hei1 공문 1급 제목: 흑체 3호, 첫 줄 2자 들여쓰기(예: 「1. 평가 개요」).
func (d *Docx) Hei1(text string) {
	d.buf.WriteString(fmt.Sprintf(`<w:p><w:pPr><w:pStyle w:val="Heading1"/></w:pPr><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, esc(text)))
}

// Kai2 공문 2급 제목: 카이체 3호, 첫 줄 2자 들여쓰기(예: '(1) 재현 단계').
func (d *Docx) Kai2(text string) {
	d.buf.WriteString(fmt.Sprintf(`<w:p><w:pPr><w:pStyle w:val="Heading2"/></w:pPr><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, esc(text)))
}

// Bullet은 순서 없는 목록 항목입니다.
func (d *Docx) Bullet(text string) {
	// ind firstLine=0: Normal의 공문 첫 줄 들여쓰기를 지우고, 들여쓰기는 numbering 정의에 맡깁니다
	fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr><w:ind w:firstLine="0"/><w:jc w:val="both"/></w:pPr><w:r><w:t xml:space="preserve">%s</w:t></w:r></w:p>`, esc(text))
}

// Table는 헤더가 있는 표입니다. rows와 header의 열 수가 다르면 짧은 쪽 기준으로 채웁니다.
func (d *Docx) Table(header []string, rows [][]string) {
	d.TableFills(header, rows, nil)
}

// TableFills 행 배경색이 있는 표: fills[i]는 i번째 행 데이터의 배경색 hex입니다(빈 문자열 또는 범위 초과 = 배경색 없음).
// 심각도 분포 표를 심각도별로 색칠하는 데 사용합니다(A2).
func (d *Docx) TableFills(header []string, rows [][]string, fills []string) {
	var b strings.Builder
	b.WriteString(`<w:tbl><w:tblPr><w:tblStyle w:val="TableGrid"/><w:tblW w:w="0" w:type="auto"/></w:tblPr><w:tblGrid>`)
	for range header {
		b.WriteString(`<w:gridCol w:w="1800"/>`)
	}
	b.WriteString(`</w:tblGrid>`)
	// 셀 텍스트 10pt: 본문 글꼴 크기를 3호로 올린 뒤 표가 상속하면 크게 변형됩니다
	cell := func(text, fill string) {
		sty := ""
		if fill != "" {
			sty = fmt.Sprintf(`<w:shd w:val="clear" w:fill="%s"/>`, fill)
		}
		fmt.Fprintf(&b, `<w:tc><w:tcPr>%s</w:tcPr><w:p><w:pPr><w:spacing w:line="240" w:lineRule="auto"/><w:ind w:firstLine="0"/></w:pPr><w:r><w:rPr><w:sz w:val="20"/><w:szCs w:val="20"/></w:rPr><w:t xml:space="preserve">%s</w:t></w:r></w:p></w:tc>`, sty, esc(text))
	}
	b.WriteString(`<w:tr>`)
	for _, h := range header {
		cell(h, "DEEAF6")
	}
	b.WriteString(`</w:tr>`)
	for ri, r := range rows {
		b.WriteString(`<w:tr>`)
		fill := ""
		if ri < len(fills) {
			fill = fills[ri]
		}
		for i := range header {
			v := ""
			if i < len(r) {
				v = r[i]
			}
			cell(v, fill)
		}
		b.WriteString(`</w:tr>`)
	}
	b.WriteString(`</w:tbl>`)
	// OOXML은 표 뒤에 빈 단락이 와야 합니다
	b.WriteString(`<w:p/>`)
	d.buf.WriteString(b.String())
}

// PageBreak 페이지 나누기.
func (d *Docx) PageBreak() {
	d.buf.WriteString(`<w:p><w:r><w:br w:type="page"/></w:r></w:p>`)
}

// coverLineSpacing 표지 줄 간격: 2호 글자(≥20pt, 표지 파일 제목)는 35포인트 사용——
// 28포인트 exact에는 2호 글자가 들어가지 않아 Word/LibreOffice가 글리프를 위아래로 잘라냄(사용자 실측
// 「줄 간격이 전부 틀림」의 주요 원인 중 하나, GB/T 9704 실무 확정판: 제목 줄 간격 35포인트); 나머지 28포인트.
func coverLineSpacing(sz int) string {
	line := 560
	if sz >= 40 {
		line = 700
	}
	return fmt.Sprintf(`<w:spacing w:before="120" w:after="0" w:line="%d" w:lineRule="exact"/>`, line)
}

// CoverLine 표지 행: 가운데 정렬, 반 포인트 글자 크기(sz)와 색상 지정 가능. 빈 텍스트는 빈 줄 출력(레이아웃 유지용).
func (d *Docx) CoverLine(text string, sz int, bold bool) {
	// Normal의 양쪽 정렬/첫 줄 들여쓰기/28포인트 줄 간격을 덮어씀 — 표지 줄은 가운데 정렬, 줄 간격은 별도 제어.
	spacing := coverLineSpacing(sz)
	if text == "" {
		spacing = `<w:spacing w:before="0" w:after="0" w:line="720" w:lineRule="exact"/>`
	}
	pPr := fmt.Sprintf(`<w:pPr>%s<w:ind w:firstLine="0"/><w:jc w:val="center"/></w:pPr>`, spacing)
	if text == "" {
		fmt.Fprintf(&d.buf, `<w:p>%s</w:p>`, pPr)
		return
	}
	rpr := "<w:rPr>"
	if bold {
		// 공문서 파일 제목: 방정소표송 2호, 굵게 하지 않음 (GB/T 9704 7.3.3 제목 확정판;
		// 글꼴이 문서에 임베드되어 수신자에게 이 글꼴이 없어도 그대로 렌더링됩니다)
		rpr += `<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="方正小标宋_GBK"/><w:b w:val="0"/>`
	}
	if sz > 0 {
		rpr += fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, sz, sz)
	}
	rpr += "</w:rPr>"
	fmt.Fprintf(&d.buf, `<w:p>%s<w:r>%s<w:t xml:space="preserve">%s</w:t></w:r></w:p>`, pPr, rpr, esc(text))
}

// CoverLineColored 색상이 적용된 커버 행(단일 취약점 커버를 심각도에 따라 색상 지정하는 데 사용).
func (d *Docx) CoverLineColored(text string, sz int, hex string, bold bool) {
	// CoverLine과 동일한 레이아웃(가운데 정렬/들여쓰기 제거/줄 간격 덮어쓰기, 2호 제목 35포인트); 공문 제목
	// 소표송은 굵게 하지 않고, ascii는 모두 Times New Roman으로 통일합니다.
	boldXML := ""
	if bold {
		boldXML = `<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="方正小标宋_GBK"/><w:b w:val="0"/>`
	} else {
		boldXML = `<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="방송_GB2312"/><w:b w:val="0"/>`
	}
	szXML := ""
	if sz > 0 {
		szXML = fmt.Sprintf(`<w:sz w:val="%d"/><w:szCs w:val="%d"/>`, sz, sz)
	}
	fmt.Fprintf(&d.buf,
		`<w:p><w:pPr>%s<w:ind w:firstLine="0"/><w:jc w:val="center"/></w:pPr><w:r><w:rPr>%s<w:color w:val="%s"/>%s</w:rPr><w:t xml:space="preserve">%s</w:t></w:r></w:p>`,
		coverLineSpacing(sz), boldXML, hex, szXML, esc(text))
}

// TOC 목차 필드: Word에서 열 때 updateFields 설정에 따라 자동 새로 고침(settings.xml에 이미 설정됨
// updateFields, Encode 참조). \o "1-3"은 Heading1-3을 포함—H4(취약점 상세 섹션)는 목차에 포함하지 않음.
func (d *Docx) TOC() {
	d.buf.WriteString(`<w:p><w:fldSimple w:instr=" TOC \o &quot;1-3&quot; \h \z \u ">` +
		`<w:r><w:t>（Word에서 F9를 누르거나 인쇄 미리 보기로 목차를 새로 고칠 수 있습니다）</w:t></w:r></w:fldSimple></w:p>`)
}

// Encode를 .docx 바이트 스트림으로 패키징합니다.
func (d *Docx) Encode(w io.Writer) error {
	// 헤더/푸터 참조는 r: 네임스페이스(headerReference/footerReference의 r:id)를 사용합니다.
	// 페이지 설정을 공문 참조 파일에 맞춤: 여백 위2098/오른쪽1474/아래1984/왼쪽1587, docGrid 360.
	// 공문에는 머리글이 없습니다——headerReference가 제거되었고, 페이지 번호는 바닥글 '— N —'로 표시됩니다.
	document := `<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships" xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture"><w:body>` +
		d.buf.String() +
		`<w:sectPr>` +
		`<w:footerReference w:type="default" r:id="rIdFtr"/>` +
		`<w:pgSz w:w="11906" w:h="16838"/>` +
		`<w:pgMar w:top="2098" w:right="1474" w:bottom="1984" w:left="1587" w:header="720" w:footer="720" w:gutter="0"/>` +
		// docGrid 580: GB/T 9704 판면 225mm÷면당 22행 ≈ 29pt/행의 행 그리드
		// (참고 문서의 360은 Word 기본 18포인트 그리드로, 22줄 사양과 맞지 않는다).
		`<w:cols w:space="720"/><w:docGrid w:linePitch="580"/>` +
		`</w:sectPr></w:body></w:document>`

	contentTypes := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>
<Default Extension="xml" ContentType="application/xml"/>
<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>
<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>
<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>
<Override PartName="/word/settings.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.settings+xml"/>
<Override PartName="/word/footer1.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.footer+xml"/>`
	if len(d.images) > 0 {
		contentTypes += `
<Default Extension="png" ContentType="image/png"/>
<Default Extension="jpg" ContentType="image/jpeg"/>
<Default Extension="gif" ContentType="image/gif"/>`
	}
	if len(d.fonts) > 0 {
		// odttf의 content type: 공식 MIME(Word가 자체 생성한 임베디드 문서와 동일) —
		// application/octet-stream으로 쓰면 Word가 곧바로 「파일 손상」으로 판정해 열기를 거부합니다.
		contentTypes += `
<Default Extension="odttf" ContentType="application/vnd.openxmlformats-officedocument.obfuscatedFont"/>
<Override PartName="/word/fontTable.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.fontTable+xml"/>`
	}
	contentTypes += "\n</Types>"

	rels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>
</Relationships>`

	// numbering.xml: Bullet이 numId=1을 참조——이전 패키지에는 이 파트가 없어 Word의 글머리 기호
	// 조용히 렌더링되지 않음(v0.3.93 A1, 리포트 느낌의 명백한 버그).
	// styles.xml의 relationship도 이전에는 마찬가지로 누락되어 있었습니다——Word가 스타일 파트를 가져올 수 없어, 전체 공문
	// 样式体系（仿宋_GB2312 正文/首行缩进/28 磅固定行距/标题字体）从未生效，
	// 전부 Word 기본 등선 글꼴로 렌더링됩니다(사용자 실측에서 「줄 간격이 전부 잘못됨」의 총근본 원인, v0.4.4에서 수정).
	documentRels := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">
<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>
<Relationship Id="rIdSty" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>
<Relationship Id="rIdFtr" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/footer" Target="footer1.xml"/>
<Relationship Id="rIdSet" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/settings" Target="settings.xml"/>`
	for _, img := range d.images {
		documentRels += fmt.Sprintf(`
<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/image" Target="media/%s"/>`, img.rid, img.name)
	}
	if len(d.fonts) > 0 {
		documentRels += `
<Relationship Id="rIdFT" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/fontTable" Target="fontTable.xml"/>`
	}
	documentRels += "\n</Relationships>"

	// settings.xml: embedTrueTypeFonts는 내장 글꼴을 선언하고; updateFields는 Word가 열 때
	// 문서 작업 시 TOC/PAGE 등의 필드를 자동으로 새로 고친다. (schema 순서상 embedTrueTypeFonts가 …에 있어야 함
	// updateFields 전에 순서가 틀리면 Word가 문서 손상 오류를 냅니다.)
	settings := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:settings xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
` + func() string {
		if len(d.fonts) > 0 {
			return "<w:embedTrueTypeFonts/>"
		}
		return ""
	}() + `
<w:updateFields w:val="true"/>
</w:settings>`

	// 공문 페이지 번호: 바닥글 가운데 '— N —'(4호 반각 송체 숫자, 양쪽 한 글자 선), 머리글 없음.
	footer := `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:ftr xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:p><w:pPr><w:jc w:val="center"/></w:pPr>
<w:r><w:rPr><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr><w:t xml:space="preserve">— </w:t></w:r>
<w:r><w:fldChar w:fldCharType="begin"/></w:r>
<w:r><w:instrText xml:space="preserve"> PAGE </w:instrText></w:r>
<w:r><w:fldChar w:fldCharType="end"/></w:r>
<w:r><w:rPr><w:sz w:val="28"/><w:szCs w:val="28"/></w:rPr><w:t xml:space="preserve"> —</w:t></w:r>
</w:p>
</w:ftr>`

	zw := zip.NewWriter(w)
	files := []struct{ name, body string }{
		{"[Content_Types].xml", contentTypes},
		{"_rels/.rels", rels},
		{"word/document.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + document},
		{"word/_rels/document.xml.rels", documentRels},
		{"word/styles.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>` + docxStyles},
		{"word/numbering.xml", numbering()},
		{"word/settings.xml", settings},
		{"word/footer1.xml", footer},
	}
	// 보고서 삽입 이미지: word/media/imageN.ext (관계는 이미 document.xml.rels에 있음).
	for _, img := range d.images {
		fw, err := zw.Create("word/media/" + img.name)
		if err != nil {
			return err
		}
		if _, err := fw.Write(img.data); err != nil {
			return err
		}
	}
	// 임베디드 글꼴: fontTable.xml(글꼴 이름 → odttf 관계 + fontKey) 및 각 글꼴의
	// word/fonts/fontN.odttf(해당 관계 테이블 word/_rels/fontTable.xml.rels).
	if len(d.fonts) > 0 {
		var fontDecls, fontRels strings.Builder
		for i, f := range d.fonts {
			data, key := obfuscateFont(f.ttf)
			fw, err := zw.Create(fmt.Sprintf("word/fonts/font%d.odttf", i+1))
			if err != nil {
				return err
			}
			if _, err := fw.Write(data); err != nil {
				return err
			}
			rid := fmt.Sprintf("rIdF%d", i+1)
			fontDecls.WriteString(fmt.Sprintf(
				`<w:font w:name="%s"><w:charset w:val="86"/><w:family w:val="auto"/><w:pitch w:val="variable"/><w:embedRegular r:id="%s" w:fontKey="%s"/></w:font>`,
				esc(f.name), rid, key))
			fmt.Fprintf(&fontRels,
				`<Relationship Id="%s" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/font" Target="fonts/font%d.odttf"/>`,
				rid, i+1)
		}
		files = append(files,
			struct{ name, body string }{"word/fontTable.xml", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:fonts xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships">` + fontDecls.String() + `</w:fonts>`},
			struct{ name, body string }{"word/_rels/fontTable.xml.rels", `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">` + fontRels.String() + `</Relationships>`},
		)
	}
	for _, f := range files {
		fw, err := zw.Create(f.name)
		if err != nil {
			return err
		}
		if _, err := io.Copy(fw, strings.NewReader(f.body)); err != nil {
			return err
		}
	}
	return zw.Close()
}

// SetHeaderText 사용자 지정 머리글 텍스트(고객명/보고서명). Encode 전에 호출해야 합니다.
func (d *Docx) SetHeaderText(text string) { d.headerText = text }

// numbering numbering.xml 파트: numId=1 → bullet 글머리 기호(Bullet 메서드가 이를 참조합니다).
func numbering() string {
	return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<w:numbering xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:abstractNum w:abstractNumId="0">
<w:multiLevelType w:val="hybridMultilevel"/>
<w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="&#8226;"/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="720" w:hanging="360"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Symbol" w:hAnsi="Symbol" w:hint="default"/></w:rPr></w:lvl>
<w:lvl w:ilvl="1"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="o"/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="1440" w:hanging="360"/></w:pPr></w:lvl>
<w:lvl w:ilvl="2"><w:start w:val="1"/><w:numFmt w:val="bullet"/><w:lvlText w:val="&#61623;"/><w:lvlJc w:val="left"/>
<w:pPr><w:ind w:left="2160" w:hanging="360"/></w:pPr></w:lvl>
</w:abstractNum>
<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>
</w:numbering>`
}

// docxNum 파트는 필요 시 패키징되고, headerText는 Docx 필드를 통해 그대로 전달됩니다.

// docxStyles 내장 중국 공문 스타일(GB/T 9704 스타일 절충):
// 본문은 FangSong 3호(16pt), 첫 줄 들여쓰기 2자, 고정 줄 간격 28pt;
// 1급 제목은 흑체 3호, 2급은 흑체 4호, 3/4급은 흑체 소4호;
// 코드 Consolas 9pt 타이트 조판+음영. Heading1 개요 수준 0(Word 탐색 창에 표시).
const docxStyles = `<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">
<w:docDefaults><w:rPrDefault><w:rPr>
<w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="팡송_GB2312"/>
<w:b w:val="0"/><w:color w:val="000000"/>
<w:sz w:val="32"/><w:szCs w:val="32"/>
</w:rPr></w:rPrDefault></w:docDefaults>
<w:style w:type="paragraph" w:styleId="Normal" w:default="1"><w:name w:val="Normal"/>
<w:pPr><w:spacing w:before="0" w:after="0" w:line="560" w:lineRule="exact"/>
<w:ind w:firstLine="640"/><w:jc w:val="both"/></w:pPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading1"><w:name w:val="heading 1"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="0"/><w:spacing w:before="120" w:after="0" w:line="560" w:lineRule="exact"/><w:ind w:firstLine="640"/><w:jc w:val="both"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="흑체"/><w:b w:val="0"/><w:color w:val="000000"/><w:sz w:val="32"/><w:szCs w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading2"><w:name w:val="heading 2"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="1"/><w:spacing w:before="0" w:after="0" w:line="560" w:lineRule="exact"/><w:ind w:firstLine="640"/><w:jc w:val="both"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="카이체_GB2312"/><w:b w:val="0"/><w:color w:val="000000"/><w:sz w:val="32"/><w:szCs w:val="32"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading3"><w:name w:val="heading 3"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="2"/><w:spacing w:before="0" w:after="0" w:line="560" w:lineRule="exact"/><w:ind w:firstLine="640"/><w:jc w:val="both"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="흑체"/><w:b w:val="0"/><w:color w:val="000000"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Heading4"><w:name w:val="heading 4"/><w:basedOn w:val="Normal"/>
<w:pPr><w:outlineLvl w:val="3"/><w:spacing w:before="0" w:after="0" w:line="560" w:lineRule="exact"/><w:ind w:firstLine="640"/><w:jc w:val="both"/></w:pPr>
<w:rPr><w:rFonts w:ascii="Times New Roman" w:hAnsi="Times New Roman" w:eastAsia="흑체"/><w:b w:val="0"/><w:color w:val="000000"/><w:sz w:val="24"/><w:szCs w:val="24"/></w:rPr></w:style>
<w:style w:type="paragraph" w:styleId="Code"><w:name w:val="Code"/><w:basedOn w:val="Normal"/>
<w:pPr><w:spacing w:before="60" w:after="60" w:line="240" w:lineRule="auto"/>
<w:ind w:left="240" w:firstLine="0"/><w:jc w:val="left"/>
<w:shd w:val="clear" w:fill="F7F7F7"/>
<w:pBdr><w:left w:val="single" w:sz="12" w:space="4" w:color="BFBFBF"/></w:pBdr></w:pPr>
<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas" w:eastAsia="송체"/><w:sz w:val="18"/><w:szCs w:val="18"/></w:rPr></w:style>
<w:style w:type="table" w:styleId="TableGrid"><w:name w:val="Table Grid"/>
<w:tblPr><w:tblBorders>
<w:top w:val="single" w:sz="4" w:color="999999"/><w:left w:val="single" w:sz="4" w:color="999999"/>
<w:bottom w:val="single" w:sz="4" w:color="999999"/><w:right w:val="single" w:sz="4" w:color="999999"/>
<w:insideH w:val="single" w:sz="4" w:color="999999"/><w:insideV w:val="single" w:sz="4" w:color="999999"/>
</w:tblBorders></w:tblPr></w:style>
</w:styles>`

// SeverityHex 심각도 기본 색상(제목/표 배경색에 사용, A2).
func SeverityHex(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "C00000" // 진홍색
	case "high":
		return "ED7D31" // 주황
	case "medium":
		return "BF9000" // 호박
	case "low":
		return "5B9BD5" // 파랑
	default:
		return ""
	}
}

// SeverityHexSoft 심각도 소프트 배경색(표 행 배경색에 사용, 기본 색보다 연함).
func SeverityHexSoft(sev string) string {
	switch strings.ToLower(strings.TrimSpace(sev)) {
	case "critical":
		return "F8CBCC"
	case "high":
		return "FBE5D5"
	case "medium":
		return "FFF2CC"
	case "low":
		return "DEEAF6"
	default:
		return ""
	}
}

// SeverityCN 심각도 중국어 매핑(보고서용).
func SeverityCN(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return "심각(critical)"
	case "high":
		return "고위험(high)"
	case "medium":
		return "중간 위험(medium)"
	case "low":
		return "저위험(low)"
	default:
		return s
	}
}

// FormatTimeUTC는 시간 표시를 통일합니다(UTC, 보고서에서 시간대 모호성 방지).
func FormatTimeUTC(t time.Time) string {
	return t.UTC().Format("2006-01-02 15:04 UTC")
}
