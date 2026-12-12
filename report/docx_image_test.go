package report

import (
	"archive/zip"
	"bytes"
	"image"
	"image/color"
	"image/png"
	"strings"
	"testing"
)

// TestDocxImageEmbed는 이미지 삽입의 OOXML 구조를 검증합니다: media 파트, document.xml의
// drawing, 관계 테이블, Content_Types 네 곳은 하나도 빠져서는 안 됩니다(Word는 관계/유형 누락을 전혀 용납하지 않습니다).
func TestDocxImageEmbed(t *testing.T) {
	img := image.NewRGBA(image.Rect(0, 0, 4, 3))
	for x := 0; x < 4; x++ {
		for y := 0; y < 3; y++ {
			img.Set(x, y, color.RGBA{R: 200, A: 255})
		}
	}
	var pngBuf bytes.Buffer
	if err := png.Encode(&pngBuf, img); err != nil {
		t.Fatal(err)
	}

	d := NewDocx()
	d.P("before")
	if !d.Image(pngBuf.Bytes(), "로그인 후 사용자 목록 페이지") {
		t.Fatal("Image() rejected valid png")
	}
	d.P("after")
	var out bytes.Buffer
	if err := d.Encode(&out); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(out.Bytes()), int64(out.Len()))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		rc.Close()
		files[f.Name] = b.String()
	}
	if _, ok := files["word/media/image1.png"]; !ok {
		t.Fatal("missing media part")
	}
	doc := files["word/document.xml"]
	for _, want := range []string{
		"<w:drawing>", `r:embed="rIdImg1"`, "그림 1: 로그인 후 사용자 목록 페이지",
		`xmlns:wp=`, `xmlns:pic=`, `<wp:extent cx=`,
	} {
		if !strings.Contains(doc, want) {
			t.Fatalf("document.xml missing %q", want)
		}
	}
	rels := files["word/_rels/document.xml.rels"]
	if !strings.Contains(rels, "media/image1.png") || !strings.Contains(rels, "relationships/image") {
		t.Fatalf("document rels missing image relationship: %s", rels)
	}
	if !strings.Contains(files["[Content_Types].xml"], `Extension="png"`) {
		t.Fatal("content types missing png")
	}
	// 깨진 이미지는 panic하지 않고 false를 반환하며, 호출자는 폴백한다.
	if d.Image([]byte("not-an-image"), "x") {
		t.Fatal("invalid image must be rejected")
	}
}
