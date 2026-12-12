package mcphttp

import (
	"strings"
	"testing"

	"github.com/Autumn-27/norma/llm"
)

// MCP의 image content는 이전에 조용히 버려져(텍스트만 결합) 캡처 도구가 '비어' 보였습니다.
// 이제 이미지는 image 블록으로 유지되고, 텍스트 표식을 하나 추가하여 신뢰할 수 없는 래퍼도 여전히 감쌀 텍스트가 있도록 보장합니다.
func TestMCPResultBlocksKeepsImages(t *testing.T) {
	res := mcpResultBlocks(nil, []mcpContentBlock{
		{Type: "text", Text: "screenshot taken"},
		{Type: "image", Data: "iVBORw0KGgo=", MimeType: "image/png"},
	}, false)
	if res.IsError {
		t.Fatal("isError 应透传 false")
	}
	if len(res.Content) != 2 {
		t.Fatalf("期望文本 + 图片两块，得 %d", len(res.Content))
	}
	if res.Content[0].Type != llm.BlockText || !strings.Contains(res.Content[0].Text, "screenshot taken") {
		t.Fatalf("文本块丢失: %+v", res.Content[0])
	}
	if !strings.Contains(res.Content[0].Text, "工具返回 1 张图片") {
		t.Fatalf("缺少图片计数标记: %q", res.Content[0].Text)
	}
	img := res.Content[1]
	if img.Type != llm.BlockImage || img.Source == nil || img.Source.MediaType != "image/png" {
		t.Fatalf("图片块不正确: %+v", img)
	}
	if img.Source.Data != "iVBORw0KGgo=" {
		t.Fatalf("base64 应原样保留，得 %q", img.Source.Data)
	}
}

// mimeType이 없으면 image/png로 대체하고, data가 비어 있으면 생략 카운트에 기록합니다.
func TestMCPResultBlocksDefaultsAndSkips(t *testing.T) {
	res := mcpResultBlocks(nil, []mcpContentBlock{
		{Type: "image", Data: "AAAA"},
		{Type: "image", Data: ""},
	}, false)
	if len(res.Content) != 2 {
		t.Fatalf("期望文本 + 1 张图片，得 %d", len(res.Content))
	}
	if res.Content[1].Source.MediaType != "image/png" {
		t.Fatalf("默认 media type = %q", res.Content[1].Source.MediaType)
	}
	if !strings.Contains(res.Content[0].Text, "另有 1 张") {
		t.Fatalf("应提示省略数量: %q", res.Content[0].Text)
	}
}

// 한 번에 최대 4장만 보관하며, 초과분은 마킹에 기록되고 텍스트에는 영향을 주지 않습니다.
func TestMCPResultBlocksCapsImages(t *testing.T) {
	var content []mcpContentBlock
	for i := 0; i < 6; i++ {
		content = append(content, mcpContentBlock{Type: "image", Data: "AAAA", MimeType: "image/jpeg"})
	}
	res := mcpResultBlocks(nil, content, true)
	n := 0
	for _, b := range res.Content {
		if b.Type == llm.BlockImage {
			n++
		}
	}
	if n != mcpMaxImages {
		t.Fatalf("图片数 = %d，期望 %d", n, mcpMaxImages)
	}
	if !res.IsError {
		t.Fatal("isError 应透传 true")
	}
	if !strings.Contains(res.Content[0].Text, "另有 2 张") {
		t.Fatalf("应提示超限数量: %q", res.Content[0].Text)
	}
}
