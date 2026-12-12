package llmrec

import (
	"strings"
	"testing"
)

// 이미지 base64는 감사에 포함 금지: 스크린샷 한 장 ~1MB, DB에 넣으면 llm_records가 터지고 느려짐
// 작업 삭제 시 정리. 정화는 all body modes(full 포함) 전에 수행되어야 합니다.
func TestApplyBodyModeScrubsImageBase64(t *testing.T) {
	b64 := strings.Repeat("A", 4096)
	anthropic := `{"messages":[{"role":"user","content":[{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + b64 + `"}}]}]}`
	openai := `{"messages":[{"role":"user","content":[{"type":"image_url","image_url":{"url":"data:image/png;base64,` + b64 + `"}}]}]}`

	for _, raw := range []string{anthropic, openai} {
		req, resp, rawReq, rawResp := applyBodyMode("full", "ok", raw, raw, raw, raw)
		for name, body := range map[string]string{"req": req, "resp": resp, "raw_req": rawReq, "raw_resp": rawResp} {
			if strings.Contains(body, b64) {
				t.Fatalf("%s 未清洗 base64（长度 %d）", name, len(body))
			}
			if !strings.Contains(body, "omitted") && !strings.Contains(body, "省略") {
				t.Fatalf("%s 缺少省略标记: %q", name, body)
			}
		}
	}
}

// 작은 이미지(예: 64×64 프로브 이미지)의 base64도 몇백 문자뿐일 수 있습니다: image 블록이기만 하면
// data 필드는 반드시 정리해야 하며, '길이 ≥512' 임계값으로 통과시켜서는 안 됩니다.
func TestScrubImageB64SmallImageBlock(t *testing.T) {
	short := strings.Repeat("C", 120)
	for _, raw := range []string{
		`{"type":"image","source":{"type":"base64","media_type":"image/png","data":"` + short + `"}}`,
		`{"type":"image_url","image_url":{"url":"data:image/png;base64,` + short + `"}}`,
	} {
		got := scrubImageB64(raw)
		if strings.Contains(got, short) {
			t.Fatalf("小图 base64 未清洗: %q", got)
		}
		if !strings.Contains(got, "omitted") {
			t.Fatalf("缺少省略标记: %q", got)
		}
		// payload만 교체한다: 블록 유형과 미디어 유형은 여전히 읽을 수 있어야 하며, 그렇지 않으면 감사 로그가 문제 해결 가치를 잃는다.
		if strings.Contains(raw, `"type":"image"`) {
			if !strings.Contains(got, `"type":"image"`) || !strings.Contains(got, "image/png") {
				t.Fatalf("清洗破坏了图片块的元数据: %q", got)
			}
		}
	}
}

// 일반 텍스트와 짧은 데이터는 잘못 영향받지 않아야 함(임계값 512자); decoded 길이도 marker에 제공됩니다.
func TestScrubImageB64LeavesTextAlone(t *testing.T) {
	text := `{"type":"text","text":"hello world"}`
	if got := scrubImageB64(text); got != text {
		t.Fatalf("纯文本被改写: %q", got)
	}
	short := `{"data":"abc"}`
	if got := scrubImageB64(short); got != short {
		t.Fatalf("短字段被改写: %q", got)
	}
	long := `{"data":"` + strings.Repeat("B", 600) + `"}`
	got := scrubImageB64(long)
	if strings.Contains(got, strings.Repeat("B", 600)) {
		t.Fatal("长 base64 未清洗")
	}
	if !strings.Contains(got, "image omitted 600 bytes") {
		t.Fatalf("省略标记应带长度: %q", got)
	}
}
