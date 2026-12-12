package hosttools

import (
	"encoding/json"
	"strings"
	"testing"
)

// graph_overview의 용도 포함 도구 목록이 컨텍스트를 터뜨리면 안 됨——매 라운드 prompt에 들어갑니다.
func TestSummaryStaysCompact(t *testing.T) {
	s := Summary()
	b, _ := json.Marshal(s)
	if len(b) > 4000 {
		t.Errorf("工具清单 %d 字节，太大会撑爆每轮 prompt", len(b))
	}
	// 각 항목에는 반드시 용도가 포함되어야 합니다(모델이 이 도구가 무엇을 하는지 알아야 함).
	avail, _ := s["available"].([]string)
	withPurpose := 0
	for _, a := range avail {
		if strings.Contains(a, ": ") {
			withPurpose++
		}
	}
	if len(avail) > 0 && withPurpose < len(avail) {
		t.Errorf("只有 %d/%d 项带用途", withPurpose, len(avail))
	}
	t.Logf("available=%d missing=%d bytes=%d", len(avail), len(s["missing"].([]string)), len(b))
}
