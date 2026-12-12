package agent

import (
	"context"
	"encoding/json"
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// 쓰기 계열 도구는 normalizeToolInput으로 모델이 잘못 작성한 입력 인자를 교정한다, 전제는 harness가 schema를 건너뛰는 것
// 검증(Spec.RawInput). 런타임에서는 untrustedTool/guardedTool 두 겹의 래핑을 추가로 적용합니다—이들은
// AcceptsRawInput을 반드시 그대로 전달해야 하며, 그렇지 않으면 내결함성 로직이 영원히 실행되지 않는다.
func TestRawInputOptOutSurvivesWrappers(t *testing.T) {
	run := func(context.Context, json.RawMessage) (actool.Result, error) { return actool.Result{}, nil }
	schema := map[string]any{"type": "object", "required": []any{"name"}}

	raw := rawWriteTool("raw", "d", schema, run)
	plain := writeTool("plain", "d", schema, run)
	if r, ok := raw.(interface{ AcceptsRawInput() bool }); !ok || !r.AcceptsRawInput() {
		t.Fatal("rawWriteTool must opt out of schema validation")
	}
	if r, ok := plain.(interface{ AcceptsRawInput() bool }); !ok || r.AcceptsRawInput() {
		t.Fatal("writeTool must keep schema validation")
	}
	wrapped := guardPanic(&untrustedTool{CoreTool: raw})
	if r, ok := wrapped.(interface{ AcceptsRawInput() bool }); !ok || !r.AcceptsRawInput() {
		t.Fatal("wrappers dropped the raw-input opt-out")
	}
	wrappedPlain := guardPanic(&untrustedTool{CoreTool: plain})
	if r, ok := wrappedPlain.(interface{ AcceptsRawInput() bool }); !ok || r.AcceptsRawInput() {
		t.Fatal("wrappers must not invent the opt-out for ordinary tools")
	}
}
