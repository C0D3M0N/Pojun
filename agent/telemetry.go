package agent

// P2-3: 도구 호출 span. agent 수준 span은 planner/worker/mainagent 진입점에서 생성됩니다;
// 여기서 매 CoreTool.Call 을 감싸 도구 이름, 오류, 결과 크기를 기록합니다. 기본 no-op provider
// 시 네트워크/성능 부담이 전혀 없습니다.

import (
	"context"
	"encoding/json"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/telemetry"
)

type tracedTool struct{ actool.CoreTool }

func (t *tracedTool) AcceptsRawInput() bool {
	if r, ok := t.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (t *tracedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (actool.Result, error) {
	ctx, span := telemetry.Start(ctx, "execute_tool."+t.Name(),
		attribute.String("tool.name", t.Name()),
	)
	defer span.End()
	res, err := t.CoreTool.Call(ctx, in, tc)
	if err != nil {
		span.RecordError(err)
		span.SetStatus(codes.Error, err.Error())
		span.SetAttributes(attribute.Bool("tool.is_error", true))
		return res, err
	}
	span.SetAttributes(
		attribute.Bool("tool.is_error", res.IsError),
		attribute.Int("tool.result_chars", len([]rune(res.Flatten()))),
	)
	if res.IsError {
		span.SetStatus(codes.Error, "tool returned error result")
	}
	return res, nil
}
