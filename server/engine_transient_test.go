package server

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// v0.4.27: worker run 내부의 context canceled(provider 스트림 취소 등)는 최종 실패로 간주되지 않습니다,
// model_error와 동일하게 취급하여 백오프 재시도합니다. 작업 수준 취소는 제외합니다(기존 분기에서 처리).
func TestIsTransientContextCanceled(t *testing.T) {
	cases := []struct {
		name string
		err  error
		want bool
	}{
		{"nil", nil, false},
		{"wrapped canceled", fmt.Errorf("stream: %w", context.Canceled), true},
		{"text match", errors.New("error: context canceled"), true},
		{"other", errors.New("connection reset by peer"), false},
		{"deadline is not cancel", fmt.Errorf("run: %w", context.DeadlineExceeded), false},
	}
	for _, c := range cases {
		if got := isTransientContextCanceled(c.err); got != c.want {
			t.Fatalf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
