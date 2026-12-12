package notify

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// 이 파일은 doJSON의 HTTP 계층 오류 등급 분류를 다룹니다.
//
// 왜 따로 테스트하나: 각 채널 어댑터는 플랫폼 자체 비즈니스 오류 코드만 처리합니다(딩톡 errcode,
// Feishu code, Telegram ok 필드), 그리고 **HTTP 계층**의 분류는 doJSON이 일괄 처리하며,
// 둘은 두 개의 독립적인 방어선이다. 이 방어선이 없으면 503을 반환하는 중계 게이트웨이가 영구 실패로 처리되고,
// 바로 재시도를 포기한다; 반면 403은 재시도 가능으로 간주되어 세 번의 백오프를 헛되게 소비한다.

func replyServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDoJSONClassifiesHTTPStatus(t *testing.T) {
	cases := []struct {
		name      string
		status    int
		permanent bool
	}{
		{"200 成功不算错误", 200, false},
		{"429 限流可重试", 429, false},
		{"408 请求超时可重试", 408, false},
		{"500 服务端错误可重试", 500, false},
		{"502 网关错误可重试", 502, false},
		{"503 服务不可用可重试", 503, false},
		{"400 参数错误永久失败", 400, true},
		{"401 鉴权失败永久失败", 401, true},
		{"403 禁止访问永久失败", 403, true},
		{"404 地址不存在永久失败", 404, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := replyServer(t, tc.status, `{"detail":"upstream says no"}`)
			_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
			if tc.status < 300 {
				if err != nil {
					t.Fatalf("2xx 不应报错: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatal("非 2xx 应报错")
			}
			if got := IsPermanent(err); got != tc.permanent {
				t.Fatalf("HTTP %d 的 permanent 判定错误：期望 %v 得到 %v (%v)",
					tc.status, tc.permanent, got, err)
			}
			// 상태 코드는 반드시 오류에 포함되어야 합니다. 그렇지 않으면 사용자가 자신의 설정 오류인지 상대 측 장애인지 판단할 수 없습니다.
			// Go의 영문 StatusText가 아니라 숫자를 단언하세요: 이 패키지의 문구는 중국어입니다
			// (프로젝트의 다른 부분과 일치), 숫자만이 언어 독립적이고 안정적으로 단언할 수 있는 부분이다.
			if !strings.Contains(err.Error(), strconv.Itoa(tc.status)) {
				t.Errorf("错误信息应带上 HTTP 状态码 %d，得到 %v", tc.status, err)
			}
		})
	}
}

// TestDoJSONIncludesResponseSnippet은 snippet을 커버합니다: 상대방이 반환한 오류 설명을 함께 가져와야 합니다,
// 그렇지 않으면 사용자는 「실패했다」만 알 뿐, 상대가 왜 거부했는지는 모릅니다.
func TestDoJSONIncludesResponseSnippet(t *testing.T) {
	srv := replyServer(t, 400, `{"error":"invalid webhook token"}`)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("应报错")
	}
	if !strings.Contains(err.Error(), "invalid webhook token") {
		t.Errorf("错误信息应带回对端的说明，得到 %v", err)
	}
}

// TestDoJSONSnippetIsSingleLineAndBounded는 snippet의 형태를 제약:
// 상대방 응답은 그대로 last_error 열과 프런트엔드 표에 들어가며, 여러 줄/너무 긴 내용은 레이아웃과 페이로드를 깨뜨립니다.
func TestDoJSONSnippetIsSingleLineAndBounded(t *testing.T) {
	// 줄바꿈, 탭 및 5000자 초과 길이 내용이 포함된 응답.
	long := strings.Repeat("x", 5000)
	srv := replyServer(t, 500, "line1\nline2\r\n\tline3 "+long)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("应报错")
	}
	msg := err.Error()
	if strings.ContainsAny(msg, "\r\n\t") {
		t.Errorf("错误信息应压成单行，得到 %q", msg)
	}
	// snippet 상한 200자 + 고정 접두사, 전체 양은 원본 응답보다 훨씬 작아야 합니다.
	if len(msg) > 400 {
		t.Errorf("错误信息过长（%d 字节），应被 snippet 截断: %q", len(msg), msg)
	}
}

// TestDoJSONRejectsOversizedResponse는 읽기에 상한이 있음을 확인합니다: 상대가 비정상적으로 초대형 내용을 반환할 때
// 전체 응답을 메모리로 읽을 수 없습니다(전달 기록의 각 항목에 last_error가 하나씩 저장됨).
func TestDoJSONRejectsOversizedResponse(t *testing.T) {
	huge := strings.Repeat("A", 1<<20) // 1 MiB
	srv := replyServer(t, 400, huge)
	_, err := doJSON(context.Background(), "GET", srv.URL, nil, nil)
	if err == nil {
		t.Fatal("应报错")
	}
	if len(err.Error()) > 400 {
		t.Errorf("超大响应应被限长读取并截断，错误信息长度 %d", len(err.Error()))
	}
}
