package llmquota

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

const (
	maxBodyBytes = 1 << 20
	queryTimeout = 12 * time.Second
)

// Error 是可直接展示给用户的查询错误；Kind 供前端/测试分类，Message 已脱敏。
type Error struct {
	Kind    string `json:"kind"` // auth|no_plan|shape|network|timeout|http|config
	Message string `json:"message"`
}

func (e *Error) Error() string { return e.Message }

func errOf(kind, msg string) error { return &Error{Kind: kind, Message: msg} }

// testEndpointOverride 只给单元测试用：把任意模板的请求指向本地 httptest。
// 生产路径永远走各适配器里的真实端点常量。
var testEndpointOverride string

// getJSON 发一次 GET 并解析 JSON 对象。2xx 之外的响应不回传 body，
// 只把状态码留给调用方分类（body 可能含账号/密钥片段）。
func getJSON(ctx context.Context, rawURL string, headers map[string]string, proxy string) (int, map[string]any, error) {
	if testEndpointOverride != "" {
		rawURL = testEndpointOverride
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, queryTimeout)
		defer cancel()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, errOf("config", "할당량 조회 주소가 유효하지 않습니다")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("Accept") == "" {
		req.Header.Set("Accept", "application/json")
	}
	client, err := buildClient(proxy)
	if err != nil {
		return 0, nil, errOf("config", err.Error())
	}
	resp, err := client.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || strings.Contains(strings.ToLower(err.Error()), "timeout") {
			return 0, nil, errOf("timeout", "할당량 조회 시간 초과")
		}
		return 0, nil, errOf("network", "네트워크에 연결할 수 없어 할당량을 조회하지 못했습니다.")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil, nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return 0, nil, errOf("network", "할당량 응답 읽기 실패")
	}
	if len(body) > maxBodyBytes {
		return 0, nil, errOf("shape", "할당량 응답이 너무 큼")
	}
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.UseNumber()
	var out map[string]any
	if err := dec.Decode(&out); err != nil {
		return 0, nil, errOf("shape", "할당량 응답이 예상된 JSON 객체가 아닙니다")
	}
	return 0, out, nil
}

// buildClient 只把代理作用于这次额度请求；不读取环境变量（与 LLM 出站策略一致：
// 用户没配代理就直连，避免服务器 *_PROXY 意外改道）。
func buildClient(proxy string) (*http.Client, error) {
	tr := &http.Transport{}
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	}
	tr.Proxy = nil
	if strings.TrimSpace(proxy) != "" {
		u, err := url.Parse(strings.TrimSpace(proxy))
		if err != nil || u.Host == "" {
			return nil, errors.New("할당량 조회 프록시 주소가 유효하지 않습니다")
		}
		tr.Proxy = http.ProxyURL(u)
	}
	return &http.Client{
		Transport: tr,
		Timeout:   queryTimeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			// 不跟随重定向：Bearer 头不能被带到别的 host。
			return http.ErrUseLastResponse
		},
	}, nil
}

func statusError(status int) error {
	switch status {
	case http.StatusUnauthorized, http.StatusForbidden:
		return errOf("auth", "자격 증명이 유효하지 않거나 해당 플랜에 대한 권한이 없습니다")
	case http.StatusNotFound:
		return errOf("no_plan", "이 계정에는 조회 가능한 요금제 할당량이 없습니다")
	case http.StatusTooManyRequests:
		return errOf("http", "할당량 조회가 속도 제한되었습니다. 잠시 후 다시 시도하세요.")
	default:
		if status >= 500 {
			return errOf("http", "공급업체가 일시적으로 사용할 수 없습니다(HTTP "+strconv.Itoa(status)+"）")
		}
		return errOf("http", "할당량 조회 실패 (HTTP "+strconv.Itoa(status)+"）")
	}
}

// 以下取值辅助函数刻意宽松：端点多为未文档化，字段类型在 float/string 间漂移。

func obj(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func arr(v any) []any {
	a, _ := v.([]any)
	return a
}

func num(v any) (float64, bool) {
	switch x := v.(type) {
	case json.Number:
		f, err := x.Float64()
		return f, err == nil
	case float64:
		return x, true
	case string:
		f, err := strconv.ParseFloat(strings.TrimSpace(x), 64)
		return f, err == nil
	}
	return 0, false
}

func numField(m map[string]any, key string) (float64, bool) { return num(m[key]) }

func strField(m map[string]any, key string) string {
	s, _ := m[key].(string)
	return s
}

func ptr(f float64) *float64 { return &f }

// parseTime accepts RFC3339, unix seconds, or millisecond timestamps.
func parseTime(v any) *time.Time {
	switch x := v.(type) {
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		for _, layout := range []string{time.RFC3339Nano, time.RFC3339, "2006-01-02T15:04:05", "2006-01-02 15:04:05"} {
			if t, err := time.Parse(layout, s); err == nil {
				u := t.UTC()
				return &u
			}
		}
		return nil
	case json.Number:
		i, err := x.Int64()
		if err != nil {
			f, ferr := x.Float64()
			if ferr != nil {
				return nil
			}
			i = int64(f)
		}
		return fromUnix(i)
	case float64:
		return fromUnix(int64(x))
	}
	return nil
}

func fromUnix(v int64) *time.Time {
	if v <= 0 {
		return nil
	}
	if v > 1e12 { // 毫秒
		v /= 1000
	}
	t := time.Unix(v, 0).UTC()
	return &t
}

func timeField(m map[string]any, key string) *time.Time { return parseTime(m[key]) }
