package vulnintel

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// FetchKEV는 NVD의 Base가 아니라 cisa.gov를 호출해야 합니다.
//
// 실서비스에서는 매 동기화마다 "kev feed status 404" + XHTML 오류 페이지가 출력됨: URL이 이렇게 조합됨
// https://services.nvd.nist.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
// (실제로 curl로 같은 경로를 요청하면 확실히 404 XHTML을 반환합니다). KEV는 따라서 한 번도 동기화에 성공한 적이 없습니다.
//
// 여기서는 프로덕션 클라이언트의 기본 Base를 그대로 넣고, Transport만 교체해 실제 요청 주소를 관찰합니다.
func TestFetchKEVUsesCisaHostNotNvdBase(t *testing.T) {
	var requested []string
	prod := &NvdClient{
		Base: "https://services.nvd.nist.gov", // NewNvdClient가 설정하는 것이 바로 이것이다
		HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			requested = append(requested, r.URL.Scheme+"://"+r.URL.Host+r.URL.Path)
			return nil, context.Canceled // 주소만 확인하면 되고, 실제로 끝까지 실행할 필요는 없습니다.
		})},
	}
	_, _ = prod.FetchKEV(context.Background())

	if len(requested) != 1 {
		t.Fatalf("expected exactly one request, got %v", requested)
	}
	if !strings.HasPrefix(requested[0], "https://www.cisa.gov/") {
		t.Fatalf("KEV must hit cisa.gov, got %s", requested[0])
	}
	if !strings.HasSuffix(requested[0], "/sites/default/files/feeds/known_exploited_vulnerabilities.json") {
		t.Fatalf("unexpected KEV path: %s", requested[0])
	}
}
