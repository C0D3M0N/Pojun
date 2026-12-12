package selfupdate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 이 파일은 release 자산의 미러 가속 계층을 구현합니다(issue #104: 국내 약한 네트워크에서 github.com 직접 연결이 자주
// 간섭, 커뮤니티 리버스 프록시 미러 gh-proxy / ghproxy 같은 접두사는 대용량 파일 다운로드 성공률을 크게 높일 수 있습니다).
//
// 보안 경계(무결성 앵커는 약화하지 않음):
//   - SHA256SUMS는 항상 공식 소스를 사용하고 미러를 거치지 않음 — 미러는 내용을 줄 수 있지만 공식 검증을 통과할 수 있는 것은 제공하지 못합니다.
//     SUMS 검증용 가짜 zip;
//   - 미러 URL의 허용 조건은 '미러 접두사를 제거한 원본 URL이 공식 도메인 화이트리스트를 통과하는 것'입니다,
//     즉 미러는 원래 접근해야 하는 GitHub 경로만 프록시할 수 있고, 임의 호스트로 우회 지정할 수 없습니다(SSRF 방지);
//   - 미러 후보는 HEAD로 먼저 확인한 뒤 사용하고, 모두 실패하면 공식 직접 연결로 폴백하며, 어느 단일 대상에도 하드코딩으로 의존하지 않습니다
//     공익 사이트(이런 사이트는 존속 기간이 짧다).

// mirrorProbeTimeout은 단일 미러 후보의 HEAD 프로브 예산입니다.
const mirrorProbeTimeout = 5 * time.Second

// builtinMirrorCandidates는 내장 탐지 테이블입니다(2026-05 실측에서 비교적 안정적인 커뮤니티 리버스 프록시).
// 런타임에는 여전히 사용자가 설정한 update_mirrors를 우선하며, 여기는 설정이 없을 때의 폴백 후보일 뿐입니다.
var builtinMirrorCandidates = []string{
	"https://gh-proxy.com",
	"https://ghproxy.net",
	"https://ghproxy.homeboyc.cn",
}

// BuiltinMirrors는 내장 미러 후보 목록을 반환한다(설정 화면 표시 및 업데이트 경로 폴백용).
func BuiltinMirrors() []string {
	out := make([]string, len(builtinMirrorCandidates))
	copy(out, builtinMirrorCandidates)
	return out
}

type checkerKey struct{}

// checkURLCtx는 요청에 포함된 검증기로 URL을 검사합니다: 미러 다운로드 경로에는 mirror 검증기가 연결됩니다,
// 나머지 경로는 기본적으로 공식 허용 목록입니다.
func checkURLCtx(ctx context.Context, u *url.URL) error {
	if fn, ok := ctx.Value(checkerKey{}).(func(*url.URL) error); ok && fn != nil {
		return fn(u)
	}
	return checkURL(u)
}

// mirrorChecker는 요청 ctx에 연결되는 검증기를 반환합니다: 미러 호스트는 통과시키지만 경로에 하나가 내장되어 있기를 요구합니다
// 공식 허용 목록을 통과할 수 있는 원본 GitHub URL.
func mirrorChecker(mirror *url.URL) func(*url.URL) error {
	return func(u *url.URL) error {
		if err := checkURL(u); err == nil {
			return nil
		}
		if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), mirror.Hostname()) {
			return fmt.Errorf("화이트리스트도 미러 도메인도 아닌 도메인 거부: %s", u.Hostname())
		}
		if _, err := embeddedGitHubURL(u); err != nil {
			return err
		}
		return nil
	}
}

// withChecker는 검사기를 ctx에 연결합니다.
func withChecker(ctx context.Context, fn func(*url.URL) error) context.Context {
	return context.WithValue(ctx, checkerKey{}, fn)
}

// embeddedGitHubURL은 미러 URL의 경로에서 내장된 원본 GitHub 주소를 추출하고 화이트리스트 검사를 수행합니다
// 검증. 미러 접두사를 붙이는 방식은 https://<mirror>/https://github.com/... 이며, 원본 주소는
// 경로에 그대로 나타납니다.
func embeddedGitHubURL(u *url.URL) (*url.URL, error) {
	raw := u.String()
	i := strings.Index(raw[len(u.Scheme)+3:], "https://") // 이미지 자체의 scheme+host를 건너뜁니다
	if i < 0 {
		return nil, fmt.Errorf("미러 URL에 GitHub 원본 주소가 포함되어 있지 않습니다: %s", raw)
	}
	emb, err := url.Parse(raw[len(u.Scheme)+3+i:])
	if err != nil {
		return nil, fmt.Errorf("미러 URL에 내장된 주소를 구문 분석할 수 없습니다: %w", err)
	}
	if err := checkURL(emb); err != nil {
		return nil, err
	}
	return emb, nil
}

// assetURLCandidates는 zip 자산의 다운로드 후보 목록을 반환합니다: 정상 미러가 먼저, 공식 소스가 최후 수단입니다.
// SHA256SUMS 등 작은 파일은 여기를 거치지 않습니다(fetchSums는 항상 asset.URL의 원래 공식 주소를 사용합니다).
func assetURLCandidates(ctx context.Context, c *http.Client, mirrors []string, a Asset) []string {
	urls := []string{a.URL}
	for _, m := range mirrors {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m == "" || !strings.HasPrefix(m, "https://") {
			continue
		}
		wrapped, err := mirrorWrap(m, a.URL)
		if err != nil {
			continue
		}
		urls = append(urls, wrapped)
	}
	return orderMirrorsFirst(ctx, c, urls)
}

// orderMirrorsFirst는 가벼운 프로브 한 번으로 건강한 후보를 앞에 배치합니다(공식 소스는 항상 목록에 있으며,
// 단지 정상 이미지 뒤에 있을 수 있음). 모든 탐지가 실패하면 원래 순서 유지(공식 우선).
func orderMirrorsFirst(ctx context.Context, c *http.Client, urls []string) []string {
	if len(urls) <= 1 {
		return urls
	}
	type probe struct {
		idx int
		ok  bool
	}
	ch := make(chan probe, len(urls)-1)
	for i, u := range urls[1:] {
		go func(idx int, u string) {
			ch <- probe{idx: idx, ok: probeMirror(ctx, c, u)}
		}(i, u)
	}
	healthy := make([]int, 0, len(urls)-1)
	for range urls[1:] {
		p := <-ch
		if p.ok {
			healthy = append(healthy, p.idx)
		}
	}
	if len(healthy) == 0 {
		return urls
	}
	out := make([]string, 0, len(urls))
	for _, idx := range healthy {
		out = append(out, urls[1+idx])
	}
	out = append(out, urls[0]) // 공식 소스 폴백
	for i, u := range urls[1:] {
		isHealthy := false
		for _, idx := range healthy {
			if idx == i {
				isHealthy = true
				break
			}
		}
		if !isHealthy {
			out = append(out, u) // 프로브에 실패한 이미지는 최하위로 밀리지만 여전히 로테이션 후보가 될 수 있습니다.
		}
	}
	return out
}

// probeMirror는 미러 후보에 HEAD를 보냅니다: 2xx/3xx는 살아 있음으로 간주. 실패는 조용히 처리(호출자는
// 원래 순서로 롤백), 미러 프로브가 mirrorProbeTimeout을 넘겨 메인 흐름을 차단하는 일은 없습니다.
func probeMirror(ctx context.Context, c *http.Client, rawURL string) bool {
	mu, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// 임베드된 원본 주소가 화이트리스트를 통과하는 것은 탐사의 일부다: 불법 경유는 즉시 실패로 판정한다.
	if _, err := embeddedGitHubURL(mu); err != nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, mirrorProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "pojun-selfupdate")
	req = req.WithContext(withChecker(pctx, mirrorChecker(mu)))
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.ReadFull(resp.Body, make([]byte, 1)) // 조금 소비하여 실제 왕복 탐지를 보장
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// mirrorWrap은 공식 다운로드 주소를 미러 접두사 형식으로 감싸고, 내장 주소의 유효성을 미리 검증합니다.
func mirrorWrap(mirror, raw string) (string, error) {
	emb, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if err := checkURL(emb); err != nil {
		return "", err
	}
	mu, err := url.Parse(mirror)
	if err != nil || mu.Scheme != "https" || mu.Hostname() == "" {
		return "", fmt.Errorf("이미지 접두사는 https://host 형식이어야 함")
	}
	return strings.TrimRight(mirror, "/") + "/" + raw, nil
}
