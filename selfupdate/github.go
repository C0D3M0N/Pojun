package selfupdate

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Repo가 배포 소스이다.
//
// 의도적으로 **런타임 구성 항목**이 아닌 빌드 시점 변수로 만듦: 업데이트 소스를 설정 가능하게 하면 구성 변경 권한이 있는 누구에게나
// 원격 코드 실행 채널 하나는 침투 테스트 플랫폼에서 열어둘 수 없는 구멍입니다. 2차 개발/이미지는 빌드 시
// `-ldflags "-X github.com/chu0119/pojun/selfupdate.Repo=owner/name"`로 덮어쓰며,
// 이렇게 바꾸는 것은 산출물 자체이며, 런타임에 변조 가능한 스위치가 아닙니다.
var Repo = "chu0119/pojun"

// githubToken is the optional GitHub API token for update checks. Set via
// SetGitHubToken; it only affects the JSON API (api.github.com), not the binary
// download path (release asset URLs are public).
var githubToken string

// SetGitHubToken sets the GitHub API token used for update checks. An empty
// string clears it (falls back to anonymous 60 req/hour).
func SetGitHubToken(token string) {
	githubToken = strings.TrimSpace(token)
}

func latestURL() string { return "https://api.github.com/repos/" + Repo + "/releases/latest" }

func tagURL(tag string) string {
	return "https://api.github.com/repos/" + Repo + "/releases/tags/" + tag
}

// allowedHosts는 업그레이드 체인에서 접근할 수 있는 도메인을 제한합니다. 아래 checkRedirect와 함께 사용합니다,
// 어느 한 홉이라도 목록 밖 호스트로 리다이렉트되면 바로 실패합니다——이는 DNS 오염 / 중간자 공격을 방지하기 위한
// 바이너리를 교체할 때의 첫 번째 관문, 두 번째는 SHA256SUMS 비교입니다.
var allowedHosts = map[string]bool{
	"api.github.com":                       true,
	"github.com":                           true,
	"objects.githubusercontent.com":        true, // release 자산이 실제로 위치하는 객체 스토리지
	"release-assets.githubusercontent.com": true,
	"raw.githubusercontent.com":            true,
}

// Release는 GitHub Release에서 우리가 관심 있는 필드입니다.
type Release struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	Draft       bool      `json:"draft"`
	Prerelease  bool      `json:"prerelease"`
	PublishedAt time.Time `json:"published_at"`
	HTMLURL     string    `json:"html_url"`
	Assets      []Asset   `json:"assets"`
}

// Asset은 Release에 첨부된 하나의 파일입니다.
type Asset struct {
	Name string `json:"name"`
	URL  string `json:"browser_download_url"`
	Size int64  `json:"size"`
}

// NewClient는 GitHub 도메인만 인식하는 HTTP 클라이언트를 생성합니다. proxy가 비어 있으면 직접 연결합니다.
//
// 의도적으로 기본 Transport를 재사용하지 않음: 업그레이드 경로는 반드시 TLS를 강제하고 인증서를 검증해야 하며, 다른 곳에 의해
// 설정된 InsecureSkipVerify 등이 영향을 미칩니다.
func NewClient(proxy string) *http.Client {
	tr := &http.Transport{
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 15 * time.Second,
	}
	if p := strings.TrimSpace(proxy); p != "" {
		if pu, err := url.Parse(p); err == nil {
			tr.Proxy = http.ProxyURL(pu)
		}
	}
	return &http.Client{
		Transport: tr,
		Timeout:   30 * time.Minute, // 전체 패키지를 다운로드하며, 요청 단위 타임아웃으로 멈춰서는 안 됩니다
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("리디렉션이 너무 많음")
			}
			// 검증기는 요청에 함께 전달됨: 공식 경로는 기본 화이트리스트; 미러 경로는 미러 호스트를 허용,
			// 다만 내장된 원본 GitHub 주소가 화이트리스트를 통과해야 합니다(mirror.go 참조).
			return checkURLCtx(req.Context(), req.URL)
		},
	}
}

// checkURL은 https + 도메인 허용 목록을 강제합니다.
func checkURL(u *url.URL) error {
	if u.Scheme != "https" {
		return fmt.Errorf("HTTPS가 아닌 주소 거부: %s", u.Scheme+"://"+u.Host)
	}
	if !allowedHosts[strings.ToLower(u.Hostname())] {
		return fmt.Errorf("GitHub 외 도메인 거부: %s", u.Hostname())
	}
	return nil
}

// FetchLatest는 최신 정식 버전을 조회합니다.
func FetchLatest(ctx context.Context, c *http.Client) (*Release, error) {
	return fetchRelease(ctx, c, latestURL(), "최신 정식 버전")
}

// FetchByTag는 지정된 tag의 Release를 조회합니다(동반 바이너리 자체 교체 시 주 프로그램 버전에 맞추는 용도).
//
// 버전 번호는 두 가지 표기가 있습니다: Release tag는 v 접두사가 붙고(v0.3.23), 바이너리에 주입되는 버전 번호는 붙지 않습니다.
// (build.sh가 `${POJUN_BUILD_VERSION#v}`를 제거합니다). 둘 다 시도해 표기 차이로 인한
// "버전이 존재하지 않음"을 보고합니다 — 실제로 hostd가 0.3.23으로 조회하면 이 문제가 발생합니다.
func FetchByTag(ctx context.Context, c *http.Client, tag string) (*Release, error) {
	tag = strings.TrimSpace(tag)
	if tag == "" {
		return nil, fmt.Errorf("버전 번호 누락")
	}
	rel, err := fetchRelease(ctx, c, tagURL(tag), tag)
	if err == nil {
		return rel, nil
	}
	if rel2, err2 := fetchRelease(ctx, c, tagURL(alternateTag(tag)), tag); err2 == nil {
		return rel2, nil
	}
	return nil, err
}

// alternateTag는 같은 버전의 다른 표기(v0.3.23 ↔ 0.3.23)를 반환합니다.
func alternateTag(tag string) string {
	if strings.HasPrefix(tag, "v") {
		return strings.TrimPrefix(tag, "v")
	}
	return "v" + tag
}

// setAPIHeaders sets the common headers for GitHub API requests. If a token is
// configured (SetGitHubToken), it adds an Authorization header to raise the
// rate limit from 60/hour to 5000/hour.
func setAPIHeaders(req *http.Request) {
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "pojun-selfupdate")
	if githubToken != "" {
		req.Header.Set("Authorization", "Bearer "+githubToken)
	}
}

func fetchRelease(ctx context.Context, c *http.Client, apiURL, what string) (*Release, error) {
	var lastErr error
	for attempt := 1; attempt <= smallAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-time.After(backoffDelay(attempt - 1)):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		rel, retry, err := fetchReleaseOnce(ctx, c, apiURL, what)
		if err == nil {
			return rel, nil
		}
		lastErr = err
		if !retry {
			return nil, err
		}
	}
	return nil, lastErr
}

// fetchReleaseOnce는 Release 조회를 한 번 보냅니다. retry=true는 다시 시도할 가치가 있음을 의미합니다(네트워크 오류, 5xx,
// 레이트 리밋); 나머지 4xx는 확정적 실패다.
func fetchReleaseOnce(ctx context.Context, c *http.Client, apiURL, what string) (*Release, bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, false, err
	}
	if err := checkURLCtx(ctx, req.URL); err != nil {
		return nil, false, err
	}
	setAPIHeaders(req)
	resp, err := c.Do(req)
	if err != nil {
		return nil, true, fmt.Errorf("GitHub 접근 실패: %w", err)
	}
	defer resp.Body.Close()

	switch {
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusTooManyRequests:
		// 인증 없는 GitHub API는 IP당 시간당 60회라서, 출구 IP를 공유하면 쉽게 한도에 걸립니다.
		return nil, false, fmt.Errorf("GitHub API 속도 제한(시간당 60회), 잠시 후 다시 시도하세요")
	case resp.StatusCode == http.StatusNotFound:
		return nil, false, fmt.Errorf("저장소 %s에 %s가 없습니다", Repo, what)
	case resp.StatusCode >= 500:
		return nil, true, fmt.Errorf("GitHub 반환 %d", resp.StatusCode)
	case resp.StatusCode != http.StatusOK:
		return nil, false, fmt.Errorf("GitHub 반환 %d", resp.StatusCode)
	}

	var rel Release
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, false, fmt.Errorf("Release 파싱 실패: %w", err)
	}
	if strings.TrimSpace(rel.TagName) == "" {
		return nil, false, fmt.Errorf("Release에 tag가 없음")
	}
	return &rel, false, nil
}

// AssetName은 현재 플랫폼에 해당하는 릴리스 패키지 이름을 반환하며, build.sh의 package_binary와 일치해야 합니다:
// pojun-<버전>-<os>-<arch>.zip(버전 번호에 v 접두사 없음).
func AssetName(tag, goos, goarch string) string {
	return fmt.Sprintf("pojun-%s-%s-%s.zip", strings.TrimPrefix(tag, "v"), goos, goarch)
}

// FindAsset은 Release에서 이름으로 자산을 찾습니다.
func (r *Release) FindAsset(name string) (Asset, bool) {
	for _, a := range r.Assets {
		if strings.EqualFold(a.Name, name) {
			return a, true
		}
	}
	return Asset{}, false
}
