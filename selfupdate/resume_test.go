package selfupdate

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// testCtx는 임의 URL을 허용하는 검증기입니다: 단위 테스트는 httptest의 127.0.0.1 주소를 사용하며,
// 공식 화이트리스트가 이를 거부한다——미러 다운로드 경로의 URL 검증기는 ctx에 연결되어 있다(checkURLCtx),
// 여기에 동일한 허용기를 붙여 httptest 서버를 구동합니다.
func testCtx() context.Context {
	return withChecker(context.Background(), func(*url.URL) error { return nil })
}

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func TestMain(m *testing.M) {
	// 타이밍 매개변수 단축: 백오프는 밀리초 단위, 유휴 워치독은 밀리초 단위, 테스트는 실제로 3s 대기하지 않음.
	retryBaseDelay = 20 * time.Millisecond
	retryMaxDelay = 50 * time.Millisecond
	idleReadTimeout = 800 * time.Millisecond
	os.Exit(m.Run())
}

func shaHex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// brokenServer는 먼저 n바이트를 반환한 뒤 연결을 끊어 약한 네트워크 단절을 시뮬레이션합니다. 다음 요청( Range 포함 가능)
// 정상 완료. (URL, 수신한 Range 헤더의 슬롯)을 반환합니다.
func brokenServer(t *testing.T, content []byte, cutAt int) (*httptest.Server, *atomic.Value) {
	t.Helper()
	var rangeSeen atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rv := r.Header.Get("Range")
		rangeSeen.Store(rv)
		if rv == "" {
			// 첫 번째: 전체 요청을 보내고 cutAt 바이트를 쓴 뒤 끊습니다.
			w.Header().Set("Content-Type", "application/zip")
			flusher, _ := w.(http.Flusher)
			if _, err := w.Write(content[:cutAt]); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			panic(http.ErrAbortHandler) // 연결 재설정 → 클라이언트 unexpected EOF
		}
		// 이어받기 요청: Range 시작점에 맞춰 206을 응답합니다. 파싱 실패 시 전체 200.
		start := int64(0)
		if _, err := fmt.Sscanf(rv, "bytes=%d-", &start); err != nil || start < 0 || int(start) > len(content) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(content)
			return
		}
		w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, len(content)-1, len(content)))
		w.WriteHeader(http.StatusPartialContent)
		_, _ = w.Write(content[start:])
	}))
	t.Cleanup(srv.Close)
	return srv, &rangeSeen
}

// TestDownloadResumesFromPartial은 핵심 요구 사항(issue #104)을 검증합니다: 스트림이 끊긴 후 재시도는 중단 지점부터
// 이어받기를 수행하고, 최종 SHA256은 전체 패키지와 일치하며, 두 번째 요청에는 Range 헤더가 포함됩니다.
func TestDownloadResumesFromPartial(t *testing.T) {
	content := bytes.Repeat([]byte("pojun-resume-test-"), 3000) // ~51KB
	cutAt := len(content) / 3
	srv, rangeSeen := brokenServer(t, content, cutAt)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	if err := os.WriteFile(dst, content[:cutAt], 0o644); err != nil {
		t.Fatal(err)
	}

	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err != nil {
		t.Fatalf("downloadResilient: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch: got %s want %s", got, shaHex(content))
	}
	if rv, _ := rangeSeen.Load().(string); !strings.HasPrefix(rv, "bytes=") {
		t.Fatalf("second request missing Range header, got %q", rv)
	}
	if st, err := os.Stat(dst); err != nil || st.Size() != int64(len(content)) {
		t.Fatalf("dst size=%v err=%v, want %d", st, err, len(content))
	}
}

// TestDownloadKeepsPartialOnFailure는 재시도가 소진된 후 .part가 유지되는지 검증합니다(다음 업그레이드 이어받기 시작점).
func TestDownloadKeepsPartialOnFailure(t *testing.T) {
	// 서버는 항상 전체 응답 중간에 끊습니다: 먼저 Flush로 응답 헤더와 첫 바이트가 실제 클라이언트에 도착하게 합니다
	// (그렇지 않으면 연결이 Do 단계에서 리셋되어 로컬에 임시 파일조차 생성되지 않는다).
	content := bytes.Repeat([]byte("x"), 4096)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content[:100])
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		panic(http.ErrAbortHandler)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	_, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err == nil {
		t.Fatal("expected error after retries exhausted")
	}
	st, statErr := os.Stat(dst)
	if statErr != nil || st.Size() == 0 {
		t.Fatalf("partial file must survive for resume, size=%v err=%v", st, statErr)
	}
}

// TestDownload416WithCompletePart는 중단점이 기대 크기와 정확히 같을 때 416이 바로 로컬 검증으로 가는지 확인합니다.
func TestDownload416WithCompletePart(t *testing.T) {
	content := []byte("complete-content")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusRequestedRangeNotSatisfiable)
	}))
	t.Cleanup(srv.Close)

	dir := t.TempDir()
	dst := filepath.Join(dir, "asset.zip.part")
	if err := os.WriteFile(dst, content, 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, dst, int64(len(content)),
		func(Phase, int, string) {}, "asset.zip")
	if err != nil {
		t.Fatalf("416 short-circuit: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch via 416 path")
	}
}

// TestDownloadRetriesOn5xx는 5xx가 재시도를 트리거하고 복구 후 성공하는지 검증합니다.
func TestDownloadRetriesOn5xx(t *testing.T) {
	content := []byte("hello-after-5xx")
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) <= 2 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)

	got, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, filepath.Join(t.TempDir(), "a.part"), int64(len(content)),
		func(Phase, int, string) {}, "a.zip")
	if err != nil {
		t.Fatalf("expected success on 3rd attempt: %v", err)
	}
	if got != shaHex(content) || calls.Load() != 3 {
		t.Fatalf("calls=%d sha-ok=%v", calls.Load(), got == shaHex(content))
	}
}

// TestDownloadNoRetryOn404는 확정적인 4xx에서 재시도로 시간을 낭비하지 않는지 검증합니다.
func TestDownloadNoRetryOn404(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	_, err := downloadResilient(testCtx(), srv.Client(),
		[]string{srv.URL}, filepath.Join(t.TempDir(), "a.part"), 10,
		func(Phase, int, string) {}, "a.zip")
	if err == nil {
		t.Fatal("expected error")
	}
	if calls.Load() != 1 {
		t.Fatalf("404 must not retry, got %d calls", calls.Load())
	}
}

// TestDownloadRotatesCandidates는 후보 순환을 검증한다: 첫 번째 후보가 계속 끊기면 두 번째 후보가 채운다.
func TestDownloadRotatesCandidates(t *testing.T) {
	content := []byte("content-from-second-candidate")
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(content)
	}))
	t.Cleanup(good.Close)
	bad, _ := brokenServer(t, content, len(content)+10) // 항상 EOF 전에 끊습니다.

	// bad가 먼저: 첫 라운드 시도가 실패하면 good으로 교체합니다.
	got, err := downloadResilient(testCtx(), bad.Client(),
		[]string{bad.URL, good.URL}, filepath.Join(t.TempDir(), "a.part"), int64(len(content)),
		func(Phase, int, string) {}, "a.zip")
	if err != nil {
		t.Fatalf("candidate rotation failed: %v", err)
	}
	if got != shaHex(content) {
		t.Fatalf("sha mismatch after rotation")
	}
}

// TestMirrorWrapAndEmbedded는 미러 URL 조합과 내장 주소 제거를 검증합니다.
func TestMirrorWrapAndEmbedded(t *testing.T) {
	const official = "https://github.com/chu0119/pojun/releases/download/v1/x.zip"
	wrapped, err := mirrorWrap("https://gh-proxy.com", official)
	if err != nil {
		t.Fatal(err)
	}
	want := "https://gh-proxy.com/" + official
	if wrapped != want {
		t.Fatalf("wrapped=%s want %s", wrapped, want)
	}
	mu, err := mirrorWrapParse(want)
	if err != nil {
		t.Fatal(err)
	}
	emb, err := embeddedGitHubURL(mu)
	if err != nil {
		t.Fatalf("embeddedGitHubURL: %v", err)
	}
	if emb.String() != official {
		t.Fatalf("embedded=%s want %s", emb.String(), official)
	}
	// 불법 목표 경유는 반드시 거부되어야 합니다.
	evil, _ := mirrorWrapParse("https://gh-proxy.com/https://evil.com/payload")
	if _, err := embeddedGitHubURL(evil); err == nil {
		t.Fatal("embedded non-GitHub URL must be rejected")
	}
}

func mirrorWrapParse(raw string) (*url.URL, error) {
	return url.Parse(raw)
}

// TestMirrorCheckerAllowsEmbeddedRejectsForeign은 미러 검사기의 허용/거부 경계를 검증합니다.
func TestMirrorCheckerAllowsEmbeddedRejectsForeign(t *testing.T) {
	mirror, _ := url.Parse("https://gh-proxy.com")
	chk := mirrorChecker(mirror)
	// 공식 도메인은 바로 통과합니다.
	if err := chk(mustURL(t, "https://github.com/chu0119/pojun/releases/download/v1/x.zip")); err != nil {
		t.Fatalf("official URL must pass: %v", err)
	}
	// 미러 + 내장 공식 주소 허용.
	if err := chk(mustURL(t, "https://gh-proxy.com/https://github.com/chu0119/pojun/releases/download/v1/x.zip")); err != nil {
		t.Fatalf("mirror with embedded official URL must pass: %v", err)
	}
	// 미러 + 내장 비정상 대상 거부(SSRF 경유).
	if err := chk(mustURL(t, "https://gh-proxy.com/https://evil.com/payload")); err == nil {
		t.Fatal("mirror with embedded foreign URL must be rejected")
	}
	// 기타 도메인은 거부됩니다.
	if err := chk(mustURL(t, "https://evil.com/x")); err == nil {
		t.Fatal("foreign host must be rejected")
	}
}

// TestAssetURLCandidatesHealthyMirrorFirst는 상태가 정상인 미러가 공식 소스 앞에 오는지 검증합니다,
// 프로브에 실패한 미러는 공식 소스 뒤에 배치된다.
func TestAssetURLCandidatesHealthyMirrorFirst(t *testing.T) {
	// mirrorWrap은 https:// 접두사만 허용하며, 미러 후보는 서버 측 TLS 테스트를 사용합니다;
	// 클라이언트가 인증서 검증을 건너뜀(서로 다른 자체 서명 인증서를 쓰는 서버 두 개 테스트).
	alive := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(alive.Close)
	dead := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusBadGateway)
	}))
	t.Cleanup(dead.Close)

	const official = "https://github.com/chu0119/pojun/releases/download/v1/x.zip"
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	urls := assetURLCandidates(testCtx(), client,
		[]string{alive.URL, dead.URL},
		Asset{Name: "x.zip", URL: official, Size: 1},
	)
	if len(urls) != 3 {
		t.Fatalf("want 3 candidates (official + 2 mirrors), got %d: %v", len(urls), urls)
	}
	if urls[0] != alive.URL+"/"+official {
		t.Fatalf("healthy mirror must be first, got %s", urls[0])
	}
	if urls[1] != official {
		t.Fatalf("official must follow unhealthy mirror, got %s", urls[1])
	}
	if urls[2] != dead.URL+"/"+official {
		t.Fatalf("unhealthy mirror must be last, got %s", urls[2])
	}
}

// TestGetWithRetryRetriesNetworkError는 소형 파일 GET의 네트워크 계열 재시도를 검증함.
func TestGetWithRetryRetriesNetworkError(t *testing.T) {
	var calls atomic.Int32
	content := []byte("sums")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(content)
	}))
	t.Cleanup(srv.Close)
	body, err := getWithRetry(testCtx(), srv.Client(), srv.URL)
	if err != nil {
		t.Fatalf("getWithRetry: %v", err)
	}
	defer body.Close()
	buf, err := io.ReadAll(body)
	if err != nil {
		t.Fatalf("read body: %v", err)
	}
	if !bytes.Equal(buf, content) {
		t.Fatalf("body=%q want %q", buf, content)
	}
}

// TestFetchReleaseRetriesOn5xx는 Release API 조회의 경량 재시도를 검증한다.
func TestFetchReleaseRetriesOn5xx(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) == 1 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write([]byte(`{"tag_name":"v9.9.9","assets":[]}`))
	}))
	t.Cleanup(srv.Close)

	// fetchRelease의 checkURL은 api.github.com만 허용한다 —— ctx를 통해 미러 검증기를 연결한다
	// 불가능(그것도 github 내장을 요구함). 공식 URL을 직접 만들어 httptest를 가리키게 하는 것은 불가능,
	// 따라서 여기서는 화이트리스트를 우회합니다: httptest URL + 사용자 정의 ctx 검증기를 사용합니다.
	rel, err := fetchRelease(testCtx(), srv.Client(), srv.URL, "测试")
	if err != nil {
		t.Fatalf("fetchRelease: %v", err)
	}
	if rel.TagName != "v9.9.9" || calls.Load() != 2 {
		t.Fatalf("tag=%s calls=%d", rel.TagName, calls.Load())
	}
}
