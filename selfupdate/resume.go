package selfupdate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// 이 파일은 약한 네트워크 환경 대응의 세 가지 원시 기능을 구현한다: 중단점 재개, 재시도 백오프, 유휴 읽기 워치독.
//
// 설계 동기(issue #104): v0.4.123 이전의 원클릭 업데이트는 "단일 GET + 전체 .part 쓰기 +
// 실패 시 삭제", 40MB급 릴리스 패키지는 약한 네트워크에서 한 번 끊기면 0바이트부터 다시 해야 하며, 사용자 테스트에서 "업그레이드가 자주
// 중단으로 업그레이드 성공 불가" install.sh 스크립트 형태는 이미 --retry 5와 curl -C -를 갖추고 있었습니다.
// (install.sh:346/:792), 여기서는 동등한 기능을 Go 원클릭 업데이트 체인에 추가합니다.

var (
	// downloadAttempts는 대형 파일(zip 에셋)의 시도 횟수로, "후보 URL 로테이션"을 포함함:
	// 공식 소스 + 정상으로 탐지된 미러, 실패할 때마다 다음 후보로 바꿔 재시도합니다.
	downloadAttempts = 5
	// smallAttempts는 작은 파일(SHA256SUMS, Release API 조회)의 재시도 횟수——
	// 이들의 실패는 대부분 일시적 흔들림이므로 소량 재시도면 충분합니다.
	smallAttempts = 3
	// retryBaseDelay / retryMaxDelay는 지수 백오프의 시작점과 상한(지터 포함)이다.
	// const 대신 var를 사용: 단위 테스트에서 백오프를 밀리초 단위로 줄여야 함.
	retryBaseDelay = 3 * time.Second
	retryMaxDelay  = 30 * time.Second
	// idleReadTimeout은 단일 시도 내 유휴 읽기 와치독: 연결 반쯤 죽음(ACK는 받지만 데이터를 내보내지 않음)
	// 때, 30분짜리 Client.Timeout이 끝까지 걸려야 오류가 나고, 프런트엔드 SSE watchdog 90s는 이미
	// 사망 판정——백엔드가 프론트엔드보다 먼저 포기해야 이어받기 재시도를 트리거할 수 있다.
	idleReadTimeout = 45 * time.Second
)

// downloadResilient는 후보 URL 목록의 자산을 dst로 다운로드하며(이어받기), 전체 파일을 반환합니다.
// 의 SHA256. 후보는 시도 횟수에 따라 순환됩니다: 첫 번째 후보가 대개 가장 빠릅니다(정상 미러 탐지),
// 실패하면 다음 차례로 넘어간다; 모든 후보를 시도해도 성공하지 못하면 횟수 상한에 따라 계속 순환한다(네트워크 지터 복구 후
// 첫 번째 후보가 다시 사용 가능해집니다).
//
// dst에 이미 존재하는 부분 파일(.part)은 이어받기 됩니다: 먼저 기존 바이트 수를 계산하고 Range 요청을 보냅니다;
// 서버가 206이면 이어 쓰고, 200이면 처음부터 다시 쓰며, 416이고 크기가 정확히 기대값과 같으면 바로 검증으로 들어갑니다.
// 다운로드가 불완전하면 .part를 **유지**하고(다음 apply는 중단점부터 계속), SHA256 검증 실패일 때만
// (내용 손상, 이어받기 무의미)일 때만 호출자가 삭제합니다.
func downloadResilient(ctx context.Context, c *http.Client, urls []string, dst string, size int64, prog Progress, name string) (string, error) {
	if len(urls) == 0 {
		return "", fmt.Errorf("사용 가능한 다운로드 주소가 없습니다")
	}
	var lastErr error
	for attempt := 1; attempt <= downloadAttempts; attempt++ {
		url := urls[(attempt-1)%len(urls)]
		got, done, err := downloadOnce(ctx, c, url, dst, size, prog, name, attempt)
		if done {
			return got, nil
		}
		if err != nil {
			lastErr = err
			if !retryableErr(err) {
				return "", err
			}
		}
		if attempt < downloadAttempts {
			delay := backoffDelay(attempt)
			prog(PhaseDownload, -1, fmt.Sprintf("다운로드 중단(%v), %s 후 %d번째 재시도, 이어받은 부분 유지…",
				err, delay.Truncate(time.Second), attempt+1))
			select {
			case <-time.After(delay):
			case <-ctx.Done():
				return "", ctx.Err()
			}
		}
	}
	return "", fmt.Errorf("%s 다운로드 실패(%d회 재시도됨): %w", name, downloadAttempts, lastErr)
}

// downloadOnce는 다운로드 시도를 한 번 실행합니다. done=true는 dst가 이미 완전함(새로 다운로드 완료, 이어받기 보충 완료,
// 또는 재개 지점이 기대 크기와 정확히 같으면 무결성 검사를 바로 통과). 서버가 Range에 416을 반환하고 재개 지점이 같지 않으면
// 기대 크기일 때 로컬에서 중단점을 재설정하고 한 번 더 시도합니다(재귀가 아닌 반복, 최대 2홉).
func downloadOnce(ctx context.Context, c *http.Client, rawURL, dst string, size int64, prog Progress, name string, attempt int) (string, bool, error) {
	have := int64(0)
	if st, err := os.Stat(dst); err == nil && st.Mode().IsRegular() {
		have = st.Size()
	}
	// 범위 초과 보호: 로컬 체크포인트가 기대보다 큰 경우(지난번 다른 버전/잘못 기록된 잔여물), 처음부터 다시 해야 한다.
	if size > 0 && have > size {
		have = 0
	}
	if size == 0 && have > 0 {
		// 크기 메타데이터가 없는 자산은 중단점이 유효한지 판단할 수 없으므로 보수적으로 처음부터 시작합니다.
		have = 0
	}

	// hop 처리 416 폴백: 일부 서버 구현이 Range를 허용하지 않으므로, 로컬에서 중단점을 지우고 전체를 다시 다운로드한다.
	for hop := 0; ; hop++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return "", false, err
		}
		if err := checkURLCtx(ctx, req.URL); err != nil {
			return "", false, err
		}
		req.Header.Set("User-Agent", "pojun-selfupdate")
		if have > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", have))
		}

		resp, err := c.Do(req)
		if err != nil {
			return "", false, err
		}
		defer resp.Body.Close()

		switch {
		case resp.StatusCode == http.StatusPartialContent && have > 0:
			// 이어쓰기 성립, 추가 쓰기.
		case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
			// 중단점이 파일 총 길이와 같거나 큼: 파일이 이미 로컬에 있으므로 상위 계층에 검증을 맡깁니다.
			if size > 0 && have == size {
				sum, err := fileSHA256(dst)
				return sum, err == nil, err
			}
			resp.Body.Close()
			if hop > 0 || os.Remove(dst) != nil {
				return "", false, nonRetryable(fmt.Errorf("서버가 이어받기 범위에 416을 반환했고, 로컬 중단점을 재설정할 수 없습니다"))
			}
			have = 0
			continue // 로컬 체크포인트가 지워졌으므로 다음 홉은 전체를 다시 다운로드합니다
		case resp.StatusCode == http.StatusOK:
			// 전체 응답: 로컬에 중단점이 있으면 서버가 Range를 지원하지 않는 것이므로 처음부터 다시 쓴다.
			have = 0
		case retryableStatus(resp.StatusCode):
			if wait := retryAfter(resp.Header.Get("Retry-After")); wait > 0 {
				select {
				case <-time.After(wait):
				case <-ctx.Done():
					return "", false, ctx.Err()
				}
			}
			return "", false, fmt.Errorf("HTTP %d", resp.StatusCode)
		default:
			return "", false, nonRetryable(fmt.Errorf("%s 다운로드: HTTP %d", name, resp.StatusCode))
		}

		flags := os.O_WRONLY
		if resp.StatusCode == http.StatusPartialContent && have > 0 {
			flags |= os.O_APPEND
		} else {
			flags |= os.O_CREATE | os.O_TRUNC
		}
		f, err := os.OpenFile(dst, flags, 0o644)
		if err != nil {
			return "", false, fmt.Errorf("임시 파일 열기: %w", err)
		}
		defer f.Close()

		resumed := have
		w := &progressWriter{total: size, prog: prog, name: name, last: time.Now(), resumed: resumed, attempt: attempt}
		body := newIdleReader(resp.Body, idleReadTimeout)
		if _, err := io.Copy(io.MultiWriter(f, w), body); err != nil {
			// 유휴 워치독과 네트워크 단절은 모두 이 범주에 해당합니다: .part를 유지하며 이어서 전송할 수 있습니다.
			if ctx.Err() == nil {
				return "", false, fmt.Errorf("다운로드 중단(수신 %s): %w", humanSize(w.written), err)
			}
			return "", false, ctx.Err()
		}
		if err := f.Sync(); err != nil {
			return "", false, fmt.Errorf("디스크 저장 실패: %w", err)
		}
		written := resumed + w.written
		if size > 0 && written != size {
			return "", false, fmt.Errorf("다운로드 불완전: 예상 %d 바이트, 실제 %d 바이트", size, written)
		}
		if size == 0 && w.written == 0 && resumed == 0 {
			return "", false, nonRetryable(fmt.Errorf("%s 다운로드 시 빈 응답", name))
		}
		sum, err := fileSHA256(dst)
		if err != nil {
			return "", false, fmt.Errorf("체크섬 계산: %w", err)
		}
		return sum, true, nil
	}
}

// getWithRetry는 작은 파일(SHA256SUMS 등)의 GET입니다: 네트워크 계열 실패는 백오프 재시도, 4xx는 즉시 실패.
func getWithRetry(ctx context.Context, c *http.Client, rawURL string) (io.ReadCloser, error) {
	var lastErr error
	for attempt := 1; attempt <= smallAttempts; attempt++ {
		if attempt > 1 {
			select {
			case <-time.After(backoffDelay(attempt - 1)):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
		if err != nil {
			return nil, err
		}
		if err := checkURLCtx(ctx, req.URL); err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "pojun-selfupdate")
		resp, err := c.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		if resp.StatusCode == http.StatusOK {
			return resp.Body, nil
		}
		resp.Body.Close()
		if !retryableStatus(resp.StatusCode) {
			return nil, nonRetryable(fmt.Errorf("HTTP %d", resp.StatusCode))
		}
		lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return nil, fmt.Errorf("%d회 재시도 후에도 계속 실패: %w", smallAttempts, lastErr)
}

// retryableStatus는 HTTP 상태 코드가 재시도할 가치가 있는지 판단합니다: 속도 제한과 서버 측 오류는 재시도,
// 나머지 4xx는 확정적 실패입니다(URL 오류, 권한 없음). 재시도는 시간만 낭비합니다.
func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout ||
		code >= 500
}

// retryableErr는 오류가 재시도할 가치가 있는지 판단합니다. nonRetryable 표시가 있는 오류(확정적 4xx,
// URL 화이트리스트 거부 등) 즉시 위로 던집니다.
func retryableErr(err error) bool {
	if ne, ok := err.(*nonRetryableError); ok {
		return !ne.fatal
	}
	return true
}

type nonRetryableError struct {
	error
	fatal bool
}

func nonRetryable(err error) error { return &nonRetryableError{error: err, fatal: true} }

// retryAfter는 Retry-After 헤더를 파싱합니다(초 단위 형식; 날짜 형식은 파싱하지 않고 바로 백오프 값을 사용).
func retryAfter(v string) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(v); err == nil && n > 0 {
		d := time.Duration(n) * time.Second
		if d > 60*time.Second {
			d = 60 * time.Second
		}
		return d
	}
	return 0
}

// backoffDelay는 attempt번째 실패 후의 백오프 시간을 계산합니다: 3s부터 지수 증가, 상한 30s,
// ±30% 지터를 추가해 여러 인스턴스가 동시에 재시도하는 것을 방지합니다.
func backoffDelay(attempt int) time.Duration {
	d := retryBaseDelay << (attempt - 1)
	if d > retryMaxDelay || d <= 0 {
		d = retryMaxDelay
	}
	jitter := time.Duration(float64(d) * 0.3 * (float64(int64(time.Now().UnixNano()%100)) / 100.0))
	return d - jitter/2 + jitter
}

// idleReader는 응답 본문을 래핑: idleTimeout 동안 연속으로 바이트가 도착하지 않으면 오류를 보고합니다,
// downloadOnce가 이번 시도를 가능한 한 빨리 포기하고 이어받기 재시도로 넘어가게 합니다.
type idleReader struct {
	mu      sync.Mutex
	r       io.Reader
	last    time.Time
	timeout time.Duration
}

func newIdleReader(r io.Reader, timeout time.Duration) *idleReader {
	return &idleReader{r: r, last: time.Now(), timeout: timeout}
}

func (ir *idleReader) Read(p []byte) (int, error) {
	// 읽기 전에 유휴 시간을 먼저 확인: 마지막 읽기부터 지금까지 데이터가 없으면 타임아웃.
	ir.mu.Lock()
	idle := time.Since(ir.last)
	ir.mu.Unlock()
	if idle > ir.timeout {
		return 0, fmt.Errorf("연결 유휴가 %s를 초과하여 끊김으로 판정", ir.timeout.Truncate(time.Second))
	}
	n, err := ir.r.Read(p)
	if n > 0 {
		ir.mu.Lock()
		ir.last = time.Now()
		ir.mu.Unlock()
	}
	return n, err
}

// progressWriter에 재시도/재개 맥락을 추가: attempt는 1부터 세고, resumed는 이번 시도
// 시작 전에 이미 존재하던 바이트 수. 문구가 SSE의 msg로 직접 들어가므로 프런트엔드는 프로토콜을 바꿀 필요가 없다.
type progressWriter struct {
	total   int64
	written int64
	resumed int64
	attempt int
	name    string
	prog    Progress
	last    time.Time
}

func (w *progressWriter) Write(b []byte) (int, error) {
	w.written += int64(len(b))
	if time.Since(w.last) < 300*time.Millisecond {
		return len(b), nil
	}
	w.last = time.Now()
	pct := -1
	total := w.resumed + w.written
	if w.total > 0 {
		pct = int(total * 100 / w.total)
	}
	prefix := ""
	if w.attempt > 1 || w.resumed > 0 {
		parts := make([]string, 0, 2)
		if w.attempt > 1 {
			parts = append(parts, fmt.Sprintf("%d번째 시도", w.attempt))
		}
		if w.resumed > 0 {
			parts = append(parts, fmt.Sprintf("이어서 전송됨: %s", humanSize(w.resumed)))
		}
		prefix = "（" + strings.Join(parts, " · ") + "）"
	}
	w.prog(PhaseDownload, pct, fmt.Sprintf("%s 다운로드 중 %s / %s", prefix,
		humanSize(total), humanSize(w.total)))
	return len(b), nil
}
