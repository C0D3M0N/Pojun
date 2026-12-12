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

// 本文件实现弱网韧性的三个原语：断点续传、重试退避、空闲读看门狗。
//
// 设计动机（issue #104）：v0.4.123 之前的一键更新是"单发 GET + 全量写 .part +
// 失败即删"，40MB 级发布包在弱网下断一次线就要从 0 字节重来，用户实测"升级经常
// 中断导致无法升级成功"。install.sh 脚本形态早就带了 --retry 5 与 curl -C -
// （install.sh:346/:792），这里把同等能力补进 Go 一键更新链路。

var (
	// downloadAttempts 是大文件（zip 资产）的尝试次数，覆盖"候选 URL 轮换"：
	// 官方源 + 探测健康的镜像，每次失败换下一个候选再试。
	downloadAttempts = 5
	// smallAttempts 是小文件（SHA256SUMS、Release API 查询）的重试次数——
	// 它们失败多半是瞬时抖动，少量重试即可。
	smallAttempts = 3
	// retryBaseDelay / retryMaxDelay 是指数退避的起点与上限（含抖动）。
	// 用 var 而不是 const：单测要把退避缩到毫秒级。
	retryBaseDelay = 3 * time.Second
	retryMaxDelay  = 30 * time.Second
	// idleReadTimeout 是单次尝试内的空闲读看门狗：连接半死（能收 ACK 不吐数据）
	// 时，30 分钟的 Client.Timeout 会挂满才报错，而前端 SSE watchdog 90s 就已经
	// 判死——必须让后端先于前端放弃，才能触发续传重试。
	idleReadTimeout = 45 * time.Second
)

// downloadResilient 把候选 URL 列表里的资产下载到 dst（断点续传），返回整文件
// 的 SHA256。候选按尝试次数轮换：第一个候选往往是最快的（探测健康的镜像），
// 失败后轮到下一个；全部候选试过仍未成功则按次数上限继续轮换（网络抖动恢复后
// 第一个候选会再次可用）。
//
// dst 中已存在的部分文件（.part）会被续传：先算已有字节数，发 Range 请求；
// 服务端 206 则追加，200 则从头重写，416 且大小恰好等于期望值则直接进校验。
// 下载不完整时 .part **保留**（下次 apply 从断点继续），只有 SHA256 校验失败
// （内容损坏，续传无意义）才由调用方删除。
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

// downloadOnce 执行一次下载尝试。done=true 表示 dst 已经完整（新下载完、续传补完，
// 或断点恰好等于期望大小直接通过完整性检查）。服务器对 Range 回 416 且断点不等于
// 期望大小时，本地重置断点再试一次（迭代而不是递归，上限 2 跳）。
func downloadOnce(ctx context.Context, c *http.Client, rawURL, dst string, size int64, prog Progress, name string, attempt int) (string, bool, error) {
	have := int64(0)
	if st, err := os.Stat(dst); err == nil && st.Mode().IsRegular() {
		have = st.Size()
	}
	// 越界保护：本地断点比期望还大（上次是别的版本/写坏的残留），只能重头。
	if size > 0 && have > size {
		have = 0
	}
	if size == 0 && have > 0 {
		// 无大小元数据的资产没法判断断点是否有效，保守重头。
		have = 0
	}

	// hop 处理 416 回退：服务器少数实现不接受 Range，本地清掉断点全量重下。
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
			// 续传成立，追加写。
		case resp.StatusCode == http.StatusRequestedRangeNotSatisfiable:
			// 断点等于（或超过）文件总长：文件已在本地，交给上层校验。
			if size > 0 && have == size {
				sum, err := fileSHA256(dst)
				return sum, err == nil, err
			}
			resp.Body.Close()
			if hop > 0 || os.Remove(dst) != nil {
				return "", false, nonRetryable(fmt.Errorf("서버가 이어받기 범위에 416을 반환했고, 로컬 중단점을 재설정할 수 없습니다"))
			}
			have = 0
			continue // 本地断点已清，下一跳全量重下
		case resp.StatusCode == http.StatusOK:
			// 全量响应：如果本地有断点，说明服务端不支持 Range，从头重写。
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
			// 空闲看门狗与网络中断都落在这一类：保留 .part，可续传。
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

// getWithRetry 是小文件（SHA256SUMS 等）的 GET：网络类失败退避重试，4xx 直接失败。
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

// retryableStatus 判断 HTTP 状态码是否值得重试：限流与服务器侧错误重试，
// 其余 4xx 是确定性失败（URL 错、没权限），重试只会浪费时间。
func retryableStatus(code int) bool {
	return code == http.StatusTooManyRequests || code == http.StatusRequestTimeout ||
		code >= 500
}

// retryableErr 判断错误是否值得重试。带 nonRetryable 标记的错误（确定性 4xx、
// URL 白名单拒绝等）立即上抛。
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

// retryAfter 解析 Retry-After 头（秒数形式；日期形式不解析，直接用退避值）。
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

// backoffDelay 计算第 attempt 次失败后的退避时长：3s 起指数增长，封顶 30s，
// 叠加 ±30% 抖动防止多实例同步重试。
func backoffDelay(attempt int) time.Duration {
	d := retryBaseDelay << (attempt - 1)
	if d > retryMaxDelay || d <= 0 {
		d = retryMaxDelay
	}
	jitter := time.Duration(float64(d) * 0.3 * (float64(int64(time.Now().UnixNano()%100)) / 100.0))
	return d - jitter/2 + jitter
}

// idleReader 包装响应体：连续 idleTimeout 没有任何字节到达就报错，
// 让 downloadOnce 尽快放弃这次尝试并进入续传重试。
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
	// 读之前先检查空闲时长：上一次读到现在还没数据就超时。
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

// progressWriter 增加重试/续传语境：attempt 从 1 计数，resumed 是本次尝试
// 开始前已存在的字节数。文案直接进 SSE 的 msg，前端无需改协议。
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
