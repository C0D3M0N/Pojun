package mihomo

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/chu0119/pojun/proxyprobe"
)

// 이 파일은 mihomo의 '대체 설치 소스'입니다: GitHub Release 자산은 많은 프로덕션/고객 네트워크에서
// 전혀 연결 안 됨(실측: api.github.com 도달 가능, 하지만 github.com → objects.githubusercontent.com
// 인 자산 연결 20s 타임아웃), 원래 설치 프로그램에는 총 60s 타임아웃의 GitHub 경로만 있었기에, 그래서
// 「mihomo 설치」는 운영/고객 환경에서 반드시 실패합니다. 여기서 세 가지 경로를 보완합니다:
//   - 공식 GitHub(유지, 다운로드는 이어받기 가능 + 분할 타임아웃으로 변경);
//   - 사용자 지정 URL(내부망 미러 / 접근 가능한 임의의 .gz/.zip/원시 바이너리);
//   - 서버 로컬 파일(오프라인 복사 후 설치).
//
// 사용자 지정 소스는 sha256 전달을 허용합니다; 값이 있으면 강제 검증하고, 없으면 실제 해시를 표시해 수동 비교에 제공합니다.

const (
	installAPITimeout    = 30 * time.Second // GitHub API 메타데이터
	installIdleTimeout   = 60 * time.Second // 연결/body 읽기에 진전이 없으면 이번 시도를 실패로 판정(이어받기 재시도 가능)
	installMaxAttempts   = 6                // 이어받기 재시도 횟수
	installRetryBackoff  = 3 * time.Second  // 재시도 간격
	installOverallBudget = 30 * time.Minute // 전체 설치 과정 상한(느리지만 지속적으로 진행되는 링크)
)

// DefaultMirrors는 GitHub 자산의 기본 가속 접두사입니다(설정 항목 proxypool_mihomo_mirrors로 재정의 가능).
// GitHub API의 공식 SHA-256을 받았을 때만 활성화한다: 미러는 바이트만 전달하며, 해시가 맞지 않으면 자동으로 다음 소스로 전환한다.
var DefaultMirrors = []string{
	"https://gh-proxy.com/", // 실측 4MB/s(2026-11-14)
	"https://ghfast.top/",
	"https://ghproxy.net/", // 실측 42KB/s, 폴백 용도로만
}

// installClient는 전역 타임아웃을 두지 않는 클라이언트를 반환합니다: 단일 다운로드는 attempt 창에 따라 제어되며,
// 브라우저/게이트웨이의 60s 총 타임아웃은 대용량 파일의 저속 다운로드를 잘못 중단시킬 수 있습니다(로컬 실측 10KB/s).
func installClient(proxyURL string) (*http.Client, error) {
	return proxyprobe.ClientFor(strings.TrimSpace(proxyURL), 0)
}

// ensureWritable은 다운로드 전에 디렉터리 쓰기 가능 여부를 먼저 검증하여 '설치 중간에야 권한 오류가 나는' 상황을 빠른 실패로 바꿉니다.
func (m *Manager) ensureWritable() error {
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return fmt.Errorf("mihomo 디렉터리 생성 실패(%s의 소유자/권한 확인): %w", m.dir, err)
	}
	probe, err := os.CreateTemp(m.dir, ".install-probe-*")
	if err != nil {
		return fmt.Errorf("mihomo 디렉터리에 쓸 수 없음(%s): 서비스 사용자에게 data 디렉터리에 대한 쓰기 권한이 있는지 확인하세요: %w", m.dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// payloadFromArchive는 파일 이름 접미사에 따라 압축을 해제하며, 알 수 없는 접미사는 원시 바이너리로 처리한다(사용자 정의 소스에서 흔함).
func payloadFromArchive(name string, data []byte) ([]byte, error) {
	lower := strings.ToLower(name)
	switch {
	case strings.HasSuffix(lower, ".zip"):
		return unzipBinary(data)
	case strings.HasSuffix(lower, ".gz"):
		return gunzip(data)
	default:
		return data, nil
	}
}

// urlBaseName은 URL 경로의 마지막 세그먼트를 취하며(query 무시), 패키지 형식을 판단하는 데 사용됩니다.
func urlBaseName(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Path != "" {
		return filepath.Base(u.Path)
	}
	return filepath.Base(raw)
}

// saveInstalledBinary는 원자적으로 디스크에 기록하고 관리자 상태를 갱신한다.
func (m *Manager) saveInstalledBinary(payload []byte, version, source string, wantSHA string, checksumVerified bool) (InstallResult, error) {
	if len(payload) == 0 {
		return InstallResult{}, errors.New("설치 패키지 압축 해제 결과가 비어 있습니다")
	}
	// 먼저 검증한 뒤 저장: 검증 실패 시 이전에 사용 가능한 바이너리를 덮어써서는 안 됩니다.
	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	if wantSHA != "" && !strings.EqualFold(wantSHA, sha) {
		return InstallResult{}, fmt.Errorf("검증 실패: 기대값 %s, 실제값 %s", strings.ToLower(wantSHA), sha)
	}
	bin := filepath.Join(m.dir, "mihomo")
	if runtime.GOOS == "windows" {
		bin += ".exe"
	}
	// 임시 파일에 먼저 쓴 뒤 rename합니다: 설치 실패 시 반쯤 된 실행 파일이 남아 포트를 점유하거나 잘못 실행되지 않습니다.
	tmp := bin + ".new"
	if err := os.WriteFile(tmp, payload, 0o755); err != nil {
		return InstallResult{}, fmt.Errorf("mihomo 쓰기 실패: %w", err)
	}
	if err := os.Rename(tmp, bin); err != nil {
		_ = os.Remove(tmp)
		return InstallResult{}, fmt.Errorf("mihomo 교체 실패: %w", err)
	}
	_ = os.Chmod(bin, 0o755)

	if version == "" {
		version = detectVersion(bin)
	}

	m.mu.Lock()
	m.binary = bin
	m.version = version
	m.mu.Unlock()
	return InstallResult{Path: bin, Version: version, SHA256: sha, SourceURL: source, ChecksumVerified: checksumVerified || wantSHA != ""}, nil
}

// InstallFromFile은 서버 로컬 파일에서 설치합니다(오프라인/내부망 복사). 파일은 먼저 메모리로 읽어들입니다(상한 있음),
// 그다음 접미사에 따라 압축을 푼다. 호출자는 보통 운영 담당자가 scp로 업로드한 뒤 「서버 파일에서 설치」를 클릭한다.
func (m *Manager) InstallFromFile(src string) (InstallResult, error) {
	src = strings.TrimSpace(src)
	if src == "" {
		return InstallResult{}, errors.New("로컬 파일 경로가 비어 있습니다")
	}
	st, err := os.Stat(src)
	if err != nil {
		return InstallResult{}, fmt.Errorf("로컬 설치 패키지 읽기 실패: %w", err)
	}
	if !st.Mode().IsRegular() {
		return InstallResult{}, fmt.Errorf("일반 파일이 아님: %s", src)
	}
	if st.Size() > downloadLimit {
		return InstallResult{}, fmt.Errorf("설치 패키지가 %dMB 제한을 초과함", downloadLimit>>20)
	}
	if err := m.ensureWritable(); err != nil {
		return InstallResult{}, err
	}
	data, err := os.ReadFile(src)
	if err != nil {
		return InstallResult{}, fmt.Errorf("로컬 설치 패키지 읽기 실패: %w", err)
	}
	payload, err := payloadFromArchive(src, data)
	if err != nil {
		return InstallResult{}, err
	}
	return m.saveInstalledBinary(payload, "", src, "", false)
}

// InstallFromURL 접근 가능한 모든 URL에서 설치(내부 미러/자체 파일 서버). 이어받기 지원
// 및 여러 번 재시도. 감사 B8: 원격 URL 설치 시 sha256을 제공하고 강력히 검증해야 한다—임의로 쓸 수 있는
// 다운로드 소스는 전형적인 공급망 공격 진입점입니다. 「먼저 설치한 뒤 수동으로 해시를 대조」할 때는 이미 오염된 바이너리가
// 한 번 실행되었습니다. 오프라인 복사(InstallFromFile)는 이 제한을 받지 않으며, 운영 로컬 파일은 제어 가능합니다.
// 주의: 공식 GitHub 자산 주소는 제한된 네트워크에서 영원히 연결되지 않을 수 있음 — 이는 네트워크 정책에 속하며,
// 미러(공식 해시 포함)로 전환하거나 로컬 업로드만 하면 됩니다.
func (m *Manager) InstallFromURL(ctx context.Context, rawURL, wantSHA, proxyURL string) (InstallResult, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return InstallResult{}, errors.New("설치 패키지 URL이 비어 있습니다")
	}
	u, err := url.Parse(rawURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return InstallResult{}, fmt.Errorf("http/https 설치 패키지 주소만 지원: %s", rawURL)
	}
	if strings.TrimSpace(wantSHA) == "" {
		return InstallResult{}, errors.New("원격 URL 설치에는 sha256(64자리 16진수) 제공 필수: 먼저 신뢰할 수 있는 환경에서 설치 패키지 해시를 구한 후 설치하세요. 오프라인 환경에서는 「서버 파일에서 설치」를 사용하세요")
	}
	if err := m.ensureWritable(); err != nil {
		return InstallResult{}, err
	}
	client, err := installClient(proxyURL)
	if err != nil {
		return InstallResult{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, installOverallBudget)
	defer cancel()
	data, err := downloadResumable(ctx, client, rawURL, filepath.Join(m.dir, "mihomo.download"))
	if err != nil {
		return InstallResult{}, err
	}
	payload, err := payloadFromArchive(urlBaseName(rawURL), data)
	if err != nil {
		return InstallResult{}, err
	}
	res, err := m.saveInstalledBinary(payload, "", rawURL, strings.TrimSpace(wantSHA), false)
	if err == nil {
		_ = os.Remove(filepath.Join(m.dir, "mihomo.download"))
	}
	return res, err
}

// downloadResumable 이어받기 지원 다운로드: 먼저 <dst>에 쓰고, 연결이 끊기면 기존 바이트 수부터 계속한다
// (Range: bytes=N-). 서버가 Range를 무시하면 자동으로 처음부터 다시 시작합니다.
//
// 타임아웃 모델: 「총 소요 시간 일괄 적용」이 아니라 「60s 동안 아무 진행이 없으면 이번 시도를 실패로 간주」합니다.
// 이렇게 하면 블랙홀 주소는 빠르게 실패 후 재시도되고, 10KB/s지만 데이터가 계속 흐르는 느린 링크는 완전히 다운로드할 수 있다
// (원래 구현의 client.Timeout=60s는 느린 다운로드를 잘못 중단시켜, 프로덕션/고객 환경 설치 실패의 주원인 중 하나였습니다).
func downloadResumable(ctx context.Context, client *http.Client, rawURL, dst string) ([]byte, error) {
	var lastErr error
	zeroStreak := 0 // 연속으로 '단 1바이트도 받지 못한' 횟수: 블랙홀 주소에 빠르게 실패하여 사용자가 6회를 기다리지 않게 합니다
	for attempt := 1; attempt <= installMaxAttempts; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		off := int64(0)
		if st, err := os.Stat(dst); err == nil {
			off = st.Size()
		}
		if off > downloadLimit {
			_ = os.Remove(dst)
			off = 0
		}
		reqCtx, cancel := context.WithCancel(ctx)
		idle := time.AfterFunc(installIdleTimeout, cancel)
		req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, rawURL, nil)
		if err != nil {
			idle.Stop()
			cancel()
			return nil, err
		}
		req.Header.Set("User-Agent", "pojun-mihomo-installer")
		if off > 0 {
			req.Header.Set("Range", fmt.Sprintf("bytes=%d-", off))
		}
		resp, err := client.Do(req)
		if err != nil {
			idle.Stop()
			cancel()
			lastErr = fmt.Errorf("설치 패키지 주소 연결 실패(%d/%d번째, %d바이트 다운로드됨): %w", attempt, installMaxAttempts, off, err)
			if off == 0 {
				zeroStreak++
			} else {
				zeroStreak = 0
			}
			if zeroStreak >= 2 {
				break // 주소가 전혀 연결되지 않음: 즉시 실행 가능한 결론을 제시하고 더 이상 헛돌지 않음
			}
			time.Sleep(installRetryBackoff)
			continue
		}
		status := resp.StatusCode
		if status != http.StatusOK && status != http.StatusPartialContent {
			_ = resp.Body.Close()
			idle.Stop()
			cancel()
			if status == http.StatusRequestedRangeNotSatisfiable && off > 0 {
				if data, err := os.ReadFile(dst); err == nil {
					return data, nil
				}
			}
			return nil, fmt.Errorf("설치 패키지 다운로드 반환 %d", status)
		}
		flags := os.O_CREATE | os.O_WRONLY
		if status == http.StatusPartialContent && off > 0 {
			flags |= os.O_APPEND
		} else {
			// 서버가 Range를 무시함(200 반환) → 처음부터 작성해 두 데이터 조각이 잘못 합쳐지는 것을 방지.
			flags |= os.O_TRUNC
			off = 0
		}
		f, err := os.OpenFile(dst, flags, 0o600)
		if err != nil {
			_ = resp.Body.Close()
			idle.Stop()
			cancel()
			return nil, fmt.Errorf("다운로드 파일 열기 실패: %w", err)
		}
		// 데이터 한 구간을 읽을 때마다 「진전 없음」 타이머를 재설정합니다.
		body := &progressReader{r: resp.Body, touch: func() { idle.Reset(installIdleTimeout) }}
		n, copyErr := io.Copy(f, io.LimitReader(body, downloadLimit-off+1))
		_ = f.Sync()
		_ = f.Close()
		_ = resp.Body.Close()
		idle.Stop()
		cancel()
		total := off + n
		if total > downloadLimit {
			_ = os.Remove(dst)
			return nil, fmt.Errorf("설치 패키지가 %dMB 제한을 초과함", downloadLimit>>20)
		}
		if copyErr != nil {
			lastErr = fmt.Errorf("다운로드 중단(%d/%d번째 시도, %d바이트 저장됨, 이어받기 가능): %w", attempt, installMaxAttempts, total, copyErr)
			if n == 0 && off == 0 {
				zeroStreak++
			} else {
				zeroStreak = 0
			}
			if zeroStreak >= 2 {
				break
			}
			time.Sleep(installRetryBackoff)
			continue
		}
		if total == 0 {
			lastErr = fmt.Errorf("다운로드한 설치 패키지가 비어 있습니다(%d/%d번째 시도).", attempt, installMaxAttempts)
			time.Sleep(installRetryBackoff)
			continue
		}
		data, err := os.ReadFile(dst)
		if err != nil {
			return nil, fmt.Errorf("다운로드한 파일 읽기 실패: %w", err)
		}
		return data, nil
	}
	if lastErr == nil {
		lastErr = errors.New("다운로드 실패")
	}
	return nil, fmt.Errorf("%w; 이 머신에서 해당 주소에 접근할 수 없으면 내부 미러 URL을 사용하거나 '서버 파일에서 설치'를 선택하세요", lastErr)
}

// progressReader는 데이터를 읽을 때마다 한 번 콜백합니다(유휴 타임아웃 타이머 재설정용).
type progressReader struct {
	r     io.Reader
	touch func()
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 && p.touch != nil {
		p.touch()
	}
	return n, err
}

// probeSource는 64KB Range 요청으로 다운로드 소스의 '첫 구간 속도'를 측정하고, 바이트 수와 소요 시간을 반환한다.
// 목적: 미러 간 속도가 100배 차이 날 수 있음(실측 gh-proxy 4MB/s vs ghproxy 42KB/s),
// 순차 시도는 사용자가 느린 소스에서 십여 분을 기다리게 만든다.
func probeSource(ctx context.Context, client *http.Client, rawURL string) (int64, time.Duration) {
	pctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, time.Hour
	}
	req.Header.Set("User-Agent", "pojun-mihomo-installer")
	req.Header.Set("Range", "bytes=0-65535")
	start := time.Now()
	resp, err := client.Do(req)
	if err != nil {
		return 0, time.Hour
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusPartialContent {
		return 0, time.Hour
	}
	n, _ := io.CopyN(io.Discard, resp.Body, 64<<10)
	elapsed := time.Since(start)
	if n == 0 {
		return 0, time.Hour
	}
	return n, elapsed
}

// pickFastestSource는 동시에 속도를 측정해 가장 빠른 소스를 반환하며, 모두 실패하면 빈 문자열을 반환합니다.
func pickFastestSource(ctx context.Context, client *http.Client, sources []string) string {
	type result struct {
		src string
		bps float64
	}
	ch := make(chan result, len(sources))
	for _, src := range sources {
		go func(u string) {
			n, d := probeSource(ctx, client, u)
			ch <- result{u, float64(n) / d.Seconds()}
		}(src)
	}
	best, bestBPS := "", 0.0
	for range sources {
		r := <-ch
		if r.bps > bestBPS {
			best, bestBPS = r.src, r.bps
		}
	}
	return best
}
