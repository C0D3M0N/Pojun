package validators

import (
	"context"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/chromedp/cdproto/page"
	"github.com/chromedp/chromedp"
)

// chromeCandidates는 헤드리스 브라우저의 흔한 실행 파일 이름이다(Kali chromium / Debian
// chromium-browser / 공식 chrome). hostd 도구 목록은 chromium을 설치함; 없으면
// 브라우저 어설션 건너뜀(리플렉션 증거는 warn 유지).
var chromeCandidates = []string{
	"chromium", "chromium-browser", "google-chrome", "google-chrome-stable",
	"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome-stable",
}

// ChromeAvailable은 이 머신에 사용 가능한 헤드리스 브라우저가 있는지 보고합니다.
func ChromeAvailable() bool {
	for _, c := range chromeCandidates {
		if _, err := exec.LookPath(c); err == nil {
			return true
		}
	}
	return false
}

// BrowserExecResult는 브라우저 실행 어서션 결과입니다.
type BrowserExecResult struct {
	Executed bool   `json:"executed"` // alert() 팝업 실제 발생 = payload 실행 수준 증거
	Skipped  bool   `json:"skipped"`  // 로컬에 브라우저 없음(또는 시작 실패) = 어서션 건너뜀
	Detail   string `json:"detail"`
}

// ProbeBrowserExec는 헤드리스 브라우저로 프로브 페이지를 로드하고 alert() 팝업이 실제로 트리거되는지 검증합니다—
// XSS 실행 수준 증거(반사 확인 위에서 한 단계 더 나아가 XBOW validators의 headless 단언에 대응).
// proxyURL이 비어 있지 않으면 브라우저 프로브는 해당 프록시를 사용합니다(플랫폼 출구와 일치, 실제 IP 남기지 않음——OPSEC 규율).
// 총 예산 15s; 팝업이 트리거되면 즉시 응답(HandleJavaScriptDialog)하여 페이지 차단을 방지합니다.
func ProbeBrowserExec(ctx context.Context, probeURL, proxyURL string) BrowserExecResult {
	if !ChromeAvailable() {
		return BrowserExecResult{Skipped: true, Detail: "로컬에 chromium/chrome이 없어 어설션 실행을 건너뜀 (리플렉션 증거는 warn 유지)"}
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.Flag("no-sandbox", true), // Kali/컨테이너는 root로 실행될 수 있음
		chromedp.Flag("disable-gpu", true),
	)
	if proxyURL != "" {
		opts = append(opts, chromedp.ProxyServer(proxyURL))
	}
	for _, c := range chromeCandidates {
		if path, err := exec.LookPath(c); err == nil {
			opts = append(opts, chromedp.ExecPath(path)) // 명시적으로 지정해 기본 탐지가 잘못 선택하는 것을 피함
			break
		}
	}

	allocCtx, cancelAlloc := chromedp.NewExecAllocator(ctx, opts...)
	defer cancelAlloc()
	taskCtx, cancelTask := chromedp.NewContext(allocCtx)
	defer cancelTask()

	var executed atomic.Bool
	dialogs := chromedp.Events(taskCtx, page.JavascriptDialogOpening)
	go func() {
		for _, err := range dialogs {
			if err != nil {
				return
			}
			executed.Store(true) // alert 팝업 실제 발생 = payload 실행됨
			// 팝업에 반드시 응답해야 하며, 그렇지 않으면 페이지가 멈춥니다(예시 모드: 동일 taskCtx에서 Call).
			_, _ = chromedp.Call(taskCtx, page.HandleJavaScriptDialog, page.HandleJavaScriptDialogParams{Accept: true})
		}
	}()

	// v0.24: Run은 제네릭 단일 Action이며, 다단계는 Steps로 조합합니다.
	var evErr error
	_, evErr = chromedp.Run(taskCtx, chromedp.Steps(
		chromedp.Navigate(probeURL),
		chromedp.Sleep(3*time.Second), // onload/onerror에 약간의 트리거 창을 줌
	))
	if evErr != nil {
		if executed.Load() {
			return BrowserExecResult{Executed: true, Detail: "페이지 로드가 팝업으로 중단되었지만 alert() 팝업은 실제로 트리거됨"}
		}
		return BrowserExecResult{Skipped: true, Detail: "브라우저 로드 실패:" + trimErr(evErr) + "(실행 어서션 건너뜀)"}
	}
	return BrowserExecResult{
		Executed: executed.Load(),
		Detail: verdictText(executed.Load(),
			"헤드리스 브라우저가 프로브 페이지를 로드하고 alert() 팝업이 실제로 발생 — XSS 실행 수준 증거",
			"페이지는 로드되었지만 팝업이 트리거되지 않았습니다(payload가 DOM 구조/CSP에 의해 차단되었을 수 있음)",
		),
	}
}

// trimErr는 chromedp 오류 텍스트를 단축합니다.
func trimErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		return s[:200] + "…"
	}
	return s
}
