package vulnintel

// nuclei-templates 템플릿 트리 관리 및 스캔 도구 지원:
// - EnsureTemplates: 템플릿 트리가 없으면 git clone --depth 1, 있으면 git pull(fast-forward)
// - 템플릿 트리 디렉터리 기본값은 <data>/nuclei-templates이며, server에서 전달됩니다
// - FindNucleiTemplates(poc.go 참조)는 CVE로 템플릿 상대 경로를 찾음
//
// 의도적으로 go-git을 쓰지 않습니다: 실행 이미지에서 git CLI 사용 가능성이 보장됩니다(Dockerfile에서 git 설치).
// 또한 --depth 1 얕은 클론은 명령줄로 하는 게 가장 직접적이다.

import (
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/honeyguard"
)

// TemplatesDir는 템플릿 트리 위치입니다(기본값은 실행 파일 옆 nuclei-templates/).
func TemplatesDir(dataDir string) string {
	return filepath.Join(dataDir, "nuclei-templates")
}

// EnsureTemplates clones or updates the template tree. Best-effort: returns
// error but callers log it — scan_with_nuclei degrades to "templates
// unavailable" messaging rather than failing the sync.
//
// proxy는 선택적 아웃바운드 프록시(http/https/socks5, 비어 있음=직접 연결)이다. 템플릿 트리는 github.com에 있으며,
// 국내/캠퍼스망 직접 연결은 반드시 타임아웃됩니다——프록시를 전달하지 않으면 여기서는 clone failed만 보고할 수 있으므로 호출자는 이를 사용해야 합니다
// 플랫폼에 설정된 「설치 에이전트/전역 프록시」가 입력되며, 업데이트 가져오기와 같은 출구를 사용합니다.
//
// 자동 복구 시맨틱(v0.3.96): clone/pull 실패 시 미완성 디렉터리를 정리합니다. git 중단으로 남은 .git
// 빈 껍데기 때문에 디렉터리가 '존재하지만 템플릿 없음'이 되고, 상태 페이지는 계속 템플릿 0개를 표시하며 자가 복구되지 않습니다(Kali 실측).
// 성공 후 yaml 템플릿 수 >0을 검증하고, 빈 트리도 실패로 정리하며 다음 라운드에 다시 clone한다.
func EnsureTemplates(ctx context.Context, dir, proxy string) error {
	// git 새니타이징(issue #118, ArtexPot Class 1): 저장소 config에서 filter/ext/를 선언할 수 있습니다.
	// fsmonitor/hooks 등 외부 프로그램은 checkout 시 실행됩니다. 템플릿 트리는 고정 공식 소스이지만, 여전히
	// 전체 소독 수행 — repo config 실행 표면을 끄고, 공급망 오염과 구성 주입을 방어합니다.
	env := append(os.Environ(), honeyguard.GitSafeEnv(false)...)
	env = append(env, "GIT_HTTP_LOW_SPEED_LIMIT=1000", "GIT_HTTP_LOW_SPEED_TIME=30")
	cfg := honeyguard.GitSafeConfigFlags()
	if proxy != "" {
		// git이 인식하는 것은 http_proxy/https_proxy입니다(대소문자 모두 설정해야 하며, 버전마다 읽는 값이 다릅니다),
		// socks5 프록시는 ALL_PROXY만 통합니다.
		env = append(env,
			"http_proxy="+proxy, "https_proxy="+proxy, "HTTP_PROXY="+proxy, "HTTPS_PROXY="+proxy,
			"ALL_PROXY="+proxy, "all_proxy="+proxy)
	}
	if _, err := os.Stat(filepath.Join(dir, ".git")); err == nil {
		// update: fetch + fast-forward only, ignore local drift
		args := append([]string{}, cfg...)
		args = append(args, "-C", dir, "pull", "--ff-only", "--quiet")
		cmd := exec.CommandContext(ctx, "git", args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		if err != nil {
			// 가져오기 실패는 두 가지입니다: 네트워크/시간 초과(디렉터리는 남겨 두고 다음에 다시 pull); 저장소 자체 손상
			// (pull이 반복 실패하면 영원히 고칠 수 없고, 삭제 후 다시 clone해야 자가 복구됩니다). 여기서는 보수적으로 처리합니다:
			// 디렉터리에 yaml이 하나도 없을 때만 손상으로 간주하여 정리합니다.
			if CountTemplates(dir) == 0 {
				os.RemoveAll(dir)
				return fmt.Errorf("nuclei templates pull 실패 및 디렉터리에 템플릿 없음(잔여물 정리 완료, 다음 라운드에 재clone 대기): %v: %s",
					err, strings.TrimSpace(string(out)))
			}
			return fmt.Errorf("nuclei templates pull: %v: %s", err, strings.TrimSpace(string(out)))
		}
		return verifyTemplates(dir)
	}
	if err := os.MkdirAll(filepath.Dir(dir), 0o755); err != nil {
		return err
	}
	args := append([]string{}, cfg...)
	args = append(args, "clone", "--depth", "1", "--single-branch", "--quiet",
		"https://github.com/projectdiscovery/nuclei-templates.git", dir)
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		// clone이 실패하면 반드시 반쯤 완성된 결과(.git 또는 일부 작업 트리)가 남습니다. 정리하지 않으면 다음 라운드에서 .git을 보게 됩니다
		// pull 분기로 가서 불완전한 저장소에 pull하면 절대 고칠 수 없습니다(Kali 실측 14시간 동안 멈춤).
		os.RemoveAll(dir)
		return fmt.Errorf("nuclei templates clone(잔여물 정리 완료, 다음 라운드 재시도): %v: %s", err, strings.TrimSpace(string(out)))
	}
	return verifyTemplates(dir)
}

// verifyTemplates 클론/풀 성공 후 콘텐츠 검증: 템플릿 트리에 yaml이 하나도 없음 = 무효
// (네트워크 프록시가 오류 페이지를 반환했거나 디스크가 가득 찬 등의 상황에서 빈 작업 트리가 생성된 경우), 실패로 정리합니다.
func verifyTemplates(dir string) error {
	if n := CountTemplates(dir); n == 0 {
		os.RemoveAll(dir)
		return fmt.Errorf("nuclei templates 검증 실패: 디렉터리에 yaml 템플릿 없음(잔여물 정리 완료, 다음 라운드에 재시도)")
	}
	return nil
}

// CountTemplates는 디렉터리 아래의 .yaml 템플릿 파일 수를 재귀적으로 집계합니다(.yaml, .yml은 포함하지 않음——
// nuclei-templates 저장소는 모두 .yaml을 사용합니다）。
func CountTemplates(dir string) int {
	n := 0
	filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return nil // 읽을 수 없는 하위 트리는 건너뛰고 통계를 중단하지 않는다
		}
		if !d.IsDir() && strings.EqualFold(filepath.Ext(path), ".yaml") {
			n++
		}
		return nil
	})
	return n
}

// NucleiInstalled reports whether the nuclei binary is on PATH.
func NucleiInstalled() bool {
	_, err := exec.LookPath("nuclei")
	return err == nil
}

// ScanArgs is scan_with_nuclei's validated input.
type ScanArgs struct {
	Target       string        // URL/host to scan
	CVEID        string        // optional: restrict to templates mentioning this CVE
	Severity     string        // optional: comma list critical,high,medium,low
	TimeoutTotal time.Duration // whole-run ceiling (default 10m, cap 30m)
	// Proxy는 출구 프록시 URL이다(비어 있을 수 있음). 비어 있음=직접 연결, 명령에 -proxy가 나타나지 않는다——
	// nuclei의 -proxy는 string[]이며, 빈 항목은 프록시 파싱을 실패시킴.
	Proxy string
	// RateLimit은 초당 요청 상한입니다(nuclei -rate-limit). 0 = 이 매개변수를 추가하지 않음,
	// 명령은 업그레이드 전과 완전히 동일하다; 리소스 적응이 켜져 있고 용량이 다소 작을 때는 agent 계층에서 스케일링한 뒤 전달된다.
	RateLimit int
}

// EffectiveTimeout은 전체 라운드 타임아웃을 정규화합니다: <=0이면 10m, >30m이면 30m으로 클램프합니다.
// BuildNucleiCmd와 agent 측 GNU timeout 래퍼가 이 규칙 세트를 공유하여 두 곳의 클램핑이 어긋나는 것을 방지합니다.
func EffectiveTimeout(d time.Duration) time.Duration {
	if d <= 0 {
		return 10 * time.Minute
	}
	if d > 30*time.Minute {
		return 30 * time.Minute
	}
	return d
}

// normalizeNucleiProxy는 ToolSet의 출구 프록시를 nuclei -proxy가 받아들이는 형식으로 정규화합니다.
// 규칙은 agent 측 buildHTTPClient와 동일: scheme이 없을 때만 http://를 보충하고, 절대 무조건 붙이지 않는다
// (프로덕션 값은 traffic.ProxyAddr를 거치면 항상 http://가 붙어, 무조건 이어 붙이면 http://http://…가 됩니다).
// 비어 있음/순수 공백=직접 연결, 호출자는 -proxy를 전송하지 않습니다. 쉼표는 전부 거부합니다: -proxy는 string[]이며, 쉼표는 다음과 같이 취급됩니다
// 다중 프록시 구분자, 쉼표가 포함된 암호가 있는 URL은 조용히 쪼개져 깨집니다(-silent에서는 '적중 없음'과 동일). 여기서는 처리하지 않습니다.
// 퍼센트 인코딩——인코딩된 userinfo를 프록시가 인식하지 못할 수 있으므로 차라리 명시적으로 오류를 내는 편이 낫습니다.
// 포트는 필수입니다: nuclei v3.11.1은 시작 시 Hostname():Port()로 TCP 활성 확인을 수행하며, 포트가 없으면 바로
// Logger.Fatal, 도구 계층에서 미리 오류를 내야 읽을 수 있는 이유를 제공할 수 있습니다.
func normalizeNucleiProxy(raw string) (string, error) {
	p := strings.TrimSpace(raw)
	if p == "" {
		return "", nil
	}
	if strings.Contains(p, ",") {
		return "", fmt.Errorf("프록시 주소에 쉼표가 포함됨(%q): nuclei는 -proxy를 다중 프록시 목록으로 분리하므로 쉼표가 없는 주소를 사용하세요", p)
	}
	if !strings.Contains(p, "://") {
		p = "http://" + p
	}
	u, err := url.Parse(p)
	if err != nil {
		return "", fmt.Errorf("프록시 주소를 해석할 수 없음(%q): %v", p, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5":
	default:
		return "", fmt.Errorf("지원하지 않는 프록시 프로토콜(%q): http/https/socks5만 허용됩니다", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("프록시 주소에 호스트가 없습니다(%q)", p)
	}
	if u.Port() == "" {
		return "", fmt.Errorf("프록시 주소에 포트가 없음(%q): nuclei는 시작 시 host:port로 활성 확인하므로 포트가 없으면 바로 종료됩니다", p)
	}
	return p, nil
}

// BuildNucleiCmd assembles the nuclei invocation. Templates restricted to the
// local tree (-t <dir>) so we never trigger nuclei's own template download
// (offline-friendly, version-pinned); -silent keeps output parseable; JSONL
// output goes to stdout for the agent to read. The returned cancel MUST be
// called by the caller after the run (it bounds the whole-run ceiling).
func BuildNucleiCmd(ctx context.Context, templatesDir string, a ScanArgs) (*exec.Cmd, context.CancelFunc, error) {
	if strings.TrimSpace(a.Target) == "" {
		return nil, nil, fmt.Errorf("target은 비어 있을 수 없습니다")
	}
	if _, err := os.Stat(filepath.Join(templatesDir, ".git")); err != nil {
		return nil, nil, fmt.Errorf("템플릿 트리 사용 불가(%s): 먼저 동기화기가 초기화를 완료할 때까지 기다리세요", templatesDir)
	}
	timeout := EffectiveTimeout(a.TimeoutTotal)
	runCtx, cancel := context.WithTimeout(ctx, timeout)

	args := []string{
		"-target", a.Target,
		"-t", templatesDir,
		"-jsonl",
		"-silent",
		"-no-color",
		"-disable-update-check",
	}
	// 출구 프록시: Traffic 캡처 / 전역 프록시 / 엄격한 출구 센티널 모두 ToolSet.egressProxy를 통해 유입된다.
	// 반드시 여기서 내보내야 합니다: scan_with_nuclei는 명령만 조립하고, nuclei는 Bash가 실행합니다,
	// "nuclei는 env 지원이 불안정하다"는 제약은 프롬프트만으로 강제할 수 없습니다.
	if prox, perr := normalizeNucleiProxy(a.Proxy); perr != nil {
		cancel()
		return nil, nil, perr
	} else if prox != "" {
		args = append(args, "-proxy", prox)
	}
	if cve := strings.TrimSpace(a.CVEID); cve != "" {
		templates := FindNucleiTemplates(templatesDir, cve)
		if len(templates) == 0 {
			cancel()
			return nil, nil, fmt.Errorf("템플릿 트리에 %s와 일치하는 템플릿이 없습니다(트리가 만료되었을 수 있으며 다음 동기화를 기다립니다)", cve)
		}
		for _, rel := range templates {
			args = append(args, "-t", filepath.Join(templatesDir, filepath.FromSlash(rel)))
		}
	}
	if sev := strings.TrimSpace(a.Severity); sev != "" {
		args = append(args, "-severity", sev)
	}
	// 리소스 적응: 용량이 작은 머신/컨테이너는 비례적으로 속도를 낮춰 스캐너가 CPU/대역폭을 모두 소진하지 않도록 합니다.
	// 0 = 해당 매개변수를 생략함(업그레이드 전 기본 명령).
	if a.RateLimit > 0 {
		args = append(args, "-rate-limit", strconv.Itoa(a.RateLimit))
	}
	return exec.CommandContext(runCtx, "nuclei", args...), cancel, nil
}
