package hostd

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/chu0119/pojun/hosttools"
	"github.com/chu0119/pojun/proxyprobe"
	"github.com/chu0119/pojun/selfupdate"
)

// State 작업 상태.
// scriptInstallTimeout은 script 유형 설치의 벽시계 상한입니다. 느린 네트워크를 위한 여유를 충분히 줍니다(다운로드 +
// 압축 해제 + 컴파일), 그러나 무한 대기는 절대 허용하지 않습니다: 타임아웃 후 실패로 기록하고 큐는 다음 항목으로 계속 진행합니다.
const scriptInstallTimeout = "900"

const (
	// execWaitDelay는 프로세스 종료/취소 후 cmd.Wait가 I/O 파이프가 닫힐 때까지 계속 기다리는 상한입니다.
	//
	// 설치 명령의 stdout/stderr는 메모리 logWriter(*os.File 아님)에 연결되며, Go는 생성합니다
	// os.Pipe로 만들고 goroutine이 복사합니다; 손자 프로세스가 쓰기 끝을 상속할 때 이 상한을 두지 않으면 Wait가 계속
	// 등의 파이프 EOF로 작업 및 용량 1의 설치 큐가 함께 멈춥니다(2026-11-28 감사에서 확인).
	execWaitDelay = 10 * time.Second

	// cancelWaitTimeout은 취소 후 프로세스 그룹이 실제로 사라질 때까지 기다리는 상한이며, 메인 서비스와
	// jobWaitGone의 2s 기준과 일치: SIGKILL은 단지 큐에 넣을 뿐, 종료를 기다리지 않고 다음 회차를 통과시킵니다
	// 설치가 남아 있는 apt/dpkg 잠금과 충돌한다.
	cancelWaitTimeout = 2 * time.Second
)

type State string

const (
	StateQueued    State = "queued"
	StateRunning   State = "running"
	StateDone      State = "done"
	StateFailed    State = "failed"
	StateCancelled State = "cancelled"
)

const (
	maxLogBytes = 256 << 10 // 단일 작업에서 보존하는 최대 로그(초과분은 끝을 자름)
	binDir      = "/usr/local/bin"
)

// Job은 한 번의 설치 작업입니다.
type Job struct {
	ID        string    `json:"id"`
	ToolID    string    `json:"tool_id"`
	ToolName  string    `json:"tool_name"`
	State     State     `json:"state"`
	ExitCode  int       `json:"exit_code"`
	Err       string    `json:"error,omitempty"`
	StartedAt time.Time `json:"started_at"`
	EndedAt   time.Time `json:"ended_at,omitempty"`
	Log       string    `json:"log"`

	mu     sync.Mutex
	buf    bytes.Buffer
	cancel context.CancelFunc
}

func (j *Job) append(line string) {
	j.mu.Lock()
	defer j.mu.Unlock()
	j.buf.WriteString(line)
	if j.buf.Len() > maxLogBytes {
		// 앞부분을 잘라내고 끝부분을 유지합니다(설치 실패 원인은 보통 마지막에 있습니다)
		b := j.buf.Bytes()
		keep := b[len(b)-maxLogBytes:]
		j.buf.Reset()
		j.buf.WriteString("…(앞부분 로그는 잘렸습니다)…\n")
		j.buf.Write(keep)
	}
	j.Log = j.buf.String()
}

func (j *Job) setState(s State) {
	j.mu.Lock()
	j.State = s
	j.mu.Unlock()
}

func (j *Job) setErr(err error) {
	if err == nil {
		return
	}
	j.mu.Lock()
	j.Err = err.Error()
	j.mu.Unlock()
}

// Server 작업 관리자 + HTTP 인터페이스.
type Server struct {
	mu     sync.Mutex
	jobs   map[string]*Job
	sem    chan struct{} // 직렬 실행: apt/dpkg는 동시 실행 불가
	pkgMgr PkgMgr
	logger *log.Logger
	// base는 작업의 부모 ctx. **절대** HTTP 요청의 ctx를 쓰면 안 됨: handler 반환 후 즉시 취소됨,
	// 대기 중인 작업은 즉시 cancelled로 바뀝니다(실측으로 겪음).
	base context.Context

	// Version은 어시스턴트의 빌드 버전이고, SelfPath는 자체 실행 파일입니다(main에서 주입).
	// 도우미는 root 소유의 /usr/local/bin에 설치되고, 메인 서비스는 ProtectSystem=strict로 잠겨 있어 쓸 수 없습니다,
	// 따라서 '어시스턴트 자체의 업그레이드'는 어시스턴트만 할 수 있습니다.
	Version  string
	SelfPath string

	upgrading atomic.Bool

	// fw는 ACME용 임시 방화벽 허용을 관리합니다(80/443만 건드리고, 사용 후 철회).
	fw *firewallManager
}

// NewServer 생성자. base는 프로세스 수명 주기 ctx(데몬 프로세스 종료 시 취소됨)이며, nil을 전달하면 Background를 사용합니다.
func NewServer(base context.Context, logger *log.Logger) *Server {
	if logger == nil {
		logger = log.Default()
	}
	if base == nil {
		base = context.Background()
	}
	return &Server{
		jobs:   map[string]*Job{},
		sem:    make(chan struct{}, 1),
		pkgMgr: DetectPkgMgr(),
		logger: logger,
		base:   base,
		fw:     newFirewallManager(),
	}
}

func newID() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// Start는 설치를 한 번 시작합니다. toolID는 hosttools 화이트리스트에 포함되어야 하며, 그렇지 않으면 거부됩니다.
// parent는 프로세스 수준 ctx여야 하며, HTTP 요청의 ctx를 전달하면 안 됩니다(Server.base 주석 참조).
func (s *Server) Start(parent context.Context, toolID, proxy string) (*Job, error) {
	return s.start(parent, toolID, proxy, InstallSources{})
}

func (s *Server) start(parent context.Context, toolID, proxy string, sources InstallSources) (*Job, error) {
	if err := sources.Validate(); err != nil {
		return nil, err
	}
	tool, ok := hosttools.Lookup(toolID)
	if !ok {
		return nil, fmt.Errorf("알 수 없는 도구 id: %q(화이트리스트에 없음)", toolID)
	}
	if tool.Kind == hosttools.KindManual {
		return nil, fmt.Errorf("%s은(는) 공식적으로 대화형 설치 프로그램만 제공하며 원클릭 설치를 지원하지 않습니다", tool.Name)
	}
	cleanProxy, err := ValidateProxy(proxy)
	if err != nil {
		return nil, err
	}
	if tool.AvailableInPath() {
		return nil, fmt.Errorf("%s 설치됨", tool.Name)
	}

	ctx, cancel := context.WithCancel(parent)
	j := &Job{
		ID: newID(), ToolID: tool.ID, ToolName: tool.Name,
		State: StateQueued, StartedAt: time.Now(), cancel: cancel,
	}
	s.mu.Lock()
	s.jobs[j.ID] = j
	s.mu.Unlock()

	s.logger.Printf("[audit] install start job=%s tool=%s proxy=%q", j.ID, tool.ID, cleanProxy)
	go func() {
		defer cancel()
		// 토큰을 기다리는 동안 취소될 수 있어야 함: 기존에는 무조건 블로킹 전송이라 취소된 작업은 …
		// 이전 작업이 토큰을 해제한 뒤에야 체크포인트에 도달하므로, 사용자에게는 「취소가 무효」로 보입니다.
		select {
		case s.sem <- struct{}{}:
		case <-ctx.Done():
			j.setState(StateCancelled)
			j.append("[cancel] 작업이 대기열에서 취소되었습니다\n")
			return
		}
		defer func() { <-s.sem }()
		if ctx.Err() != nil {
			j.setState(StateCancelled)
			j.append("[cancel] 작업이 대기열에서 취소되었습니다\n")
			return
		}
		j.setState(StateRunning)
		code, err := s.run(ctx, j, tool, cleanProxy, sources)
		j.mu.Lock()
		j.ExitCode = code
		j.EndedAt = time.Now()
		j.mu.Unlock()
		switch {
		case ctx.Err() != nil:
			j.setState(StateCancelled)
			j.append("[cancel] 취소됨\n")
		case err != nil:
			j.setErr(err)
			j.setState(StateFailed)
			j.append(fmt.Sprintf("[fail] %v\n", err))
		default:
			// 명령 종료 코드 0이 도구 사용 가능을 의미하지 않습니다: 스크립트가 조용히 실패하거나 PATH 밖에 설치될 수 있습니다,
			// 또는 설치 후에도 여전히 구버전입니다. 재확인하지 않으면 작업은 '설치 완료'로 표시되고 점검 페이지는
			// 누락이 계속 표시되면 사용자는 설치를 반복해서 클릭합니다(2026-11-28 감사에서 발견된 무한 루프).
			if !tool.AvailableInPath() {
				err = fmt.Errorf("%s 설치 명령이 종료되었지만 도구는 여전히 사용할 수 없습니다", tool.Name)
				j.setErr(err)
				j.setState(StateFailed)
				j.append(fmt.Sprintf("[fail] %v\n", err))
			} else {
				j.setState(StateDone)
				j.append("[ok] 설치 완료\n")
			}
		}
		s.logger.Printf("[audit] install end job=%s tool=%s state=%s exit=%d err=%v",
			j.ID, tool.ID, j.State, code, err)
	}()
	return j, nil
}

// Get은 작업 스냅샷을 가져옵니다.
func (s *Server) Get(id string) (*Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	return j, ok
}

// List 모든 작업(최신→오래됨).
func (s *Server) List() []*Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, j)
	}
	return out
}

// Cancel 작업을 취소합니다.
//
// 취소는 「사용자 의도 + 즉시 가시성」이어야 한다: 여기서 동시에 상태를 cancelled로 반영하고, 프런트엔드는 다음 번
// 폴링으로 볼 수 있습니다; 프로세스 트리 정리는 execLogged의 프로세스 그룹 kill + WaitDelay로 보장됩니다.
// 이미 종료 상태인 태스크는 멱등성을 유지하며(true 반환, 상태 변경 없음), 호출자는 스냅샷을 읽어 실제 상태를 판단해야 합니다.
func (s *Server) Cancel(id string) bool {
	s.mu.Lock()
	j, ok := s.jobs[id]
	s.mu.Unlock()
	if !ok || j.cancel == nil {
		return false
	}
	j.mu.Lock()
	st := j.State
	j.mu.Unlock()
	if st == StateDone || st == StateFailed || st == StateCancelled {
		return true
	}
	j.cancel()
	j.setState(StateCancelled)
	return true
}

// ── 실행 ─────────────────────────────────────────

// run은 레시피에 따라 실행되고 종료 코드와 오류를 반환합니다.
func (s *Server) run(ctx context.Context, j *Job, tool hosttools.Tool, proxy string, sources InstallSources) (int, error) {
	switch tool.Kind {
	case hosttools.KindApt:
		return s.runApt(ctx, j, tool, proxy, sources.APT)
	case hosttools.KindGitHub:
		return s.runGitHub(ctx, j, tool, proxy)
	case hosttools.KindPip:
		return s.runPip(ctx, j, tool, proxy, sources.PyPI)
	case hosttools.KindScript:
		// 모든 script 유형 설치에는 wall-clock 타임아웃을 일괄 적용: catalog의 스크립트에는 GitHub/
		// 이미지 다운로드 시 네트워크 상황이 나쁠 때 curl에 내장 타임아웃이 없으면 무한 대기하여 직렬 설치 큐를 막아버린다
		// (실측 시 jadx의 release 다운로드가 install-all을 15분 이상 차단함).
		// timeout 명령은 coreutils에서 오며 Debian/Kali에 기본 포함되어 있습니다; 없으면 타임아웃 없이 대체합니다.
		limit := scriptInstallTimeout
		if _, err := exec.LookPath("timeout"); err == nil {
			return s.execLogged(ctx, j, "timeout", []string{limit, "/bin/sh", "-c", tool.Script}, proxyEnv(proxy))
		}
		return s.execLogged(ctx, j, "/bin/sh", []string{"-c", tool.Script}, proxyEnv(proxy))
	}
	return 1, fmt.Errorf("지원되지 않는 설치 방식: %s", tool.Kind)
}

// execLogged는 명령 하나를 실행하고 출력을 작업 로그에 실시간으로 추가합니다.
//
// 취소 의미론(2026-11-28 수정):
//   - 명령은 자체 프로세스 그룹을 이루며, 취소 시 그룹 전체를 종료합니다—그렇지 않으면 직접 자식 프로세스만 종료됩니다(script 유형에서는
//     timeout), sh/curl/npm 등의 손자 프로세스는 고아가 되어 root 권한으로 계속 시스템에 기록합니다.
//   - WaitDelay를 명시적으로 설정: 손자 프로세스가 stdout/stderr 쓰기 끝을 상속해 보유하면 Wait는 반환되지 않습니다
//     무한 대기 파이프 EOF, 작업 및 직렬 설치 큐가 영구적으로 막히지 않습니다.
//   - 취소 후 프로세스 그룹이 종료되기를 기다린다(제한된 시간). 다음 설치가 남은 apt/dpkg 잠금과 충돌하는 것을 피한다.
func (s *Server) execLogged(ctx context.Context, j *Job, name string, argv []string, env []string) (int, error) {
	j.append(fmt.Sprintf("$ %s %s\n", name, strings.Join(argv, " ")))
	cmd := exec.CommandContext(ctx, name, argv...)
	cmd.SysProcAttr = processGroupAttr()
	cmd.Cancel = func() error { return killProcessGroup(cmd.Process) }
	cmd.WaitDelay = execWaitDelay
	cmd.Env = append(os.Environ(), env...)
	w := &logWriter{j: j}
	cmd.Stdout, cmd.Stderr = w, w
	err := cmd.Run()
	if ctx.Err() != nil {
		waitProcessGone(cmd.Process, cancelWaitTimeout)
		return -1, ctx.Err()
	}
	if err == nil {
		return 0, nil
	}
	if ee, ok := err.(*exec.ExitError); ok {
		return ee.ExitCode(), fmt.Errorf("%s 종료 코드 %d", name, ee.ExitCode())
	}
	return 1, err
}

type logWriter struct{ j *Job }

func (w *logWriter) Write(p []byte) (int, error) {
	w.j.append(string(p))
	return len(p), nil
}

func (s *Server) runApt(ctx context.Context, j *Job, tool hosttools.Tool, proxy, preset string) (int, error) {
	if s.pkgMgr == PkgNone {
		return 1, fmt.Errorf("이 시스템에서 apt/dnf가 감지되지 않았습니다")
	}
	var sourceArgs []string
	if s.pkgMgr == PkgApt && preset != "" {
		args, cleanup, err := aptSourceArgs("/etc/apt", preset)
		if err != nil {
			return 1, fmt.Errorf("APT 미러 준비: %w", err)
		}
		defer cleanup()
		sourceArgs = args
		j.append(fmt.Sprintf("[*] APT 미러: %s\n", preset))
	}
	// 먼저 인덱스를 새로 고칩니다; 실패해도 치명적이지 않으며(일부 소스에 연결할 수 없을 뿐일 수 있음), 설치를 계속 시도합니다.
	update := aptUpdateArgv(s.pkgMgr, proxy)
	updateArgs := update[1:]
	if len(sourceArgs) > 0 {
		// Keep the host's default index files available after this job.
		updateArgs = append(updateArgs, "-o", "APT::Get::List-Cleanup=false")
		updateArgs = append(updateArgs, sourceArgs...)
	}
	env := []string{"DEBIAN_FRONTEND=noninteractive"}
	if code, err := s.execLogged(ctx, j, update[0], updateArgs, env); err != nil {
		j.append(fmt.Sprintf("[warn] 인덱스 새로 고침 실패(종료 코드 %d), 설치를 계속 시도\n", code))
	}
	argv, err := aptArgv(tool, s.pkgMgr, proxy)
	if err != nil {
		return 1, err
	}
	return s.execLogged(ctx, j, argv[0], append(sourceArgs, argv[1:]...), env)
}

func (s *Server) runPip(ctx context.Context, j *Job, tool hosttools.Tool, proxy, preset string) (int, error) {
	argv := pipArgv(tool, proxy)
	env := proxyEnv(proxy)
	if index := pypiIndex(preset); index != "" {
		env = append(env, "PIP_INDEX_URL="+index)
		j.append(fmt.Sprintf("[*] PyPI 미러: %s\n", preset))
	}
	code, err := s.execLogged(ctx, j, argv[0], argv[1:], env)
	if err == nil {
		return code, nil
	}
	// 네트워크 지터 재시도 두 계층:
	// 1) 그대로 1회 재시도(PyPI 연결 리셋은 흔함 — 실제로 kube-hunter는 수동 두 번째 시도에 성공,
	//    기존 구현은 --ignore-installed를 한 번만 재시도하므로, 마침 지터 구간에 걸리면 설치를 놓칩니다);
	// 2) 그래도 실패하면 --ignore-installed로 전환합니다(Debian/Ubuntu의 dist-packages에는 RECORD가 없습니다
	//    파일, pip 제거 시 uninstall-no-record-file이 보고됩니다).
	for attempt := 1; attempt <= 2; attempt++ {
		j.append(fmt.Sprintf("[warn] pip 설치 실패, %d초 후 재시도(%d/2번째)\n", attempt*5, attempt))
		select {
		case <-ctx.Done():
			return code, err
		case <-time.After(time.Duration(attempt*5) * time.Second):
		}
		code, err = s.execLogged(ctx, j, argv[0], argv[1:], env)
		if err == nil {
			return code, nil
		}
	}
	j.append("[warn] pip가 계속 실패하여 --ignore-installed로 재시도\n")
	argv = appendIgnoreInstalled(argv)
	return s.execLogged(ctx, j, argv[0], argv[1:], env)
}

// appendIgnoreInstalled는 pip의 install 하위 명령 뒤에 --ignore-installed를 삽입합니다.
func appendIgnoreInstalled(argv []string) []string {
	out := make([]string, 0, len(argv)+1)
	for _, a := range argv {
		out = append(out, a)
		if a == "install" {
			out = append(out, "--ignore-installed")
		}
	}
	return out
}

// proxyEnv는 검증된 프록시를 하위 프로세스 환경에 주입하여 curl/git/pip/gem 등의 스크립트에서 사용할 수 있게 합니다.
func proxyEnv(proxy string) []string {
	env := []string{
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"DEBIAN_FRONTEND=noninteractive",
		// hostd의 ProtectHome=true는 /root를 쓰기 불가능하게 만들며, pip/gem은 기본적으로 캐시를 HOME에 씁니다.
		"HOME=/var/lib/pojun-hostd",
		"XDG_CACHE_HOME=/var/cache/pojun-hostd",
		"PIP_CACHE_DIR=/var/cache/pojun-hostd/pip",
	}
	if proxy == "" {
		return env
	}
	for _, k := range []string{"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"} {
		env = append(env, k+"="+proxy)
	}
	return append(env, "NO_PROXY=127.0.0.1,localhost", "no_proxy=127.0.0.1,localhost")
}

// runGitHub는 GitHub Release에서 단일 파일 바이너리를 가져와 /usr/local/bin에 설치합니다.
func (s *Server) runGitHub(ctx context.Context, j *Job, tool hosttools.Tool, proxy string) (int, error) {
	client := httpClient(proxy)

	j.append(fmt.Sprintf("[*] %s 최신 버전 분석 중…\n", tool.Repo))
	tag, err := latestTag(ctx, client, GitHubAPITagURL(tool))
	if err != nil {
		return 1, fmt.Errorf("최신 버전 파싱 실패(설치 프록시 구성 후 재시도 가능): %w", err)
	}
	// 자산 이름은 "후보1||후보2" 다중 후보를 지원합니다: 업스트림 자산 이름은 버전/아키텍처에 따라 변합니다(feroxbuster
	// v2.14부터 arm64는 .zip만 배포), 404 시 각 후보를 차례로 시도합니다.
	var urls []string
	for _, tmpl := range strings.Split(tool.AssetTmpl, "||") {
		if tmpl = strings.TrimSpace(tmpl); tmpl != "" {
			urls = append(urls, GitHubAssetURL(tool, tmpl, tag))
		}
	}
	if len(urls) == 0 {
		urls = []string{GitHubAssetURL(tool, tool.AssetTmpl, tag)}
	}

	var blob []byte
	var lastErr error
	for _, u := range urls {
		j.append(fmt.Sprintf("[*] 다운로드 %s\n", u))

		for attempt := 1; attempt <= 3; attempt++ {
			req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
			req.Header.Set("User-Agent", "pojun-hostd")
			resp, err := client.Do(req)
			if err == nil && resp.StatusCode == http.StatusOK {
				blob, err = io.ReadAll(io.LimitReader(resp.Body, 128<<20))
				resp.Body.Close()
				if err == nil && len(blob) > 0 {
					lastErr = nil
					break
				}
			} else if err == nil {
				err = fmt.Errorf("HTTP %d", resp.StatusCode)
				resp.Body.Close()
			}
			lastErr = err
			if attempt < 3 {
				j.append(fmt.Sprintf("[warn] 다운로드 실패(%v), %d초 후 재시도…\n", err, attempt*2))
				select {
				case <-ctx.Done():
					return 1, ctx.Err()
				case <-time.After(time.Duration(attempt*2) * time.Second):
				}
			}
		}
		if len(blob) > 0 {
			break // 이 후보 다운로드 성공
		}
		// 모든 재시도 실패 → 다음 후보 자산으로 전환(404 미적중 시 URL을 바꿔도 의미 없음, 바로 종료)
	}
	if lastErr != nil {
		return 1, fmt.Errorf("다운로드 실패: %w", lastErr)
	}
	j.append(fmt.Sprintf("[*] %.1f MB 다운로드 완료, 압축 해제 중…\n", float64(len(blob))/(1<<20)))

	// 아카이브 형식은 벤더마다 다름: ProjectDiscovery 계열은 .zip, gitleaks/chisel/amass는
	// .tar.gz 또는 .gz, feroxbuster는 .tar.gz입니다. 콘텐츠 스니핑으로 어떤 압축 해제 경로를 사용할지 결정하며,
	// 자산 이름의 접미사로 추측하는 것이 아니라(접미사 철자가 틀리면 바로 설치할 수 없음).
	return installFromArchive(j, blob, tool)
}

// installFromArchive는 아카이브에서 대상 바이너리를 꺼내 /usr/local/bin에 설치합니다.
// zip / tar(.gz) / 단일 파일 gz 세 가지 형태를 지원.
func installFromArchive(j *Job, blob []byte, tool hosttools.Tool) (int, error) {
	if tool.Raw {
		return installBinary(j, tool, blob)
	}
	want := tool.BinInZip
	if want == "" {
		want = tool.Bin
	}
	// zip: PK\x03\x04
	if len(blob) > 4 && blob[0] == 'P' && blob[1] == 'K' {
		zr, err := zip.NewReader(bytes.NewReader(blob), int64(len(blob)))
		if err != nil {
			return 1, fmt.Errorf("압축 파일을 해석할 수 없습니다: %w", err)
		}
		return installFromZip(j, zr, tool)
	}
	// gzip: \x1f\x8b
	if len(blob) > 2 && blob[0] == 0x1f && blob[1] == 0x8b {
		gr, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			return 1, fmt.Errorf("gzip을 파싱할 수 없습니다: %w", err)
		}
		defer gr.Close()
		// 단일 파일 gz(내부가 바로 그 바이너리) 또는 tar.gz
		raw, err := io.ReadAll(io.LimitReader(gr, 256<<20))
		if err != nil {
			return 1, err
		}
		// tar.gz(여러 항목)일 수도 있고, 단일 파일 gz(내부가 바로 그 바이너리)일 수도 있음.
		// 「tar 스트림에서 대상 파일을 찾을 수 있는지」로 구분합니다: 찾으면 tar 안의 것을 설치하고,
		// 찾지 못하면 압축 해제 결과 전체를 그 바이너리로 취급합니다.
		if data, ok := findInTar(raw, tool); ok {
			return installBinary(j, tool, data)
		}
		return installBinary(j, tool, raw)
	}
	// 순수 tar
	if data, ok := findInTar(blob, tool); ok {
		return installBinary(j, tool, data)
	}
	return 1, fmt.Errorf("인식할 수 없는 아카이브 형식")
}

// findInTar는 tar(tar.gz 압축 해제 후) 안에서 대상 바이너리의 내용을 찾습니다.
// 찾지 못하면 ok=false 반환——호출자는 이에 따라 「파일 전체가 해당 바이너리」로 폴백.
func findInTar(blob []byte, tool hosttools.Tool) ([]byte, bool) {
	want := tool.BinInZip
	if want == "" {
		want = tool.Bin
	}
	tr := tar.NewReader(bytes.NewReader(blob))
	for {
		hdr, err := tr.Next()
		if err != nil {
			return nil, false
		}
		if hdr.Typeflag != tar.TypeReg || path.Base(hdr.Name) != want {
			continue
		}
		data, err := io.ReadAll(io.LimitReader(tr, 256<<20))
		if err != nil {
			return nil, false
		}
		return data, true
	}
}

// installBinary는 바이너리 내용을 원자적으로 /usr/local/bin에 설치한다.
func installBinary(j *Job, tool hosttools.Tool, data []byte) (int, error) {
	want := tool.BinInZip
	if want == "" {
		want = tool.Bin
	}
	dst := tool.DestPath
	if dst == "" {
		dst = filepath.Join(binDir, tool.Bin)
	}
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return 1, fmt.Errorf("디렉터리 생성 실패: %w", err)
	}
	tmp := dst + ".tmp"
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
	if err != nil {
		return 1, fmt.Errorf("%s 쓰기 실패: %w", tmp, err)
	}
	if _, err := out.Write(data); err != nil {
		out.Close()
		os.Remove(tmp)
		return 1, err
	}
	if err := out.Close(); err != nil {
		os.Remove(tmp)
		return 1, err
	}
	if err := os.Chmod(tmp, 0o755); err != nil {
		os.Remove(tmp)
		return 1, err
	}
	if err := os.Rename(tmp, dst); err != nil {
		os.Remove(tmp)
		return 1, err
	}
	j.append(fmt.Sprintf("[ok] %s → %s\n", want, dst))
	return 0, nil
}

func installFromZip(j *Job, zr *zip.Reader, tool hosttools.Tool) (int, error) {
	want := tool.BinInZip
	if want == "" {
		want = tool.Bin
	}
	for _, f := range zr.File {
		if path.Base(f.Name) != want || f.FileInfo().IsDir() {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return 1, err
		}
		defer rc.Close()
		dst := tool.DestPath
		if dst == "" {
			dst = filepath.Join(binDir, tool.Bin)
		}
		if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
			return 1, fmt.Errorf("디렉터리 생성 실패: %w", err)
		}
		tmp := dst + ".tmp"
		out, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o755)
		if err != nil {
			return 1, fmt.Errorf("%s 쓰기 실패: %w", tmp, err)
		}
		if _, err := io.Copy(out, io.LimitReader(rc, 256<<20)); err != nil {
			out.Close()
			os.Remove(tmp)
			return 1, err
		}
		if err := out.Close(); err != nil {
			os.Remove(tmp)
			return 1, err
		}
		if err := os.Chmod(tmp, 0o755); err != nil {
			os.Remove(tmp)
			return 1, err
		}
		if err := os.Rename(tmp, dst); err != nil {
			os.Remove(tmp)
			return 1, err
		}
		j.append(fmt.Sprintf("[ok] %s → %s\n", want, dst))
		return 0, nil
	}
	return 1, fmt.Errorf("압축 파일에서 바이너리 %q를 찾을 수 없습니다", want)
}

// ── 보조 ─────────────────────────────────────────

// httpClient는 프록시가 있는 HTTP 클라이언트를 구성합니다.
//
// socks5는 반드시 golang.org/x/net/proxy의 SOCKS5 dialer를 사용해야 합니다:
// http.ProxyURL은 HTTP CONNECT 프록시만 이해하므로 socks5://를 주면 얻게 되는 것은
// "unsupported protocol scheme" — 「socks 프록시를 입력했는데도 다운로드가 계속 실패」로 나타남,
// 하지만 사용자는 프로토콜 불일치라는 점을 전혀 알 수 없습니다.
//
// 클라이언트 구성은 모두 proxyprobe 패키지를 거친다: 런타임 자체 테스트 API도 같은 로직을 사용한다,
// ‘설치 시에는 프록시가 통한다고 하지만 런타임에는 연결되지 않음’ 같은 기준 불일치가 생기지 않도록 한다.
func httpClient(proxy string) *http.Client {
	c, err := proxyprobe.ClientFor(proxy, 10*time.Minute)
	if err != nil {
		// 프록시 문자열이 잘못되면 직접 연결로 폴백합니다: 설치를 계속하게 하고, 오류는 호출자가 로그에 보고하도록,
		// 전체 클라이언트를 구축할 수 없는 것은 아니다.
		return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	}
	return c
}

func latestTag(ctx context.Context, client *http.Client, apiURL string) (string, error) {
	// 채널 1: GitHub API. 공유 이그레스 IP가 종종 403 속도 제한에 걸립니다(Kali 실측에서 PD 도구 5개 모두 여기서 실패).
	tag, apiErr := latestTagViaAPI(ctx, client, apiURL)
	if apiErr == nil && tag != "" {
		return tag, nil
	}
	// 채널 2: releases/latest의 302 Location——브라우저와 같은 경로, API 할당량을 소모하지 않습니다.
	// apiURL은 https://api.github.com/repos/<owner>/<repo>/releases/latest 형식입니다.
	if repo, ok := strings.CutPrefix(apiURL, "https://api.github.com/repos/"); ok {
		repo, _ = strings.CutSuffix(repo, "/releases/latest")
		if repo != "" {
			if tag, err := latestTagViaRedirect(ctx, client, "https://github.com/"+repo+"/releases/latest"); err == nil && tag != "" {
				return tag, nil
			}
		}
	}
	return "", apiErr
}

func latestTagViaAPI(ctx context.Context, client *http.Client, apiURL string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "pojun-hostd")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("GitHub API HTTP %d", resp.StatusCode)
	}
	var payload struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&payload); err != nil {
		return "", err
	}
	if payload.TagName == "" {
		return "", fmt.Errorf("응답에 tag_name이 없습니다")
	}
	return payload.TagName, nil
}

// latestTagViaRedirect는 리디렉션을 따라가지 않고 Location 경로 끝에서 tag를 가져옵니다.
func latestTagViaRedirect(ctx context.Context, client *http.Client, url string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "pojun-hostd")
	// 따라가지 않음: 302의 Location만 얻으면 됩니다(따라가면 release 페이지 HTML로 이동합니다).
	noFollow := *client
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noFollow.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	loc := resp.Header.Get("Location")
	if loc == "" {
		return "", fmt.Errorf("HTTP %d, Location 없음", resp.StatusCode)
	}
	if i := strings.LastIndex(loc, "/tag/"); i >= 0 {
		tag := strings.TrimSuffix(loc[i+len("/tag/"):], "/")
		if tag != "" {
			return tag, nil
		}
	}
	return "", fmt.Errorf("Location에 tag가 없음: %s", loc)
}

// ── HTTP ─────────────────────────────────────────

// Handler는 Unix socket에 연결된 mux를 반환한다.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"ok": true, "service": "pojun-hostd",
			"version": s.Version,
			"pkg_mgr": string(s.pkgMgr),
			"tools":   len(hosttools.Inventory()),
		})
	})

	// /version은 메인 서비스가 버전을 맞추도록 제공됩니다: 메인 프로그램은 자체 업그레이드 후 자신의 버전 번호로 호출해 옵니다,
	// 어시스턴트는 자신이 뒤처졌음을 발견하면 스스로 업그레이드합니다(UpgradeSelf 주석 참고: 오직 자신만 할 수 있음).
	mux.HandleFunc("GET /version", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"service": "pojun-hostd", "version": s.Version, "install_sources": true})
	})

	mux.HandleFunc("POST /self-upgrade", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Tag     string   `json:"tag"`
			Proxy   string   `json:"proxy"`
			Mirrors []string `json:"mirrors"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 8<<10)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": "요청 본문이 유효한 JSON이 아닙니다"})
			return
		}
		if !ValidVersionTag(req.Tag) {
			writeJSON(w, 400, map[string]any{"error": "버전 번호 형식이 잘못되었습니다: " + req.Tag})
			return
		}
		// 감사 B9: 다운그레이드 거부. 더 낮은 버전으로 교체는 install.sh를 다시 실행해 명시적으로만 허용됩니다—
		// 버전 정렬 요청은 메인 프로그램에서 오며, 메인 프로그램 자체가 수동으로 다운그레이드/롤백될 수 있으므로 자동으로 어시스턴트도
		// 구버전으로 되돌리는 것은 알려진 수정을 조용히 되돌리는 것과 같습니다.
		if cmp, comparable := selfupdate.CompareVersions(s.Version, req.Tag); comparable && cmp > 0 {
			writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("다운그레이드 거부: 어시스턴트 현재 %s가 대상 %s보다 높습니다. 정말 다운그레이드해야 하면 install.sh를 다시 실행하세요", s.Version, req.Tag)})
			return
		}
		cleanProxy, err := ValidateProxy(req.Proxy)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		// 미러 접두사는 zip을 어디서 받는지에만 영향을 주고 내용 판정에는 영향 없음(SHA256SUMS는 항상 공식 소스에서,
		// 검증 실패 시 저장 거부), 메인 프로그램이 넘긴 목록은 안심하고 사용 가능; 다만 형태는 여전히 정리해야 함:
		// https 접두사만, 공백 제거, 개수 상한(sanitizeMirrors는 selfupgrade.go에 있음).
		cleanMirrors := sanitizeMirrors(req.Mirrors)
		if !s.upgrading.CompareAndSwap(false, true) {
			writeJSON(w, 409, map[string]any{"error": "이미 진행 중인 자체 재장착이 있습니다"})
			return
		}
		writeJSON(w, 202, map[string]any{"ok": true, "target": req.Tag})
		// 프로세스 수준 ctx 사용: 요청이 반환되면 즉시 취소되어 다운로드가 그 자리에서 중단됨(같은 과에서 한 번 겪음).
		go func() {
			if err := s.UpgradeSelf(s.base, req.Tag, cleanProxy, cleanMirrors); err != nil {
				log.Printf("[hostd] 자체 교체 실패: %v", err)
				s.upgrading.Store(false)
				return
			}
			log.Printf("[hostd] %s로 전환되었으며, systemd에 의해 재시작되도록 종료합니다", req.Tag)
			// 로그를 내보낼 시간을 조금 남기고 종료하세요; Restart=always가 새 버전을 띄웁니다.
			time.Sleep(300 * time.Millisecond)
			os.Exit(0)
		}()
	})

	mux.HandleFunc("GET /tools", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{"tools": hosttools.Inventory()})
	})

	startJob := func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ToolID  string         `json:"tool_id"`
			Proxy   string         `json:"proxy"`
			Sources InstallSources `json:"sources"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": "요청 본문이 유효한 JSON이 아닙니다"})
			return
		}
		job, err := s.start(s.base, req.ToolID, req.Proxy, req.Sources)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 201, job)
	}
	mux.HandleFunc("POST /jobs", startJob)
	// With a selected mirror, old helpers must reject the job instead of silently
	// ignoring the preset and downloading from the default source.
	mux.HandleFunc("POST /jobs/with-sources", startJob)

	mux.HandleFunc("GET /jobs/{id}", func(w http.ResponseWriter, r *http.Request) {
		job, ok := s.Get(r.PathValue("id"))
		if !ok {
			writeJSON(w, 404, map[string]any{"error": "작업이 존재하지 않습니다"})
			return
		}
		writeJSON(w, 200, job)
	})

	mux.HandleFunc("POST /jobs/{id}/cancel", func(w http.ResponseWriter, r *http.Request) {
		if !s.Cancel(r.PathValue("id")) {
			writeJSON(w, 404, map[string]any{"error": "작업이 존재하지 않습니다"})
			return
		}
		// 스냅샷 포함: 200은 취소 요청이 접수되었음만 의미하며, 작업이 이미 종료 상태면 상태는 그대로입니다;
		// 호출자는 state로 실제 결과를 판단하며, ok를 「중지됨」으로 간주하지 않습니다.
		resp := map[string]any{"ok": true}
		if job, ok := s.Get(r.PathValue("id")); ok {
			resp["job"] = job
		}
		writeJSON(w, 200, resp)
	})

	// ── 방화벽 임시 허용(ACME HTTP-01/TLS-ALPN-01용) ──
	// 80/443만 허용하고, 원래 허용되지 않았을 때만 추가한다; lease를 반환하며, 사용 후 메인 프로그램이 철회한다,
	// hostd 자체 재시작/만료 시에도 정리한다.
	mux.HandleFunc("GET /firewall/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, s.fw.status())
	})

	mux.HandleFunc("POST /firewall/lease", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Port       int `json:"port"`
			TTLSeconds int `json:"ttl_seconds"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": "요청 본문이 유효한 JSON이 아닙니다"})
			return
		}
		ttl := time.Duration(req.TTLSeconds) * time.Second
		if ttl <= 0 {
			ttl = 10 * time.Minute
		}
		id, changed, err := s.fw.open(r.Context(), req.Port, ttl)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true, "lease_id": id, "changed": changed})
	})

	mux.HandleFunc("POST /firewall/release", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			LeaseID string `json:"lease_id"`
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 4<<10)).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]any{"error": "요청 본문이 유효한 JSON이 아닙니다"})
			return
		}
		if err := s.fw.release(r.Context(), req.LeaseID); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	})

	return mux
}

// Listen은 Unix socket을 생성하고 권한을 설정합니다(소유자/소유 그룹만 읽기·쓰기 가능, 로컬 다른 사용자가 설치를 트리거하는 것 방지).
func Listen(socketPath string, mode os.FileMode, group string) (net.Listener, error) {
	_ = os.Remove(socketPath)
	if err := os.MkdirAll(filepath.Dir(socketPath), 0o755); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", socketPath)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socketPath, mode); err != nil {
		ln.Close()
		return nil, err
	}
	if group != "" {
		if g, err := lookupGID(group); err == nil {
			if err := os.Chown(socketPath, 0, g); err != nil {
				ln.Close()
				return nil, err
			}
		} else {
			ln.Close()
			return nil, fmt.Errorf("소유 그룹 %q을(를) 찾을 수 없습니다: %w", group, err)
		}
	}
	return ln, nil
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// lookupGID는 그룹 이름을 gid로 해석합니다.
func lookupGID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}
