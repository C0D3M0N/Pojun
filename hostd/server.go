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

// State 任务状态。
// scriptInstallTimeout 是 script 类安装的墙钟上限。给足慢网络的空间（下载 +
// 解压 + 编译），但绝不允许无限挂起：超时后记失败，队列继续推进下一项。
const scriptInstallTimeout = "900"

const (
	// execWaitDelay 是 cmd.Wait 在进程退出/取消后继续等 I/O 管道关闭的上限。
	//
	// 安装命令的 stdout/stderr 接的是内存 logWriter（非 *os.File），Go 会建
	// os.Pipe 并由 goroutine 拷贝；孙进程继承写端时，不设这个上限 Wait 会一直
	// 等管道 EOF，任务与容量 1 的安装队列随之卡死（2026-11-28 审计确认）。
	execWaitDelay = 10 * time.Second

	// cancelWaitTimeout 是取消后等待进程组真正消失的上限，与主服务
	// jobWaitGone 的 2s 口径一致：SIGKILL 只是入队，不等退出就放行下一次
	// 安装会撞上残留的 apt/dpkg 锁。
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
	maxLogBytes = 256 << 10 // 单个任务保留的最大日志(超出截尾)
	binDir      = "/usr/local/bin"
)

// Job 一次安装任务。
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
		// 掐掉前半段,保留尾部(安装失败原因通常在最后)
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

// Server 任务管理器 + HTTP 接口。
type Server struct {
	mu     sync.Mutex
	jobs   map[string]*Job
	sem    chan struct{} // 串行执行:apt/dpkg 不允许并发
	pkgMgr PkgMgr
	logger *log.Logger
	// base 是任务的父 ctx。**绝不能**用 HTTP 请求的 ctx:handler 返回后它立刻被取消,
	// 排队中的任务会当场变成 cancelled(实测踩过)。
	base context.Context

	// Version 是助手的构建版本,SelfPath 是它自己的可执行文件(由 main 注入)。
	// 助手装在 root 拥有的 /usr/local/bin,主服务被 ProtectSystem=strict 锁死写不进去,
	// 所以「助手自身的升级」只能由助手自己做。
	Version  string
	SelfPath string

	upgrading atomic.Bool

	// fw 管理 ACME 用的临时防火墙放行（只碰 80/443，用完撤销）。
	fw *firewallManager
}

// NewServer 构造。base 为进程级生命周期 ctx(随守护进程退出而取消);传 nil 用 Background。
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

// Start 发起一次安装。toolID 必须命中 hosttools 白名单,否则拒绝。
// parent 必须是进程级 ctx,不能传 HTTP 请求的 ctx(见 Server.base 注释)。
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
		// 排队等令牌时要能被取消：原来是无条件阻塞发送，被取消的任务只能
		// 等前一个任务释放令牌后才走到检查点，用户看到的是「取消无效」。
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
			// 命令退出 0 不等于工具可用：脚本可能静默失败、装到 PATH 之外，
			// 或装完仍是旧版本。不复检的话，任务显示「安装完成」而体检页
			// 继续显示缺失，用户会反复点安装（2026-11-28 审计发现的死循环）。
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

// Get 取任务快照。
func (s *Server) Get(id string) (*Job, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	j, ok := s.jobs[id]
	return j, ok
}

// List 全部任务(新→旧)。
func (s *Server) List() []*Job {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*Job, 0, len(s.jobs))
	for _, j := range s.jobs {
		out = append(out, j)
	}
	return out
}

// Cancel 取消任务。
//
// 取消要「用户意图 + 立即可见」：这里同时把状态落到 cancelled，前端下一次
// 轮询就能看到；进程树的清理由 execLogged 的进程组 kill + WaitDelay 保证。
// 已处于终态的任务保持幂等（返回 true、不改状态），调用方应读快照判断真实状态。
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

// ── 执行 ─────────────────────────────────────────

// run 按配方执行,返回退出码与错误。
func (s *Server) run(ctx context.Context, j *Job, tool hosttools.Tool, proxy string, sources InstallSources) (int, error) {
	switch tool.Kind {
	case hosttools.KindApt:
		return s.runApt(ctx, j, tool, proxy, sources.APT)
	case hosttools.KindGitHub:
		return s.runGitHub(ctx, j, tool, proxy)
	case hosttools.KindPip:
		return s.runPip(ctx, j, tool, proxy, sources.PyPI)
	case hosttools.KindScript:
		// 所有 script 类安装统一套 wall-clock 超时：catalog 的脚本里包含 GitHub/
		// 镜像下载，网络窗口差时 curl 没有内建超时会无限等待，把串行安装队列卡死
		// （实测 jadx 的 release 下载阻塞 install-all 15 分钟以上）。
		// timeout 命令来自 coreutils，Debian/Kali 默认自带；不存在时退回无超时。
		limit := scriptInstallTimeout
		if _, err := exec.LookPath("timeout"); err == nil {
			return s.execLogged(ctx, j, "timeout", []string{limit, "/bin/sh", "-c", tool.Script}, proxyEnv(proxy))
		}
		return s.execLogged(ctx, j, "/bin/sh", []string{"-c", tool.Script}, proxyEnv(proxy))
	}
	return 1, fmt.Errorf("지원되지 않는 설치 방식: %s", tool.Kind)
}

// execLogged 执行一条命令,输出实时追加到任务日志。
//
// 取消语义（2026-11-28 修复）：
//   - 命令自成进程组，取消时杀整组——否则只杀直接子进程（script 类下是
//     timeout），sh/curl/npm 等孙进程会成孤儿继续以 root 写系统。
//   - 显式设置 WaitDelay：孙进程继承并持有 stdout/stderr 写端时，Wait 不会
//     无限等管道 EOF，任务和串行安装队列不会被永久卡住。
//   - 取消后等待进程组退出（有界），避免下一次安装撞上残留的 apt/dpkg 锁。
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
	// 先刷新索引;失败不致命(可能只是某个源不可达),继续尝试安装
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
	// 网络抖动重试两层：
	// 1) 原样重试 1 次（PyPI 连接重置是常态——实测 kube-hunter 手动第二次即成功，
	//    旧实现只重试一次 --ignore-installed，恰好落在抖动窗口里就漏装）；
	// 2) 仍失败再换 --ignore-installed（Debian/Ubuntu 的 dist-packages 没有 RECORD
	//    文件，pip 卸载会报 uninstall-no-record-file）。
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

// appendIgnoreInstalled 在 pip 的 install 子命令后插入 --ignore-installed。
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

// proxyEnv 把已校验的代理注入子进程环境，供 curl/git/pip/gem 等脚本使用。
func proxyEnv(proxy string) []string {
	env := []string{
		"PIP_DISABLE_PIP_VERSION_CHECK=1",
		"DEBIAN_FRONTEND=noninteractive",
		// hostd 的 ProtectHome=true 会让 /root 不可写；pip/gem 默认把缓存写 HOME。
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

// runGitHub 从 GitHub Release 取单文件二进制并装到 /usr/local/bin。
func (s *Server) runGitHub(ctx context.Context, j *Job, tool hosttools.Tool, proxy string) (int, error) {
	client := httpClient(proxy)

	j.append(fmt.Sprintf("[*] %s 최신 버전 분석 중…\n", tool.Repo))
	tag, err := latestTag(ctx, client, GitHubAPITagURL(tool))
	if err != nil {
		return 1, fmt.Errorf("최신 버전 파싱 실패(설치 프록시 구성 후 재시도 가능): %w", err)
	}
	// 资产名支持 "候选1||候选2" 多候选：上游资产命名随版本/架构变化（feroxbuster
	// v2.14 起 arm64 只发 .zip），404 时依次尝试每个候选。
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
			break // 本候选下载成功
		}
		// 全部重试失败 → 换下一个候选资产（未命中 404 时换 URL 也没意义，直接结束）
	}
	if lastErr != nil {
		return 1, fmt.Errorf("다운로드 실패: %w", lastErr)
	}
	j.append(fmt.Sprintf("[*] %.1f MB 다운로드 완료, 압축 해제 중…\n", float64(len(blob))/(1<<20)))

	// 归档格式各家不一：ProjectDiscovery 系是 .zip，gitleaks/chisel/amass 是
	// .tar.gz 或 .gz，feroxbuster 是 .tar.gz。按内容嗅探决定走哪条解压路径，
	// 而不是靠资产名的后缀猜（后缀拼错就直接装不上）。
	return installFromArchive(j, blob, tool)
}

// installFromArchive 从归档里取出目标二进制装到 /usr/local/bin。
// 支持 zip / tar(.gz) / 单文件 gz 三种形态。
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
		// 单文件 gz（内部就是那个二进制）或 tar.gz
		raw, err := io.ReadAll(io.LimitReader(gr, 256<<20))
		if err != nil {
			return 1, err
		}
		// 可能是 tar.gz（多个条目），也可能是单文件 gz（内部就是那个二进制）。
		// 用「能否在 tar 流里找到目标文件」区分：找到就装 tar 里的那个，
		// 找不到就把解压结果整体当成那个二进制。
		if data, ok := findInTar(raw, tool); ok {
			return installBinary(j, tool, data)
		}
		return installBinary(j, tool, raw)
	}
	// 纯 tar
	if data, ok := findInTar(blob, tool); ok {
		return installBinary(j, tool, data)
	}
	return 1, fmt.Errorf("인식할 수 없는 아카이브 형식")
}

// findInTar 在 tar（tar.gz 解压后）里找目标二进制的内容。
// 找不到返回 ok=false——调用方据此回退到「整个文件就是那个二进制」。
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

// installBinary 把二进制内容原子地装到 /usr/local/bin。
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

// ── 辅助 ─────────────────────────────────────────

// httpClient 构造带代理的 HTTP 客户端。
//
// socks5 必须走 golang.org/x/net/proxy 的 SOCKS5 dialer：
// http.ProxyURL 只懂 HTTP CONNECT 代理，喂它 socks5:// 会得到
// "unsupported protocol scheme" —— 表现为「填了 socks 代理但下载照样失败」，
// 而用户完全看不出是协议不匹配。
//
// 客户端构造统一走 proxyprobe 包：运行期的自测 API 用的是同一套逻辑，
// 避免出现「装机说代理通了、运行期却连不上」的口径割裂。
func httpClient(proxy string) *http.Client {
	c, err := proxyprobe.ClientFor(proxy, 10*time.Minute)
	if err != nil {
		// 代理串不合法时退回直连：让安装继续，错误由调用方在日志里报出来，
		// 而不是整个客户端建不起来。
		return &http.Client{Timeout: 10 * time.Minute, Transport: &http.Transport{Proxy: http.ProxyFromEnvironment}}
	}
	return c
}

func latestTag(ctx context.Context, client *http.Client, apiURL string) (string, error) {
	// 通道 1：GitHub API。共享出口 IP 常被 403 限流（Kali 实测 5 个 PD 工具全挂在这）。
	tag, apiErr := latestTagViaAPI(ctx, client, apiURL)
	if apiErr == nil && tag != "" {
		return tag, nil
	}
	// 通道 2：releases/latest 的 302 Location——浏览器同款路径，不消耗 API 配额。
	// apiURL 形如 https://api.github.com/repos/<owner>/<repo>/releases/latest。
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

// latestTagViaRedirect 不跟随重定向，从 Location 路径末尾取 tag。
func latestTagViaRedirect(ctx context.Context, client *http.Client, url string) (string, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	req.Header.Set("User-Agent", "pojun-hostd")
	// 不跟随：拿到 302 的 Location 即可（跟随后会落到 release 页 HTML）。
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

// Handler 返回挂在 Unix socket 上的 mux。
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

	// /version 供主服务做版本对齐：主程序自我升级后会拿自己的版本号来敲门，
	// 助手发现自己落后就自我换装（见 UpgradeSelf 的注释：只能由它自己来做）。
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
		// 审计 B9：拒绝降级。换装到更低版本只允许通过重跑 install.sh 显式完成——
		// 版本对齐请求来自主程序，主程序自身可能被手动降级/回滚，自动把助手也
		// 拽回旧版等于把已知修复静默撤销。
		if cmp, comparable := selfupdate.CompareVersions(s.Version, req.Tag); comparable && cmp > 0 {
			writeJSON(w, 400, map[string]any{"error": fmt.Sprintf("다운그레이드 거부: 어시스턴트 현재 %s가 대상 %s보다 높습니다. 정말 다운그레이드해야 하면 install.sh를 다시 실행하세요", s.Version, req.Tag)})
			return
		}
		cleanProxy, err := ValidateProxy(req.Proxy)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		// 镜像前缀只影响 zip 从哪下，不影响内容判定（SHA256SUMS 恒走官方源，
		// 校验不过拒绝落盘），主程序递来的清单可以放心用；但仍要收口形态：
		// 仅 https 前缀、去空、数量上限（sanitizeMirrors 在 selfupgrade.go）。
		cleanMirrors := sanitizeMirrors(req.Mirrors)
		if !s.upgrading.CompareAndSwap(false, true) {
			writeJSON(w, 409, map[string]any{"error": "이미 진행 중인 자체 재장착이 있습니다"})
			return
		}
		writeJSON(w, 202, map[string]any{"ok": true, "target": req.Tag})
		// 用进程级 ctx：请求一返回它就被取消，下载会当场中断（同一课踩过一次）。
		go func() {
			if err := s.UpgradeSelf(s.base, req.Tag, cleanProxy, cleanMirrors); err != nil {
				log.Printf("[hostd] 자체 교체 실패: %v", err)
				s.upgrading.Store(false)
				return
			}
			log.Printf("[hostd] %s로 전환되었으며, systemd에 의해 재시작되도록 종료합니다", req.Tag)
			// 留一点时间把日志刷出去再退；Restart=always 会把新版本拉起来。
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
		// 带上快照：200 只代表取消请求已受理，任务若已是终态则状态不变；
		// 调用方按 state 判断真实结果，而不是把 ok 当「已停止」。
		resp := map[string]any{"ok": true}
		if job, ok := s.Get(r.PathValue("id")); ok {
			resp["job"] = job
		}
		writeJSON(w, 200, resp)
	})

	// ── 防火墙临时放行（ACME HTTP-01/TLS-ALPN-01 用）──
	// 只放行 80/443，且仅在原本未放行时添加；返回 lease，用完由主程序撤销，
	// hostd 自身重启/到期也会清理。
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

// Listen 建立 Unix socket 并设置权限(仅属主/属组可读写,杜绝本机其它用户触发安装)。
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

// lookupGID 把属组名解析成 gid。
func lookupGID(name string) (int, error) {
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0, err
	}
	return strconv.Atoi(g.Gid)
}
