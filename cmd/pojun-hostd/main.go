// Command pojun-hostd 是 POJUN 的特权安装助手。
//
// 它由 systemd 以 root 常驻,只监听一个 Unix socket,按 hosttools 白名单执行
// 「一键安装」。主服务(pojun)受 NoNewPrivileges + ProtectSystem=strict 限制无法
// 提权,因此安装动作必须落在这里。
//
// 用法:
//
//	pojun-hostd -socket /run/pojun/hostd.sock -socket-group pojun
//	pojun-hostd -check          # 自检:包管理器/目录权限/白名单,不启动服务
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/chu0119/pojun/hostd"
	"github.com/chu0119/pojun/hosttools"
)

// version 由构建时 -ldflags "-X main.version=..." 注入。
var version = "dev"

func main() {
	var (
		socketPath  = flag.String("socket", "/run/pojun/hostd.sock", "Unix socket 경로")
		socketMode  = flag.String("socket-mode", "0660", "socket 권한(8진수)")
		socketGroup = flag.String("socket-group", "", "socket 소유 그룹(비워 두면 변경 안 함, 보통 주 서비스 실행 사용자 입력)")
		check       = flag.Bool("check", false, "자체 점검 후 종료(서비스 시작 안 함)")
		installAll  = flag.Bool("install-all", false, "catalog의 모든 누락 도구를 설치한 후 종료")
		showVer     = flag.Bool("version", false, "버전 출력 후 종료")
	)
	flag.Parse()

	if *showVer {
		fmt.Println("pojun-hostd", version)
		return
	}

	mgr := hostd.DetectPkgMgr()
	if *check {
		runCheck(*socketPath, *socketGroup, mgr)
		return
	}

	if os.Geteuid() != 0 {
		log.Fatalf("[hostd] root 권한으로 실행해야 합니다(설치 작업은 /usr에 쓰고 패키지 관리자를 호출)")
	}
	if mgr == hostd.PkgNone {
		log.Printf("[hostd] 경고: apt/dnf가 감지되지 않았지만 GitHub/pip 계열 도구는 여전히 설치할 수 있습니다")
	}
	if *installAll {
		runInstallAll(mgr)
		return
	}

	mode := parseMode(*socketMode)
	ln, err := hostd.Listen(*socketPath, mode, *socketGroup)
	if err != nil {
		log.Fatalf("[hostd] %s 수신 대기 실패: %v", *socketPath, err)
	}
	log.Printf("[hostd] v%s 준비 완료 socket=%s mode=%s group=%q pkg_mgr=%s tools=%d",
		version, *socketPath, *socketMode, *socketGroup, mgr, len(hosttools.Inventory()))

	// 任务的父 ctx = 进程生命周期：收到 SIGTERM 时连正在跑的安装一起取消。
	// 绝不能传 HTTP 请求的 ctx——handler 返回即取消，排队任务会当场变 cancelled。
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hs := hostd.NewServer(ctx, log.New(os.Stderr, "", log.LstdFlags))
	hs.Version = version
	// 自身路径用于「自我换装」：改了名/软链也认得出真实文件。
	if exe, runErr := os.Executable(); runErr == nil {
		if resolved, e := filepath.EvalSymlinks(exe); e == nil {
			exe = resolved
		}
		hs.SelfPath = exe
	}

	srv := &http.Server{
		Handler:           hs.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	go func() {
		if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("[hostd] 서비스 오류: %v", err)
		}
	}()
	<-ctx.Done()
	log.Printf("[hostd] 중지 신호를 받아 정상 종료합니다")
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = srv.Shutdown(shutdownCtx)
	_ = os.Remove(*socketPath)
}

// runInstallAll 顺序安装 catalog 中所有缺失工具，供 install.sh --with-tools 预装。
// 复用 hostd 的固定配方与串行队列；失败逐项打印，不中断后续安装。
func runInstallAll(mgr hostd.PkgMgr) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	hs := hostd.NewServer(ctx, log.New(os.Stderr, "", log.LstdFlags))
	hs.Version = version
	proxy := firstNonEmpty(os.Getenv("HTTPS_PROXY"), os.Getenv("https_proxy"), os.Getenv("HTTP_PROXY"), os.Getenv("http_proxy"))
	if v, err := hostd.ValidateProxy(proxy); err == nil {
		proxy = v
	} else {
		log.Printf("[hostd] 잘못된 프록시 무시: %v", err)
		proxy = ""
	}
	missing := 0
	failed := 0
	for _, tool := range hosttools.Inventory() {
		if tool.Available || !tool.Installable {
			continue
		}
		missing++
		fmt.Printf("[install] %-20s %s\n", tool.ID, tool.Name)
		job, err := hs.Start(ctx, tool.ID, proxy)
		if err != nil {
			failed++
			fmt.Printf("[skip] %-20s %v\n", tool.ID, err)
			continue
		}
		for job.State != hostd.StateDone && job.State != hostd.StateFailed && job.State != hostd.StateCancelled {
			select {
			case <-ctx.Done():
				fmt.Printf("[stop] %-20s 인터럽트 수신\n", tool.ID)
				return
			case <-time.After(500 * time.Millisecond):
			}
		}
		if job.State == hostd.StateDone {
			fmt.Printf("[ok]   %-20s 완료\n", tool.ID)
		} else {
			failed++
			fmt.Printf("[fail] %-20s %s %s\n", tool.ID, job.State, job.Err)
		}
	}
	fmt.Printf("[hostd] 사전 설치 종료: 누락 %d, 실패 %d\n", missing, failed)
	if failed > 0 {
		os.Exit(1)
	}
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// runCheck 不启动服务,只报告环境是否满足安装条件——供部署脚本与排障用。
func runCheck(socketPath, group string, mgr hostd.PkgMgr) {
	fmt.Printf("pojun-hostd %s\n", version)
	fmt.Printf("euid        : %d (0 필요)\n", os.Geteuid())
	fmt.Printf("pkg_mgr     : %q (apt/dnf는 시스템 소스 도구에 사용)\n", string(mgr))
	fmt.Printf("socket      : %s\n", socketPath)
	fmt.Printf("socket_group: %q\n", group)
	if d := dirOf(socketPath); d != "" {
		if err := os.MkdirAll(d, 0o755); err == nil {
			fmt.Printf("socket dir  : %s 생성 가능 ✓\n", d)
		} else {
			fmt.Printf("socket dir  : %s 생성 실패 ✗ %v\n", d, err)
		}
	}
	if _, err := net.ResolveUnixAddr("unix", socketPath); err != nil {
		fmt.Printf("unix socket : 지원되지 않음 ✗ %v\n", err)
	}
	inv := hosttools.Inventory()
	miss := 0
	for _, t := range inv {
		if !t.Available {
			miss++
		}
	}
	fmt.Printf("tools       : 사용 가능 %d / %d, 누락 %d(원클릭 설치 가능 %d)\n",
		len(inv)-miss, len(inv), miss, countInstallable(inv))
}

func countInstallable(inv []hosttools.Tool) int {
	n := 0
	for _, t := range inv {
		if !t.Available && t.Installable {
			n++
		}
	}
	return n
}

func dirOf(p string) string {
	for i := len(p) - 1; i >= 0; i-- {
		if p[i] == '/' {
			if i == 0 {
				return "/"
			}
			return p[:i]
		}
	}
	return ""
}

func parseMode(s string) os.FileMode {
	v, err := strconv.ParseUint(s, 8, 32)
	if err != nil {
		log.Fatalf("[hostd] socket-mode는 8진수여야 합니다. 받은 값: %q", s)
	}
	return os.FileMode(v)
}
