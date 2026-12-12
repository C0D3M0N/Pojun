// Command pojun-hostd는 POJUN의 특권 설치 도우미입니다.
//
// systemd에 의해 root 권한으로 상주하며, Unix socket 하나만 수신하고 hosttools 허용 목록에 따라 실행됩니다.
// '원클릭 설치'. 주 서비스(pojun)는 NoNewPrivileges + ProtectSystem=strict 제한으로 인해 할 수 없음
// 권한 상승이므로 설치 작업은 반드시 여기에 위치해야 합니다.
//
// 사용법:
//
//	pojun-hostd -socket /run/pojun/hostd.sock -socket-group pojun
//	pojun-hostd -check          # 자체 점검: 패키지 관리자/디렉터리 권한/허용 목록, 서비스 시작 안 함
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

// version은 빌드 시 -ldflags "-X main.version=..."로 주입됩니다.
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

	// 작업의 상위 ctx = 프로세스 생명주기: SIGTERM을 받으면 실행 중인 설치까지 함께 취소한다.
	// HTTP 요청의 ctx를 절대 넘기면 안 됨——handler 반환 즉시 취소되어 대기 작업이 바로 cancelled가 됨.
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	hs := hostd.NewServer(ctx, log.New(os.Stderr, "", log.LstdFlags))
	hs.Version = version
	// 자신의 경로는 「자기 변장」에 사용: 이름 변경/심볼릭 링크여도 실제 파일을 식별.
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

// runInstallAll은 catalog에 있는 모든 누락 도구를 순서대로 설치하며, install.sh --with-tools 사전 설치에 사용된다.
// hostd의 고정 레시피와 직렬 큐를 재사용합니다; 실패는 항목별로 출력하고 후속 설치를 중단하지 않습니다.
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

// runCheck는 서비스를 시작하지 않고 환경이 설치 조건을 충족하는지만 보고한다—배포 스크립트와 문제 해결용.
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
