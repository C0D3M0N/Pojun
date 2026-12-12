// Command pojun runs the POJUN backend: the dual SQLite graph stores,
// the event-driven exploration engine, and the JSON HTTP API consumed by the
// shadcn/ui frontend.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/config"
	"github.com/chu0119/pojun/resource"
	"github.com/chu0119/pojun/selfupdate"
	"github.com/chu0119/pojun/server"
	"github.com/chu0119/pojun/tlsmgr"
	"github.com/chu0119/pojun/traffic"
	"golang.org/x/net/http2"
)

// version is the build version, injected at release time via
// -ldflags "-X main.version=<tag>". Defaults to "dev" for local builds.
var version = "dev"

const banner = `
    _    ____ _____ _______  __
   / \  |  _ \_   _| ____\ \/ /
  / _ \ | |_) || | |  _|  \  /
 / ___ \|  _ < | | | |___ /  \
/_/   \_\_| \_\|_| |_____/_/\_\
`

// defaultListenAddr is the control-plane bind address for a bare binary.
// Loopback by default: the console executes commands on the host, so exposing it
// must be an explicit choice (0.0.0.0:8787 / reverse proxy).
const defaultListenAddr = "127.0.0.1:8787"

// isLoopbackListenAddr reports whether addr binds to a loopback-only host.
// An unparsable address returns false (nothing to promise about it).
func isLoopbackListenAddr(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// warnIfExposed logs a loud warning when the console is bound to anything other
// than loopback. A malformed address is left to ListenAndServe to report.
func warnIfExposed(addr string) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return
	}
	if isLoopbackListenAddr(addr) {
		return
	}
	desc := host
	if desc == "" {
		desc = "모든 인터페이스"
	}
	log.Printf("WARN: HTTP 콘솔이 %s에서 비루프백(%s)으로 수신 대기 중이라 다른 호스트에서 접근 가능합니다. 필요 없다면 127.0.0.1:8787을 사용하거나 리버스 프록시 뒤에 두십시오", addr, desc)
}

// printBanner writes the startup banner + version/runtime info to stdout.
func printBanner(addr string) {
	fmt.Print(banner)
	fmt.Println("  AI 자율 침투 테스트 시스템")
	fmt.Printf("  버전 %s  ·  %s/%s  ·  %s  ·  수신 대기 %s\n\n",
		version, runtime.GOOS, runtime.GOARCH, runtime.Version(), addr)
}

// main only maps run's result onto the process exit code. The exit code is part
// of the update protocol — the supervising start script reads it to decide
// whether to relaunch us (see selfupdate.ExitRestart) — so the body has to live
// in a function that can *return* rather than os.Exit past its own defers.
func main() {
	os.Exit(run())
}

func run() int {
	var (
		addr    = flag.String("addr", defaultListenAddr, "HTTP listen address (default loopback; use 0.0.0.0:8787 to expose)")
		dataDir = flag.String("data", filepath.Join(config.BaseDir(), "data"), "data directory for SQLite stores (default: data/ next to the executable)")
		proxy   = flag.String("proxy", "127.0.0.1:8788", "traffic recording proxy address (empty to disable)")
		// -tls는 복구용 탈출 밸브다: 이번 프로세스의 인증서 모드를 override하지만 DB에 쓰지는 않는다.
		// 리버스 프록시/컨테이너 업그레이드 후 301로 중단되어 설정 페이지에 들어갈 수 없으면 -tls=off로 임시로 평문을 복구하세요.
		tlsMode = flag.String("tls", "auto", "certificate mode override for this run: auto|off|selfsigned|import|acme (auto = persisted settings)")
	)
	flag.Parse()

	// 루프백이 아닌 바인딩 시 알립니다: 기본은 루프백이고, 0.0.0.0/:PORT로 변경하는 것은 명시적 선택입니다,
	// 하지만 부팅 후 로그에는 반드시 노출 면의 흔적을 남겨야 한다.
	warnIfExposed(*addr)

	// hand the build version to the server package so GET /api/health can report it
	// to the frontend top bar.
	server.BuildVersion = version

	// capture backend logs into the in-memory sink (still to stderr) so the /logs
	// page can show a live log stream. Do this first, to catch startup logs too.
	server.StartLogCapture()

	// 리소스 적응: 시작 초기에는 읽기 전용 용량 탐지(CPU/메모리/부하/cgroup/디스크)만 수행하고, 설치된
	// 중립적인 계획입니다—worker/작업/스캔/Go 런타임을 변경하지 않습니다. 설정 페이지에서 켜면 server는 DB에 따라
	// 안의 설정을 다시 도출해 적용한다; 프로브 실패는 해당 차원만 강등하고 시작을 막지 않는다.
	resource.Init(*dataDir)
	c, _, _ := resource.Snapshot()
	log.Printf("[resource] 용량: CPU=%.2f 코어 메모리=%dMB 사용 가능=%dMB 디스크 잔여=%dMB 부하=%.2f cgroup_v2=%v 컨테이너=%v",
		c.CPUCores, c.MemTotal>>20, c.MemAvailable>>20, c.DiskFree>>20, c.Load1, c.CgroupV2, c.InContainer)
	if len(c.Warnings) > 0 {
		log.Printf("[resource] 프로브 저하(시작에는 영향 없음): %s", strings.Join(c.Warnings, "；"))
	}

	// Self-update bootstrap: swap in a staged binary, or count a post-swap boot
	// attempt and roll back if the new build keeps dying. Must run before we open
	// the stores or bind a port — this may end with "exit and let the start script
	// relaunch me", and there is no point paying for either first.
	action, upState := selfupdate.Bootstrap()
	server.SetBootUpdateState(upState)
	if action == selfupdate.Restart {
		return selfupdate.ExitRestart
	}

	// surface which config file the binary reads (absolute, so `go run`'s relative
	// "config.json" — resolved against the CWD — is unambiguous).
	cfgPath := config.Path()
	if abs, e := filepath.Abs(cfgPath); e == nil {
		cfgPath = abs
	}
	if _, e := os.Stat(cfgPath); e == nil {
		log.Printf("[config] 설정 파일: %s", cfgPath)
	} else {
		log.Printf("[config] 구성 파일: %s (없음 — 환경 변수 POJUN_PG_DSN만 시도합니다)", cfgPath)
	}

	sigCtx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, shutdown := shutdownContext(sigCtx)
	defer shutdown(agent.AbortShutdown)

	// MITM 프록시 로그를 메인 로그와 분리합니다(CONNECT ERROR가 더 이상 journal을 도배하지 않음).
	traffic.SetupProxyLog(*dataDir)
	mgr, err := server.NewManager(*dataDir, *proxy)
	if err != nil {
		log.Fatalf("open stores: %v", err)
	}
	defer mgr.Close()

	// Surviving this long means a freshly swapped-in build actually works, so drop
	// the upgrade marker and stop counting attempts. Until it fires, every boot
	// increments the count and a build that keeps dying gets rolled back.
	settle := time.AfterFunc(selfupdate.SettleDelay, selfupdate.Settle)
	defer settle.Stop()

	skillDir := config.SkillDir()
	if abs, err := filepath.Abs(skillDir); err == nil {
		skillDir = abs
	}
	log.Printf("[config] skill 디렉터리: %s", skillDir)
	srv := server.New(ctx, mgr, skillDir, *dataDir, config.BaseDir())
	defer srv.Close()

	// 명령줄 복원 스위치: 이번 프로세스의 메모리 설정만 덮어쓰고 DB에는 쓰지 않는다.
	if m := strings.ToLower(strings.TrimSpace(*tlsMode)); m != "" && m != "auto" {
		if err := srv.OverrideTLSMode(m); err != nil {
			log.Fatalf("tls override %q: %v", m, err)
		}
	}

	// 수신 주소: 설정 페이지에서 tls_https_addr를 저장한 적이 있으면 그것을 사용하고, 그렇지 않으면 -addr을 사용합니다(기본 루프백).
	// TLS가 켜져 있으면 동일 포트에서 TLS와 평문 HTTP를 모두 수신합니다(원격 301, 로컬 루프백 직통). 80을 점유하지 않습니다.
	listenAddr := srv.TLSEffectiveAddr(*addr)
	printBanner(listenAddr)
	srv.EnsureTLS(ctx)

	httpSrv := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
	}

	tm := srv.TLSManager()
	tlsModeValue := tlsmgr.ModeOff
	if tm != nil {
		tlsModeValue = tm.Settings().Mode
	}
	serveErr := func(err error) {
		if err != nil && err != http.ErrServerClosed {
			log.Fatalf("serve: %v", err)
		}
	}

	startedTLS := false
	if tm != nil && tlsModeValue != tlsmgr.ModeOff {
		if _, err := tm.GetCertificate(nil); err != nil {
			// 인증서를 사용할 수 없을 때(예: 가져온 파일이 삭제됨)는 패널이 열리지 않게 하기보다 평문으로 시작합니다;
			// 상태 페이지에 last_error가 표시되며, 수정 후 “재시작”을 누르면 HTTPS로 다시 전환할 수 있습니다.
			log.Printf("[tls] 인증서를 사용할 수 없어 평문 HTTP로 폴백: %v", err)
		} else {
			httpSrv.Handler = tlsmgr.RedirectHandler(srv.Handler(), listenAddr, tlsRedirectHosts(tm)...)
			httpSrv.TLSConfig = &tls.Config{
				GetCertificate: tm.GetCertificate,
				MinVersion:     tls.VersionTLS12,
				NextProtos:     []string{"h2", "http/1.1"},
			}
			ln, actualAddr, err := listenTCP(listenAddr, *addr)
			if err != nil {
				log.Fatalf("listen %s: %v", listenAddr, err)
			}
			if actualAddr != listenAddr {
				log.Printf("[tls] %s 수신 대기 실패(사용 중/권한 없음), 시작 인수 %s로 폴백", listenAddr, actualAddr)
				listenAddr = actualAddr
				httpSrv.Handler = tlsmgr.RedirectHandler(srv.Handler(), listenAddr, tlsRedirectHosts(tm)...)
			}
			sniff := &tlsmgr.SniffListener{Listener: ln, TLSConfig: httpSrv.TLSConfig}
			if err := http2.ConfigureServer(httpSrv, &http2.Server{}); err != nil {
				log.Printf("[tls] HTTP/2 구성 실패(HTTP/1.1 계속 사용): %v", err)
			}
			srv.SetTLSRuntime(listenAddr)
			tm.StartRenewLoop(ctx, func() (tlsmgr.Settings, bool) {
				return srv.TLSSettings(), true // 자체 서명 SAN 갱신과 ACME 갱신은 모두 이 루프를 거칩니다
			})
			log.Printf("POJUN %s backend listening on %s (HTTPS+HTTP 동일 포트, data=%s, workers=%d)", version, listenAddr, *dataDir, mgr.Workers())
			go func() { serveErr(httpSrv.Serve(sniff)) }()
			startedTLS = true
		}
	}

	if !startedTLS {
		// TLS는 설정됐지만 인증서를 사용할 수 없음: 저장된 포트에서 조용히 평문으로 시작하지 마세요,
		// 시작 인수 포트(기본값 8787)로 폴백하며, 상태 페이지에는 tls_active=false가 표시됩니다.
		if tm != nil && tlsModeValue != tlsmgr.ModeOff && *addr != "" && *addr != listenAddr {
			log.Printf("[tls] 인증서를 사용할 수 없어 시작 인수 %s로 평문 폴백합니다(%s에서 평문으로 서비스를 제공하지 않도록)", *addr, listenAddr)
			listenAddr = *addr
		}
		ln, actualAddr, err := listenTCP(listenAddr, *addr)
		if err != nil {
			log.Fatalf("listen %s: %v", listenAddr, err)
		}
		if actualAddr != listenAddr {
			log.Printf("[tls] %s 수신 대기 실패(사용 중/권한 없음), 시작 인수 %s로 폴백", listenAddr, actualAddr)
			listenAddr = actualAddr
		}
		srv.SetPlainRuntime(listenAddr)
		log.Printf("POJUN %s backend listening on %s (HTTP, data=%s, workers=%d)", version, listenAddr, *dataDir, mgr.Workers())
		go func() { serveErr(httpSrv.Serve(ln)) }()
	}

	// Two ways out: a signal (normal stop → exit 0, the start script stops looping)
	// or a staged update / rollback (→ exit 75, the script relaunches us and the
	// bootstrap above installs the new build).
	code := 0
	select {
	case <-ctx.Done():
	case <-server.RestartRequested():
		code = selfupdate.ExitRestart
		shutdown(agent.AbortShutdown)
	}

	log.Println("shutting down...")
	srv.Close()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = httpSrv.Shutdown(shutdownCtx)
	return code
}

// tlsRedirectHosts는 301 리다이렉트가 허용된 호스트 이름을 수집합니다: ACME 식별자, 자체 서명 추가 SAN 및 현재
// 인증서 SAN. 화이트리스트 밖의 외부 Host는 거부되어 오픈 리디렉션을 방지합니다.
func tlsRedirectHosts(tm *tlsmgr.Manager) []string {
	if tm == nil {
		return nil
	}
	s := tm.Settings()
	out := append([]string(nil), s.ACME.Identifiers...)
	out = append(out, s.SelfSignedSANs...)
	if info := tm.CertInfo(); info != nil {
		out = append(out, info.SANs...)
	}
	return out
}

// listenTCP는 먼저 기본 주소를 시도한다; 실패하고 fallback이 다르면 -addr로 폴백한다.
// 이렇게 하면 설정 페이지에 점유된 포트가 저장되어도 전체 패널이 시스템 시작에서 차단되지 않습니다.
func listenTCP(primary, fallback string) (net.Listener, string, error) {
	ln, err := net.Listen("tcp", primary)
	if err == nil {
		return ln, primary, nil
	}
	if fallback != "" && fallback != primary {
		if ln2, err2 := net.Listen("tcp", fallback); err2 == nil {
			return ln2, fallback, nil
		}
	}
	return nil, primary, err
}

// shutdownContext deliberately does not derive from signalCtx. If it did, the
// parent's plain context.Canceled could win the race before AbortShutdown was
// attached to the child, losing the diagnostic cause in every running Agent.
func shutdownContext(signalCtx context.Context) (context.Context, context.CancelCauseFunc) {
	ctx, shutdown := context.WithCancelCause(context.Background())
	go func() {
		select {
		case <-signalCtx.Done():
			shutdown(agent.AbortShutdown)
		case <-ctx.Done():
		}
	}()
	return ctx, shutdown
}
