package tlsmgr

import (
	"bufio"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
)

// SniffListener serves TLS and plain HTTP on the same TCP port. The first byte
// of a connection is inspected: 0x16 (TLS handshake record) is handed to
// tls.Server; everything else is treated as HTTP so the caller can redirect it.
//
// 분류는 독립 goroutine에서 수행한다: 느린/반개방 연결은 자신의 연결만 점유할 뿐 Accept를 막지 않는다
// (그렇지 않으면 공격자가 데이터를 보내지 않는 연결을 많이 열어 새 연결을 굶길 수 있음).
type SniffListener struct {
	net.Listener
	TLSConfig   *tls.Config
	PeekTimeout time.Duration

	once      sync.Once
	results   chan sniffResult
	doneOnce  sync.Once
	done      chan struct{}
	closeOnce sync.Once
}

type sniffResult struct {
	conn  net.Conn
	fatal error
}

// Accept implements net.Listener.
func (l *SniffListener) Accept() (net.Conn, error) {
	l.start()
	select {
	case r := <-l.results:
		if r.fatal != nil {
			return nil, r.fatal
		}
		return r.conn, nil
	case <-l.doneCh():
		return nil, net.ErrClosed
	}
}

// Close는 하위 리스너를 닫고 대기 중인 모든 goroutine을 깨웁니다.
func (l *SniffListener) Close() error {
	err := l.Listener.Close()
	l.closeOnce.Do(func() { close(l.doneCh()) })
	return err
}

func (l *SniffListener) doneCh() chan struct{} {
	l.doneOnce.Do(func() { l.done = make(chan struct{}) })
	return l.done
}

func (l *SniffListener) deliver(r sniffResult) {
	select {
	case l.results <- r:
	case <-l.doneCh():
		if r.conn != nil {
			_ = r.conn.Close()
		}
	}
}

func (l *SniffListener) start() {
	l.once.Do(func() {
		l.results = make(chan sniffResult, 128)
		go func() {
			var backoff time.Duration
			for {
				c, err := l.Listener.Accept()
				if err != nil {
					// 닫힘은 최종 상태이며, 일시적 오류(EMFILE/ENFILE 등)는 계속 재시도합니다,
					// 펌프를 종료한 뒤 http.Server가 아무도 쓰지 않는 channel을 영원히 기다리게 할 수는 없습니다.
					if errors.Is(err, net.ErrClosed) {
						l.deliver(sniffResult{fatal: err})
						return
					}
					if isTemporaryAcceptError(err) {
						if backoff == 0 {
							backoff = 5 * time.Millisecond
						} else if backoff < time.Second {
							backoff *= 2
						}
						time.Sleep(backoff)
						continue
					}
					l.deliver(sniffResult{fatal: err})
					return
				}
				backoff = 0
				go func(c net.Conn) {
					if conn := l.classify(c); conn != nil {
						l.deliver(sniffResult{conn: conn})
					}
				}(c)
			}
		}()
	})
}

// classify는 첫 바이트를 읽어 프로토콜을 결정합니다. 실패하면 해당 연결만 버립니다(http.Server에 반환해서는 절대 안 됩니다).
func (l *SniffListener) classify(c net.Conn) net.Conn {
	timeout := l.PeekTimeout
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	br := bufio.NewReader(c)
	_ = c.SetReadDeadline(time.Now().Add(timeout))
	first, err := br.Peek(1)
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		_ = c.Close()
		return nil
	}
	bc := &bufferedConn{Conn: c, r: br}
	if first[0] == 0x16 { // TLS handshake record
		return tls.Server(bc, l.TLSConfig)
	}
	return bc
}

func isTemporaryAcceptError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Temporary() {
		return true
	}
	return errors.Is(err, syscall.EMFILE) || errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) || errors.Is(err, syscall.ENOMEM)
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// RedirectHandler wraps app: TLS requests go to app; plain HTTP requests get a
// 301 to the same host/port over HTTPS. It never proxies or downgrades.
func RedirectHandler(app http.Handler, httpsAddr string, allowedHosts ...string) http.Handler {
	port := httpsPort(httpsAddr)
	allowed := map[string]bool{}
	for _, h := range allowedHosts {
		if h = normalizeHost(h); h != "" {
			allowed[h] = true
		}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			app.ServeHTTP(w, r)
			return
		}
		// 로컬 루프백 평문 직통: nginx가 proxy_pass http://127.0.0.1:8787을 사용할 때 평문으로 원본에 요청하며,
		// 일괄 301을 적용하면 리버스 프록시 배포가 중단됩니다(또한 nginx 기본 Host는 127.0.0.1:8787입니다).
		// 루프백은 로컬 신뢰 경계에 속하므로 직접 통과시켜도 원격 평문 트래픽을 들이지 않습니다. 원격 평문은 여전히 301입니다.
		if isLoopbackRequest(r) {
			app.ServeHTTP(w, r)
			return
		}
		host := normalizeHost(r.Host)
		if host == "" {
			http.Error(w, "HTTPS가 필요합니다", http.StatusBadRequest)
			return
		}
		// 로컬/설정된 호스트 이름으로만 리디렉션: 그렇지 않으면 Host: evil.example이 301을 반환
		// 오픈 리디렉션이 되고(캐시될 수 있음). 허용 목록이 비어 있을 때도 마찬가지로 로컬만 허용—
		// "설정되지 않음"은 "모든 Host가 신뢰할 수 있음"과 같지 않습니다.
		if !hostAllowed(host, allowed) && !isLocalRedirectHost(host) {
			http.Error(w, "HTTPS가 필요합니다", http.StatusBadRequest)
			return
		}
		if strings.Contains(host, ":") { // IPv6 리터럴에는 반드시 대괄호를 다시 붙여야 한다
			host = "[" + host + "]"
		}
		target := "https://" + host
		if port != "" && port != "443" {
			target += ":" + port
		}
		target += r.URL.RequestURI()
		http.Redirect(w, r, target, http.StatusMovedPermanently)
	})
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.Trim(host, "[]")
	return strings.ToLower(strings.TrimSuffix(host, "."))
}

func hostAllowed(host string, allowed map[string]bool) bool {
	if allowed[host] {
		return true
	}
	for p := range allowed {
		if strings.HasPrefix(p, "*.") {
			suffix := p[1:] // ".example.com"
			if strings.HasSuffix(host, suffix) && len(host) > len(suffix) {
				return true
			}
		}
	}
	return false
}

func isLocalRedirectHost(host string) bool {
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		if ip.IsLoopback() || ip.IsUnspecified() {
			return true
		}
		ifaces, _ := net.Interfaces()
		for _, iface := range ifaces {
			addrs, _ := iface.Addrs()
			for _, a := range addrs {
				if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP.Equal(ip) {
					return true
				}
			}
		}
		return false
	}
	if h, err := os.Hostname(); err == nil && strings.EqualFold(strings.TrimSuffix(h, "."), host) {
		return true
	}
	return false
}

func httpsPort(addr string) string {
	if _, port, err := net.SplitHostPort(addr); err == nil {
		return port
	}
	if i := strings.LastIndex(addr, ":"); i >= 0 {
		return addr[i+1:]
	}
	return ""
}

// isLoopbackRequest는 요청이 로컬 루프백(리버스 프록시/헬스 체크)에서 왔는지 판단합니다.
func isLoopbackRequest(r *http.Request) bool {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	return ip != nil && ip.IsLoopback()
}
