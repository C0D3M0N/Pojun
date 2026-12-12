package egress

// 透明代理转发（出站身份隐藏核心）：移植自 ARTEX-CC 的 traffic/socks5.go 与
// traffic/transparent.go 设计（原仓库代码完整但无调用方），在 Pojun egress
// 链路上重新实现并接线。
//
// 组成（Transparent.Open 依次拉起）：
//  1. 本地 SOCKS5 服务器（socks5.go）——承接工具代理流量（curl/sqlmap/ALL_PROXY
//     等），CONNECT 目标域名不在本地解析，原样交给上游链（socks5h 语义）；
//  2. 透明 TCP REDIRECT 监听（tproxy_*.go，仅 Linux）——iptables 把本机出站
//     TCP SYN 强塞进来，SO_ORIGINAL_DST 还原原始目标后经链拨出；nmap 半连接
//     这类裸 socket 不认代理环境变量，只有这一层能截住；
//  3. DNS 转发器（dnsproxy.go）——53/udp 被 REDIRECT 进来后，查询经链用 TCP
//     DNS 转发到远端解析服务器，本地解析器泄漏面归零；
//  4. 上游链（chain.go）——以上三者唯一的出站通道，指向用户代理池入口
//     （mihomo 本机 mixed-port 或外部 SOCKS5）。
//
// 平台兼容：透明 TCP 与 iptables 仅 Linux（tproxySupported）；Windows/macOS
// 自动退化为「SOCKS5 + DNS 转发」模式——HTTP 类与支持 SOCKS5 的工具仍走链，
// 但裸 socket 无法强制拦截（文档有说明）。开启失败 fail-closed：调用方
// （server.Manager.ProxyAddr）在 Running()=false 时注入哨兵代理让请求失败，
// 绝不回退直连。

import (
	"errors"
	"log"
	"net"
	"net/url"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// TransparentConfig 是透明代理转发的完整配置（对应 config.json 的
// egress.transparent 段；字段语义见 config.example.json 内注释）。
type TransparentConfig struct {
	// Enabled 由 server 侧读取 config.json 时使用；egress 包内 Open 即启用。
	Enabled bool
	// ListenSocks5 本地 SOCKS5 监听（默认 127.0.0.1:1080）。
	ListenSocks5 string
	// ListenTCP 透明 TCP REDIRECT 监听（默认 127.0.0.1:1081，仅 Linux）。
	ListenTCP string
	// ListenDNS DNS 转发 UDP 监听（默认 127.0.0.1:1053）。
	ListenDNS string
	// Upstream 上游代理链入口：socks5://[user:pass@]host:port（mihomo
	// mixed-port 或外部 socks5）。空值 → Open 失败（fail-closed）。
	Upstream string
	// RemoteDNS 远端 DNS 服务器 host:port（默认 1.1.1.1:53，可填域名）。
	RemoteDNS string
	// NetNS 可选：iptables 规则应用到的网络命名空间（Linux，空=本机）。
	NetNS string
	// ApplyIPTables 是否由平台自动挂载/清理 REDIRECT 规则（默认关；关闭时
	// 启动日志会打印等效规则供手工执行）。仅 Linux 生效。
	ApplyIPTables bool
	// ExcludeCIDRs REDIRECT 豁免网段（默认含回环与 RFC1918 私网，见 withDefaults）。
	ExcludeCIDRs []string
	// MaxConcurrent 各监听器的并发上限（默认 64）。
	MaxConcurrent int
	// HandshakeTimeout / DialTimeout / IdleTimeout / DNSTimeout（默认 10s/30s/2m/10s）。
	HandshakeTimeout time.Duration
	DialTimeout      time.Duration
	IdleTimeout      time.Duration
	DNSTimeout       time.Duration
}

func (c TransparentConfig) withDefaults() TransparentConfig {
	if strings.TrimSpace(c.ListenSocks5) == "" {
		c.ListenSocks5 = defaultSocks5Addr
	}
	if strings.TrimSpace(c.ListenTCP) == "" {
		c.ListenTCP = defaultTransparentTCPAddr
	}
	if strings.TrimSpace(c.ListenDNS) == "" {
		c.ListenDNS = defaultDNSForwardAddr
	}
	if strings.TrimSpace(c.RemoteDNS) == "" {
		c.RemoteDNS = defaultDNSRemoteServer
	}
	if c.MaxConcurrent <= 0 {
		c.MaxConcurrent = defaultSocks5MaxConcurrent
	}
	if c.HandshakeTimeout <= 0 {
		c.HandshakeTimeout = defaultSocks5HandshakeTimeout
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = defaultSocks5DialTimeout
	}
	if c.IdleTimeout <= 0 {
		c.IdleTimeout = defaultSocks5IdleTimeout
	}
	if c.DNSTimeout <= 0 {
		c.DNSTimeout = defaultDNSTimeout
	}
	if c.ExcludeCIDRs == nil {
		// 默认豁免回环与 RFC1918 私网：内网目标（典型授权测试对象）不被强截，
		// 公网目标全量走链。需要全量强截时显式配置 exclude_cidrs: []。
		c.ExcludeCIDRs = []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"}
	}
	return c
}

// Transparent 是透明代理转发的运行时句柄。Open 之后各监听器并行服务，
// Close 反序回收（含 iptables 规则清理，best-effort）。
type Transparent struct {
	cfg   TransparentConfig
	chain *upstreamChain
	socks *socks5Server
	tcp   *tcpRedirectServer
	dns   *dnsForwarder

	mu      sync.Mutex
	lastErr error // Open 失败原因（fail-closed 状态展示用）
}

// NewTransparent 构造句柄（不监听任何端口；Open 才生效）。
func NewTransparent(cfg TransparentConfig) *Transparent {
	return &Transparent{cfg: cfg.withDefaults()}
}

// Open 解析上游并依次拉起 SOCKS5、透明 TCP（Linux）、DNS 转发器；
// ApplyIPTables 时（仅 Linux）挂载 REDIRECT 规则。任一步失败即回滚已启动的
// 监听器并记录错误——调用方须 fail-closed。
func (t *Transparent) Open() error {
	if t == nil {
		return errors.New("투명 프록시 핸들이 비어 있습니다")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.socks != nil {
		return errors.New("투명 프록시가 시작되었습니다")
	}

	chain, err := newUpstreamChain(t.cfg.Upstream, t.cfg.DialTimeout)
	if err != nil {
		t.lastErr = err
		return err
	}
	t.chain = chain

	rollback := func(err error) error {
		t.lastErr = err
		t.closeLocked()
		return err
	}

	socks, err := startSOCKS5(SOCKS5Config{
		Addr:             t.cfg.ListenSocks5,
		MaxConcurrent:    t.cfg.MaxConcurrent,
		HandshakeTimeout: t.cfg.HandshakeTimeout,
		DialTimeout:      t.cfg.DialTimeout,
		IdleTimeout:      t.cfg.IdleTimeout,
		Dial:             chain.dial,
	})
	if err != nil {
		return rollback(err)
	}
	t.socks = socks

	if tproxySupported {
		tcp, err := startTCPRedirect(TCPRedirectConfig{
			Addr:             t.cfg.ListenTCP,
			MaxConcurrent:    t.cfg.MaxConcurrent,
			HandshakeTimeout: t.cfg.HandshakeTimeout,
			DialTimeout:      t.cfg.DialTimeout,
			IdleTimeout:      t.cfg.IdleTimeout,
			Dial:             chain.dial,
			Drop:             t.loopGuard(),
		})
		if err != nil {
			return rollback(err)
		}
		t.tcp = tcp
	} else {
		log.Printf("[egress] 투명 TCP REDIRECT는 Linux에서만 지원됩니다(현재 %s/%s): 원시 소켓은 강제로 가로챌 수 없어 SOCKS5+DNS 모드로 저하됩니다", runtime.GOOS, runtime.GOARCH)
	}

	dns, err := startDNSForwarder(dnsForwardConfig{
		Addr:          t.cfg.ListenDNS,
		Remote:        t.cfg.RemoteDNS,
		Dial:          chain.dial,
		Timeout:       t.cfg.DNSTimeout,
		MaxConcurrent: t.cfg.MaxConcurrent,
	})
	if err != nil {
		return rollback(err)
	}
	t.dns = dns

	if t.cfg.ApplyIPTables {
		if !tproxySupported {
			log.Printf("[egress] apply_iptables는 Linux에서만 적용되며 현재 플랫폼에서는 무시됩니다 (REDIRECT 강제 차단 없음)")
		} else if err := applyRedirectRules(buildRedirectRules(t.cfg), t.cfg.NetNS); err != nil {
			return rollback(err)
		}
	}

	t.lastErr = nil
	log.Printf("[egress] 투명 프록시 포워딩이 활성화되었습니다: socks5=%s tcp=%s dns=%s upstream=%s remote_dns=%s netns=%q apply_iptables=%v",
		t.socks.addr(), tcpAddr(t.tcp), t.dns.addr(), chain.upstreamHostPort(), t.cfg.RemoteDNS, t.cfg.NetNS, t.cfg.ApplyIPTables)
	if tproxySupported && !t.cfg.ApplyIPTables {
		log.Printf("[egress] 提醒: apply_iptables 未开启，裸 socket 不会被强制拦截；等效规则可用 applyRedirectRules/buildRedirectRules 生成（见 docs/透明代理转发.md）")
	}
	return nil
}

// Close 停止全部监听器并清理 iptables 规则（best-effort，可重复调用）。
func (t *Transparent) Close() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.closeLocked()
}

func (t *Transparent) closeLocked() error {
	var firstErr error
	if t.cfg.ApplyIPTables && tproxySupported {
		removeRedirectRules(buildRedirectRules(t.cfg), t.cfg.NetNS)
	}
	if t.dns != nil {
		if err := t.dns.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.dns = nil
	}
	if t.tcp != nil {
		if err := t.tcp.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.tcp = nil
	}
	if t.socks != nil {
		if err := t.socks.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		t.socks = nil
	}
	t.chain = nil
	return firstErr
}

// Running 报告是否启动成功且在服务（false 时调用方必须 fail-closed）。
func (t *Transparent) Running() bool {
	if t == nil {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.socks != nil && t.lastErr == nil
}

// LastError 返回 Open 失败原因（nil = 正常）。
func (t *Transparent) LastError() error {
	if t == nil {
		return nil
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lastErr
}

// Socks5Addr 返回本地 SOCKS5 监听地址（如 127.0.0.1:1080；未启动返回空）。
func (t *Transparent) Socks5Addr() string {
	if t == nil {
		return ""
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.socks == nil {
		return ""
	}
	return t.socks.addr()
}

// Socks5URL 返回可直接注入 ALL_PROXY / EGRESS_PROXY 的本地 SOCKS5 地址。
// 本地 SOCKS5 服务器本身即 socks5h 语义（域名远端解析），scheme 用 socks5
// 以兼容 Go http.Transport 等只认 socks5 的消费方。
func (t *Transparent) Socks5URL() string {
	if a := t.Socks5Addr(); a != "" {
		return "socks5://" + a
	}
	return ""
}

// loopGuard 生成透明 TCP 的防自环判定：还原出的原始目标若指向三个监听端口
// 或上游自身（iptables 豁免漏配时），一律丢弃——否则拨号会重新撞进 REDIRECT
// 形成环。上游为域名时在构建期解析一次（仅元数据用途，不参与目标流量）。
func (t *Transparent) loopGuard() func(ip net.IP, port int) bool {
	drop := map[string]bool{}
	add := func(addr string) {
		host, portStr, err := net.SplitHostPort(strings.TrimSpace(addr))
		if err != nil {
			return
		}
		ips := []net.IP{net.ParseIP(strings.Trim(host, "[]"))}
		if ips[0] == nil {
			if resolved, err := net.LookupIP(host); err == nil {
				ips = resolved
			}
		}
		for _, ip := range ips {
			if ip != nil {
				drop[net.JoinHostPort(ip.String(), portStr)] = true
			}
		}
	}
	for _, a := range []string{t.cfg.ListenSocks5, t.cfg.ListenTCP, t.cfg.ListenDNS} {
		add(a)
	}
	if hostPort := upstreamHostPort(t.cfg.Upstream); hostPort != "" {
		add(hostPort)
	}
	return func(ip net.IP, port int) bool {
		if ip == nil {
			return false
		}
		return drop[net.JoinHostPort(ip.String(), strconv.Itoa(port))]
	}
}

func tcpAddr(s *tcpRedirectServer) string {
	if s == nil {
		return "n/a(Linux가 아니면 활성화되지 않음)"
	}
	return s.addr()
}

// upstreamHostPort 从上游配置提取 host:port（socks5://user:pass@host:port →
// host:port；关键字如 "mihomo" 原样返回，由调用方决定是否可解析）。
func upstreamHostPort(raw string) string {
	raw = strings.TrimSpace(raw)
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Host
	}
	return raw
}
