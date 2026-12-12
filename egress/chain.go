package egress

// 上游代理链拨号器：透明代理转发的唯一出口。
//
// 所有被本地 SOCKS5 / 透明 TCP REDIRECT / DNS 转发器接收到的流量，最终都必须经
// 这里打开出站连接：先连上用户代理池的入口（mihomo 本机 mixed-port 或外部
// SOCKS5 服务器），再以 RFC 1928 CONNECT 把目标交给上游。
//
// socks5h 语义：目标地址是域名时以 ATYP=0x03 原样交给上游，由上游负责解析——
// 本地进程绝不发出 DNS 查询，DNS 泄漏面归零。socks5:// 与 socks5h:// 在这里
// 行为一致（都远端解析），写法上两种都接受，便于与用户既有配置对齐。

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// upstreamChain 是一条「上游 SOCKS5 服务器」出口链。
type upstreamChain struct {
	addr   string // 上游 host:port（不含凭据；凭据只在握手时使用，绝不落日志）
	user   string
	pass   string
	dialer net.Dialer
}

// newUpstreamChain 解析上游地址。rawURL 形如：
//
//	socks5://127.0.0.1:7890          mihomo mixed-port / 无认证外部 socks5
//	socks5://user:pass@host:port     带认证的外部 socks5
//
// 只接受 socks5/socks5h 两种 scheme；空地址直接报错（fail-closed：透明模式
// 开启却无上游时不能静默直连）。
func newUpstreamChain(rawURL string, timeout time.Duration) (*upstreamChain, error) {
	rawURL = strings.TrimSpace(rawURL)
	if rawURL == "" {
		return nil, errors.New("투명 프록시 업스트림이 비어 있습니다: egress.transparent.upstream을 구성하세요(socks5://127.0.0.1:<mihomo mixed-port> 또는 외부 socks5)")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("업스트림 주소 파싱 실패: %w", err)
	}
	if u.Scheme != "socks5" && u.Scheme != "socks5h" {
		return nil, fmt.Errorf("업스트림은 socks5://와 socks5h:// 두 가지 표기만 지원합니다(현재 scheme=%q)", u.Scheme)
	}
	if u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("업스트림에 host 또는 port가 없습니다")
	}
	c := &upstreamChain{addr: net.JoinHostPort(u.Hostname(), u.Port())}
	if u.User != nil {
		c.user = u.User.Username()
		c.pass, _ = u.User.Password()
	}
	c.dialer.Timeout = timeout
	return c, nil
}

// upstreamHostPort 返回上游 host:port（供 iptables 防自环规则与环检测使用）。
func (c *upstreamChain) upstreamHostPort() string { return c.addr }

// dial 经上游 SOCKS5 打开到 target（host:port）的 TCP 连接。target 为域名时
// 以 ATYP=0x03 发送——解析发生在上游（socks5h 语义）。
func (c *upstreamChain) dial(ctx context.Context, target string) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("업스트림 연결 실패: %w", err)
	}
	fail := func(format string, args ...any) (net.Conn, error) {
		_ = conn.Close()
		return nil, fmt.Errorf(format, args...)
	}
	// 1. greeting：带凭据时同时提供 no-auth 与 user/pass，让上游自选。
	methods := []byte{socks5AuthNone}
	if c.user != "" {
		methods = []byte{socks5AuthNone, socks5AuthUserPass}
	}
	if _, err := conn.Write(append([]byte{socks5Version, byte(len(methods))}, methods...)); err != nil {
		return fail("업스트림 SOCKS5 greeting 쓰기 실패: %w", err)
	}
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return fail("업스트림 SOCKS5 메서드 선택 읽기 실패: %w", err)
	}
	if hdr[0] != socks5Version {
		return fail("업스트림 SOCKS5 버전 이상: 0x%02x", hdr[0])
	}
	switch hdr[1] {
	case socks5AuthNone:
	case socks5AuthUserPass:
		if err := writeUserPassAuth(conn, c.user, c.pass); err != nil {
			return fail("업스트림 SOCKS5 인증 실패: %w", err)
		}
	default:
		return fail("업스트림 SOCKS5 사용 가능한 인증 방법 없음: 0x%02x", hdr[1])
	}
	// 2. CONNECT：域名原样交给上游。
	req, err := buildConnectRequest(target)
	if err != nil {
		return fail("대상 주소가 유효하지 않습니다: %w", err)
	}
	if _, err := conn.Write(req); err != nil {
		return fail("업스트림 SOCKS5 CONNECT 쓰기 실패: %w", err)
	}
	rep, err := readConnectReply(conn)
	if err != nil {
		return fail("업스트림 SOCKS5 응답 읽기 실패: %w", err)
	}
	if rep != socks5RepSuccess {
		return fail("업스트림 SOCKS5 연결 거부 %s: %s", target, socks5ReplyText(rep))
	}
	return conn, nil
}

// writeUserPassAuth 执行 RFC 1929 username/password 子协商并校验结果。
func writeUserPassAuth(conn net.Conn, user, pass string) error {
	msg := []byte{socks5UserPassVer, byte(len(user))}
	msg = append(msg, user...)
	msg = append(msg, byte(len(pass)))
	msg = append(msg, pass...)
	if _, err := conn.Write(msg); err != nil {
		return err
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		return err
	}
	if resp[0] != socks5UserPassVer || resp[1] != 0x00 {
		return fmt.Errorf("업스트림이 자격 증명을 거부함(status=0x%02x)", resp[1])
	}
	return nil
}

// buildConnectRequest 编码 RFC 1928 CONNECT 请求。host 为 IP 字面量时用
// ATYP=0x01/0x04，否则一律 ATYP=0x03（域名远端解析）。
func buildConnectRequest(target string) ([]byte, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("대상이 host:port가 아님: %w", err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("대상 포트가 유효하지 않음: %q", portStr)
	}
	var out []byte
	if ip := net.ParseIP(strings.Trim(host, "[]")); ip != nil {
		if ip4 := ip.To4(); ip4 != nil {
			out = []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv4}
			out = append(out, ip4...)
		} else {
			out = []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypIPv6}
			out = append(out, ip.To16()...)
		}
	} else {
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("도메인 길이가 유효하지 않습니다")
		}
		out = []byte{socks5Version, socks5CmdConnect, 0x00, socks5AtypDomain, byte(len(host))}
		out = append(out, host...)
	}
	var p [2]byte
	binary.BigEndian.PutUint16(p[:], uint16(port))
	return append(out, p[:]...), nil
}

// readConnectReply 读取并消费上游的 CONNECT 应答（含 BND.ADDR），返回 REP。
func readConnectReply(conn net.Conn) (byte, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return 0, err
	}
	if hdr[0] != socks5Version {
		return 0, fmt.Errorf("응답 버전 비정상: 0x%02x", hdr[0])
	}
	switch hdr[3] {
	case socks5AtypIPv4:
		var b [4 + 2]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, err
		}
	case socks5AtypIPv6:
		var b [16 + 2]byte
		if _, err := io.ReadFull(conn, b[:]); err != nil {
			return 0, err
		}
	case socks5AtypDomain:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return 0, err
		}
		if _, err := io.ReadFull(conn, make([]byte, int(l[0]))); err != nil {
			return 0, err
		}
		var p [2]byte
		if _, err := io.ReadFull(conn, p[:]); err != nil {
			return 0, err
		}
	default:
		return 0, fmt.Errorf("업스트림 응답 ATYP 알 수 없음: 0x%02x", hdr[3])
	}
	return hdr[1], nil
}

// socks5ReplyText 把 RFC 1928 REP 翻译成可读错误（日志用，不含凭据）。
func socks5ReplyText(rep byte) string {
	switch rep {
	case socks5RepSuccess:
		return "성공"
	case socks5RepGeneralFailure:
		return "일반 실패"
	case socks5RepNotAllowed:
		return "규칙에서 허용하지 않음"
	case socks5RepNetworkUnreachable:
		return "네트워크에 연결할 수 없음"
	case socks5RepHostUnreachable:
		return "호스트에 연결할 수 없음"
	case socks5RepConnectionRefused:
		return "연결이 거부되었습니다"
	case socks5RepTTLExpired:
		return "TTL 시간 초과"
	case socks5RepCmdNotSupported:
		return "명령이 지원되지 않습니다"
	case socks5RepAtypNotSupported:
		return "주소 유형이 지원되지 않습니다"
	default:
		return fmt.Sprintf("알 수 없는 응답 0x%02x", rep)
	}
}
