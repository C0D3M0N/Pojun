package egress

// 업스트림 프록시 체인 다이얼러: 투명 프록시 포워딩의 유일한 출구입니다.
//
// 로컬 SOCKS5 / 투명 TCP REDIRECT / DNS 포워더가 수신한 모든 트래픽은 최종적으로 반드시 경유해야 합니다
// 여기서 아웃바운드 연결을 엽니다: 먼저 사용자 프록시 풀의 진입점(mihomo 로컬 mixed-port 또는 외부
// SOCKS5 서버), 그다음 RFC 1928 CONNECT로 대상을 업스트림에 넘깁니다.
//
// socks5h 의미: 대상 주소가 도메인일 때 ATYP=0x03으로 그대로 업스트림에 넘기고, 업스트림이 해석을 담당——
// 로컬 프로세스는 절대 DNS 조회를 보내지 않으므로 DNS 유출 면적이 0이 됩니다. socks5:// 및 socks5h://는 여기서
// 동작은 일치하며(모두 원격에서 해석), 표기법은 두 가지 모두 허용해 사용자의 기존 설정과 정렬하기 쉽습니다.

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

// upstreamChain은 「업스트림 SOCKS5 서버」 출구 체인입니다.
type upstreamChain struct {
	addr   string // 업스트림 host:port(자격 증명 미포함; 자격 증명은 핸드셰이크 시에만 사용, 로그에 절대 남기지 않음)
	user   string
	pass   string
	dialer net.Dialer
}

// newUpstreamChain은 업스트림 주소를 파싱합니다. rawURL 형식은 다음과 같습니다:
//
//	socks5://127.0.0.1:7890          mihomo mixed-port / 인증 없는 외부 socks5
//	socks5://user:pass@host:port     인증이 포함된 외부 socks5
//
// socks5/socks5h 두 scheme만 허용하며, 빈 주소는 즉시 오류를 냅니다(fail-closed: 투명 모드
// 켜져 있지만 업스트림이 없을 때 조용히 직접 연결해서는 안 됩니다).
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

// upstreamHostPort는 업스트림 host:port를 반환합니다(iptables 자체 루프 방지 규칙과 루프 감지에 사용).
func (c *upstreamChain) upstreamHostPort() string { return c.addr }

// dial은 업스트림 SOCKS5를 통해 target(host:port)으로 TCP 연결을 엽니다. target이 도메인일 때
// ATYP=0x03으로 전송 — 해석은 상위에서 일어납니다(socks5h 의미).
func (c *upstreamChain) dial(ctx context.Context, target string) (net.Conn, error) {
	conn, err := c.dialer.DialContext(ctx, "tcp", c.addr)
	if err != nil {
		return nil, fmt.Errorf("업스트림 연결 실패: %w", err)
	}
	fail := func(format string, args ...any) (net.Conn, error) {
		_ = conn.Close()
		return nil, fmt.Errorf(format, args...)
	}
	// 1. greeting: 자격 증명이 있으면 no-auth와 user/pass를 함께 제공해 업스트림이 선택하게 한다.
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
	// 2. CONNECT: 도메인을 그대로 업스트림에 전달합니다.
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

// writeUserPassAuth는 RFC 1929 username/password 하위 협상을 수행하고 결과를 검증합니다.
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

// buildConnectRequest는 RFC 1928 CONNECT 요청을 인코딩합니다. host가 IP 리터럴일 때 사용
// ATYP=0x01/0x04, 그렇지 않으면 일괄 ATYP=0x03(도메인 원격 해석).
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

// readConnectReply는 업스트림의 CONNECT 응답(BND.ADDR 포함)을 읽고 소비한 뒤 REP를 반환.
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

// socks5ReplyText는 RFC 1928 REP를 읽을 수 있는 오류로 변환한다(로그용, 자격 증명 미포함).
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
