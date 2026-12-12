//go:build !linux

package egress

import "net"

// tproxySupported: 비 Linux 플랫폼에는 SO_ORIGINAL_DST와 iptables가 없으므로 투명 TCP 포워딩
// 사용 불가; 전체가 「로컬 SOCKS5 + DNS 포워딩」 모드로 퇴화합니다(transparent.go Open 참고).
const tproxySupported = false

// originalDstIPv4는 비 Linux 플랫폼에서 스텁 오류를 반환합니다(투명 TCP 리스닝이 시작되지 않으며, 이 경로
// 방어 목적으로만 존재합니다).
func originalDstIPv4(_ net.Conn) (net.IP, int, error) {
	return nil, 0, ErrTransparentTCPNotLinux
}
