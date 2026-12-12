//go:build linux

package egress

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// tproxySupported：Linux 上透明 TCP 转发可用。
const tproxySupported = true

// soOriginalDst 是 Linux <linux/netfilter_ipv4.h> 的 SO_ORIGINAL_DST。
const soOriginalDst = 80

// originalDstIPv4 用 getsockopt(SOL_IP, SO_ORIGINAL_DST) 还原被 iptables
// REDIRECT 改写前的原始 IPv4 目标。
func originalDstIPv4(conn net.Conn) (net.IP, int, error) {
	if ta, ok := conn.LocalAddr().(*net.TCPAddr); ok && ta.IP != nil && ta.IP.To4() == nil {
		return nil, 0, ErrTransparentTCPIPv6Unsupported
	}
	sc, ok := conn.(syscall.Conn)
	if !ok {
		return nil, 0, fmt.Errorf("연결 유형 %T은(는) syscall.Conn을 노출하지 않습니다", conn)
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return nil, 0, fmt.Errorf("syscall 연결 획득 실패: %w", err)
	}
	var raw [sockaddrInSize]byte
	optlen := uint32(len(raw))
	var sockErr error
	if err := rc.Control(func(fd uintptr) {
		_, _, errno := syscall.Syscall6(
			syscall.SYS_GETSOCKOPT,
			fd,
			uintptr(syscall.SOL_IP),
			uintptr(soOriginalDst),
			uintptr(unsafe.Pointer(&raw[0])),
			uintptr(unsafe.Pointer(&optlen)),
			0,
		)
		if errno != 0 {
			sockErr = errno
		}
	}); err != nil {
		return nil, 0, fmt.Errorf("fd 제어 실패: %w", err)
	}
	if sockErr != nil {
		return nil, 0, fmt.Errorf("getsockopt(SO_ORIGINAL_DST) 실패: %w", sockErr)
	}
	if int(optlen) > len(raw) {
		optlen = uint32(len(raw))
	}
	return parseOriginalDstIPv4(raw[:optlen])
}
