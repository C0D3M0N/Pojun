//go:build linux

package egress

import (
	"fmt"
	"net"
	"syscall"
	"unsafe"
)

// tproxySupported: Linux에서 투명 TCP 포워딩을 사용할 수 있습니다.
const tproxySupported = true

// soOriginalDst는 Linux <linux/netfilter_ipv4.h>의 SO_ORIGINAL_DST입니다.
const soOriginalDst = 80

// originalDstIPv4는 getsockopt(SOL_IP, SO_ORIGINAL_DST)로 iptables에 의해 변경된 원래 목적지를 복원합니다.
// REDIRECT 재작성 전의 원래 IPv4 대상.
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
