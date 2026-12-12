//go:build windows

package hostd

import (
	"os"
	"syscall"
	"time"
)

// hostd는 Linux에서만 배포됩니다(build.sh는 linux 대상에만 pojun-hostd를 빌드하며, install.sh
// systemd를 통해 설치). 여기의 Windows 구현은 개발 머신에서 `go build ./...`를 위해서만 존재합니다
// 통과 가능: Unix 프로세스 그룹이 없으면 취소 의미는 「직접 자식 프로세스만 종료」로 후퇴한다.

func processGroupAttr() *syscall.SysProcAttr { return nil }

func killProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	return p.Kill()
}

// waitProcessGone은 Windows에서 가벼운 프로세스 그룹 생존 확인 수단이 없어 바로 반환합니다;
// hostd의 취소 경로는 Linux 배포에만 존재합니다.
func waitProcessGone(_ *os.Process, _ time.Duration) {}
