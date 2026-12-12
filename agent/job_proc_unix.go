//go:build !windows

package agent

import (
	"fmt"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// jobSysProcAttr은 작업 프로세스가 자체 프로세스 그룹을 이루게 한다: job_stop은 그룹 전체를 종료해 내부 스크립트/자식 프로세스도 함께 끝나며,
// 바깥 래퍼 shell만 죽이는 대신(잔여 스캔 프로세스가 계속 대상을 공격합니다).
func jobSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

func jobKillGroup(pid int) error {
	if pid <= 0 {
		return nil
	}
	if err := syscall.Kill(-pid, syscall.SIGKILL); err == nil {
		return nil
	}
	return syscall.Kill(pid, syscall.SIGKILL)
}

// jobOwnsProcess는 PID가 여전히 이 작업의 래퍼 프로세스인지 판단합니다.
//
// 작업 메타데이터가 재시작 간 유지되며, PID는 시스템에 의해 재사용될 수 있음(서버 재시작/프로세스 충돌 후 특히);
// kill(pid,0)만으로 생존을 판정하면 무관한 프로세스를 작업으로 간주하고, 작업을 일시 중지/삭제할 때 심지어 다른 프로세스 그룹을 죽일 수 있습니다.
// 래퍼 명령의 argv에는 이 작업 고유의 rc 경로가 있습니다: cmdline에 그것이 없으면 우리 프로세스가 아닙니다.
// cmdline을 읽을 수 없으면(권한/플랫폼 차이) true를 반환해 기존 동작을 유지합니다. 차라리 건드리지 않는 편이 잘못 죽이는 것보다 낫습니다.
func jobOwnsProcess(m jobMeta) bool {
	if m.PID <= 0 || m.RCFile == "" {
		return m.PID > 0
	}
	if b, err := os.ReadFile(fmt.Sprintf("/proc/%d/cmdline", m.PID)); err == nil {
		return strings.Contains(string(b), m.RCFile)
	}
	// macOS 등 /proc가 없는 플랫폼은 ps로 폴백한다.
	out, err := exec.Command("ps", "-o", "command=", "-p", strconv.Itoa(m.PID)).Output()
	if err != nil {
		return true
	}
	return strings.Contains(string(out), m.RCFile)
}

// jobWaitGone은 SIGKILL 후 대상이 실제로 사라질 때까지 기다립니다(최대 timeout).
// kill(2)는 신호를 큐에 넣을 뿐이며, 대상은 아직 종료하도록 스케줄되지 않았을 수 있습니다; CI에서 바로 프로세스가 죽었다고 단언
// 이 창 때문에 가짜 실패가 발생합니다. 프로세스는 cmd.Wait가 수거하기 전까지 좀비이며, kill(pid,0)은 여전히 성공을 반환합니다,
// 따라서 kill 후 즉시 반환하지 않고 ESRCH가 될 때까지 폴링해야 합니다.
func jobWaitGone(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if alive, known := jobProcessAlive(pid); known && !alive {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// jobProcessAlive: known=false는 현재 플랫폼에서 신뢰할 수 있는 판정을 지원하지 않음을 의미합니다(호출자는 pid>0으로 처리).
func jobProcessAlive(pid int) (alive bool, known bool) {
	if pid <= 0 {
		return false, true
	}
	err := syscall.Kill(pid, 0)
	return err == nil || err == syscall.EPERM, true
}
