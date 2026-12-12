//go:build windows

package agent

import (
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const createNewProcessGroup = 0x00000200

func jobSysProcAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{CreationFlags: createNewProcessGroup}
}

// jobKillGroup은 taskkill /T로 전체 프로세스 트리를 종료합니다(바깥 bash + 안쪽 스크립트/하위 프로세스).
func jobKillGroup(pid int) error {
	if pid <= 0 {
		return nil
	}
	return exec.Command("taskkill", "/T", "/F", "/PID", strconv.Itoa(pid)).Run()
}

// jobOwnsProcess: Windows에는 가벼운 argv 읽기 인터페이스가 없습니다(QueryFullProcessImageName는 ...만 제공
// 실행 파일 경로, 동일한 bash.exe의 서로 다른 작업을 구분할 수 없음), 기존 동작을 유지해 PID로 생존 판정.
// 프로덕션 주 무대는 Linux입니다. Windows에서의 같은 이름 재실행/작업 정리는 여전히 PID 재사용의 영향을 받을 수 있습니다.
func jobOwnsProcess(m jobMeta) bool { return m.PID > 0 }

// jobWaitGone 은 taskkill 이 실제로 적용될 때까지 기다린다: taskkill 반환 후 프로세스 핸들이 아직 완전히 해제되지 않았을 수 있으므로,
// 곧바로 tasklist로 단언하면 간헐적으로 잔여 항목이 보입니다.
func jobWaitGone(pid int, timeout time.Duration) {
	if pid <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if alive, known := jobProcessAlive(pid); known && !alive {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func jobProcessAlive(pid int) (alive bool, known bool) {
	if pid <= 0 {
		return false, true
	}
	out, err := exec.Command("tasklist", "/FI", "PID eq "+strconv.Itoa(pid), "/FO", "CSV", "/NH").Output()
	if err != nil {
		return true, false
	}
	return strings.Contains(string(out), strconv.Itoa(pid)), true
}
