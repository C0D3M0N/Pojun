//go:build !windows

package hostd

import (
	"os"
	"syscall"
	"time"
)

// processGroupAttr는 설치 명령이 자체 프로세스 그룹을 갖게 합니다.
//
// 왜 필수인가: exec.CommandContext의 기본 취소는 **직접 자식 프로세스**에만 SIGKILL을 보낸다.
// script 유형 설치의 직접 자식 프로세스는 timeout(그 아래에야 sh/curl/npm)이며, apt/pip도
// dpkg 등 손자 프로세스를 파생함 — 프로세스 그룹을 만들지 않으면 kill할 수 없고, 고아가 root로 시스템에 계속 씀.
// agent/job_proc_unix.go의 작업 프로세스 그룹 기준과 일치시킵니다.
func processGroupAttr() *syscall.SysProcAttr {
	return &syscall.SysProcAttr{Setpgid: true}
}

// killProcessGroup은 전체 프로세스 그룹에 SIGKILL을 보냄. pid는 그룹 리더(Setpgid 후 직접
// 자식 프로세스의 PID); 그룹 킬 실패 시 단일 프로세스 kill로 대체하여 최소한 직접 자식 프로세스를 놓치지 않도록 보장합니다.
func killProcessGroup(p *os.Process) error {
	if p == nil {
		return nil
	}
	if err := syscall.Kill(-p.Pid, syscall.SIGKILL); err == nil {
		return nil
	}
	return p.Kill()
}

// waitProcessGone은 취소 후 프로세스 그룹이 실제로 사라질 때까지 대기합니다(유계).
//
// SIGKILL은 신호를 큐에 넣을 뿐: 대상 프로세스가 아직 스케줄되어 종료되지 않았을 수 있고, apt/dpkg 잠금도 보장되지 않음
// 즉시 해제합니다. 이 짧은 구간을 기다리지 않으면 바로 이어지는 다음 설치가 이전 라운드에 남은 잠금이나
// 반쯤 구성된 상태. 기준은 주 서비스의 jobWaitGone과 동일합니다.
func waitProcessGone(p *os.Process, timeout time.Duration) {
	if p == nil || timeout <= 0 {
		return
	}
	deadline := time.Now().Add(timeout)
	for time.Now().Before(deadline) {
		if err := syscall.Kill(-p.Pid, 0); err != nil {
			return // ESRCH: 전체 그룹이 더 이상 존재하지 않음
		}
		time.Sleep(10 * time.Millisecond)
	}
}
