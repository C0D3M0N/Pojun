package agent

import (
	"os"
	"path/filepath"
	"strings"
	"time"
)

// KillJobsForTaskDir은 작업 디렉터리 아래에서 아직 실행 중인 백그라운드 작업을 종료합니다(작업 일시 중지/삭제/최종 상태 진입 시 호출).
//
// 작업 프로세스는 독립 프로세스 그룹으로 시작되며 run 간 생존이 설계 목표입니다; 하지만 작업이 일시 중지/종료되면 계속 대상에 요청을 보냅니다
// 권한 부여 기간을 넘어서고, 작업 디렉터리를 삭제하면 rc/로그 경로가 사라져 작업이 고아 프로세스가 됩니다.
// 종료된 작업 수를 반환한다. 디렉터리/메타데이터를 읽을 수 없으면 조용히 건너뛴다(정리는 최선 노력).
func KillJobsForTaskDir(taskDir string) int {
	if strings.TrimSpace(taskDir) == "" {
		return 0
	}
	// 모든 진행 중인 job_start가 「시작 + 메타데이터 등록」을 완료할 때까지 기다린 후 스캔합니다. job_start는 읽기 잠금을 보유합니다;
	// 이 잠금이 없으면 정리 작업이 프로세스는 시작됐고 JSON은 아직 디스크에 기록되지 않은 시점을 스캔해 kill을 놓칠 수 있습니다.
	jobLifecycleMu.Lock()
	defer jobLifecycleMu.Unlock()
	jobsDir := filepath.Join(taskDir, "shared", "jobs")
	entries, err := os.ReadDir(jobsDir)
	if err != nil {
		return 0
	}
	killed := 0
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		name := strings.TrimSuffix(e.Name(), ".json")
		m, ok := readJobMeta(jobsDir, name)
		if !ok {
			continue
		}
		if st, _ := jobState(m); st != "running" || m.PID <= 0 {
			continue
		}
		if err := jobKillGroup(m.PID); err != nil {
			continue
		}
		jobWaitGone(m.PID, 2*time.Second)
		_ = os.WriteFile(m.RCFile, []byte("137"), 0o644)
		killed++
	}
	return killed
}
