//go:build linux

package resource

import (
	"path/filepath"
	"runtime"
	"syscall"
	"time"
)

// Detect는 호스트/컨테이너 용량을 감지한다. 모든 실패는 warning으로 전환하고 error를 반환하지 않는다: 시작 흐름
// 특정 차원을 감지할 수 없다고 해서 멈춰서는 안 됩니다.
func Detect(dataDir string) Capacity {
	procRoot := envPath("POJUN_RESOURCE_PROC", "/proc")
	sysRoot := envPath("POJUN_RESOURCE_SYSFS", "/sys/fs/cgroup")
	c := readCapacity(procRoot, sysRoot, float64(runtime.NumCPU()))
	if dataDir != "" {
		if st, ok := statfsNearest(dataDir); ok {
			c.DiskTotal = st.Total
			c.DiskFree = st.Free
		} else {
			c.Warnings = append(c.Warnings, "디스크 용량 미탐지: 데이터 디렉터리에 접근할 수 없음 ("+dataDir+", 시작에는 영향을 주지 않으며 계획에 디스크 근거만 없음")
		}
	}
	if c.DetectedAt.IsZero() {
		c.DetectedAt = time.Now()
	}
	return c
}

// statfsNearest는 대상 디렉터리에서 위로 이동하며 statfs할 수 있는 첫 번째 상위 항목을 찾는다. 시작 초기에는 data/가 아마
// 아직 생성되지 않아 바로 statfs하면 실패하고 디스크 차원이 영구적으로 누락됩니다.
func statfsNearest(path string) (struct{ Total, Free uint64 }, bool) {
	for i := 0; i < 8; i++ {
		if st, err := statfs(path); err == nil {
			return st, true
		}
		parent := filepath.Dir(path)
		if parent == path || parent == "" || parent == "." {
			break
		}
		path = parent
	}
	return struct{ Total, Free uint64 }{}, false
}

func statfs(path string) (struct{ Total, Free uint64 }, error) {
	var out struct{ Total, Free uint64 }
	var st syscall.Statfs_t
	if err := syscall.Statfs(path, &st); err != nil {
		return out, err
	}
	bs := uint64(st.Bsize)
	out.Total = st.Blocks * bs
	out.Free = st.Bavail * bs
	return out, nil
}
