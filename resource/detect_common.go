package resource

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// readCapacity는 /proc 및 cgroup 파일을 파싱합니다(순수 파일 읽기로, 크로스 플랫폼 단위 테스트에 용이).
// hostCPU 는 호스트 논리 코어 수이며, cgroup 제한이 더 작으면 제한값을 사용합니다.
// 단일 파일을 읽지 못해도 해당 차원에만 영향을 주고 warning을 추가하며, error를 반환하지 않는다.
func readCapacity(procRoot, sysRoot string, hostCPU float64) Capacity {
	c := Capacity{CPUCores: hostCPU, DetectedAt: time.Now()}
	if c.CPUCores <= 0 {
		c.CPUCores = 1
	}

	hostMem, hostAvail := readMeminfo(filepath.Join(procRoot, "meminfo"))
	c.MemTotal, c.MemAvailable = hostMem, hostAvail

	cgContent := ""
	if content, err := os.ReadFile(filepath.Join(procRoot, "self", "cgroup")); err == nil {
		cgContent = string(content)
		if strings.Contains(cgContent, "docker") || strings.Contains(cgContent, "kubepods") ||
			strings.Contains(cgContent, "containerd") || strings.Contains(cgContent, "libpod") ||
			strings.Contains(cgContent, "lxc") {
			c.InContainer = true
		}
	}
	if _, err := os.Stat("/.dockerenv"); err == nil {
		c.InContainer = true
	}
	if v := strings.TrimSpace(os.Getenv("POJUN_RESOURCE_CONTAINER")); v == "1" {
		c.InContainer = true
	}

	// cgroup v2: systemd 서비스는 /system.slice/<unit>에 위치합니다(/proc/self/cgroup가 상대 경로를 제공합니다),
	// 컨테이너 내부는 보통 네임스페이스 루트입니다. 루트 디렉터리만 읽으면 systemd의 MemoryMax/CPUQuota를 놓칩니다.
	v2Base := sysRoot
	if rel := cgroupV2Rel(cgContent); rel != "" && rel != "/" {
		if cand, ok := joinCgroup(sysRoot, rel); ok && (fileExists(filepath.Join(cand, "memory.max")) ||
			fileExists(filepath.Join(cand, "cpu.max"))) {
			v2Base = cand
		}
	}
	if memRaw, err := os.ReadFile(filepath.Join(v2Base, "memory.max")); err == nil {
		c.CgroupV2 = true
		if limit := parseUintOrMax(string(memRaw)); limit > 0 && limit < 1<<60 {
			c.MemTotal = minU64(c.MemTotal, limit)
			c.MemFromCgroup = true
		}
		if cur, err := os.ReadFile(filepath.Join(v2Base, "memory.current")); err == nil {
			c.MemCurrent = parseUintOrMax(string(cur))
		}
	}
	if cpuRaw, err := os.ReadFile(filepath.Join(v2Base, "cpu.max")); err == nil {
		c.CgroupV2 = true
		if quotaCores := parseCPUMax(string(cpuRaw)); quotaCores > 0 && quotaCores < c.CPUCores {
			c.CPUCores = quotaCores
			c.CPUFromCgroup = true
		}
	}
	if !c.CgroupV2 {
		readCgroupV1(&c, cgContent, sysRoot)
	}

	if c.MemAvailable > c.MemTotal && c.MemTotal > 0 {
		c.MemAvailable = c.MemTotal
	}
	if c.MemTotal == 0 {
		c.Warnings = append(c.Warnings, "총 메모리를 읽지 못했습니다(/proc/meminfo 누락 또는 비표준 커널). 계획은 8G로 보수적으로 추정합니다")
	}
	if c.InContainer && c.MemTotal > 0 && !c.MemFromCgroup {
		c.Warnings = append(c.Warnings, "컨테이너 내 cgroup 메모리 제한을 읽지 못해 호스트 메모리로 추정합니다(과대평가 가능). 컨테이너에 mem_limit 설정을 권장합니다")
	}
	if c.InContainer && !c.CPUFromCgroup {
		c.Warnings = append(c.Warnings, "컨테이너 내에서 cgroup CPU 한도를 읽지 못해 호스트 코어 수로 추정합니다(과대 추정 가능). 컨테이너에 cpus 할당량 설정을 권장합니다")
	}
	if raw, err := os.ReadFile(filepath.Join(procRoot, "loadavg")); err == nil {
		if f := strings.Fields(string(raw)); len(f) > 0 {
			c.Load1, _ = strconv.ParseFloat(f[0], 64)
		}
	}
	return c
}

// readCgroupV1은 v1의 memory/cpu 컨트롤러를 읽습니다. 컨트롤러별로 파싱하며, 특정 컨트롤러가 없으면
// 해당 차원만 다운그레이드합니다.
func readCgroupV1(c *Capacity, cgContent, sysRoot string) {
	memBase := filepath.Join(sysRoot, "memory")
	if rel := cgroupV1Rel(cgContent, "memory"); rel != "" && rel != "/" {
		if cand, ok := joinCgroup(memBase, rel); ok && fileExists(filepath.Join(cand, "memory.limit_in_bytes")) {
			memBase = cand
		}
	}
	if raw, err := os.ReadFile(filepath.Join(memBase, "memory.limit_in_bytes")); err == nil {
		if limit := parseUintOrMax(string(raw)); limit > 0 && limit < 1<<60 {
			c.MemTotal = minU64(c.MemTotal, limit)
			c.MemFromCgroup = true
			c.InContainer = true
		}
		if cur, err := os.ReadFile(filepath.Join(memBase, "memory.usage_in_bytes")); err == nil {
			c.MemCurrent = parseUintOrMax(string(cur))
		}
	}
	cpuBase := filepath.Join(sysRoot, "cpu")
	if rel := cgroupV1Rel(cgContent, "cpu"); rel != "" && rel != "/" {
		if cand, ok := joinCgroup(cpuBase, rel); ok && fileExists(filepath.Join(cand, "cpu.cfs_quota_us")) {
			cpuBase = cand
		}
	}
	quotaRaw, qerr := os.ReadFile(filepath.Join(cpuBase, "cpu.cfs_quota_us"))
	periodRaw, perr := os.ReadFile(filepath.Join(cpuBase, "cpu.cfs_period_us"))
	if qerr != nil || perr != nil {
		return
	}
	quota, e1 := strconv.ParseInt(strings.TrimSpace(string(quotaRaw)), 10, 64)
	period, e2 := strconv.ParseInt(strings.TrimSpace(string(periodRaw)), 10, 64)
	if e1 != nil || e2 != nil || quota <= 0 || period <= 0 {
		return
	}
	cores := float64(quota) / float64(period)
	if cores > 0 && cores < c.CPUCores {
		c.CPUCores = cores
		c.CPUFromCgroup = true
		c.InContainer = true
	}
}

// joinCgroup은 /proc/self/cgroup의 상대 경로를 컨트롤러 루트 아래에 안전하게 결합합니다.
// .. 이스케이프를 거부합니다(회귀 파일은 로컬에서 오지만 경로 결합이 예측 가능하도록 유지하여 단위 테스트에 용이합니다).
func joinCgroup(root, rel string) (string, bool) {
	rel = strings.TrimSpace(rel)
	for _, part := range strings.Split(strings.ReplaceAll(rel, "\\", "/"), "/") {
		if part == ".." {
			return "", false
		}
	}
	clean := filepath.Clean("/" + rel)
	if clean == "/" {
		return "", false
	}
	return filepath.Join(root, filepath.FromSlash(strings.TrimPrefix(clean, "/"))), true
}

// cgroupV2Rel은 /proc/self/cgroup에서 v2 상대 경로(`0::/path`)를 가져옵니다.
func cgroupV2Rel(content string) string {
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) == 3 && f[0] == "0" && f[1] == "" {
			return strings.TrimSpace(f[2])
		}
	}
	return ""
}

// cgroupV1Rel은 지정된 컨트롤러(memory/cpu)의 상대 경로를 가져옵니다. v1의 컨트롤러는 쉼표 목록입니다
// (예: `4:cpu,cpuacct:/path`)와 같이 목록 단위로 매칭해야 하며 전체 문자열 비교가 아니어야 합니다.
func cgroupV1Rel(content, controller string) string {
	for _, line := range strings.Split(content, "\n") {
		f := strings.SplitN(line, ":", 3)
		if len(f) != 3 {
			continue
		}
		for _, name := range strings.Split(f[1], ",") {
			if strings.TrimSpace(name) == controller {
				return strings.TrimSpace(f[2])
			}
		}
	}
	return ""
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func readMeminfo(path string) (total, avail uint64) {
	b, err := os.ReadFile(path)
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		f := strings.Fields(line)
		if len(f) < 2 {
			continue
		}
		n, err := strconv.ParseUint(f[1], 10, 64) // kB
		if err != nil {
			continue
		}
		switch f[0] {
		case "MemTotal:":
			total = n << 10
		case "MemAvailable:":
			avail = n << 10
		}
	}
	return total, avail
}

// parseUintOrMax는 cgroup의 바이트 수/최대값을 파싱합니다. `max`와 음수(v1의 -1)는 모두 다음을 의미합니다
// 제한하지 않으며 0을 반환합니다.
func parseUintOrMax(s string) uint64 {
	s = strings.TrimSpace(s)
	if s == "" || s == "max" {
		return 0
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0
	}
	return n
}

// parseCPUMax는 v2의 `quota period`를 파싱합니다. quota가 max이면 0을 반환합니다(제한 없음).
func parseCPUMax(s string) float64 {
	f := strings.Fields(strings.TrimSpace(s))
	if len(f) == 0 || f[0] == "max" {
		return 0
	}
	quota, err1 := strconv.ParseFloat(f[0], 64)
	period := 100000.0
	if len(f) > 1 {
		if v, err := strconv.ParseFloat(f[1], 64); err == nil && v > 0 {
			period = v
		}
	}
	if err1 != nil || quota <= 0 || period <= 0 {
		return 0
	}
	return quota / period
}

func minU64(a, b uint64) uint64 {
	if a == 0 {
		return b
	}
	if a < b {
		return a
	}
	return b
}

// envPath는 환경 변수로 /proc, cgroup 루트 경로를 덮어쓸 수 있습니다(컨테이너/테스트/비표준 마운트).
// linux 빌드의 detect_linux.go에서만 참조됨; Windows에서는 “사용되지 않음”으로 보이지만 삭제하지 마세요.
func envPath(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}
