package agent

import (
	"fmt"
	"strings"

	"github.com/chu0119/pojun/resource"
)

// ResourceCapabilityNote 把当前生效的资源计划翻译成给模型看的命令参数建议，
// 追加到 Bash 工具描述。与 EnvCapabilityNote 不同，它每次调用都重新读取计划
// （设置页改完/每小时重算后无需重启），且计划未启用时返回空串——默认部署的
// Bash 描述与升级前逐字一致。
//
// 这里只做「建议」不做命令改写：公开版没有内部版的 opsec 命令重写层，硬改用户
// 手敲的命令会影响审计与可复现性，也容易踩坏工具参数。真正强制的闸门是
// job_start 的全局/单任务上限（resource.AcquireJob），以及 scan_with_nuclei
// 自动带的 -rate-limit。
func ResourceCapabilityNote() string {
	p := resource.PlanNow()
	if !p.Enabled {
		return ""
	}
	var lines []string
	if p.MaxJobs > 0 {
		lines = append(lines, fmt.Sprintf(
			"백그라운드 작업 한도: 전역 %d개, 작업당 %d개; 초과하면 job_start가 대기열에 들어가므로 긴 작업을 여러 병렬 job으로 나누지 마세요.",
			p.MaxJobs, p.JobMaxPerTask))
	}
	if p.JobRuntimeS > 0 {
		lines = append(lines, fmt.Sprintf("단일 백그라운드 작업의 실제 경과 시간 상한은 약 %d분이며, 초과하면 종료되고 종료 코드가 기록됩니다.", p.JobRuntimeS/60))
	}
	if scale := resource.ScannerScaleNow(); scale < 0.999 {
		if rl := resource.NucleiRateLimit(150); rl > 0 {
			lines = append(lines, fmt.Sprintf(
				"스캔 속도 제한: 수동 nuclei는 `-rate-limit %d`를 추가하고(scan_with_nuclei는 자동 적용), ffuf는 `-rate %d -t 10`을 사용하며 높은 동시성을 켜지 마세요.",
				rl, rl))
		}
	}
	if p.CrackerWorkload > 0 && p.CrackerRuntimeS > 0 {
		lines = append(lines, fmt.Sprintf(
			"오프라인 크래킹 저부하 파라미터: hashcat은 `-w %d --runtime %d`, john은 `--max-run-time=%d`를 사용하세요. 장시간 CPU/GPU를 점유하지 않도록 하세요.",
			p.CrackerWorkload, p.CrackerRuntimeS, p.CrackerRuntimeS))
	}
	if len(lines) == 0 {
		return ""
	}
	return "\n\n**리소스 자가 적응**(현재 머신의 용량 계획, 적용됨):\n- " + strings.Join(lines, "\n- ")
}
