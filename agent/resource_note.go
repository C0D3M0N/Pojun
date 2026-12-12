package agent

import (
	"fmt"
	"strings"

	"github.com/chu0119/pojun/resource"
)

// ResourceCapabilityNote는 현재 적용 중인 리소스 계획을 모델이 볼 명령 인자 제안으로 변환하며,
// Bash 도구 설명에 추가. EnvCapabilityNote와 달리 매 호출마다 계획을 다시 읽음
// (설정 페이지 수정 후/매시간 재계산 후 재시작 불필요), 계획이 활성화되지 않았으면 빈 문자열 반환—기본 배포의
// Bash 설명은 업그레이드 전과 글자 그대로 일치합니다.
//
// 여기서는 '제안'만 하고 명령 재작성은 하지 않습니다. 공개 버전에는 내부 버전의 opsec 명령 재작성 계층이 없어, 사용자를
// 직접 입력한 명령은 감사와 재현성에 영향을 주고 도구 파라미터를 망가뜨리기 쉽습니다. 진짜 강제 게이트는
// job_start의 전역/단일 작업 상한(resource.AcquireJob), 그리고 scan_with_nuclei
// 자동으로 함께 제공되는 -rate-limit.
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
