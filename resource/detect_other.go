//go:build !linux

package resource

import (
	"runtime"
	"time"
)

// Detect는 비 Linux 플랫폼에서는 CPU 코어 수만 탐지합니다. 메모리/디스크/부하에는 이식 가능한 무료 탐지가 없습니다.
// 방법: 여기서는 사실대로 알 수 없음으로 표시하고 Build가 8G로 보수적 추정하게 하며, 탐지 성공인 척하지 않습니다.
func Detect(dataDir string) Capacity {
	return Capacity{
		CPUCores:   float64(runtime.NumCPU()),
		Warnings:   []string{"Linux 이외 플랫폼: 메모리/디스크/부하를 탐지하지 않았으며, 메모리는 8G로 보수적으로 추정; 리소스 계획은 참고용입니다"},
		DetectedAt: time.Now(),
	}
}
