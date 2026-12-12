//go:build !linux

package resource

import (
	"runtime"
	"time"
)

// Detect 在非 Linux 平台只探测 CPU 核数。内存/磁盘/负载没有可移植的免费探测
// 手段：这里如实标记为未知并让 Build 按 8G 保守估算，而不是假装探测成功。
func Detect(dataDir string) Capacity {
	return Capacity{
		CPUCores:   float64(runtime.NumCPU()),
		Warnings:   []string{"Linux 이외 플랫폼: 메모리/디스크/부하를 탐지하지 않았으며, 메모리는 8G로 보수적으로 추정; 리소스 계획은 참고용입니다"},
		DetectedAt: time.Now(),
	}
}
