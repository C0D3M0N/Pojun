// MCP 연결 실패 시 단기 서킷 브레이커.
//
// wireAgentAugment는 각 agent run마다 「enabled이고 해당 agent에 표시되는」 MCP를
// 한 번 연결합니다. 연결할 수 없는 MCP(예: browser는 `npx @playwright/mcp`로 시작하지만 호스트
// Node가 설치되어 있지 않으면) **각 worker 시작 시마다** 오류를 하나씩 출력합니다 — 수십 라운드가 지나면 로그가 거의
// 전부 그것이라 진짜 문제가 묻히고, 매번 프로세스를 fork해 실패를 기다려야 합니다.
//
// 여기서는 MCP 이름별로 '최근 실패 시간'을 기억하고, 실패 후 일정 기간 동안 바로 건너뜁니다. 한 번 성공하면
// 그냥 지우고, 다음 라운드에는 평소처럼 재연결(따라서 npx 설치 후 서비스 재시작이 필요 없으며, 최대 한 윈도우만 기다리면 됨).
package server

import (
	"sync"
	"time"
)

const defaultMCPFailureCooldown = 10 * time.Minute

var (
	mcpFailMu   sync.Mutex
	mcpFailures = map[string]time.Time{}
)

// markMCPFailed records a connection failure; the MCP is skipped until the
// cooldown expires.
func markMCPFailed(name string, cooldown time.Duration) {
	if name == "" {
		return
	}
	if cooldown <= 0 {
		cooldown = defaultMCPFailureCooldown
	}
	mcpFailMu.Lock()
	mcpFailures[name] = time.Now().Add(cooldown)
	mcpFailMu.Unlock()
}

// mcpFailedUntil reports the cooldown deadline for a previously failed MCP.
// The second return is false when there is no recorded failure (or it expired).
func mcpFailedUntil(name string) (time.Time, bool) {
	mcpFailMu.Lock()
	defer mcpFailMu.Unlock()
	until, ok := mcpFailures[name]
	if !ok || time.Now().After(until) {
		if ok {
			delete(mcpFailures, name)
		}
		return time.Time{}, false
	}
	return until, true
}

// clearMCPFailure forgets a recorded failure so the next run reconnects at once.
func clearMCPFailure(name string) {
	mcpFailMu.Lock()
	delete(mcpFailures, name)
	mcpFailMu.Unlock()
}
