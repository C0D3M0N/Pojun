package egress

// iptables REDIRECT 규칙 실행 및 netns 스크립트(크로스 플랫폼 컴파일; Linux에서만
// Transparent는 tproxySupported 가드 아래에서 호출되며, 다른 플랫폼에서는 절대 도달하지 않습니다).

import (
	"fmt"
	"os/exec"
	"strings"
)

// applyRedirectRules는 체인을 만들고 규칙을 마운트합니다(멱등: 이전 마운트와 이전 체인을 먼저 삭제한 뒤 재구성).
// netns가 비어 있지 않으면 규칙은 `ip netns exec <netns> iptables ...`를 통해 해당 네임스페이스에 적용됩니다.
func applyRedirectRules(rules []IPTablesRule, netns string) error {
	if err := checkIPTables(netns); err != nil {
		return err
	}
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	// 먼저 기존 마운트를 해제하고, 비운 뒤 기존 체인을 삭제합니다(없을 때 나는 오류는 무시 가능).
	_ = run("-t", "nat", "-D", "OUTPUT", "-j", "POJUN_TPROXY")
	_ = run("-t", "nat", "-F", "POJUN_TPROXY")
	_ = run("-t", "nat", "-X", "POJUN_TPROXY")
	if err := run("-t", "nat", "-N", "POJUN_TPROXY"); err != nil {
		return fmt.Errorf("nat 체인 POJUN_TPROXY 생성 실패: %w", err)
	}
	for _, r := range rules {
		args := append([]string{"-t", r.Table, "-A", r.Chain}, r.Args...)
		if err := run(args...); err != nil {
			removeRedirectRules(rules, netns)
			return fmt.Errorf("규칙 %v 추가 실패: %w", r.Args, err)
		}
	}
	if err := run("-t", "nat", "-I", "OUTPUT", "1", "-j", "POJUN_TPROXY"); err != nil {
		removeRedirectRules(rules, netns)
		return fmt.Errorf("OUTPUT 체인 마운트 실패: %w", err)
	}
	return nil
}

// removeRedirectRules는 마운트를 제거하고 POJUN_TPROXY 체인을 삭제한다(best-effort, 종료 경로에서 사용).
func removeRedirectRules(rules []IPTablesRule, netns string) {
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	_ = run("-t", "nat", "-D", "OUTPUT", "-j", "POJUN_TPROXY")
	_ = run("-t", "nat", "-F", "POJUN_TPROXY")
	_ = run("-t", "nat", "-X", "POJUN_TPROXY")
}

// checkIPTables는 iptables가 사용 가능하고 현재 권한이 충분한지 확인합니다(root/CAP_NET_ADMIN 필요).
func checkIPTables(netns string) error {
	if err := runIPTables(netns, "-t", "nat", "-L", "OUTPUT", "-n"); err != nil {
		return fmt.Errorf("iptables 사용 불가(투명 REDIRECT에는 root/CAP_NET_ADMIN 및 iptables 설치 필요): %w", err)
	}
	return nil
}

func runIPTables(netns string, args ...string) error {
	var cmd *exec.Cmd
	if strings.TrimSpace(netns) != "" {
		full := append([]string{"netns", "exec", netns, "iptables"}, args...)
		cmd = exec.Command("ip", full...)
	} else {
		cmd = exec.Command("iptables", args...)
	}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("%v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// netnsSetupScript는 'agent 프로세스를 프록시만 통과할 수 있는 netns에 가두는' 전체 스크립트를 생성한다.
// 원리: agent를 위한 독립 네트워크 네임스페이스를 만들고, 그 기본 라우트가 veth를 거쳐 플랫폼 호스트로 돌아가게 합니다; REDIRECT
// 규칙은 applyRedirectRules(..., netns)를 통해 해당 네임스페이스의 OUTPUT 체인에 적용됩니다(즉 위의
// runIPTables의 netns 분기), 따라서 해당 netns 안의 어떤 프로세스도 raw TCP/DNS로는 우회할 수 없다
// 프록시 체인이며, 플랫폼 자체 프로세스에는 영향을 주지 않습니다.
//
// 사용 전제: 투명 프록시의 세 리스너는 veth 피어 IP에 바인딩해야 합니다(예: ListenSocks5/
// ListenTCP/ListenDNS를 모두 10.99.0.1:port로 변경), 그래야 netns 내 프로세스가 그것들에 연결할 수 있습니다.
func netnsSetupScript(ns, vethHostIP, vethAgentIP string) string {
	return `# 선택적 강화: agent 프로세스를 "프록시만 사용" netns에 가두기(Linux, root)
set -e
NS=` + shellQuote(ns) + `
HOST_IP=` + shellQuote(vethHostIP) + `
AGENT_IP=` + shellQuote(vethAgentIP) + `
ip netns add "$NS" 2>/dev/null || true
ip link add veth-po0 type veth peer name veth-po1 2>/dev/null || true
ip link set veth-po1 netns "$NS"
ip addr add "$HOST_IP/24" dev veth-po0 2>/dev/null || true
ip netns exec "$NS" ip addr add "$AGENT_IP/24" dev veth-po1 2>/dev/null || true
ip link set veth-po0 up
ip netns exec "$NS" ip link set veth-po1 up
ip netns exec "$NS" ip link set lo up
ip netns exec "$NS" ip route add default via "$HOST_IP" 2>/dev/null || true
sysctl -w net.ipv4.ip_forward=1
# agent 프로세스 시작 방식:
#   ip netns exec "$NS" <cmd>...
`
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
