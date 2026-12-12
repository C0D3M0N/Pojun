package egress

// iptables REDIRECT 规则的执行与 netns 脚本（跨平台编译；仅 Linux 上由
// Transparent 在 tproxySupported 守卫下调用，其他平台永不触达）。

import (
	"fmt"
	"os/exec"
	"strings"
)

// applyRedirectRules 建链并挂载规则（幂等：先删旧挂载与旧链，再重建）。
// netns 非空时规则经 `ip netns exec <netns> iptables ...` 应用到该命名空间。
func applyRedirectRules(rules []IPTablesRule, netns string) error {
	if err := checkIPTables(netns); err != nil {
		return err
	}
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	// 先摘旧挂载、清空并删旧链（不存在时报错可忽略）。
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

// removeRedirectRules 摘除挂载并删除 POJUN_TPROXY 链（best-effort，关闭路径用）。
func removeRedirectRules(rules []IPTablesRule, netns string) {
	run := func(args ...string) error {
		return runIPTables(netns, args...)
	}
	_ = run("-t", "nat", "-D", "OUTPUT", "-j", "POJUN_TPROXY")
	_ = run("-t", "nat", "-F", "POJUN_TPROXY")
	_ = run("-t", "nat", "-X", "POJUN_TPROXY")
}

// checkIPTables 确认 iptables 可用且当前权限足够（需要 root/CAP_NET_ADMIN）。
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

// netnsSetupScript 生成「把 agent 进程锁进只能走代理的 netns」的完整脚本。
// 原理：为 agent 建独立网络命名空间，其默认路由经 veth 回平台主机；REDIRECT
// 规则经 applyRedirectRules(..., netns) 应用到该命名空间的 OUTPUT 链（即上面
// runIPTables 的 netns 分支），因此该 netns 内任何进程的裸 TCP/DNS 都无法绕开
// 代理链，且不影响平台自身进程。
//
// 使用前提：透明代理三个监听器须绑定 veth 对端 IP（如 ListenSocks5/
// ListenTCP/ListenDNS 都改成 10.99.0.1:port），netns 内进程才能连上它们。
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
