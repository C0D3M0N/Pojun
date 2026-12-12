package agent

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// envCapNote 是「本进程能干什么特权网络操作」的代码侧说明，追加到 Bash 工具的
// description 上（因此只有真正持有 Bash 的 agent 才会看到它）。放在这里而不是提示词里，
// 是因为它取决于运行形态：Docker 镜像里是 root，systemd 二进制部署下是非 root + 能力位，
// 两种情况下模型该敲的命令不一样。判断全部来自运行时事实（euid + CapEff），不依赖配置。
//
// 之所以值得单独说一句：agent 在旧版沙箱里为了搞清「masscan 为什么报 PF_PACKET not
// supported」「nmap -sS 为什么说需要 root」烧掉了十几轮，最后退回自写 Python 扫描器。
// 这类环境事实一次讲清楚，比让模型反复试探便宜得多。
var (
	envCapOnce sync.Once
	envCapText string
)

// EnvCapabilityNote returns the code-owned environment capability block (empty on
// non-Linux, where the /proc and capability model don't apply).
func EnvCapabilityNote() string {
	envCapOnce.Do(func() { envCapText = buildEnvCapNote() })
	return envCapText
}

// capBit reports whether the effective capability set includes the given CAP_* bit
// number (CAP_NET_RAW=13, CAP_NET_ADMIN=12, CAP_NET_BIND_SERVICE=10 on Linux).
func capBit(caps uint64, bit uint) bool { return caps&(1<<bit) != 0 }

// effectiveCaps parses CapEff out of /proc/self/status (hex, no 0x prefix).
// Returns 0 when unavailable — callers then just describe the degraded case.
func effectiveCaps() uint64 {
	b, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return 0
	}
	for _, line := range strings.Split(string(b), "\n") {
		if !strings.HasPrefix(line, "CapEff:") {
			continue
		}
		v, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "CapEff:")), 16, 64)
		if err != nil {
			return 0
		}
		return v
	}
	return 0
}

func buildEnvCapNote() string {
	if runtime.GOOS != "linux" {
		return ""
	}
	caps := effectiveCaps()
	root := os.Geteuid() == 0
	raw := root || capBit(caps, 13)   // CAP_NET_RAW
	admin := root || capBit(caps, 12) // CAP_NET_ADMIN
	// 本机面向目标的能力说明。措辞按「先给结论、再给替代方案」写——模型读到的是
	// 当前这台机器的事实，不是建议。
	var b strings.Builder
	b.WriteString("\n\n**로컬 네트워크 기능**（실행 환경 사실, 이에 따라 명령을 선택하고 반복적으로 시험하지 말 것）:\n")
	switch {
	case root:
		b.WriteString("- 현재 프로세스는 **root** 로 실행 중입니다: `nmap -sS/-sU/-O/-PR`, `masscan`, `ping` 등 특권 스캔을 바로 사용할 수 있으며, `--privileged`도 sudo도 필요 없습니다.\n")
	case raw && admin:
		b.WriteString("- 현재 프로세스는 **root가 아님**(uid=" + strconv.Itoa(os.Geteuid()) + "), 하지만 CAP_NET_RAW + CAP_NET_ADMIN이 부여되어 있음: raw socket 사용 가능, `masscan`, `ping`, `hping3` 등은 바로 실행할 수 있음.\n")
		b.WriteString("- **`nmap` 예외**: `nmap`은 권한을 capability 비트가 아니라 euid로 판단하므로, `-sS`/`-sU`/`-O`/`-PR` 같은 특권 스캔에는 **반드시 `--privileged`를 명시적으로 추가해야 합니다** (예: `nmap --privileged -sS -Pn -n -p- <target>`). **sudo를 사용하지 마세요** (대화형 비밀번호가 없어 반드시 멈춥니다).\n")
	case raw:
		b.WriteString("- 현재 프로세스가 root가 아니며 CAP_NET_RAW만 부여됨: `masscan`/`ping` 사용 가능; `nmap`의 특권 스캔은 명시적 `--privileged`가 필요함(euid 기준으로 판단), 정상적으로 원시 패킷을 보내려면 CAP_NET_ADMIN이 필요하며, 실패하면 `-sT`를 사용하세요.\n")
	default:
		b.WriteString("- 현재 프로세스에는 **CAP_NET_RAW가 없음**: `masscan`, `nmap -sS`, `nmap -sU`, ARP/`-PR` 스캔 **사용 불가** (PF_PACKET not supported 또는 requires root privileges 오류 발생).\n")
		b.WriteString("- 대체 방안: `nmap -sT`(TCP connect 스캔, 비특권, 결과는 동일하게 정확하지만 느림), `nmap -sT -sV`로 서비스 식별. **하지 마세요**: 우회하려고 즉석에서 스캐너를 작성하거나 sudo를 시도하는 것.\n")
	}
	b.WriteString("- `nuclei`, `sqlmap`, `httpx`, `curl` 등은 특권이 필요하지 않으며 바로 사용할 수 있습니다.\n")
	return b.String()
}
