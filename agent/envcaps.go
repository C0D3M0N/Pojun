package agent

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
)

// envCapNote는 '이 프로세스가 어떤 특권 네트워크 작업을 할 수 있는지'에 대한 코드 측 설명이며, Bash 도구의
// description에 (따라서 실제로 Bash를 가진 agent만 이를 볼 수 있습니다). 프롬프트가 아니라 여기에 두는 것은,
// 실행 형태에 따라 달라지기 때문입니다: Docker 이미지에서는 root이고, systemd 바이너리 배포에서는 비root + capability 비트입니다,
// 두 경우에 모델이 입력해야 할 명령이 다르다. 판단은 전부 런타임 사실(euid + CapEff)에서 나오며, 설정에 의존하지 않는다.
//
// 따로 한마디 할 만한 이유: agent가 구버전 샌드박스에서 'masscan이 왜 PF_PACKET not을 보고하는지' 알아내려고
// 「supported」「nmap -sS 왜 root가 필요하다고 하는가」에 십여 라운드를 태우고, 결국 직접 작성한 Python 스캐너로 돌아감.
// 이런 환경 사실을 한 번에 명확히 알려주는 것이 모델이 반복해서 시험하게 하는 것보다 훨씬 저렴합니다.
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
	// 이 호스트가 대상에 대해 제공하는 능력 설명. 문구는 '먼저 결론, 다음 대안' 순서로 작성——모델이 읽는 것은
	// 현재 이 머신의 사실이며, 권장 사항이 아니다.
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
