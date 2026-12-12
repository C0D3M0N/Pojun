// Package hostd: POJUN의 권한 설치 도우미(pojun-hostd).
//
// 왜 필요한가: 메인 서비스 systemd 유닛에 NoNewPrivileges=true + ProtectSystem=strict가 있음
// + CapabilityBoundingSet=CAP_NET_BIND_SERVICE, 프로세스는 권한 상승이 불가능하고 /usr는 읽기 전용—그래서
// 「원클릭 설치」는 Web 서비스가 스스로 완료할 수 없습니다. hostd는 root로 상주하며, 오직 하나의 Unix socket을 통해서만
// 요청을 수락하며, **hosttools 허용 목록의 도구 id만 인정하고**, 자유 명령은 절대 허용하지 않습니다.
//
// 공격면 축소: TCP 포트 없음(AF_UNIX만); socket 0600/0660이며 실행 사용자 소유; 각 동작
// 모두 catalog의 고정 argv로 구성되며, 프록시 주소는 URL 검증을 거칩니다. 실행된 모든 명령은 감사 로그에 기록됩니다.
package hostd

import (
	"fmt"
	"net/url"
	"os"
	"os/user"
	"strings"

	"github.com/chu0119/pojun/hosttools"
)

// PkgMgr 시스템 패키지 관리자.
type PkgMgr string

const (
	PkgApt  PkgMgr = "apt"
	PkgDnf  PkgMgr = "dnf"
	PkgNone PkgMgr = ""
)

// DetectPkgMgr는 로컬 패키지 관리자를 탐지한다(이 둘만 인식; 다른 배포판은 GitHub/pip 레시피 사용).
func DetectPkgMgr() PkgMgr {
	for _, p := range []struct {
		mgr  PkgMgr
		path string
	}{{PkgApt, "/usr/bin/apt-get"}, {PkgApt, "/usr/local/bin/apt-get"}, {PkgDnf, "/usr/bin/dnf"}} {
		if st, err := os.Stat(p.path); err == nil && !st.IsDir() {
			return p.mgr
		}
	}
	return PkgNone
}

// ValidateProxy는 프록시 주소를 검증합니다. http/https/socks5만 허용하며, host:port가 반드시 있어야 합니다——
// 프록시 문자열이 argv/env로 apt/하위 프로세스에 전달되므로 줄바꿈/공백 등 주입 면을 막아야 합니다.
func ValidateProxy(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", nil
	}
	if strings.ContainsAny(raw, "\n\r\t ") {
		return "", fmt.Errorf("프록시 주소에 잘못된 공백 문자가 포함되어 있습니다")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("프록시 주소를 해석할 수 없습니다: %v", err)
	}
	switch u.Scheme {
	case "http", "https", "socks5", "socks5h":
	default:
		return "", fmt.Errorf("프록시는 http/https/socks5만 지원하며, %q을(를) 받았습니다", u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("프록시 주소에 host:port가 누락되었습니다")
	}
	return raw, nil
}

// APTProxyArgs는 프록시를 apt의 Acquire 옵션으로 변환합니다(전역 apt.conf를 설정하지 않아 지속적 오염을 피함).
func APTProxyArgs(proxy string) []string {
	if proxy == "" {
		return nil
	}
	return []string{
		"-o", "Acquire::http::Proxy=" + proxy,
		"-o", "Acquire::https::Proxy=" + proxy,
	}
}

// aptArgv는 apt 설치 명령을 구성합니다. pkg는 catalog에서 오며(사용자 입력 아님), proxy는 검증되었습니다.
func aptArgv(tool hosttools.Tool, mgr PkgMgr, proxy string) ([]string, error) {
	var pkg string
	switch mgr {
	case PkgApt:
		pkg = tool.Apt
	case PkgDnf:
		pkg = tool.Dnf
	default:
		return nil, fmt.Errorf("%s에는 시스템 패키지 관리자(apt/dnf)가 필요하지만 이 머신에서 감지되지 않았습니다", tool.Name)
	}
	if pkg == "" {
		return nil, fmt.Errorf("%s에는 이 머신의 패키지 관리자에 맞는 패키지명이 없습니다", tool.Name)
	}
	// 한 도구가 여러 시스템 패키지에 대응할 수 있습니다(예: LibreOffice 세 구성 요소). 패키지 이름 필드는 공백 구분을 허용합니다.
	pkgs := strings.Fields(pkg)
	if len(pkgs) == 0 {
		return nil, fmt.Errorf("%s에는 이 머신의 패키지 관리자에 맞는 패키지명이 없습니다", tool.Name)
	}
	if mgr == PkgApt {
		argv := append([]string{"apt-get"}, APTProxyArgs(proxy)...)
		argv = append(argv, "install", "-y")
		return append(argv, pkgs...), nil
	}
	argv := []string{"dnf"}
	if proxy != "" {
		argv = append(argv, "--setopt=proxy="+proxy)
	}
	argv = append(argv, "install", "-y")
	return append(argv, pkgs...), nil
}

// aptUpdateArgv apt 인덱스 새로 고침(apt 소스는 시간이 지나면 만료되므로, 설치 전에 먼저 update 한 번).
func aptUpdateArgv(mgr PkgMgr, proxy string) []string {
	if mgr == PkgApt {
		argv := append([]string{"apt-get"}, APTProxyArgs(proxy)...)
		return append(argv, "update")
	}
	return []string{"dnf", "makecache"}
}

// pipArgv는 pip 설치 명령을 구성한다.
//
// 두 가지 모드:
//
//   - **순수 라이브러리**(tool.PipLibrary=true): `python3 -m pip install`을 사용합니다. pipx로는 설치할 수 없습니다
//     순수 라이브러리 — "No apps associated with package X ... pipx should not be" 오류를 보고합니다
//     used"(2026-10-22 Kali에서 실측: gmqtt/pika/pymongo/zeep 모두 이렇게 실패).
//     --break-system-packages를 사용하는 것은 PEP668의 externally-managed 제한을 우회하기 위해서입니다.
//     (Debian/Ubuntu/Kali의 시스템 Python에는 모두 이 마커가 있습니다).
//
//   - **CLI 진입점 있음**(기본): pipx 우선. 격리 환경은 시스템 Python을 오염시키지 않으므로, 바로
//     우리가 원하는 것; pipx가 없으면 pip로 폴백합니다.
//
// tool.Pip은 **공백으로 구분된 여러 패키지**일 수 있습니다(미들웨어 계열 도구는 흔히 라이브러리 집합이 필요). 공백 기준으로 나눠
// 여러 argv 요소 — 분리하지 않으면 "pika amqpstorm"이 하나의 패키지 이름으로 취급되어 설치할 수 없습니다.
func pipArgv(tool hosttools.Tool, proxy string) []string {
	pkgs := strings.Fields(tool.Pip)
	if len(pkgs) == 0 {
		pkgs = []string{tool.Name}
	}
	if !tool.PipLibrary {
		if _, err := os.Stat("/usr/bin/pipx"); err == nil {
			argv := []string{"pipx", "install"}
			// root에서는 반드시 --global: 그렇지 않으면 진입 스크립트가 /root/.local/bin에 떨어지고,
			// 서비스 사용자 pojun은 /root를 통과하지 못하고 PATH에도 없음(install.sh와 동일한 함정).
			if runningAsRoot() {
				argv = append(argv, "--global")
			}
			pipArgs := "--no-cache-dir"
			if proxy != "" {
				pipArgs += " --proxy=" + proxy
			}
			argv = append(argv, "--pip-args="+pipArgs)
			return append(argv, pkgs...)
		}
	}
	argv := []string{"python3", "-m", "pip", "install", "--break-system-packages", "--no-cache-dir"}
	if proxy != "" {
		argv = append(argv, "--proxy", proxy)
	}
	return append(argv, pkgs...)
}

// GitHubAssetURL은 자산 템플릿으로 다운로드 주소를 구성합니다. tag는 v3.4.10 형식이며, 자산 이름에는 v가 없습니다.
//
// 템플릿 자리표시자:
//
//	{ver}   버전 번호(v 없이), 예: 3.4.10
//	{verv}  버전 번호(v 포함), 예: v3.4.10
//	{arch} 아키텍처, amd64 / arm64(Go의 GOARCH 표기)
//	{arch2} 아키텍처, x86_64 / aarch64(일부 프로젝트에서 이 체계를 사용, 예: gitleaks/amass)
//	{arch3} 아키텍처, x86 / arm(또 한 세트, 예: chisel의 일부 자산)
//	{arch4}  아키텍처, x64 / arm64(gitleaks가 이 방식을 사용)
//	{arch5} 아키텍처, 64bit / ARM64(trivy가 이 세트를 사용)
//
// 프로젝트마다 자산 이름 규칙 차이가 큽니다(아키텍처가 앞/뒤, 버전에 v 포함 여부, 확장자 .zip/.tar.gz/.gz),
// 따라서 템플릿이 이러한 차이를 모두 커버해야 하며, 그렇지 않으면 '원클릭 설치'는 절반의 프로젝트에서만 유효합니다.
func GitHubAssetURL(tool hosttools.Tool, assetTmpl, tag string) string {
	ver := strings.TrimPrefix(tag, "v")
	asset := strings.ReplaceAll(assetTmpl, "{ver}", ver)
	asset = strings.ReplaceAll(asset, "{verv}", tag)
	asset = strings.ReplaceAll(asset, "{arch}", hosttools.Arch())
	asset = strings.ReplaceAll(asset, "{arch2}", hosttools.ArchAlt())
	asset = strings.ReplaceAll(asset, "{arch3}", hosttools.ArchShort())
	asset = strings.ReplaceAll(asset, "{arch4}", hosttools.ArchX64())
	asset = strings.ReplaceAll(asset, "{arch5}", hosttools.ArchLong())
	return fmt.Sprintf("https://github.com/%s/releases/download/%s/%s", tool.Repo, tag, asset)
}

// GitHubAPITagURL은 최신 tag의 API 주소를 가져옵니다.
func GitHubAPITagURL(tool hosttools.Tool) string {
	return fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", tool.Repo)
}

// runningAsRoot는 현재 호스트 프로세스가 root인지 판단합니다. hostd는 systemd에 의해 root로 시작됩니다;
// 비 root일 때 pipx에 --global을 붙이지 않음(사용자 수준 설치 의미 유지).
func runningAsRoot() bool {
	u, err := user.Current()
	return err == nil && u.Uid == "0"
}
