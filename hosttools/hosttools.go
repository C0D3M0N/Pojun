// Package hosttools:宿主工具体检 + 安装配方。
//
// 二进制部署形态下,POJUN 直接跑在操作系统里——宿主装了什么渗透工具,
// worker 就能通过 Bash 工具直接调用什么。这里用 exec.LookPath 探测一份
// 常用工具清单(可用/缺失+安装提示),注入 graph_overview 让模型派意图时
// 知道家底,并通过 /api/tools/inventory 暴露给前端展示。
//
// 同一份清单同时驱动「一键安装」:每条工具带一个 Kind + 配方(apt 包名 /
// GitHub Release 资产模板 / pip 包 / 仅手工),由特权助手 pojun-hostd 按
// 配方执行。**体检清单和安装器共用这一个 catalog**,不存在"页面上列了、
// 安装器却不会装"的漂移。
//
// LookPath 只扫 PATH,单次微秒级,无需缓存。
package hosttools

import (
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// init 在包加载时补充 PATH，确保 exec.LookPath 能找到 Homebrew / usr/local/bin
// 等常见安装目录的工具（macOS LaunchAgent / SSH 非交互启动只有 /usr/bin:/bin 等）。
func init() {
	augmentPATH()
}

// augmentPATH 把常见安装目录追加到进程 PATH。幂等：已在 PATH 里的不重复。
func augmentPATH() {
	extra := []string{
		"/usr/local/bin",
		"/usr/local/sbin",
		"/opt/homebrew/bin",
		"/opt/homebrew/sbin",
		"/snap/bin",
	}
	present := map[string]bool{}
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		present[d] = true
	}
	var added []string
	for _, d := range extra {
		if present[d] {
			continue
		}
		if st, err := os.Stat(d); err == nil && st.IsDir() {
			added = append(added, d)
			present[d] = true
		}
	}
	if len(added) > 0 {
		os.Setenv("PATH", strings.Join(added, ":")+":"+os.Getenv("PATH"))
		log.Printf("[hosttools] PATH 보완됨: %s", strings.Join(added, ":"))
	}
}

// Kind 安装方式。manual = 官方只提供交互式安装器,不做一键。
type Kind string

const (
	KindApt    Kind = "apt"    // 系统包管理器(apt/dnf)
	KindGitHub Kind = "github" // GitHub Release 单文件
	KindPip    Kind = "pip"    // pip / pipx
	KindScript Kind = "script" // 目录内固定的安装脚本（git clone / 下载解压 / gem 等）
	KindManual Kind = "manual" // 不提供一键安装
)

// Category 攻击面分类。Kind 说「怎么装」,Category 说「干什么用在哪」——
// 目录里有 39 个工具,平铺成一张表没法看:用户要回答的是「Web 侧我有哪些家伙」,
// 而不是「一共有 39 行」。页面上按 Category 分组,模型侧的清单不受影响。
type Category string

const (
	CatNetwork Category = "network" // 端口扫描/连通性/基础网络
	CatWeb     Category = "web"     // Web 侧的探测、爆破、扫描
	CatDNS     Category = "dns"     // 资产测绘与域名枚举
	CatCred    Category = "cred"    // 在线爆破、离线破解、横向移动
	CatCode    Category = "code"    // 源码/密钥泄露、代码审计
	CatPivot   Category = "pivot"   // 内网穿透、代理转发
	CatOOB     Category = "oob"     // 带外通道、通知
	CatExploit Category = "exploit" // 框架与二进制利用
	// CatMobile 移动端逆向（v0.6）：APK 解包/反编译/重打包/动态 Hook。
	// 黑灰产分发常只给一个 APK/安装包，Web 之外的这一面必须能自己拆。
	CatMobile   Category = "mobile"   // 移动端逆向（APK/Android）
	CatMaterial Category = "material" // 字典、语料
	CatRuntime  Category = "runtime"  // 脚本、证书、HTTP 等基础能力
	// CatMiddleware 是中间件协议专项工具。
	//
	// 为什么单列一类（2026-10-22 调研）：近 30 天 NVD 上 CVSS≥9.0 的高危
	// 漏洞，中间件占了很大一块——apache/http_server、apache/cxf（SOAP）、
	// mariadb、rabbitmq_server、moquette(MQTT)、gitlab、splunk、f5/big-ip、
	// fortinet/fortimail…而通用扫描器（nmap/nuclei）对这类**协议型**中间件
	// 要么不认、要么只做通用探测。
	//
	// 这里的工具是**协议客户端库**——不是「一键打洞」的漏洞利用器，而是让
	// Agent 能直接跟中间件说话：枚举配置、读队列、订阅主题、调管理 API。
	// 「怎么打」仍由 Agent 结合漏洞情报决定。
	CatMiddleware Category = "middleware" // 中间件协议专项（MQTT/AMQP/DB/SOAP/设备等）
)

// categoryOrder 决定页面上的分组顺序——按攻击流程排：先摸清面(网络/DNS)→
// 再打(Web/凭据)→ 深入(代码/利用)→ 辅助(隧道/外带/资料/通用)。
var categoryOrder = []Category{
	CatNetwork, CatDNS, CatWeb, CatCred, CatCode,
	CatExploit, CatMobile, CatMiddleware, CatPivot, CatOOB, CatMaterial, CatRuntime,
}

// CategoryLabel 分类的中文标签(页面展示)。
func CategoryLabel(c Category) string {
	switch c {
	case CatNetwork:
		return "네트워크 및 호스트"
	case CatWeb:
		return "Web 애플리케이션"
	case CatDNS:
		return "서브도메인 및 DNS"
	case CatCred:
		return "자격 증명과 암호"
	case CatCode:
		return "코드 및 키"
	case CatPivot:
		return "내부 네트워크 및 터널"
	case CatOOB:
		return "외부 전송 및 콜백"
	case CatExploit:
		return "취약점 익스플로잇"
	case CatMobile:
		return "모바일 리버싱"
	case CatMiddleware:
		return "미들웨어 프로토콜"
	case CatMaterial:
		return "자료 및 사전"
	case CatRuntime:
		return "일반 및 런타임"
	default:
		return "기타"
	}
}

// Tool 一条体检结果 + 安装配方。
type Tool struct {
	ID   string `json:"id"`   // 稳定标识(与 Bin 相同)
	Name string `json:"name"` // 工具名(展示用)
	Bin  string `json:"bin"`  // PATH 里探测的二进制名

	Available   bool     `json:"available"`
	Installable bool     `json:"installable"`       // 能否一键安装
	Purpose     string   `json:"purpose"`           // 干什么用(给模型看)
	Install     string   `json:"install,omitempty"` // 缺失时展示的安装提示
	Kind        Kind     `json:"kind"`
	Category    Category `json:"category"` // 攻击面分类(页面分组用)

	// kind=apt: 各包管理器下的包名
	Apt string `json:"-"`
	Dnf string `json:"-"`

	// kind=github: owner/repo + 资产名模板({ver} 不带 v,{arch} = amd64|arm64)
	// + 压缩包内二进制名(空 = 与 Bin 同名)。
	// AssetTmpl 支持 "候选1||候选2" 多候选：404 时依次尝试（上游资产命名随
	// 版本/架构变化的工具用，如 feroxbuster v2.14 起 arm64 只发 .zip）。
	Repo      string `json:"-"`
	AssetTmpl string `json:"-"`
	BinInZip  string `json:"-"`

	// kind=pip
	Pip string `json:"-"`

	// kind=script：固定安装脚本（由 catalog 维护，不接受用户输入）。宿主助手用
	// /bin/sh -c 执行；脚本里通常做 git clone、下载解压、gem/pip 安装与符号链接。
	Script string `json:"-"`

	// Detect 指定非 PATH 工具的可用性探测方式：
	//   path:/opt/xxx       文件存在即可用
	//   dir:/opt/SecLists   目录存在即可用
	//   python:module       python3 能 import 该模块即可用（纯库）
	// 为空时按 Bin 走 exec.LookPath。
	Detect string `json:"-"`

	// Raw 表示 GitHub Release 资产本身就是单文件（不是 zip/tar/gz），
	// 例如 pspy64 / linpeas_linux_amd64 / ysoserial-all.jar。
	Raw bool `json:"-"`

	// DestPath 是安装目标绝对路径；为空时装到 /usr/local/bin/<Bin>。
	// 用于 jar/Windows exe 等不适合放 bin 目录的资产。
	DestPath string `json:"-"`

	// PipLibrary 标记这个 pip 包是**纯库**（没有命令行入口）。
	//
	// 为什么需要这个区分（2026-10-22 实测）：pipx 只能装「带 CLI 入口的应用」，
	// 装纯库会直接失败并报：
	//
	//	No apps associated with package gmqtt or its dependencies. If you are
	//	attempting to install a library, pipx should not be used.
	//
	// 中间件协议工具（gmqtt/pika/pymongo/zeep…）全是纯库——它们是给 Agent
	// 在脚本里 import 的，不是命令行工具。装它们必须走 pip。
	//
	// 现有那些有 CLI 的（wafw00f/netexec/semgrep/pwntools）继续走 pipx：
	// 隔离环境不会污染系统 Python，正是我们想要的。
	PipLibrary bool `json:"-"`
}

// catalog 常用渗透工具目录。安装方式优先选「自包含」的:能用 GitHub Release
// 单文件就不依赖 go install(宿主未必有 Go 工具链)。
var catalog = []Tool{
	{Name: "nmap", Purpose: "포트 스캔/서비스 지문", Kind: KindApt, Category: CatNetwork, Apt: "nmap", Dnf: "nmap"},
	{Name: "masscan", Purpose: "대규모 포트 고속 스캔", Kind: KindApt, Category: CatNetwork, Apt: "masscan", Dnf: "masscan"},
	{Name: "sqlmap", Purpose: "SQL 인젝션 탐지 및 활용", Kind: KindApt, Category: CatWeb, Apt: "sqlmap", Dnf: "sqlmap"},
	{Name: "imagemagick", Bin: "magick", Purpose: "증거 이미지 처리: 콜라주/워터마크/비식별화(보고서 사진 증거 필수)", Kind: KindApt, Category: CatRuntime, Apt: "imagemagick", Dnf: "ImageMagick",
		Detect: "any:path:/usr/bin/magick,path:/usr/bin/convert,path:/usr/local/bin/magick,path:/usr/local/bin/convert"},
	{Name: "libreoffice", Purpose: "문서 증거 미리보기: Word/Excel/PPT→PDF (첨부파일 썸네일 및 보고서 미리보기)", Kind: KindApt, Category: CatRuntime, Apt: "libreoffice-writer libreoffice-calc libreoffice-impress", Dnf: "libreoffice-writer libreoffice-calc libreoffice-impress"},
	{Name: "poppler", Bin: "pdftoppm", Purpose: "PDF를 이미지로 변환(문서 증거 미리보기에 필요)", Kind: KindApt, Category: CatRuntime, Apt: "poppler-utils", Dnf: "poppler-utils"},
	{Name: "ffuf", Purpose: "디렉터리/파라미터 퍼지 열거", Kind: KindApt, Category: CatWeb, Apt: "ffuf", Dnf: "ffuf"},
	{Name: "gobuster", Purpose: "디렉터리/DNS/vhost 브루트포스", Kind: KindApt, Category: CatWeb, Apt: "gobuster", Dnf: "gobuster"},
	{Name: "nikto", Purpose: "웹 서버 일반 문제 스캔", Kind: KindScript, Category: CatWeb,
		Script: `if ! command -v nikto >/dev/null 2>&1; then rm -rf /opt/nikto && git clone --depth 1 https://github.com/sullo/nikto.git /opt/nikto && chmod +x /opt/nikto/program/nikto.pl && ln -sf /opt/nikto/program/nikto.pl /usr/local/bin/nikto && nikto -Version >/dev/null 2>&1; fi`},
	{Name: "whatweb", Purpose: "웹 지문 인식", Kind: KindApt, Category: CatWeb, Apt: "whatweb", Dnf: "whatweb"},
	{Name: "hydra", Purpose: "온라인 비밀번호 브루트포스(ssh/로그인 폼 등)", Kind: KindApt, Category: CatCred, Apt: "hydra", Dnf: "hydra"},
	{Name: "john", Purpose: "오프라인 암호 크래킹", Kind: KindApt, Category: CatCred, Apt: "john", Dnf: "john"},
	{Name: "hashcat", Purpose: "GPU 암호 해독", Kind: KindApt, Category: CatCred, Apt: "hashcat", Dnf: "hashcat"},
	{Name: "curl", Purpose: "HTTP 요청 및 디버깅", Kind: KindApt, Category: CatRuntime, Apt: "curl", Dnf: "curl"},
	{Name: "openssl", Purpose: "TLS 인증서 검사/암복호화", Kind: KindApt, Category: CatNetwork, Apt: "openssl", Dnf: "openssl"},
	{Name: "python3", Purpose: "스크립트 실행/사용자 정의 PoC", Kind: KindApt, Category: CatRuntime, Apt: "python3", Dnf: "python3"},
	{Name: "nc", Purpose: "TCP/UDP 연결 및 리스닝(역연결 상호작용)", Kind: KindApt, Category: CatNetwork, Apt: "netcat-openbsd", Dnf: "nmap-ncat"},
	{Name: "dig", Purpose: "DNS 조회", Kind: KindApt, Category: CatDNS, Apt: "dnsutils", Dnf: "bind-utils"},
	{Name: "ssh", Purpose: "로그인 인증/터널", Kind: KindApt, Category: CatNetwork, Apt: "openssh-client", Dnf: "openssh-clients"},
	{Name: "testssl.sh", Bin: "testssl", Purpose: "TLS 구성 약점 스캔", Kind: KindApt, Category: CatNetwork, Apt: "testssl.sh", Dnf: "testssl"},
	// nodejs 连 npx 一起装：MCP 里用 `npx @playwright/mcp` 启动 browser 服务器，
	// 机器上没有 node 时那个 MCP 永远连不上（实测每次 worker 启动都报
	// "npx: executable file not found in $PATH"）。
	{Name: "nodejs", Bin: "node", Purpose: "Node 런타임(npx 함께 설치, MCP 서버용)", Kind: KindApt, Category: CatRuntime, Apt: "nodejs", Dnf: "nodejs"},

	{Name: "nuclei", Purpose: "템플릿 기반 취약점 스캔(취약점 인텔리전스 연동)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/nuclei", AssetTmpl: "nuclei_{ver}_linux_{arch}.zip"},
	{Name: "httpx", Purpose: "Web 생존/지문 일괄 탐지(projectdiscovery 버전)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/httpx", AssetTmpl: "httpx_{ver}_linux_{arch}.zip"},
	{Name: "subfinder", Purpose: "하위 도메인 열거", Kind: KindGitHub, Category: CatDNS,
		Repo: "projectdiscovery/subfinder", AssetTmpl: "subfinder_{ver}_linux_{arch}.zip"},
	// ProjectDiscovery 系另外三个：naabu(端口扫)、dnsx(DNS 解析/爆破)、
	// katana(爬虫)、tlsx(TLS 证书探测)。资产命名与上面三个同构
	// （{tool}_{ver}_linux_{arch}.zip），所以一个 AssetTmpl 模板就够。
	{Name: "naabu", Purpose: "빠른 포트 스캔(httpx 연동 생존 필터링)", Kind: KindGitHub, Category: CatNetwork,
		Repo: "projectdiscovery/naabu", AssetTmpl: "naabu_{ver}_linux_{arch}.zip"},
	{Name: "dnsx", Purpose: "DNS 해석/브루트포스/레코드 추출", Kind: KindGitHub, Category: CatDNS,
		Repo: "projectdiscovery/dnsx", AssetTmpl: "dnsx_{ver}_linux_{arch}.zip"},
	{Name: "katana", Purpose: "Web 크롤러(심층 경로 및 파라미터 크롤링)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/katana", AssetTmpl: "katana_{ver}_linux_{arch}.zip"},
	{Name: "tlsx", Purpose: "TLS 인증서 정보 추출(인증서/ SAN / 만료)", Kind: KindGitHub, Category: CatNetwork,
		Repo: "projectdiscovery/tlsx", AssetTmpl: "tlsx_{ver}_linux_{arch}.zip"},

	// ── 移动端逆向（v0.6）：静态链（apktool/aapt/jadx）+ 动态链（adb/frida/objection）──
	// 服务器无真机时动态链按「有设备走 adb 直连、无设备走静态+流量模拟」使用。
	{Name: "java", Purpose: "JVM 런타임(apktool/jadx 의존)", Kind: KindApt, Category: CatMobile, Apt: "openjdk-17-jre-headless", Dnf: "java-17-openjdk-headless"},
	{Name: "apktool", Purpose: "APK 언팩/리패키징(리소스 + smali)", Kind: KindApt, Category: CatMobile, Apt: "apktool", Dnf: "apktool"},
	{Name: "aapt", Purpose: "APK manifest/리소스 매니페스트 파싱", Kind: KindApt, Category: CatMobile, Apt: "aapt", Dnf: "android-tools"},
	{Name: "adb", Purpose: "Android 기기 직접 연결: 설치/가져오기/로그/포트 포워딩", Kind: KindApt, Category: CatMobile, Apt: "adb", Dnf: "android-tools"},
	{Name: "jadx", Purpose: "APK→Java 디컴파일(인터페이스/키/비즈니스 로직)", Kind: KindScript, Category: CatMobile,
		Script: `set -e
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 https://api.github.com/repos/skylot/jadx/releases/latest | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4 > /tmp/jadx.tag
TAG=$(cat /tmp/jadx.tag); VER=${TAG#v}
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /tmp/jadx.zip "https://github.com/skylot/jadx/releases/download/${TAG}/jadx-${VER}.zip"
rm -rf /opt/jadx && mkdir -p /opt/jadx && unzip -q -o /tmp/jadx.zip -d /opt/jadx
	ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx
	ln -sf /opt/jadx/bin/jadx-gui /usr/local/bin/jadx-gui 2>/dev/null || true
`},
	{Name: "killwxapkg", Bin: "killwxapkg", Purpose: "위챗 미니프로그램 언팩(자동 복호화/서브패키지/프로젝트 복원)", Kind: KindScript, Category: CatMobile,
		Script: `set -e
case "$(uname -m)" in
  x86_64|amd64) WXARCH=amd64 ;;
  aarch64|arm64) WXARCH=arm64 ;;
  *) echo "killwxapkg: unsupported arch $(uname -m)" >&2; exit 1 ;;
esac
TAG=$(curl -fsSL --retry 3 --connect-timeout 15 --max-time 120 https://api.github.com/repos/chu0119/Pojun/releases/latest 2>/dev/null | grep -o '"tag_name": *"[^"]*"' | head -1 | cut -d'"' -f4 || true)
if [ -n "$TAG" ]; then
  if curl -fsSL --retry 3 --connect-timeout 15 --max-time 300 -o /tmp/killwxapkg "https://github.com/chu0119/Pojun/releases/download/${TAG}/killwxapkg_linux_${WXARCH}"; then
    install -m 0755 /tmp/killwxapkg /usr/local/bin/killwxapkg
    rm -f /tmp/killwxapkg
    exit 0
  fi
fi
if command -v go >/dev/null 2>&1 && command -v git >/dev/null 2>&1; then
  rm -rf /tmp/killwxapkg-src
  git clone --depth 1 --branch v2.4.1 https://github.com/Ackites/KillWxapkg /tmp/killwxapkg-src
  cd /tmp/killwxapkg-src
  CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /usr/local/bin/killwxapkg .
  exit 0
fi
echo "killwxapkg: Release 자산이 없고 호스트에 Go 툴체인이 없습니다" >&2
exit 1
`},
	// wedecode 为 GPL-3.0 外部工具：只作为独立命令调用，不链接进主程序；
	// 安装即从 npm 上游拉取，使用者需遵守其许可证。
	{Name: "wedecode", Bin: "wedecode", Purpose: "미니프로그램 고품질 언패킹(WXML/WXS/WASM/4.x; GPL-3.0 외부 도구)", Kind: KindScript, Category: CatMobile,
		Script: `set -e
command -v npm >/dev/null 2>&1 || { echo "wedecode: Node/npm 필요" >&2; exit 1; }
npm install -g wedecode@0.10.6
`},
	{Name: "frida", Bin: "frida", Purpose: "동적 Hook(SSL pinning/암호화/리스크 제어 우회)", Kind: KindPip, Category: CatMobile, Pip: "frida-tools"},
	{Name: "objection", Purpose: "Frida 래퍼: 원클릭 pinning/root 감지 우회", Kind: KindPip, Category: CatMobile, Pip: "objection"},

	{Name: "wafw00f", Purpose: "WAF 식별", Kind: KindPip, Category: CatWeb, Pip: "wafw00f"},
	// impacket：SMB/NTLM/票据工具集(smbexec/wmiexec/secretsdump 等)。
	// 注意(2026-11 实测):apt 的 python3-impacket 只有 Kali 带 examples 命令,
	// Debian 只有库;PyPI 的 wheel/sdist 无论 0.11 还是 0.12+ 都不注册命令。
	// 所以体检以 impacket-smbexec 命令为准;缺失时按下方 Install 配方从已装
	// 包的 examples 目录生成包装器(Docker 镜像构建期已自动做)。
	{Name: "impacket", Bin: "impacket-smbexec", Purpose: "SMB/NTLM 프로토콜 도구 모음(smbexec/wmiexec/secretsdump 등)", Kind: KindScript, Category: CatCred,
		Script: `set -e
python3 -m pip install --break-system-packages impacket
EX=$(python3 -c 'import impacket,os;print(os.path.join(os.path.dirname(impacket.__file__),"examples"))')
for f in "$EX"/*.py; do b=$(basename "$f" .py); printf '#!/bin/sh\nexec python3 "%s/%s.py" "$@"\n' "$EX" "$b" > "/usr/local/bin/impacket-$b"; chmod +x "/usr/local/bin/impacket-$b"; done
ln -sfn "$EX" /opt/impacket-examples
ln -sf /usr/local/bin/smbexec.py /usr/local/bin/impacket-smbexec
for b in psexec wmiexec secretsdump atexec smbclient; do [ -f "/usr/local/bin/$b.py" ] && ln -sf "/usr/local/bin/$b.py" "/usr/local/bin/impacket-$b"; done
`},
	// AD 进阶（v0.7）：证书服务、BloodHound 采集、LDAP 枚举与口令喷洒前置。
	{Name: "certipy", Bin: "certipy", Purpose: "AD CS 열거 및 익스플로잇(ESC1-ESC17, 인증서 요청/릴레이)", Kind: KindPip, Category: CatCred, Pip: "certipy-ad"},
	{Name: "bloodhound-python", Purpose: "BloodHound 데이터 수집(ACL/위임/세션 경로)", Kind: KindPip, Category: CatCred, Pip: "bloodhound"},
	{Name: "ldapdomaindump", Purpose: "LDAP 도메인 정보 일괄 내보내기(사용자/그룹/정책)", Kind: KindPip, Category: CatCred, Pip: "ldapdomaindump"},
	{Name: "adidnsdump", Purpose: "ADIDNS 레코드 열거(내부망 호스트 이름 검색)", Kind: KindPip, Category: CatCred, Pip: "adidnsdump"},
	{Name: "kerbrute", Purpose: "Kerberos 사용자 이름 열거/스프레이(잠금 위험 제어)", Kind: KindGitHub, Category: CatCred,
		Repo: "ropnop/kerbrute", AssetTmpl: "kerbrute_linux_{arch}", Raw: true},
	{Name: "winpeas", Purpose: "Windows 권한 상승 열거(PEASS 시리즈)", Kind: KindScript, Category: CatCred,
		Detect: "path:/opt/winpeas/winPEASx64.exe",
		Script: `set -e
mkdir -p /opt/winpeas
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /opt/winpeas/winPEASx64.exe https://github.com/peass-ng/PEASS-ng/releases/latest/download/winPEASx64.exe
chmod +x /opt/winpeas/winPEASx64.exe
`},
	// SecLists 是最大的通用字典集(目录爆破/参数 fuzz 的语料)。apt 源里没有
	// 稳定包名，只能从 GitHub 克隆；检测按目录存在判定。
	{Name: "seclists", Purpose: "범용 사전 세트(디렉터리/파라미터/사용자명 브루트포스 코퍼스)", Kind: KindScript, Category: CatMaterial,
		Detect: "dir:/opt/SecLists",
		Script: `set -e
if [ ! -d /opt/SecLists/.git ]; then rm -rf /opt/SecLists; git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/SecLists; fi
`},

	// ── 资产命名与上面不同的项目 ──
	// 各项目的 release 资产名规范很不统一（架构在前/后、版本带不带 v、
	// 扩展名 .zip/.tar.gz/.gz），所以模板必须逐个按实测资产名写。
	// 这些资产名都是 2026-10 实测 GitHub API 得到的，不是猜的。

	// gitleaks：资产名用 x64（不是 x86_64），且是 .tar.gz。
	{Name: "gitleaks", Purpose: "코드/설정 내 비밀 키 스캔(하드코딩 자격 증명 탐지)", Kind: KindGitHub, Category: CatCode,
		Repo: "gitleaks/gitleaks", AssetTmpl: "gitleaks_{ver}_linux_{arch4}.tar.gz"},
	// ── v0.7 武器库补齐：Web 进阶 / 利用 / 云原生 / 侦察 ──
	// 统一走 manual（附官方地址）：这些项目的 release 资产名不规范，硬编码一键配方
	// 容易装错版本；先保证「家底可见 + 安装路径明确」，后续再逐个人工验证配方。
	{Name: "arjun", Purpose: "HTTP 매개변수 발견(숨겨진 매개변수 열거)", Kind: KindPip, Category: CatWeb, Pip: "arjun"},
	{Name: "jwt_tool", Purpose: "JWT 테스트(alg 혼동/kid 인젝션/키 브루트포스)", Kind: KindScript, Category: CatWeb,
		Script: `set -e
if [ ! -d /opt/jwt_tool/.git ]; then rm -rf /opt/jwt_tool; git clone --depth 1 https://github.com/ticarpi/jwt_tool /opt/jwt_tool; fi
ln -sf /opt/jwt_tool/jwt_tool.py /usr/local/bin/jwt_tool
chmod +x /opt/jwt_tool/jwt_tool.py
`},
	{Name: "ysoserial", Purpose: "Java 역직렬화 payload 생성(대상 classpath에 따라 체인 선택 필요)", Kind: KindGitHub, Category: CatExploit,
		Repo: "frohoff/ysoserial", AssetTmpl: "ysoserial-all.jar", Raw: true,
		DestPath: "/opt/ysoserial.jar", Detect: "path:/opt/ysoserial.jar"},
	{Name: "ysoserial.net", Purpose: ".NET 역직렬화/ViewState payload 생성(Windows 측 실행)", Kind: KindScript, Category: CatExploit,
		Detect: "dir:/opt/ysoserial.net",
		Script: `set -e
mkdir -p /opt/ysoserial.net
API=$(curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 https://api.github.com/repos/pwntester/ysoserial.net/releases/latest)
URL=$(printf '%s' "$API" | grep -o '"browser_download_url": *"[^"]*\.zip"' | head -1 | cut -d'"' -f4)
[ -n "$URL" ] && curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /tmp/ysnet.zip "$URL" && unzip -q -o /tmp/ysnet.zip -d /opt/ysoserial.net
`},
	{Name: "searchsploit", Purpose: "ExploitDB 로컬 검색(컴포넌트/CVE 대응 PoC)", Kind: KindScript, Category: CatExploit,
		Script: `set -e
if [ ! -d /opt/exploitdb/exploits ]; then rm -rf /opt/exploitdb; git clone --depth 1 https://gitlab.com/exploit-database/exploitdb.git /opt/exploitdb; fi
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /usr/local/bin/searchsploit https://gitlab.com/exploit-database/exploitdb/-/raw/main/searchsploit
chmod +x /usr/local/bin/searchsploit
`},
	{Name: "trivy", Purpose: "이미지/의존성/IaC 취약점 및 시크릿 스캔", Kind: KindGitHub, Category: CatCode,
		Repo: "aquasecurity/trivy", AssetTmpl: "trivy_{ver}_Linux-{arch5}.tar.gz"},
	{Name: "kubectl", Purpose: "K8s 클러스터 작업 및 RBAC 탐색", Kind: KindScript, Category: CatNetwork,
		Script: `set -e
VER=$(curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 https://dl.k8s.io/release/stable.txt)
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /usr/local/bin/kubectl "https://dl.k8s.io/release/${VER}/bin/linux/amd64/kubectl"
chmod +x /usr/local/bin/kubectl
`},
	{Name: "kube-hunter", Purpose: "K8s 공격 표면 탐지(원격/클러스터 내)", Kind: KindPip, Category: CatNetwork, Pip: "kube-hunter"},
	{Name: "awscli", Bin: "aws", Purpose: "AWS 자격 증명 검증 및 리소스 열거(읽기 전용)", Kind: KindApt, Category: CatNetwork, Apt: "awscli", Dnf: "awscli"},
	{Name: "gau", Purpose: "패시브 URL 수집(wayback/commoncrawl/otx)", Kind: KindGitHub, Category: CatDNS,
		Repo: "lc/gau", AssetTmpl: "gau_{ver}_linux_{arch}.tar.gz"},
	{Name: "waybackurls", Purpose: "Wayback 기록 URL 추출", Kind: KindGitHub, Category: CatDNS,
		Repo: "tomnomnom/waybackurls", AssetTmpl: "waybackurls-linux-{arch}-{ver}.tgz"},
	// chisel：内网穿透/隧道工具（SOCKS 隧道、反向隧道都靠它）。
	{Name: "chisel", Purpose: "내부망 관통 및 터널링(TCP/UDP/SOCKS 터널)", Kind: KindGitHub, Category: CatPivot,
		Repo: "jpillora/chisel", AssetTmpl: "chisel_{ver}_linux_{arch}.gz"},
	// amass：子域名枚举（OWASP）。资产名里**没有版本号**，所以模板不带 {ver}。
	{Name: "amass", Purpose: "서브도메인 열거(OWASP, 능동+수동 리졸빙)", Kind: KindGitHub, Category: CatDNS,
		Repo: "OWASP/Amass", AssetTmpl: "amass_linux_{arch}.tar.gz"},
	// dalfox：XSS 扫描与利用。资产名带 v 前缀、架构用 x86_64/aarch64。
	{Name: "dalfox", Purpose: "XSS 스캔 및 활용(반사형/저장형/DOM)", Kind: KindGitHub, Category: CatWeb,
		Repo: "hahwul/dalfox", AssetTmpl: "dalfox-{verv}-linux-{arch2}.tar.gz"},
	// feroxbuster：目录/文件爆破（Rust 版 gobuster 替代）。
	// 注意它的资产名**架构在前**，且 amd64 用 x86_64、arm64 用 aarch64；
	// v2.14 起 arm64 只发 .zip（amd64 两种都有）——资产名用 || 分隔多候选，
	// 下载端 404 时依次尝试（hostd 与 install.sh 的表驱动都实现了该语义）。
	{Name: "feroxbuster", Purpose: "디렉터리/파일 브루트포스(Rust 버전, 멀티스레드 및 재귀 지원)", Kind: KindGitHub, Category: CatWeb,
		Repo: "epi052/feroxbuster", AssetTmpl: "{arch2}-linux-feroxbuster.zip||{arch2}-linux-feroxbuster.tar.gz"},
	// ── 红队后渗透补齐（2026-10-30）：权限保持/横向/隧道/凭据 ──
	// socat：nc 的全能替代（双向管道、TLS、转发），反弹 shell 稳定化的标配。
	{Name: "socat", Purpose: "다목적 네트워크 릴레이(리버스 shell 안정화/포트 포워딩)", Kind: KindApt, Category: CatPivot,
		Apt: "socat", Dnf: "socat"},
	// proxychains4：让任意 TCP 工具走 SOCKS 隧道（配 chisel/ligolo 的隧道口）。
	{Name: "proxychains4", Bin: "proxychains4", Purpose: "임의 TCP 도구, SOCKS 프록시(터널 출구) 경유", Kind: KindApt, Category: CatPivot,
		Apt: "proxychains4", Dnf: "proxychains-ng"},
	// evil-winrm：Windows 目标 WinRM 落地 shell（横向移动的标配落点）。
	// GitHub release 只有源码（无二进制），Kali/Debian 走 apt 包。
	{Name: "evil-winrm", Purpose: "WinRM 착지 shell(Windows 횡이동 착지)", Kind: KindScript, Category: CatPivot,
		Script: `set -e
if command -v apt-get >/dev/null 2>&1; then apt-get update -qq || true; apt-get install -y ruby-dev build-essential libreadline-dev libedit-dev libssl-dev; fi
gem install evil-winrm --no-document
`},
	// ligolo-ng：TUN 式反向代理（比 SOCKS 更顺手的内网直达）。
	// 资产名 2026-10-30 实测：ligolo-ng_proxy_<ver>_linux_amd64.tar.gz（官方
	// 仓库是 nicocha30/ligolo-ng——猜 fork 名会 404）。
	{Name: "ligolo-ng", Purpose: "TUN 리버스 프록시(내부망 직통/이중 bind)", Kind: KindGitHub, Category: CatPivot,
		Repo: "nicocha30/ligolo-ng", AssetTmpl: "ligolo-ng_proxy_{ver}_linux_{arch}.tar.gz", BinInZip: "proxy"},
	// responder：LLMNR/NBT-NS 毒化（Windows 内网凭据捕获）。GitHub 无 release，
	// Kali/Debian 有 apt 包（上游源码形态是目录，GitHub 配方装不了）。
	{Name: "responder", Purpose: "LLMNR/NBT-NS 포이즈닝(내부망 자격 증명 캡처)", Kind: KindScript, Category: CatCred,
		Script: `set -e
if [ ! -d /opt/Responder/.git ]; then rm -rf /opt/Responder; git clone --depth 1 https://github.com/lgandx/Responder /opt/Responder; fi
python3 -m pip install --break-system-packages -r /opt/Responder/requirements.txt
ln -sf /opt/Responder/Responder.py /usr/local/bin/responder
chmod +x /opt/Responder/Responder.py
`},
	// tcpdump：内网抓包（流量取证/凭据嗅探的证据面）。
	{Name: "tcpdump", Purpose: "네트워크 패킷 캡처(트래픽 포렌식)", Kind: KindApt, Category: CatNetwork,
		Apt: "tcpdump", Dnf: "tcpdump"},
	// pspy：无特权进程监视（发现 cron/服务类权限保持点）。资产名固定
	// pspy64/pspy32（2026-10-30 实测，无版本号、repo 已归档=最后版本不变）。
	{Name: "pspy", Bin: "pspy64", Purpose: "비특권 프로세스 모니터링(권한 유지 지점 발견)", Kind: KindGitHub, Category: CatExploit,
		Repo: "DominicBreuker/pspy", AssetTmpl: "pspy64", Raw: true},
	// linpeas：Linux 提权枚举（后渗透第一脚本的行业标准）。资产实测
	// linpeas_linux_amd64（无扩展名，arch 模板对齐）。
	{Name: "linpeas", Bin: "linpeas", Purpose: "Linux 권한 상승 열거(PEASS 시리즈)", Kind: KindGitHub, Category: CatExploit,
		Repo: "peass-ng/PEASS-ng", AssetTmpl: "linpeas_linux_{arch}", Raw: true},
	// sshuttle：SSH 翻越（把远端网段拉进本机路由表）。
	{Name: "sshuttle", Purpose: "SSH 터널을 통한 원격 서브넷 직접 연결(라우팅 레벨 pivot)", Kind: KindApt, Category: CatPivot,
		Apt: "sshuttle", Dnf: "sshuttle"},

	// notify：外带/回连数据接收（DNS/HTTP/TLS 多种通道）。
	{Name: "notify", Purpose: "외부 반출 데이터 수신(DNS/HTTP/TLS 다중 채널)", Kind: KindGitHub, Category: CatOOB,
		Repo: "projectdiscovery/notify", AssetTmpl: "notify_{ver}_linux_{arch}.zip"},
	// interactsh-client：OOB 交互式探测的客户端（配合 nuclei 的 oob 模板）。
	{Name: "interactsh-client", Bin: "interactsh-client", Purpose: "OOB 콜백 클라이언트(nuclei의 oob 템플릿과 함께 사용)", Kind: KindGitHub, Category: CatOOB,
		Repo: "projectdiscovery/interactsh", AssetTmpl: "interactsh-client_{ver}_linux_{arch}.zip"},
	// netexec：SMB/Windows 协议横移（CrackMapExec 的现代替代）。
	// 注意（2026-11 实测）：NetExec 商业化后把 PyPI 上的发行文件全部撤下
	// （/simple/netexec 404），pip 配方必失败——体检会如实显示缺失；
	// 需要时从 https://github.com/Pennyw0rth/NetExec 源码安装（uv/pipx + git）。
	{Name: "netexec", Bin: "netexec", Purpose: "SMB/WinRM 횡적 이동 및 자격 증명 스프레이(최신 CrackMapExec; PyPI에서 패키지 철회됨, 소스 설치 필요)", Kind: KindScript, Category: CatCred,
		Script: `set -e
python3 -m pip install --break-system-packages "git+https://github.com/Pennyw0rth/NetExec.git"
`},
	// semgrep：SAST 规则扫描（对下载到的源码做规则匹配）。
	{Name: "semgrep", Purpose: "소스 코드 정적 규칙 스캔(SAST)", Kind: KindPip, Category: CatCode, Pip: "semgrep"},
	// pwntools：漏洞利用脚本框架（agent 写 exploit 时用）。
	{Name: "pwntools", Bin: "pwn", Purpose: "취약점 익스플로잇 스크립트 프레임워크(exploit 작성용)", Kind: KindPip, Category: CatExploit, Pip: "pwntools"},

	// ── 中间件协议专项 (2026-10-22 调研新增) ──────────────────────────
	//
	// 依据：近 30 天 NVD 上 CVSS≥9.0 的高危漏洞，中间件占比很大
	// （apache/http_server、apache/cxf、mariadb、rabbitmq_server、
	// moquette(MQTT)、gitlab、splunk、f5/big-ip、fortinet/fortimail…），
	// 而通用扫描器（nmap/nuclei）对这类协议型中间件要么不认、要么只做通用探测。
	//
	// 这些是**协议客户端库**，不是「一键打洞」的利用器：让 Agent 能直接跟中间件
	// 说话——枚举配置、读队列、订阅主题、调管理 API。「怎么打」由 Agent 结合
	// 漏洞情报（search_vulns / search_recent_critical）决定。
	//
	// 包名全部经 PyPI API 核实存在（2026-10-22）。两个易踩的坑：
	//   - MQTT 的包名是 **paho-mqtt**（不是 paho——后者在 PyPI 上不存在，
	//     同名近似包是供应链投毒的常见入口）；
	//   - PostgreSQL 驱动要用 **psycopg2-binary**（psycopg2 是纯 sdist，
	//     一键安装会退化成源码编译，很多机器上直接失败）。

	// MQTT：broker 枚举、主题订阅/发布。
	{Name: "gmqtt", Purpose: "MQTT 프로토콜 클라이언트(broker 열거/구독/발행)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "gmqtt", Detect: "python:gmqtt"},
	{Name: "paho-mqtt", Purpose: "MQTT 프로토콜 클라이언트(스크립트용, v3.1.1/v5 지원)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "paho-mqtt", Detect: "python:paho"},
	// 消息队列：AMQP / Kafka / 多协议。
	{Name: "pika", Purpose: "RabbitMQ AMQP 프로토콜 클라이언트(큐 읽기/전송)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pika", Detect: "python:pika"},
	{Name: "amqpstorm", Purpose: "RabbitMQ 관리 API + AMQP 클라이언트", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "amqpstorm", Detect: "python:amqpstorm"},
	{Name: "confluent-kafka", Purpose: "Kafka 프로토콜 클라이언트(topic/컨슈머 그룹 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "confluent-kafka", Detect: "python:confluent_kafka"},
	{Name: "kombu", Purpose: "멀티 프로토콜 메시지 큐 클라이언트(AMQP/Redis/SQS 등)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "kombu", Detect: "python:kombu"},
	// 数据库协议：直连枚举与数据读取。
	{Name: "pymongo", Purpose: "MongoDB 프로토콜 클라이언트(데이터베이스 열거/컬렉션 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pymongo", Detect: "python:pymongo"},
	{Name: "pymysql", Purpose: "MySQL 프로토콜 클라이언트(데이터베이스 열거/테이블 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pymysql", Detect: "python:pymysql"},
	{Name: "psycopg2-binary", Purpose: "PostgreSQL 프로토콜 클라이언트(DB 열거/테이블 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "psycopg2-binary", Detect: "python:psycopg2"},
	{Name: "redis-py", Bin: "redis", Purpose: "Redis 프로토콜 클라이언트(키 열거/설정 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "redis", Detect: "python:redis"},
	// SOAP/XML 中间件：Apache CXF 之类 SOAP 服务的协议客户端。
	{Name: "zeep", Purpose: "SOAP 클라이언트(WSDL 열거/인터페이스 호출, CXF 등 지원)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "zeep", Detect: "python:zeep"},
	// 代码托管平台：GitLab 的 REST/GraphQL API。
	{Name: "python-gitlab", Purpose: "GitLab API 클라이언트(프로젝트/사용자/파이프라인 열거)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "python-gitlab", Detect: "python:gitlab"},
	// 网络设备：交换机/路由器的 CLI 交互与自动化。
	{Name: "netmiko", Purpose: "네트워크 장비 CLI 상호작용(다중 제조사 SSH)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "netmiko", Detect: "python:netmiko"},
	{Name: "napalm", Purpose: "다중 벤더 네트워크 장비 자동화(설정/라우팅 테이블 수집)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "napalm", Detect: "python:napalm"},
	// 日志/SIEM：Splunk 的 REST API。
	{Name: "splunk-sdk", Purpose: "Splunk API 클라이언트(검색/열거)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "splunk-sdk", Detect: "python:splunklib"},

	{Name: "msfconsole", Purpose: "Metasploit 프레임워크(exploit/encoder)", Kind: KindScript, Category: CatExploit,
		Script: `set -e
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /tmp/msfinstall https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb
chmod +x /tmp/msfinstall
/tmp/msfinstall
`},
}

// normalize 补齐派生字段并做路径探测。
func normalize(t Tool) Tool {
	if t.Bin == "" {
		t.Bin = t.Name
	}
	t.ID = t.Bin
	if t.BinInZip == "" {
		t.BinInZip = t.Bin
	}
	t.Installable = t.Kind != KindManual
	return t
}

// humanInstall 给缺失项生成人类可读的安装提示(没有配方时回落到系统包名)。
func humanInstall(t Tool) string {
	switch t.Kind {
	case KindApt:
		return "apt install " + t.Apt
	case KindGitHub:
		return "GitHub Release: https://github.com/" + t.Repo + "/releases"
	case KindPip:
		return "pip install " + t.Pip
	case KindScript:
		return "원클릭 스크립트 설치(git clone / 다운로드 및 압축 해제 / gem 등)"
	}
	if t.Install != "" {
		return t.Install
	}
	return ""
}

// Catalog 返回目录的副本(含派生字段,未探测可用性)。
func Catalog() []Tool {
	out := make([]Tool, len(catalog))
	for i, t := range catalog {
		out[i] = normalize(t)
	}
	return out
}

// Lookup 按 id 取配方;ok=false 表示不在白名单内——这是特权助手唯一的
// 输入校验依据:凡是这里查不到的 id 一律拒绝执行。
func Lookup(id string) (Tool, bool) {
	for _, t := range catalog {
		n := normalize(t)
		if n.ID == id {
			return n, true
		}
	}
	return Tool{}, false
}

// AvailableInPath 该工具当前是否可用。优先按 Detect 判定（文件/目录/Python 模块），
// 否则走 PATH 查找。
//
// Detect 支持多候选前缀 "any:"，逗号分隔，任一命中即可用（不同发行版同一工具的
// 命令名不一致时用：ImageMagick 7 是 magick、Debian 6.x 只有 convert）。
func (t Tool) AvailableInPath() bool {
	if t.Detect != "" {
		if rest, ok := strings.CutPrefix(t.Detect, "any:"); ok {
			for _, cand := range strings.Split(rest, ",") {
				cand = strings.TrimSpace(cand)
				if cand == "" {
					continue
				}
				if detectOne(cand) {
					return true
				}
			}
			return false
		}
		return detectOne(t.Detect)
	}
	_, err := exec.LookPath(t.Bin)
	return err == nil
}

// detectOne 判断单个探测表达式（path:/dir:/python:）。
func detectOne(detect string) bool {
	kind, target, ok := strings.Cut(detect, ":")
	if !ok || target == "" {
		return false
	}
	switch kind {
	case "path", "dir":
		_, err := os.Stat(target)
		return err == nil
	case "python":
		return pythonModuleAvailable(target)
	}
	return false
}

// pythonModuleAvailable 用 python3 -c import 探测纯库是否可用。
// 纯库没有 PATH 入口，exec.LookPath 永远找不到它们；逐条 fork 的成本用 60s
// 缓存摊薄（体检页/提示词注入会反复调用 Inventory）。
var (
	pythonProbeMu    sync.Mutex
	pythonProbeCache = map[string]pythonProbeEntry{}
)

type pythonProbeEntry struct {
	ok      bool
	expires time.Time
}

func pythonModuleAvailable(module string) bool {
	pythonProbeMu.Lock()
	defer pythonProbeMu.Unlock()
	if e, ok := pythonProbeCache[module]; ok && time.Now().Before(e.expires) {
		return e.ok
	}
	py, err := exec.LookPath("python3")
	if err != nil {
		return false
	}
	code := "import importlib.util,sys;sys.exit(0 if importlib.util.find_spec(" + strconv.Quote(module) + ") else 1)"
	err = exec.Command(py, "-c", code).Run()
	ok := err == nil
	pythonProbeCache[module] = pythonProbeEntry{ok: ok, expires: time.Now().Add(60 * time.Second)}
	return ok
}

// Inventory 探测全部目录项(顺序与 catalog 一致)。
func Inventory() []Tool {
	out := make([]Tool, len(catalog))
	for i, t := range catalog {
		n := normalize(t)
		n.Available = false
		if n.AvailableInPath() {
			n.Available = true
			n.Install = ""
		} else {
			n.Install = humanInstall(n)
		}
		out[i] = n
	}
	return out
}

// Summary 注入 graph_overview / API 的紧凑形态:
// available 是可直接调用的二进制名清单;missing 带安装提示;
// hint 给模型一句话用法约定。
//
// available 里每项都带**用途**（"name: 用途"），不只给名字。
// 理由很实际：目录里现在有 30+ 个工具，模型只看到名字（chisel / dalfox /
// feroxbuster…）根本判断不出该在什么场景调哪一个，只能瞎试或者干脆不用。
// 带上用途后"派意图选手段以家底为准"才真正成立。
func Summary() map[string]any {
	inv := Inventory()
	avail := make([]string, 0, len(inv))
	missing := make([]string, 0, len(inv))
	for _, t := range inv {
		if t.Available {
			if t.Purpose != "" {
				avail = append(avail, t.Bin+": "+t.Purpose)
			} else {
				avail = append(avail, t.Bin)
			}
		} else {
			// 缺失项只给名字——安装提示是给人看的（宿主环境页），模型既不能装
			// 也不需要知道怎么装，给它 27 条安装命令只是每轮都在烧上下文。
			missing = append(missing, t.Name)
		}
	}
	return map[string]any{
		"available": avail,
		"missing":   missing,
		"hint":      "available은 로컬 PATH에서 Bash를 통해 직접 호출할 수 있는 도구이며, 형식은 「명령 이름: 용도」입니다 — 의도에 맞춰 수단을 고를 때는 이름만 보고 고르지 말고 용도에 따라 고르세요; missing은 이 머신에 없는 도구이므로 존재한다고 추측하지 마세요. 누락된 도구가 필요할 때는 의도/요약에서 사용자에게 설치 명령을 안내하고, 직접 설치하지 마세요.",
	}
}

// SummaryText 纯文本形态（提示词注入用）：一行一个可用工具，带用途。
//
// 只列【可用】的：缺失的工具模型既不能调，也不该在提示里占位置（一次
// worker 运行的 system prompt 里放几十条「未安装」纯属浪费上下文）。
// 用途必须带上——只给名字的话模型判断不出该在什么场景调哪个
// （chisel / dalfox / feroxbuster 这类尤其明显）。
//
// 曾经这个函数定义了却没有调用方：工具清单只进了 planner 的唤醒提示，
// 而真正动手的 worker 看不到它——于是新装的一批工具一次都没被用起来。
func SummaryText() string {
	var b strings.Builder
	avail := 0
	for _, t := range Inventory() {
		if !t.Available {
			continue
		}
		avail++
		if t.Purpose != "" {
			b.WriteString("✓ " + t.Bin + " —— " + t.Purpose + "\n")
		} else {
			b.WriteString("✓ " + t.Bin + "\n")
		}
	}
	if avail == 0 {
		return ""
	}
	return "사용 가능한 도구 " + strconv.Itoa(avail) + " 개(모두 로컬 PATH에서 Bash를 통해 직접 호출 가능한 명령):\n" + b.String() +
		"\n작업 전에 이 도구들이 문제를 직접 해결할 수 있는지 먼저 생각하라—python3로 바퀴를 처음부터 만들지 마라," +
		"어떤 도구의 이름을 모른다고 해서 무시하지도 마세요. 정말로 로컬에 없는 도구가 필요할 때는," +
		"의도/요약에 무엇을 설치해야 하는지 명확히 작성하고, 직접 설치하지 마세요."
}

// Arch 归一化为 Release 资产里用的架构名。
func Arch() string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	default:
		return runtime.GOARCH
	}
}

// ArchAlt 返回另一种架构命名：amd64→x86_64、arm64→aarch64。
//
// GitHub 上各项目的资产命名不统一：ProjectDiscovery 系用 amd64/arm64，
// gitleaks/amass 用 x86_64/aarch64，chisel 的部分资产用 x86/arm。
// 模板里用 {arch}/{arch2}/{arch3} 分别对应这三套。
func ArchAlt() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86_64"
	case "arm64":
		return "aarch64"
	default:
		return runtime.GOARCH
	}
}

// ArchShort 返回更短的架构命名：amd64→x86、arm64→arm。
func ArchShort() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x86"
	case "arm64":
		return "arm"
	default:
		return runtime.GOARCH
	}
}

// ArchLong 返回 trivy 用的命名：amd64→64bit、arm64→ARM64、386→32bit。
func ArchLong() string {
	switch runtime.GOARCH {
	case "amd64":
		return "64bit"
	case "arm64":
		return "ARM64"
	case "386":
		return "32bit"
	default:
		return runtime.GOARCH
	}
}

// ArchX64 返回 gitleaks 用的命名：amd64→x64、arm64→arm64。
//
// 这是第四套命名——实测 gitleaks 的资产是 gitleaks_8.30.1_linux_x64.tar.gz
// 与 ..._linux_arm64.tar.gz，即 amd64 叫 x64、arm64 叫 arm64。
func ArchX64() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	default:
		return runtime.GOARCH
	}
}
