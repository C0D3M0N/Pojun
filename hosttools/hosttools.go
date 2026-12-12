// Package hosttools: 호스트 도구 검사 + 설치 레시피.
//
// 바이너리 배포 형태에서는 POJUN이 운영체제에서 직접 실행되므로, 호스트에 어떤 침투 도구가 설치되어 있든,
// worker가 Bash 도구를 통해 무엇을 직접 호출할 수 있는지. 여기서는 exec.LookPath로 하나를 탐지한다
// 자주 쓰는 도구 목록(사용 가능/누락+설치 안내), graph_overview를 주입해 모델이 의도를 할당할 때
// 자산 현황을 파악하고 /api/tools/inventory를 통해 프런트엔드에 노출해 표시합니다.
//
// 동일한 목록이 「원클릭 설치」를 함께 구동합니다: 각 도구에는 Kind + 레시피(apt 패키지명 /
// GitHub Release 자산 템플릿 / pip 패키지 / 수동 전용), 특권 도우미 pojun-hostd가 ...에 따라
// 레시피 실행. **점검 목록과 설치 프로그램이 이 하나의 catalog를 공유**하며, "페이지에 나열됨,"은 존재하지 않습니다.
// "설치 프로그램은 설치하지 않음"의 드리프트.
//
// LookPath는 PATH만 스캔하며, 1회 마이크로초 수준이라 캐시가 필요 없다.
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

// init은 패키지 로드 시 PATH를 보충하여 exec.LookPath가 Homebrew / usr/local/bin을 찾을 수 있게 합니다
// 등 일반적인 설치 디렉터리의 도구(macOS LaunchAgent / SSH 비대화형 시작에는 /usr/bin:/bin 등만).
func init() {
	augmentPATH()
}

// augmentPATH는 일반적인 설치 디렉터리를 프로세스 PATH에 추가한다. 멱등: 이미 PATH에 있는 것은 중복하지 않음.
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

// Kind 설치 방식. manual = 공식은 대화형 설치 프로그램만 제공하며 원클릭은 제공하지 않음.
type Kind string

const (
	KindApt    Kind = "apt"    // 시스템 패키지 관리자(apt/dnf)
	KindGitHub Kind = "github" // GitHub Release 단일 파일
	KindPip    Kind = "pip"    // pip / pipx
	KindScript Kind = "script" // 디렉터리 내 고정 설치 스크립트(git clone / 다운로드 및 압축 해제 / gem 등)
	KindManual Kind = "manual" // 원클릭 설치를 제공하지 않습니다
)

// Category는 공격 표면 분류입니다. Kind는「어떻게 설치하는지」, Category는「무엇에 어디에 쓰는지」를 말합니다—
// 디렉터리에 도구 39개가 있는데, 한 장의 표로 평면 나열하면 보기 힘들다: 사용자가 답해야 하는 것은 「Web 쪽에 내가 가진 녀석들이 무엇인가」,
// 「총 39행」이 아니다. 페이지에서는 Category별로 그룹화되며 모델 측 목록은 영향을 받지 않는다.
type Category string

const (
	CatNetwork Category = "network" // 포트 스캔/연결성/기본 네트워크
	CatWeb     Category = "web"     // Web 측 탐지, 브루트포스, 스캔
	CatDNS     Category = "dns"     // 자산 매핑 및 도메인 열거
	CatCred    Category = "cred"    // 온라인 브루트포스, 오프라인 크래킹, 횡적 이동
	CatCode    Category = "code"    // 소스 코드/키 유출, 코드 감사
	CatPivot   Category = "pivot"   // 내부망 터널링, 프록시 포워딩
	CatOOB     Category = "oob"     // 대역 외 채널, 알림
	CatExploit Category = "exploit" // 프레임워크 및 바이너리 익스플로잇
	// CatMobile 모바일 리버싱(v0.6): APK 언패킹/디컴파일/리패키징/동적 Hook.
	// 블랙/그레이 마켓 배포는 흔히 APK/설치 패키지 하나만 제공하므로, Web 외의 이 측면은 스스로 분석할 수 있어야 한다.
	CatMobile   Category = "mobile"   // 모바일 리버싱(APK/Android)
	CatMaterial Category = "material" // 사전, 코퍼스
	CatRuntime  Category = "runtime"  // 스크립트, 인증서, HTTP 등 기본 기능
	// CatMiddleware는 미들웨어 프로토콜 전용 도구입니다.
	//
	// 왜 별도 분류인가(2026-10-22 조사): 최근 30일 NVD의 CVSS≥9.0 고위험
	// 취약점에서 미들웨어가 큰 부분을 차지함——apache/http_server, apache/cxf(SOAP),
	// mariadb、rabbitmq_server、moquette(MQTT)、gitlab、splunk、f5/big-ip、
	// fortinet/fortimail… 반면 범용 스캐너(nmap/nuclei)는 이러한 **프로토콜형** 미들웨어에
	// 인식하지 않거나, 범용 프로브만 수행합니다.
	//
	// 여기서의 도구는 **프로토콜 클라이언트 라이브러리**입니다—'원클릭 뚫기'식 취약점 익스플로잇이 아니라
	// Agent가 미들웨어와 직접 통신 가능: 설정 열거, 큐 읽기, 토픽 구독, 관리 API 호출.
	// '어떻게 공격할지'는 여전히 Agent가 취약점 정보를 결합해 결정합니다.
	CatMiddleware Category = "middleware" // 미들웨어 프로토콜 전용(MQTT/AMQP/DB/SOAP/장치 등)
)

// categoryOrder는 페이지의 그룹 순서를 결정—공격 흐름에 따라 정렬: 먼저 공격 표면(네트워크/DNS) 파악→
// 추가 공격(Web/자격 증명) → 심화(코드/익스플로잇) → 보조(터널/유출/자료/범용).
var categoryOrder = []Category{
	CatNetwork, CatDNS, CatWeb, CatCred, CatCode,
	CatExploit, CatMobile, CatMiddleware, CatPivot, CatOOB, CatMaterial, CatRuntime,
}

// CategoryLabel 분류의 중국어 라벨(페이지 표시).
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

// Tool 점검 결과 1건 + 설치 레시피.
type Tool struct {
	ID   string `json:"id"`   // 안정 식별자(Bin과 동일)
	Name string `json:"name"` // 도구 이름(표시용)
	Bin  string `json:"bin"`  // PATH에서 탐지하는 바이너리 이름

	Available   bool     `json:"available"`
	Installable bool     `json:"installable"`       // 원클릭 설치 가능?
	Purpose     string   `json:"purpose"`           // 용도(모델에게 보여줌)
	Install     string   `json:"install,omitempty"` // 누락 시 표시되는 설치 안내
	Kind        Kind     `json:"kind"`
	Category    Category `json:"category"` // 공격 표면 분류(페이지 그룹화용)

	// kind=apt: 각 패키지 관리자별 패키지 이름
	Apt string `json:"-"`
	Dnf string `json:"-"`

	// kind=github: owner/repo + 자산명 템플릿({ver}에는 v 없음, {arch} = amd64|arm64)
	// + 압축 패키지 내 바이너리 이름(비어 있으면 = Bin과 동일한 이름).
	// AssetTmpl은 "후보1||후보2" 다중 후보를 지원: 404 시 순차 시도(업스트림 자산 명명에 따라
	// 버전/아키텍처가 바뀐 도구용. 예: feroxbuster v2.14부터 arm64는 .zip만 배포).
	Repo      string `json:"-"`
	AssetTmpl string `json:"-"`
	BinInZip  string `json:"-"`

	// kind=pip
	Pip string `json:"-"`

	// kind=script: 고정 설치 스크립트(catalog에서 관리하며 사용자 입력을 받지 않음). 호스트 어시스턴트용
	// /bin/sh -c 실행; 스크립트에서는 보통 git clone, 다운로드/압축 해제, gem/pip 설치 및 심볼릭 링크를 수행한다.
	Script string `json:"-"`

	// Detect는 비 PATH 도구의 가용성 탐지 방식을 지정합니다:
	//   path:/opt/xxx       파일이 존재하면 사용 가능
	//   dir:/opt/SecLists   디렉터리가 존재하면 사용 가능
	//   python:module       python3에서 해당 모듈을 import할 수 있으면 사용 가능(순수 라이브러리)
	// 비어 있으면 Bin 기준으로 exec.LookPath를 사용합니다.
	Detect string `json:"-"`

	// Raw는 GitHub Release 자산 자체가 단일 파일임을 의미합니다(zip/tar/gz 아님),
	// 예: pspy64 / linpeas_linux_amd64 / ysoserial-all.jar.
	Raw bool `json:"-"`

	// DestPath는 설치 대상 절대 경로입니다. 비어 있으면 /usr/local/bin/<Bin>에 설치합니다.
	// jar/Windows exe 등 bin 디렉터리에 두기에 적합하지 않은 자산에 사용합니다.
	DestPath string `json:"-"`

	// PipLibrary는 이 pip 패키지가 **순수 라이브러리**(명령줄 진입점 없음)임을 표시합니다.
	//
	// 이 구분이 왜 필요한가(2026-10-22 실측): pipx는 'CLI 진입점이 있는 애플리케이션'만 설치할 수 있습니다,
	// 순수 라이브러리를 설치하면 바로 실패하고 다음을 보고합니다:
	//
	//	No apps associated with package gmqtt or its dependencies. If you are
	//	attempting to install a library, pipx should not be used.
	//
	// 미들웨어 프로토콜 도구(gmqtt/pika/pymongo/zeep…)는 모두 순수 라이브러리입니다 — 이것들은 Agent에게
	// 스크립트에서 import하는 것이며, 명령줄 도구가 아닙니다. 설치하려면 반드시 pip를 사용해야 합니다.
	//
	// 기존에 CLI가 있는 것들(wafw00f/netexec/semgrep/pwntools)은 계속 pipx로:
	// 격리 환경은 시스템 Python을 오염시키지 않으므로 바로 우리가 원하는 것입니다.
	PipLibrary bool `json:"-"`
}

// catalog는 자주 쓰는 침투 도구 카탈로그. 설치 방식은 '자체 포함'을 우선: GitHub Release를 사용할 수 있으면
// 단일 파일이면 go install에 의존하지 않습니다(호스트에 Go 툴체인이 없을 수 있음).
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
	// nodejs는 npx까지 함께 설치: MCP에서 `npx @playwright/mcp`로 browser 서버를 시작하고,
	// 머신에 node가 없으면 그 MCP는 영원히 연결할 수 없음(실측상 매번 worker 시작 시 보고
	// "npx: executable file not found in $PATH"）。
	{Name: "nodejs", Bin: "node", Purpose: "Node 런타임(npx 함께 설치, MCP 서버용)", Kind: KindApt, Category: CatRuntime, Apt: "nodejs", Dnf: "nodejs"},

	{Name: "nuclei", Purpose: "템플릿 기반 취약점 스캔(취약점 인텔리전스 연동)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/nuclei", AssetTmpl: "nuclei_{ver}_linux_{arch}.zip"},
	{Name: "httpx", Purpose: "Web 생존/지문 일괄 탐지(projectdiscovery 버전)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/httpx", AssetTmpl: "httpx_{ver}_linux_{arch}.zip"},
	{Name: "subfinder", Purpose: "하위 도메인 열거", Kind: KindGitHub, Category: CatDNS,
		Repo: "projectdiscovery/subfinder", AssetTmpl: "subfinder_{ver}_linux_{arch}.zip"},
	// ProjectDiscovery 계열의 나머지 세 가지: naabu(포트 스캔), dnsx(DNS 확인/브루트포스),
	// katana(크롤러), tlsx(TLS 인증서 탐지). 자산 명명은 위 세 가지와 동형입니다
	// ({tool}_{ver}_linux_{arch}.zip), 그래서 AssetTmpl 템플릿 하나면 충분합니다.
	{Name: "naabu", Purpose: "빠른 포트 스캔(httpx 연동 생존 필터링)", Kind: KindGitHub, Category: CatNetwork,
		Repo: "projectdiscovery/naabu", AssetTmpl: "naabu_{ver}_linux_{arch}.zip"},
	{Name: "dnsx", Purpose: "DNS 해석/브루트포스/레코드 추출", Kind: KindGitHub, Category: CatDNS,
		Repo: "projectdiscovery/dnsx", AssetTmpl: "dnsx_{ver}_linux_{arch}.zip"},
	{Name: "katana", Purpose: "Web 크롤러(심층 경로 및 파라미터 크롤링)", Kind: KindGitHub, Category: CatWeb,
		Repo: "projectdiscovery/katana", AssetTmpl: "katana_{ver}_linux_{arch}.zip"},
	{Name: "tlsx", Purpose: "TLS 인증서 정보 추출(인증서/ SAN / 만료)", Kind: KindGitHub, Category: CatNetwork,
		Repo: "projectdiscovery/tlsx", AssetTmpl: "tlsx_{ver}_linux_{arch}.zip"},

	// ── 모바일 리버싱(v0.6): 정적 체인(apktool/aapt/jadx) + 동적 체인(adb/frida/objection) ──
	// 서버에 실기기가 없을 때 동적 체인은 '기기가 있으면 adb 직접 연결, 없으면 정적+트래픽 시뮬레이션' 방식으로 사용합니다.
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
	// wedecode는 GPL-3.0 외부 도구: 독립 명령으로만 호출되며 메인 프로그램에 링크되지 않음;
	// 설치 시 npm 업스트림에서 바로 가져오며, 사용자는 해당 라이선스를 준수해야 합니다.
	{Name: "wedecode", Bin: "wedecode", Purpose: "미니프로그램 고품질 언패킹(WXML/WXS/WASM/4.x; GPL-3.0 외부 도구)", Kind: KindScript, Category: CatMobile,
		Script: `set -e
command -v npm >/dev/null 2>&1 || { echo "wedecode: Node/npm 필요" >&2; exit 1; }
npm install -g wedecode@0.10.6
`},
	{Name: "frida", Bin: "frida", Purpose: "동적 Hook(SSL pinning/암호화/리스크 제어 우회)", Kind: KindPip, Category: CatMobile, Pip: "frida-tools"},
	{Name: "objection", Purpose: "Frida 래퍼: 원클릭 pinning/root 감지 우회", Kind: KindPip, Category: CatMobile, Pip: "objection"},

	{Name: "wafw00f", Purpose: "WAF 식별", Kind: KindPip, Category: CatWeb, Pip: "wafw00f"},
	// impacket: SMB/NTLM/티켓 도구 모음(smbexec/wmiexec/secretsdump 등).
	// 주의(2026-11 실측): apt의 python3-impacket은 Kali만 examples 명령을 제공하며,
	// Debian은 라이브러리만 있음; PyPI의 wheel/sdist는 0.11이든 0.12+든 명령을 등록하지 않는다.
	// 따라서 검사는 impacket-smbexec 명령을 기준으로 합니다; 없으면 아래 Install 레시피에 따라 이미 설치된
	// 패키지의 examples 디렉터리에 래퍼 생성(Docker 이미지 빌드 시 이미 자동 수행).
	{Name: "impacket", Bin: "impacket-smbexec", Purpose: "SMB/NTLM 프로토콜 도구 모음(smbexec/wmiexec/secretsdump 등)", Kind: KindScript, Category: CatCred,
		Script: `set -e
python3 -m pip install --break-system-packages impacket
EX=$(python3 -c 'import impacket,os;print(os.path.join(os.path.dirname(impacket.__file__),"examples"))')
for f in "$EX"/*.py; do b=$(basename "$f" .py); printf '#!/bin/sh\nexec python3 "%s/%s.py" "$@"\n' "$EX" "$b" > "/usr/local/bin/impacket-$b"; chmod +x "/usr/local/bin/impacket-$b"; done
ln -sfn "$EX" /opt/impacket-examples
ln -sf /usr/local/bin/smbexec.py /usr/local/bin/impacket-smbexec
for b in psexec wmiexec secretsdump atexec smbclient; do [ -f "/usr/local/bin/$b.py" ] && ln -sf "/usr/local/bin/$b.py" "/usr/local/bin/impacket-$b"; done
`},
	// AD 고급(v0.7): 인증서 서비스, BloodHound 수집, LDAP 열거 및 암호 스프레이 사전 준비.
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
	// SecLists는 가장 큰 범용 사전 집합(디렉터리 브루트포스/파라미터 fuzz용 코퍼스)이다. apt 저장소에는 없음
	// 안정적인 패키지 이름, GitHub에서만 클론 가능; 검사는 디렉터리 존재 여부로 판정.
	{Name: "seclists", Purpose: "범용 사전 세트(디렉터리/파라미터/사용자명 브루트포스 코퍼스)", Kind: KindScript, Category: CatMaterial,
		Detect: "dir:/opt/SecLists",
		Script: `set -e
if [ ! -d /opt/SecLists/.git ]; then rm -rf /opt/SecLists; git clone --depth 1 https://github.com/danielmiessler/SecLists.git /opt/SecLists; fi
`},

	// ── 자산 명명이 위와 다른 프로젝트 ──
	// 각 프로젝트의 release 자산 이름 규칙이 매우 제각각입니다(아키텍처가 앞/뒤, 버전에 v 포함 여부,
	// 확장자 .zip/.tar.gz/.gz), 따라서 템플릿은 실측 자산명에 따라 하나씩 작성해야 합니다.
	// 이 자산 이름은 모두 2026-10에 GitHub API를 실제로 테스트해 얻은 것이며, 추측한 것이 아닙니다.

	// gitleaks: 자산 이름은 x86_64가 아닌 x64를 사용하며, .tar.gz입니다.
	{Name: "gitleaks", Purpose: "코드/설정 내 비밀 키 스캔(하드코딩 자격 증명 탐지)", Kind: KindGitHub, Category: CatCode,
		Repo: "gitleaks/gitleaks", AssetTmpl: "gitleaks_{ver}_linux_{arch4}.tar.gz"},
	// ── v0.7 무기고 보완: Web 고급 / 익스플로잇 / 클라우드 네이티브 / 정찰 ──
	// 일괄 manual 사용(공식 주소 첨부): 이 프로젝트들의 release 자산 이름이 비표준이라 원클릭 레시피를 하드코딩
	// 버전을 잘못 설치하기 쉽다; 먼저 '자산 현황 가시성 + 설치 경로 명확성'을 보장하고, 이후 각 레시피를 수동으로 하나씩 검증한다.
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
	// chisel: 내부망 관통/터널 도구(SOCKS 터널, 리버스 터널 모두 이것에 의존).
	{Name: "chisel", Purpose: "내부망 관통 및 터널링(TCP/UDP/SOCKS 터널)", Kind: KindGitHub, Category: CatPivot,
		Repo: "jpillora/chisel", AssetTmpl: "chisel_{ver}_linux_{arch}.gz"},
	// amass: 서브도메인 열거(OWASP). 자산 이름에는 **버전 번호가 없으므로** 템플릿에 {ver}를 넣지 않는다.
	{Name: "amass", Purpose: "서브도메인 열거(OWASP, 능동+수동 리졸빙)", Kind: KindGitHub, Category: CatDNS,
		Repo: "OWASP/Amass", AssetTmpl: "amass_linux_{arch}.tar.gz"},
	// dalfox: XSS 스캔 및 익스플로잇. 자산 이름은 v 접두사, 아키텍처는 x86_64/aarch64.
	{Name: "dalfox", Purpose: "XSS 스캔 및 활용(반사형/저장형/DOM)", Kind: KindGitHub, Category: CatWeb,
		Repo: "hahwul/dalfox", AssetTmpl: "dalfox-{verv}-linux-{arch2}.tar.gz"},
	// feroxbuster: 디렉터리/파일 브루트포스(Rust판 gobuster 대체).
	// 자산 이름은 **아키텍처가 먼저**이며, amd64는 x86_64, arm64는 aarch64를 사용합니다;
	// v2.14부터 arm64는 .zip만 배포(amd64는 두 가지 모두 있음) — 자산 이름은 ||로 여러 후보를 구분,
	// 다운로드 측 404 시 순서대로 시도합니다(hostd와 install.sh의 테이블 기반 구현 모두 이 의미를 구현).
	{Name: "feroxbuster", Purpose: "디렉터리/파일 브루트포스(Rust 버전, 멀티스레드 및 재귀 지원)", Kind: KindGitHub, Category: CatWeb,
		Repo: "epi052/feroxbuster", AssetTmpl: "{arch2}-linux-feroxbuster.zip||{arch2}-linux-feroxbuster.tar.gz"},
	// ── 레드팀 포스트 익스플로잇 보완(2026-10-30): 권한 유지/측면 이동/터널/자격 증명 ──
	// socat: nc의 만능 대체(양방향 파이프, TLS, 포워딩), 리버스 셸 안정화의 표준.
	{Name: "socat", Purpose: "다목적 네트워크 릴레이(리버스 shell 안정화/포트 포워딩)", Kind: KindApt, Category: CatPivot,
		Apt: "socat", Dnf: "socat"},
	// proxychains4: 임의의 TCP 도구를 SOCKS 터널로 통과시킵니다(chisel/ligolo 터널 포트와 함께).
	{Name: "proxychains4", Bin: "proxychains4", Purpose: "임의 TCP 도구, SOCKS 프록시(터널 출구) 경유", Kind: KindApt, Category: CatPivot,
		Apt: "proxychains4", Dnf: "proxychains-ng"},
	// evil-winrm: Windows 대상 WinRM으로 셸을 확보합니다(횡적 이동의 표준 거점).
	// GitHub release에는 소스만 있고(바이너리 없음), Kali/Debian은 apt 패키지를 사용합니다.
	{Name: "evil-winrm", Purpose: "WinRM 착지 shell(Windows 횡이동 착지)", Kind: KindScript, Category: CatPivot,
		Script: `set -e
if command -v apt-get >/dev/null 2>&1; then apt-get update -qq || true; apt-get install -y ruby-dev build-essential libreadline-dev libedit-dev libssl-dev; fi
gem install evil-winrm --no-document
`},
	// ligolo-ng: TUN 방식 리버스 프록시(SOCKS보다 더 편한 내부망 직행).
	// 자산명 2026-10-30 실측: ligolo-ng_proxy_<ver>_linux_amd64.tar.gz(공식
	// 저장소는 nicocha30/ligolo-ng입니다——fork 이름을 추측하면 404가 납니다）。
	{Name: "ligolo-ng", Purpose: "TUN 리버스 프록시(내부망 직통/이중 bind)", Kind: KindGitHub, Category: CatPivot,
		Repo: "nicocha30/ligolo-ng", AssetTmpl: "ligolo-ng_proxy_{ver}_linux_{arch}.tar.gz", BinInZip: "proxy"},
	// responder: LLMNR/NBT-NS 포이즈닝(Windows 내부망 자격 증명 캡처). GitHub에 release 없음,
	// Kali/Debian에는 apt 패키지가 있음(업스트림 소스 형태는 디렉터리라 GitHub 레시피로는 설치 불가).
	{Name: "responder", Purpose: "LLMNR/NBT-NS 포이즈닝(내부망 자격 증명 캡처)", Kind: KindScript, Category: CatCred,
		Script: `set -e
if [ ! -d /opt/Responder/.git ]; then rm -rf /opt/Responder; git clone --depth 1 https://github.com/lgandx/Responder /opt/Responder; fi
python3 -m pip install --break-system-packages -r /opt/Responder/requirements.txt
ln -sf /opt/Responder/Responder.py /usr/local/bin/responder
chmod +x /opt/Responder/Responder.py
`},
	// tcpdump: 내부망 패킷 캡처(트래픽 포렌식/자격 증명 스니핑의 증거 측면).
	{Name: "tcpdump", Purpose: "네트워크 패킷 캡처(트래픽 포렌식)", Kind: KindApt, Category: CatNetwork,
		Apt: "tcpdump", Dnf: "tcpdump"},
	// pspy: 비특권 프로세스 감시(cron/서비스 유형 권한 유지 지점 발견). 자산명 고정
	// pspy64/pspy32(2026-10-30 실측, 버전 번호 없음, repo 아카이브됨=마지막 버전 그대로).
	{Name: "pspy", Bin: "pspy64", Purpose: "비특권 프로세스 모니터링(권한 유지 지점 발견)", Kind: KindGitHub, Category: CatExploit,
		Repo: "DominicBreuker/pspy", AssetTmpl: "pspy64", Raw: true},
	// linpeas: Linux 권한 상승 열거(후속 침투 첫 스크립트의 업계 표준). 자산 실측
	// linpeas_linux_amd64(확장자 없음, arch 템플릿과 맞춤).
	{Name: "linpeas", Bin: "linpeas", Purpose: "Linux 권한 상승 열거(PEASS 시리즈)", Kind: KindGitHub, Category: CatExploit,
		Repo: "peass-ng/PEASS-ng", AssetTmpl: "linpeas_linux_{arch}", Raw: true},
	// sshuttle: SSH 터널링(원격 네트워크 대역을 로컬 라우팅 테이블로 가져옴).
	{Name: "sshuttle", Purpose: "SSH 터널을 통한 원격 서브넷 직접 연결(라우팅 레벨 pivot)", Kind: KindApt, Category: CatPivot,
		Apt: "sshuttle", Dnf: "sshuttle"},

	// notify: 외부 반출/콜백 데이터 수신(DNS/HTTP/TLS 등 여러 채널).
	{Name: "notify", Purpose: "외부 반출 데이터 수신(DNS/HTTP/TLS 다중 채널)", Kind: KindGitHub, Category: CatOOB,
		Repo: "projectdiscovery/notify", AssetTmpl: "notify_{ver}_linux_{arch}.zip"},
	// interactsh-client: OOB 대화형 탐지 클라이언트(nuclei의 oob 템플릿과 함께 사용).
	{Name: "interactsh-client", Bin: "interactsh-client", Purpose: "OOB 콜백 클라이언트(nuclei의 oob 템플릿과 함께 사용)", Kind: KindGitHub, Category: CatOOB,
		Repo: "projectdiscovery/interactsh", AssetTmpl: "interactsh-client_{ver}_linux_{arch}.zip"},
	// netexec: SMB/Windows 프로토콜 횡적 이동(CrackMapExec의 현대적 대체).
	// 주의(2026-11 실측): NetExec가 상용화된 후 PyPI의 배포 파일을 모두 내렸음
	// (/simple/netexec 404), pip 레시피는 반드시 실패한다——검진은 누락을 사실대로 표시한다;
	// 필요 시 https://github.com/Pennyw0rth/NetExec 소스에서 설치합니다(uv/pipx + git).
	{Name: "netexec", Bin: "netexec", Purpose: "SMB/WinRM 횡적 이동 및 자격 증명 스프레이(최신 CrackMapExec; PyPI에서 패키지 철회됨, 소스 설치 필요)", Kind: KindScript, Category: CatCred,
		Script: `set -e
python3 -m pip install --break-system-packages "git+https://github.com/Pennyw0rth/NetExec.git"
`},
	// semgrep: SAST 규칙 스캔(다운로드한 소스 코드에 규칙 매칭 수행).
	{Name: "semgrep", Purpose: "소스 코드 정적 규칙 스캔(SAST)", Kind: KindPip, Category: CatCode, Pip: "semgrep"},
	// pwntools: 익스플로잇 스크립트 프레임워크 (agent가 exploit을 작성할 때 사용).
	{Name: "pwntools", Bin: "pwn", Purpose: "취약점 익스플로잇 스크립트 프레임워크(exploit 작성용)", Kind: KindPip, Category: CatExploit, Pip: "pwntools"},

	// ── 미들웨어 프로토콜 특별 항목 (2026-10-22 조사 추가) ──────────────────────────
	//
	// 근거: 최근 30일 NVD의 CVSS≥9.0 고위험 취약점 중 미들웨어 비중이 큼
	// （apache/http_server、apache/cxf、mariadb、rabbitmq_server、
	// moquette(MQTT)、gitlab、splunk、f5/big-ip、fortinet/fortimail…），
	// 반면 범용 스캐너(nmap/nuclei)는 이런 프로토콜형 미들웨어를 인식하지 못하거나 범용 탐지만 수행합니다.
	//
	// 이것들은 **프로토콜 클라이언트 라이브러리**이며, '원클릭 홀 펀칭' 익스플로잇 도구가 아닙니다: Agent가 미들웨어와 직접 통신할 수 있게 합니다
	// 말하기 — 구성 열거, 큐 읽기, 주제 구독, 관리 API 호출. 「어떻게 공격할지」는 Agent가 결합하여
	// 취약점 정보(search_vulns / search_recent_critical)가 결정.
	//
	// 패키지명은 모두 PyPI API로 존재를 확인했습니다(2026-10-22). 자주 빠지기 쉬운 함정 두 가지:
	//   - MQTT 패키지 이름은 **paho-mqtt**입니다(paho가 아님 — 후자는 PyPI에 존재하지 않으며,
	//     동명의 유사 패키지는 공급망 오염의 흔한 진입점입니다);
	//   - PostgreSQL 드라이버는 **psycopg2-binary**를 써야 합니다(psycopg2는 순수 sdist,
	//     원클릭 설치가 소스 컴파일로 퇴화되어 많은 머신에서 바로 실패합니다).

	// MQTT: broker 열거, 토픽 구독/발행.
	{Name: "gmqtt", Purpose: "MQTT 프로토콜 클라이언트(broker 열거/구독/발행)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "gmqtt", Detect: "python:gmqtt"},
	{Name: "paho-mqtt", Purpose: "MQTT 프로토콜 클라이언트(스크립트용, v3.1.1/v5 지원)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "paho-mqtt", Detect: "python:paho"},
	// 메시지 큐: AMQP / Kafka / 다중 프로토콜.
	{Name: "pika", Purpose: "RabbitMQ AMQP 프로토콜 클라이언트(큐 읽기/전송)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pika", Detect: "python:pika"},
	{Name: "amqpstorm", Purpose: "RabbitMQ 관리 API + AMQP 클라이언트", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "amqpstorm", Detect: "python:amqpstorm"},
	{Name: "confluent-kafka", Purpose: "Kafka 프로토콜 클라이언트(topic/컨슈머 그룹 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "confluent-kafka", Detect: "python:confluent_kafka"},
	{Name: "kombu", Purpose: "멀티 프로토콜 메시지 큐 클라이언트(AMQP/Redis/SQS 등)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "kombu", Detect: "python:kombu"},
	// 데이터베이스 프로토콜: 직접 연결 열거 및 데이터 읽기.
	{Name: "pymongo", Purpose: "MongoDB 프로토콜 클라이언트(데이터베이스 열거/컬렉션 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pymongo", Detect: "python:pymongo"},
	{Name: "pymysql", Purpose: "MySQL 프로토콜 클라이언트(데이터베이스 열거/테이블 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "pymysql", Detect: "python:pymysql"},
	{Name: "psycopg2-binary", Purpose: "PostgreSQL 프로토콜 클라이언트(DB 열거/테이블 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "psycopg2-binary", Detect: "python:psycopg2"},
	{Name: "redis-py", Bin: "redis", Purpose: "Redis 프로토콜 클라이언트(키 열거/설정 읽기)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "redis", Detect: "python:redis"},
	// SOAP/XML 미들웨어: Apache CXF 같은 SOAP 서비스의 프로토콜 클라이언트.
	{Name: "zeep", Purpose: "SOAP 클라이언트(WSDL 열거/인터페이스 호출, CXF 등 지원)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "zeep", Detect: "python:zeep"},
	// 코드 호스팅 플랫폼: GitLab의 REST/GraphQL API.
	{Name: "python-gitlab", Purpose: "GitLab API 클라이언트(프로젝트/사용자/파이프라인 열거)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "python-gitlab", Detect: "python:gitlab"},
	// 네트워크 장비: 스위치/라우터의 CLI 상호작용 및 자동화.
	{Name: "netmiko", Purpose: "네트워크 장비 CLI 상호작용(다중 제조사 SSH)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "netmiko", Detect: "python:netmiko"},
	{Name: "napalm", Purpose: "다중 벤더 네트워크 장비 자동화(설정/라우팅 테이블 수집)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "napalm", Detect: "python:napalm"},
	// 로그/SIEM: Splunk의 REST API.
	{Name: "splunk-sdk", Purpose: "Splunk API 클라이언트(검색/열거)", Kind: KindPip, Category: CatMiddleware, PipLibrary: true, Pip: "splunk-sdk", Detect: "python:splunklib"},

	{Name: "msfconsole", Purpose: "Metasploit 프레임워크(exploit/encoder)", Kind: KindScript, Category: CatExploit,
		Script: `set -e
curl -fsSL --retry 3 --connect-timeout 15 --max-time 600 -o /tmp/msfinstall https://raw.githubusercontent.com/rapid7/metasploit-omnibus/master/config/templates/metasploit-framework-wrappers/msfupdate.erb
chmod +x /tmp/msfinstall
/tmp/msfinstall
`},
}

// normalize는 파생 필드를 채우고 경로 탐지를 수행한다.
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

// humanInstall은 누락 항목에 대해 사람이 읽을 수 있는 설치 안내를 생성합니다(레시피가 없으면 시스템 패키지 이름으로 대체).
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

// Catalog는 디렉터리의 복사본을 반환합니다(파생 필드 포함, 가용성 미탐지).
func Catalog() []Tool {
	out := make([]Tool, len(catalog))
	for i, t := range catalog {
		out[i] = normalize(t)
	}
	return out
}

// Lookup은 id로 레시피를 조회합니다; ok=false는 화이트리스트에 없음을 의미합니다——이는 특권 어시스턴트의 유일한
// 입력 검증 근거: 여기서 찾을 수 없는 id는 모두 실행을 거부한다.
func Lookup(id string) (Tool, bool) {
	for _, t := range catalog {
		n := normalize(t)
		if n.ID == id {
			return n, true
		}
	}
	return Tool{}, false
}

// AvailableInPath: 해당 도구가 현재 사용 가능한지 여부. Detect를 우선 기준으로 판정(파일/디렉터리/Python 모듈),
// 그렇지 않으면 PATH 조회를 사용한다.
//
// Detect는 다중 후보 접두사 "any:"를 지원하며, 쉼표로 구분되고, 어느 하나만 일치해도 사용할 수 있다(서로 다른 배포판의 동일 도구
// 명령 이름이 일치하지 않을 때 사용: ImageMagick 7은 magick, Debian 6.x는 convert만 있습니다).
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

// detectOne은 단일 탐지 표현식(path:/dir:/python:)을 판별한다.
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

// pythonModuleAvailable은 python3 -c import로 순수 라이브러리가 사용 가능한지 탐지한다.
// 순수 라이브러리에는 PATH 항목이 없어 exec.LookPath가 절대 찾을 수 없습니다; 각각 fork하는 비용은 60s
// 캐시 부담 분산(헬스체크 페이지/프롬프트 주입이 Inventory를 반복 호출).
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

// Inventory 전체 디렉터리 항목 탐지(catalog와 동일한 순서).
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

// Summary는 graph_overview / API의 간결한 형태를 주입:
// available은 바로 호출 가능한 바이너리 이름 목록; missing은 설치 안내 포함;
// hint는 모델에 한 문장 사용 규약을 제공합니다.
//
// available의 각 항목에는 **용도**가 포함됩니다("name: 용도"), 이름만 주지 않습니다.
// 이유는 현실적이다: 디렉터리에 현재 30+개의 도구가 있는데 모델은 이름만 본다(chisel / dalfox /
// feroxbuster…）어떤 상황에서 무엇을 호출해야 할지 전혀 판단할 수 없어, 그냥 마구 시도하거나 아예 쓰지 않을 수밖에 없다.
// 용도를 함께 붙여야 "의도에 따라 수단을 고르되 보유 자산을 기준으로 한다"가 비로소 성립한다.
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
			// 누락 항목은 이름만 제공——설치 안내는 사람이 보는 것(호스트 환경 페이지)이고, 모델은 설치할 수도 없고
			// 설치 방법을 알 필요도 없으며, 27개의 설치 명령을 넘기는 것은 매 라운드 컨텍스트만 소모합니다.
			missing = append(missing, t.Name)
		}
	}
	return map[string]any{
		"available": avail,
		"missing":   missing,
		"hint":      "available은 로컬 PATH에서 Bash를 통해 직접 호출할 수 있는 도구이며, 형식은 「명령 이름: 용도」입니다 — 의도에 맞춰 수단을 고를 때는 이름만 보고 고르지 말고 용도에 따라 고르세요; missing은 이 머신에 없는 도구이므로 존재한다고 추측하지 마세요. 누락된 도구가 필요할 때는 의도/요약에서 사용자에게 설치 명령을 안내하고, 직접 설치하지 마세요.",
	}
}

// SummaryText 순수 텍스트 형태(프롬프트 주입용): 한 줄에 사용 가능한 도구 하나, 용도 포함.
//
// 【사용 가능】한 것만 나열: 누락된 도구 모델은 호출할 수도 없고 프롬프트에서 자리를 차지해서도 안 됩니다(한 번
// worker가 실행하는 system prompt에 수십 개의 '미설치'를 넣는 것은 순전히 컨텍스트 낭비입니다).
// 용도는 반드시 포함해야 합니다——이름만 주면 모델이 어떤 상황에서 무엇을 호출해야 할지 판단할 수 없습니다.
// (chisel / dalfox / feroxbuster 같은 경우 특히 두드러집니다).
//
// 한때 이 함수는 정의되었지만 호출자가 없었습니다: 도구 목록은 planner의 웨이크업 프롬프트에만 들어갔습니다,
// 그런데 실제로 작업하는 worker는 그것을 볼 수 없음——그래서 새로 설치된 도구 묶음이 한 번도 사용되지 않았다.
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

// Arch는 Release 에셋에 쓰이는 아키텍처 이름으로 정규화된다.
func Arch() string {
	switch runtime.GOARCH {
	case "amd64", "arm64":
		return runtime.GOARCH
	default:
		return runtime.GOARCH
	}
}

// ArchAlt는 다른 아키텍처 명명을 반환한다: amd64→x86_64, arm64→aarch64.
//
// GitHub에서 각 프로젝트의 자산 명명이 통일되지 않음: ProjectDiscovery 계열은 amd64/arm64를 사용,
// gitleaks/amass는 x86_64/aarch64를, chisel의 일부 자산은 x86/arm을 사용합니다.
// 템플릿에서 {arch}/{arch2}/{arch3}는 각각 이 세 세트에 대응합니다.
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

// ArchShort는 더 짧은 아키텍처 이름을 반환합니다: amd64→x86, arm64→arm.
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

// ArchLong은 trivy에서 사용하는 명명을 반환: amd64→64bit, arm64→ARM64, 386→32bit.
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

// ArchX64는 gitleaks에서 쓰는 명명을 반환합니다: amd64→x64, arm64→arm64.
//
// 이것은 네 번째 명명 체계——실측 gitleaks 자산은 gitleaks_8.30.1_linux_x64.tar.gz
// 및 ..._linux_arm64.tar.gz, 즉 amd64는 x64, arm64는 arm64라고 부릅니다.
func ArchX64() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	default:
		return runtime.GOARCH
	}
}
