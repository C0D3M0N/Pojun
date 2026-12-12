package hostd

import (
	"strings"
	"testing"

	"github.com/chu0119/pojun/hosttools"
)

// ValidateProxy는 「외부 문자열」을 받는 유일한 진입점이므로 주입 공격면을 완전히 막아야 합니다.
func TestValidateProxy(t *testing.T) {
	good := []string{
		"",
		"http://10.0.0.14:7897",
		"https://user:pass@proxy.example.com:443",
		"socks5://127.0.0.1:1080",
		"socks5h://127.0.0.1:1080",
	}
	for _, s := range good {
		if _, err := ValidateProxy(s); err != nil {
			t.Errorf("应接受 %q,却报错: %v", s, err)
		}
	}

	bad := []string{
		"ftp://1.2.3.4:21",              // 지원하지 않는 scheme
		"http://",                       // host 누락
		"not-a-url",                     // scheme 없음
		"http://a:1\nAcquire::x=y",      // 줄바꿈 주입
		"http://a:1 -o Foo::Bar=/tmp/x", // 공백 주입(인자를 apt에 밀어 넣음)
		"http://a:1\ttab",               // 탭 문자
	}
	for _, s := range bad {
		if _, err := ValidateProxy(s); err == nil {
			t.Errorf("应拒绝 %q,却通过了", s)
		}
	}
}

// 화이트리스트는 권한 경계의 핵심입니다: catalog에 없는 id는 반드시 조회할 수 없어야 합니다.
func TestLookupAllowlist(t *testing.T) {
	if _, ok := hosttools.Lookup("nmap"); !ok {
		t.Error("nmap 应在白名单内")
	}
	for _, bad := range []string{
		"", "rm", "sh", "/bin/sh", "../../etc/passwd",
		"nmap; rm -rf /", "nmap$(id)", "NMAP",
	} {
		if _, ok := hosttools.Lookup(bad); ok {
			t.Errorf("%q 不该在白名单内", bad)
		}
	}
}

// 명령은 고정 argv여야 하며, 패키지 이름은 catalog에서만 가져올 수 있습니다——shell을 거치지 않으므로 문자열 결합 주입이 없습니다.
func TestAptArgvUsesCatalogPackage(t *testing.T) {
	nmap, _ := hosttools.Lookup("nmap")

	argv, err := aptArgv(nmap, PkgApt, "")
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.Join(argv, " "); got != "apt-get install -y nmap" {
		t.Errorf("apt argv 不对: %s", got)
	}

	// 프록시는 -o Acquire::* 옵션으로만 나타나야 하며, 독립 명령이 되면 안 된다.
	argv, _ = aptArgv(nmap, PkgApt, "http://10.0.0.14:7897")
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "Acquire::http::Proxy=http://10.0.0.14:7897") {
		t.Errorf("代理未按 Acquire 选项注入: %s", joined)
	}
	if strings.Count(joined, "install") != 1 {
		t.Errorf("argv 结构异常: %s", joined)
	}

	// dnf는 다른 패키지 이름 목록을 사용합니다.
	argv, _ = aptArgv(nmap, PkgDnf, "")
	if got := strings.Join(argv, " "); got != "dnf install -y nmap" {
		t.Errorf("dnf argv 不对: %s", got)
	}
}

func TestAptArgvNoPkgMgr(t *testing.T) {
	nmap, _ := hosttools.Lookup("nmap")
	if _, err := aptArgv(nmap, PkgNone, ""); err == nil {
		t.Error("无包管理器时应报错")
	}
}

func TestGitHubAssetURL(t *testing.T) {
	nuclei, ok := hosttools.Lookup("nuclei")
	if !ok {
		t.Fatal("catalog 里应有 nuclei")
	}
	u := GitHubAssetURL(nuclei, nuclei.AssetTmpl, "v3.4.10")
	want := "https://github.com/projectdiscovery/nuclei/releases/download/v3.4.10/nuclei_3.4.10_linux_"
	if !strings.HasPrefix(u, want) {
		t.Errorf("资产 URL 前缀不对: %s", u)
	}
	if strings.Contains(u, "vv") {
		t.Errorf("版本前缀 v 未剥离: %s", u)
	}
	if !strings.HasSuffix(u, ".zip") {
		t.Errorf("应为 zip 资产: %s", u)
	}
}

func TestPipArgvIncludesProxy(t *testing.T) {
	w, ok := hosttools.Lookup("wafw00f")
	if !ok {
		t.Fatal("catalog 里应有 wafw00f")
	}
	argv := pipArgv(w, "")
	if argv[len(argv)-1] != "wafw00f" {
		t.Errorf("末尾应是包名: %v", argv)
	}
	argv = pipArgv(w, "http://10.0.0.14:7897")
	if !strings.Contains(strings.Join(argv, " "), "10.0.0.14:7897") {
		t.Errorf("代理未传入: %v", argv)
	}
}

// manual 유형 도구는 원클릭 설치가 불가능해야 합니다. 그렇지 않으면 hostd가 존재하지 않는 recipe를 실행합니다.
func TestManualToolNotInstallable(t *testing.T) {
	msf, ok := hosttools.Lookup("msfconsole")
	if !ok {
		t.Fatal("catalog 里应有 msfconsole")
	}
	// v0.4.68: msfconsole 은 script 설치(외부 저장소 스크립트)를 사용하며, catalog 에 manual 항목이 더 이상 없습니다.
	if !msf.Installable {
		t.Error("msfconsole 应标记为可一键安装（script）")
	}
	if msf.Kind != hosttools.KindScript {
		t.Errorf("msfconsole kind 应为 manual,得到 %q", msf.Kind)
	}
}

// 새로 추가된 ProjectDiscovery 계열 도구(naabu/dnsx/katana/tlsx)는 기존 세 개와
// 동일 형식: 자산명 {tool}_{ver}_linux_{arch}.zip(v 접두사 없음).
// 템플릿 작성 오류의 증상은 '다운로드 404'이며, 사용자는 설치 실패만 보게 되어 자산 이름 철자가 틀렸는지 알 수 없습니다.
func TestAssetURLForProjectDiscoveryFamily(t *testing.T) {
	for _, id := range []string{"nuclei", "httpx", "subfinder", "naabu", "dnsx", "katana", "tlsx"} {
		tool, ok := hosttools.Lookup(id)
		if !ok {
			t.Fatalf("%s 不在 catalog 里", id)
		}
		if tool.Kind != hosttools.KindGitHub {
			t.Errorf("%s kind 应为 github，得到 %q", id, tool.Kind)
		}
		u := GitHubAssetURL(tool, tool.AssetTmpl, "v1.2.3")
		want := "https://github.com/projectdiscovery/" + id +
			"/releases/download/v1.2.3/" + id + "_1.2.3_linux_"
		if !strings.HasPrefix(u, want) {
			t.Errorf("%s URL 不对: %s", id, u)
		}
		if !strings.HasSuffix(u, ".zip") {
			t.Errorf("%s URL 后缀不对: %s", id, u)
		}
	}
}

// 순수 라이브러리(CLI 진입점 없음)는 pip로 설치해야 하며 pipx로는 안 됩니다.
//
// 회귀 배경(2026-10-22, Kali 실측): 미들웨어 프로토콜 도구는 전부 순수 라이브러리
// (gmqtt/pika/pymongo/zeep…), 반면 pipx는 **CLI 진입점이 있는 앱만 설치할 수 있습니다**——
// pipx로 순수 라이브러리를 설치하면 바로 실패합니다:
//
//	No apps associated with package gmqtt or its dependencies. If you are
//	attempting to install a library, pipx should not be used.
//
// 그때 6개 패키지가 모두 이 경로에서 실패해 하나도 설치되지 않았습니다.
func TestPipLibraryUsesPipNotPipx(t *testing.T) {
	w, ok := hosttools.Lookup("gmqtt")
	if !ok {
		t.Fatal("catalog 里应有 gmqtt")
	}
	if !w.PipLibrary {
		t.Fatal("gmqtt 是纯库，应标记 PipLibrary")
	}
	argv := pipArgv(w, "")
	joined := strings.Join(argv, " ")
	if strings.Contains(joined, "pipx") {
		t.Errorf("纯库不应走 pipx（pipx 装不了纯库）: %v", argv)
	}
	if !strings.Contains(joined, "pip") {
		t.Errorf("纯库应走 pip: %v", argv)
	}
	// PEP668의 externally-managed 제한을 반드시 우회해야 하며, 그렇지 않으면 Debian 계열에서는 설치할 수 없습니다.
	if !strings.Contains(joined, "--break-system-packages") {
		t.Errorf("pip 安装需带 --break-system-packages（PEP668）: %v", argv)
	}
}

// CLI 진입점이 있는 도구는 계속 pipx를 사용합니다(격리 환경이 시스템 Python을 오염시키지 않음).
func TestCLIToolStillUsesPipx(t *testing.T) {
	w, ok := hosttools.Lookup("wafw00f")
	if !ok {
		t.Fatal("catalog 里应有 wafw00f")
	}
	if w.PipLibrary {
		t.Fatal("wafw00f 有 CLI 入口，不应标记为纯库")
	}
	argv := pipArgv(w, "")
	// pipx가 있으면 pipx를 사용하고, 없으면 pip로 대체합니다—둘 다 반드시 패키지 이름을 포함해야 합니다.
	if !strings.Contains(strings.Join(argv, " "), "wafw00f") {
		t.Errorf("包名未带上: %v", argv)
	}
}

// 여러 패키지 레시피는 여러 argv 요소로 나눠야 합니다—"pika amqpstorm"을 하나의 패키지 이름으로 취급하면 설치되지 않습니다.
func TestPipArgvSplitsMultiplePackages(t *testing.T) {
	tool := hosttools.Tool{Name: "mq", Pip: "pika amqpstorm", PipLibrary: true}
	argv := pipArgv(tool, "")
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "pika") || !strings.Contains(joined, "amqpstorm") {
		t.Errorf("多包未拆开: %v", argv)
	}
	// 반드시 두 개의 독립 요소여야 하며, 공백이 포함된 하나의 요소가 아니어야 합니다.
	found := 0
	for _, a := range argv {
		if a == "pika" || a == "amqpstorm" {
			found++
		}
	}
	if found != 2 {
		t.Errorf("多包应拆成两个独立 argv 元素,实际 %d 个: %v", found, argv)
	}
}
