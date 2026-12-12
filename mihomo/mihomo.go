// Package mihomo는 로컬 mihomo(Clash.Meta) 코어를 관리합니다.
//
// 왜 필요한가: 공항 구독의 대부분 노드는 vmess/ss/trojan/vless이며, 플랫폼 자체의
// HTTP 프록시 풀은 직접 소비할 수 없음; 올바른 방법은 mihomo가 전체 Clash YAML을 읽게 하고, 로컬에 하나를 여는 것
// mixed-port: 플랫폼은 이 포트를 일반 HTTP 업스트림으로 프록시 풀에 추가합니다.
//
// 이 패키지는 「바이너리 찾기/설치, 설정 변경, 프로세스 시작/중지, 포트 대기」만 담당하며 비즈니스 프록시 풀은 해석하지 않습니다.
// 트래픽 캡처도 하지 않는다. 설정의 노드 자격 증명은 로컬 data 디렉터리에만 저장되고 로그에 기록되지 않는다.
package mihomo

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/chu0119/pojun/proxyprobe"
	"gopkg.in/yaml.v3"
)

const (
	defaultStartTimeout = 20 * time.Second
	downloadLimit       = 200 << 20 // 200MB, 비정상 응답으로 디스크가 가득 차는 것을 방지
)

type Status struct {
	Running    bool   `json:"running"`
	Installed  bool   `json:"installed"`
	Port       int    `json:"port"`
	PID        int    `json:"pid"`
	Binary     string `json:"binary"`
	ConfigPath string `json:"config_path"`
	LogPath    string `json:"log_path"`
	StartedAt  string `json:"started_at,omitempty"`
	Version    string `json:"version,omitempty"`
	LastError  string `json:"last_error,omitempty"`
	// Outbound/Mode/Nodes는 현재 설정 파일의 실제 아웃바운드입니다(rules MATCH에서 역추론),
	// 노드 관리 페이지에서 '현재 실제로 어떤 정책을 쓰는지'를 표시하기 위한 값. 구성 파일이 삭제되었거나 시작되지 않았으면 비어 있습니다.
	Outbound string   `json:"outbound,omitempty"`
	Mode     string   `json:"mode,omitempty"`
	Nodes    []string `json:"nodes,omitempty"`
	// ControllerPort는 이번 시작의 external-controller 포트다(루프백에만 바인딩; secret은 표시하지 않음).
	ControllerPort int `json:"controller_port,omitempty"`
}

type InstallResult struct {
	Path      string `json:"path"`
	Version   string `json:"version"`
	SHA256    string `json:"sha256"`
	SourceURL string `json:"source_url"`
	// ChecksumVerified는 release가 .sha256을 제공하고 검증을 통과했음을 의미하며, 검증 파일이 없으면 false입니다.
	ChecksumVerified bool `json:"checksum_verified"`
}

// releaseAsset은 GitHub Release의 자산 중 하나입니다. 타입 이름을 붙인 것은 pickAsset 테스트를 쉽게 하기 위함입니다.
type releaseAsset struct {
	Name   string `json:"name"`
	URL    string `json:"browser_download_url"`
	Size   int64  `json:"size"`
	Digest string `json:"digest"` // sha256:<hex> 형태; GitHub 신버전 API 제공
}

type Manager struct {
	mu sync.Mutex
	// startMu는 Start를 직렬화함: 동시 시작(속도 측정 자동 시작 + 수동 「시작 및 정책 적용」)은 서로
	// Stop, 상대가 방금 띄운 커널을 종료해라.
	startMu    sync.Mutex
	dir        string
	binary     string
	port       int
	configPath string
	logPath    string
	startedAt  time.Time
	version    string
	lastErr    string
	cmd        *exec.Cmd
	// external-controller(127.0.0.1에만 바인딩 + 무작위 secret): 노드 지연 측정은 이를 통해 이뤄집니다
	// /proxies/{name}/delay. 이번 프로세스 수명 주기 동안만 유효합니다.
	ctrlAddr   string
	ctrlSecret string
}

func New(dataDir string) *Manager {
	dir := filepath.Join(dataDir, "mihomo")
	return &Manager{
		dir:        dir,
		configPath: filepath.Join(dir, "config.yaml"),
		logPath:    filepath.Join(dir, "mihomo.log"),
	}
}

func (m *Manager) Dir() string { return m.dir }

// FindBinary는 「명시적 구성 → 환경 변수 → data/tools → PATH」 순서로 mihomo를 찾습니다.
func (m *Manager) FindBinary(configured string) (string, error) {
	var candidates []string
	add := func(p string) {
		p = strings.TrimSpace(p)
		if p != "" {
			candidates = append(candidates, p)
		}
	}
	add(configured)
	add(os.Getenv("POJUN_MIHOMO_PATH"))
	add(filepath.Join(m.dir, "mihomo"))
	add(filepath.Join(m.dir, "mihomo.exe"))
	add(filepath.Join(filepath.Dir(m.dir), "tools", "mihomo"))
	add(filepath.Join(filepath.Dir(m.dir), "tools", "mihomo.exe"))
	for _, name := range []string{"mihomo", "mihomo.exe", "clash-meta", "clash-meta.exe", "Clash.Meta", "clash"} {
		if p, err := exec.LookPath(name); err == nil {
			candidates = append(candidates, p)
		}
	}
	for _, p := range candidates {
		if st, err := os.Stat(p); err == nil && st.Mode().IsRegular() {
			abs, _ := filepath.Abs(p)
			m.mu.Lock()
			m.binary = abs
			m.mu.Unlock()
			return abs, nil
		}
	}
	if configured != "" {
		return "", fmt.Errorf("설정된 mihomo 경로가 존재하지 않습니다: %s", configured)
	}
	return "", fmt.Errorf("mihomo 커널을 찾을 수 없습니다: 「mihomo 설치」를 눌러 자동으로 다운로드하거나, mihomo를 %s에 넣거나, POJUN_MIHOMO_PATH를 설정하세요", filepath.Join(m.dir, "mihomo"))
}

func (m *Manager) Status() Status {
	m.mu.Lock()
	defer m.mu.Unlock()
	st := Status{
		Installed:  m.binary != "",
		Port:       m.port,
		Binary:     m.binary,
		ConfigPath: m.configPath,
		LogPath:    m.logPath,
		Version:    m.version,
		LastError:  m.lastErr,
	}
	if m.cmd != nil && m.cmd.Process != nil {
		st.Running = true
		st.PID = m.cmd.Process.Pid
	}
	if !m.startedAt.IsZero() {
		st.StartedAt = m.startedAt.Format(time.RFC3339)
	}
	if m.ctrlAddr != "" {
		if _, portStr, err := net.SplitHostPort(m.ctrlAddr); err == nil {
			if p, err := strconv.Atoi(portStr); err == nil {
				st.ControllerPort = p
			}
		}
	}
	if m.configPath != "" {
		st.Outbound, st.Mode, st.Nodes = readActivePlan(m.configPath)
	}
	// 프로세스 재시작 후 m.binary는 비어 있지만, 이전에 설치된 <dir>/mihomo(.exe)는 남아 있다;
	// 상태 페이지/구독 팝업에서 이를 기준으로 「설치됨」을 표시하며, 다시 다운로드할 필요가 없습니다.
	if !st.Installed {
		for _, name := range []string{"mihomo", "mihomo.exe"} {
			p := filepath.Join(m.dir, name)
			if info, err := os.Stat(p); err == nil && info.Mode().IsRegular() {
				st.Installed = true
				st.Binary = p
				break
			}
		}
	}
	return st
}

// StartOptions는 '전체 구독이 어떻게 하나의 출구가 되는지'를 설명한다:
//
//	Mode="" / "group"  —— Preferred에 MATCH(그룹 또는 노드; 빈 값=첫 번째 그룹, 기존 동작)
//	Mode="node"        —— Preferred가 지정한 단일 노드에 MATCH
//	Mode="load-balance"—— 선택한 Nodes에 라운드로빈 그룹 POJUN-AUTO를 만들고, MATCH가 그것에 걸리게 한다
//	Mode="url-test"    —— 선택한 Nodes는 자동으로 속도를 측정해 가장 빠른 것을 선택합니다(url-test)
//	Mode="fallback"    —— 선택한 Nodes는 순서대로 페일오버합니다
//
// Nodes는 load-balance/url-test/fallback에만 적용됨; 그룹 이름은 POJUN-AUTO로 고정,
// 매 시작 시 최신 선택에 따라 재구성하며, 구독에 내장된 그룹과 충돌하지 않습니다(같은 이름이면 덮어씀).
type StartOptions struct {
	Preferred string
	Mode      string
	Nodes     []string
	// StrictPort는 '원래 구성으로 재시작'에 사용됩니다: 포트가 여전히 이전 프로세스에 점유되어 있으면 실패하는 쪽을 택합니다,
	// 조용히 포트를 바꿔서도 안 됩니다—프록시 풀 항목이 여전히 이전 포트를 가리키므로, 바꾸면 전체 출구가 계속 실패하는 것과 같습니다.
	StrictPort bool
	// ControllerAddr/ControllerSecret은 Start에서 생성되며, external-controller를 쓰는 데만 사용됩니다;
	// 외부 호출자는 설정할 필요가 없으며/설정해서는 안 됩니다.
	ControllerAddr   string
	ControllerSecret string
}

const autoGroupName = "POJUN-AUTO"

// Start는 전체 Clash YAML로 mihomo를 시작하고 mixed-port가 실제로 연결 가능해질 때까지 기다린다.
// requestedPort=0이면 사용 가능한 포트를 자동으로 선택합니다.
func (m *Manager) Start(ctx context.Context, yamlText, configuredBinary string, requestedPort int, opts StartOptions) (Status, error) {
	if strings.TrimSpace(yamlText) == "" {
		return m.Status(), fmt.Errorf("Clash 구성이 비어 있음")
	}
	// 직렬화 기동: 속도 측정 자동 시작과 「시작 및 정책 적용」이 동시에 들어올 수 있음.
	m.startMu.Lock()
	defer m.startMu.Unlock()
	binary, err := m.FindBinary(configuredBinary)
	if err != nil {
		return m.Status(), err
	}
	_ = m.Stop()

	port := requestedPort
	if port > 0 && !portFree(port) {
		// Stop은 Kill만 하고 종료를 기다리지 않으므로 포트가 해제되기까지 잠시 더 걸릴 수 있음. 재시작 시나리오
		// (StrictPort) 원래 포트로 돌아올 때까지 기다려야 하며, 그렇지 않으면 풀 항목이 계속 이전 포트를 가리킵니다.
		_ = waitPortFree(port, 3*time.Second)
	}
	if port <= 0 || !portFree(port) {
		if opts.StrictPort && requestedPort > 0 {
			return m.Status(), fmt.Errorf("mixed-port %d이(가) 여전히 점유 중이라 다른 포트 사용을 거부합니다(프록시 풀 항목이 이전 포트를 가리킴)", requestedPort)
		}
		// 지난번 성공적으로 리스닝한 포트를 우선 재사용: 재시작할 때마다 무작위 포트로 바꾸면 프록시 풀 항목,
		// 외부 스크립트와 '로컬 프록시 감지' 포트 설정은 즉시 무효화된다.
		if port <= 0 {
			if last := m.readLastPort(); last > 0 && portFree(last) {
				port = last
			}
		}
		if port <= 0 || !portFree(port) {
			port, err = freePort()
			if err != nil {
				return m.Status(), fmt.Errorf("mixed-port 선택 실패: %w", err)
			}
		}
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return m.Status(), err
	}
	// 노드 속도 측정에는 mihomo의 RESTful API가 필요합니다: 루프백에만 바인딩 + 매번 랜덤 secret.
	ctrlPort, err := freePort()
	if err != nil {
		return m.Status(), fmt.Errorf("external-controller 포트 할당 실패: %w", err)
	}
	opts.ControllerAddr = net.JoinHostPort("127.0.0.1", strconv.Itoa(ctrlPort))
	opts.ControllerSecret = randomSecret()
	configPath, err := m.writeConfig(yamlText, port, opts)
	if err != nil {
		return m.Status(), err
	}

	logFile, err := os.OpenFile(m.logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return m.Status(), fmt.Errorf("mihomo 로그 열기 실패: %w", err)
	}
	cmd := exec.Command(binary, "-d", m.dir, "-f", configPath)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return m.Status(), fmt.Errorf("mihomo 시작 실패: %w", err)
	}
	_ = logFile.Close()

	m.mu.Lock()
	m.cmd = cmd
	m.port = port
	m.binary = binary
	m.configPath = configPath
	m.startedAt = time.Now()
	m.lastErr = ""
	m.ctrlAddr = opts.ControllerAddr
	m.ctrlSecret = opts.ControllerSecret
	m.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		err := cmd.Wait()
		m.mu.Lock()
		if m.cmd == cmd {
			m.cmd = nil
			m.port = 0
			// 프로세스가 이미 종료됨: 컨트롤러 핸들도 함께 정리해야 하며, 그렇지 않으면 Status가 계속 외부에 보고
			// controller_port, 아무도 수신 대기하지 않는 포트를 가리킵니다.
			m.ctrlAddr = ""
			m.ctrlSecret = ""
			if err != nil {
				m.lastErr = "mihomo가 종료되었습니다: " + err.Error()
			}
		}
		m.mu.Unlock()
		// 상태를 먼저 지운 뒤 알림: 그렇지 않으면 시작 실패 경로가 '아직 실행 중'이라는 가짜 상태를 얻음.
		done <- err
	}()

	deadline := time.Now().Add(defaultStartTimeout)
	for time.Now().Before(deadline) {
		select {
		case err := <-done:
			return m.Status(), fmt.Errorf("mihomo가 시작 직후 종료되었습니다: %v; 로그 끝부분: %s", err, tail(m.logPath, 2048))
		default:
		}
		if portOpen("127.0.0.1", port, 300*time.Millisecond) {
			// 포트가 열렸다고 바로 사용 가능한 것은 아니다: 이를 통해 한 번 요청해 규칙/노드 중 최소 하나가 외부로 나갈 수 있는지 확인한다.
			if probeErr := probeViaHTTPProxy(ctx, fmt.Sprintf("http://127.0.0.1:%d", port)); probeErr != nil {
				m.mu.Lock()
				m.lastErr = "mixed-port은(는) 수신 대기 중이지만 출구 프로브에 실패했습니다: " + probeErr.Error()
				m.mu.Unlock()
			}
			m.rememberPort(port)
			m.mu.Lock()
			m.version = detectVersion(binary)
			m.mu.Unlock()
			return m.Status(), nil
		}
		time.Sleep(150 * time.Millisecond)
	}
	// 자신이 시작한 프로세스만 중지합니다: 동시 Start(하나는 「속도 측정」에서 자동 시작, 하나는 「시작 및
	// 정책 적용」） 시 m.cmd는 이미 후발 주자가 방금 띄운 정상 커널일 수 있고, 무작정 Stop하면 이를 죽입니다.
	m.mu.Lock()
	stillMine := m.cmd == cmd
	m.mu.Unlock()
	if stillMine {
		_ = m.Stop()
	}
	return m.Status(), fmt.Errorf("mihomo 포트 %d이(가) %s 내에서 수신 대기하지 않음; 로그 끝부분: %s", port, defaultStartTimeout, tail(m.logPath, 2048))
}

func (m *Manager) Stop() error {
	m.mu.Lock()
	cmd := m.cmd
	m.cmd = nil
	m.port = 0
	m.ctrlAddr = ""
	m.ctrlSecret = ""
	m.mu.Unlock()
	if cmd == nil || cmd.Process == nil {
		return nil
	}
	if err := cmd.Process.Kill(); err != nil {
		return err
	}
	return nil
}

// writeConfig는 원본 YAML에서 리슨 매개변수를 다시 작성합니다: mixed-port는 할당된 포트를 사용하고 루프백에만 바인딩하며,
// 충돌하는 port/socks-port/redir-port/tproxy-port를 제거하고 외부 컨트롤러를 끕니다.
func (m *Manager) writeConfig(yamlText string, port int, opts StartOptions) (string, error) {
	var cfg map[string]any
	if err := yaml.Unmarshal([]byte(yamlText), &cfg); err != nil {
		return "", fmt.Errorf("Clash YAML 파싱 실패: %w", err)
	}
	if cfg == nil {
		return "", fmt.Errorf("Clash 구성이 비어 있음")
	}
	if _, ok := cfg["proxies"]; !ok {
		if _, ok := cfg["proxy-providers"]; !ok {
			return "", fmt.Errorf("Clash 구성이 아님: proxies / proxy-providers 누락")
		}
	}
	cfg["mixed-port"] = port
	cfg["allow-lan"] = false
	cfg["bind-address"] = "127.0.0.1"
	if opts.ControllerAddr != "" {
		cfg["external-controller"] = opts.ControllerAddr
		cfg["secret"] = opts.ControllerSecret
	} else {
		cfg["external-controller"] = ""
		cfg["secret"] = ""
	}
	delete(cfg, "port")
	delete(cfg, "socks-port")
	delete(cfg, "redir-port")
	delete(cfg, "tproxy-port")
	// 플랫폼은 mihomo가 「전체 구독」을 로컬 mixed-port 업스트림 하나로 바꾸기만 하면 되고, 도메인별로
	// 분류. 구독에 포함된 GEOIP/GEOSITE/RULE-SET는 mihomo 시작 시 MMDB/GeoSite 다운로드를 유발하며,
	// 제한된 네트워크에서는 '20s 내 리스닝 없음; 로그 Can't find MMDB, start download'로 나타납니다.
	// 따라서 rule-providers/sub-rules를 삭제하고, rules를 하나의 MATCH로 수렴시키며, geo 자동 업데이트를 끈다;
	// TUN도 끕니다(컨테이너/무권한 환경에서는 원래 쓸 수 없으므로 mixed-port만 남깁니다).
	delete(cfg, "rule-providers")
	delete(cfg, "sub-rules")
	delete(cfg, "tun")
	// listeners는 mixed-port와 병렬인 독립 리스너 배열입니다(각 항목에 listen/port 포함).
	// 삭제하지 않으면 악성 구독이 listen: 0.0.0.0인 socks listener를 주입할 수 있다—
	// bind-address/allow-lan은 mixed-port만 제한하며, 여기에는 적용되지 않음(감사 B4).
	delete(cfg, "listeners")
	cfg["geodata-mode"] = false
	cfg["geo-auto-update"] = false

	// mihomo 전용 구문: dns.nameserver-policy의 "rule-set:<name>"/"geosite:<name>" 키
	// rule-providers/GEOSITE 참조; 위에서 rule-providers를 삭제하고 rules를 정리했으나 잔여 참조
	// mihomo가 시작하자마자 fatal(not found rule-set: X)을 발생시킵니다. 이 참조 키들을 정리하세요.
	if d, ok := cfg["dns"].(map[string]any); ok {
		if np, ok := d["nameserver-policy"].(map[string]any); ok {
			for k := range np {
				if strings.HasPrefix(k, "rule-set:") || strings.HasPrefix(k, "geosite:") {
					delete(np, k)
				}
			}
			if len(np) == 0 {
				delete(d, "nameserver-policy")
			}
		}
	}

	cfg["mode"] = "rule"
	outbound, err := applyOutboundPlan(cfg, opts)
	if err != nil {
		return "", err
	}
	cfg["rules"] = []any{"MATCH," + outbound}
	cfg["log-level"] = "warning"

	out, err := yaml.Marshal(cfg)
	if err != nil {
		return "", fmt.Errorf("mihomo 설정 생성 실패: %w", err)
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return "", fmt.Errorf("mihomo 데이터 디렉터리 생성 실패: %w", err)
	}
	if err := os.WriteFile(m.configPath, out, 0o600); err != nil {
		return "", fmt.Errorf("mihomo 설정 쓰기 실패: %w", err)
	}
	return m.configPath, nil
}

// applyOutboundPlan은 StartOptions에 따라 MATCH 출구를 정하고 필요하면 POJUN-AUTO 그룹을 주입합니다.
func applyOutboundPlan(cfg map[string]any, opts StartOptions) (string, error) {
	mode := strings.ToLower(strings.TrimSpace(opts.Mode))
	switch mode {
	case "", "group":
		return defaultOutboundName(cfg, opts.Preferred), nil
	case "node":
		name := strings.TrimSpace(opts.Preferred)
		if name == "" {
			return "", fmt.Errorf("지정 노드 모드에 노드 이름이 없습니다")
		}
		if !proxyNameSet(cfg)[name] {
			return "", fmt.Errorf("구독에 노드 %q가 없습니다(이름이 변경됐을 수 있으니 구독을 다시 가져오세요)", name)
		}
		return name, nil
	case "load-balance", "url-test", "fallback":
		valid := make([]string, 0, len(opts.Nodes))
		known := proxyNameSet(cfg)
		for _, n := range opts.Nodes {
			n = strings.TrimSpace(n)
			if n != "" && known[n] {
				valid = append(valid, n)
			}
		}
		if len(valid) == 0 {
			return "", fmt.Errorf("선택한 모드에는 최소 하나의 구독 노드가 필요합니다(선택 후 재시도)")
		}
		g := map[string]any{"name": autoGroupName, "type": mode}
		if mode == "load-balance" {
			// 명시적 round-robin: 기본 consistent-hashing은 동일 대상을 같은 노드에 고정하므로,
			// 사용자가 원하는 「폴링」은 요청마다 출구를 바꾸는 것입니다.
			g["strategy"] = "round-robin"
		} else {
			g["url"] = "https://www.gstatic.com/generate_204"
			g["interval"] = 300
		}
		anyNodes := make([]any, len(valid))
		for i, n := range valid {
			anyNodes[i] = n
		}
		g["proxies"] = anyNodes
		groups := make([]any, 0)
		if old, ok := cfg["proxy-groups"].([]any); ok {
			for _, item := range old {
				if m, ok := item.(map[string]any); ok {
					if name, _ := m["name"].(string); name == autoGroupName {
						continue // 기존에 직접 만든 그룹을 덮어씁니다.
					}
				}
				groups = append(groups, item)
			}
		}
		cfg["proxy-groups"] = append(groups, g)
		return autoGroupName, nil
	default:
		return "", fmt.Errorf("알 수 없는 아웃바운드 모드 %q (선택 가능: group/node/load-balance/url-test/fallback)", opts.Mode)
	}
}

// RestartFromConfig restarts the kernel from the persisted config file using the
// previously active outbound plan. Used by the proxy health check to recover a
// dead mihomo process (task 21 실측: mihomo가 01:04에 종료된 후 재기동되지 않아 녹화 프록시 전체가
// 출구 장애 6시간).
func (m *Manager) RestartFromConfig(ctx context.Context, port int) (Status, error) {
	if m == nil {
		return Status{}, fmt.Errorf("mihomo 관리자가 초기화되지 않았습니다")
	}
	if st := m.Status(); st.Running {
		return st, nil
	}
	raw, err := os.ReadFile(m.configPath)
	if err != nil {
		return m.Status(), fmt.Errorf("mihomo 설정 읽기 실패: %w", err)
	}
	outbound, mode, nodes := readActivePlan(m.configPath)
	if port <= 0 {
		port = m.Status().Port
	}
	if port <= 0 {
		port = 1679
	}
	return m.Start(ctx, string(raw), "", port, StartOptions{Preferred: outbound, Mode: mode, Nodes: nodes, StrictPort: true})
}

// waitPortFree는 포트 해제를 폴링 대기합니다(Stop은 Kill만 하고 프로세스 종료를 기다리지 않음).
func waitPortFree(port int, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		if portFree(port) {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("포트 %d가 %s 내에서 해제되지 않았습니다", port, timeout)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// readActivePlan은 기록된 구성 파일에서 실제 출구를 역추론합니다: rules의 첫 번째 MATCH,<이름>.
// 이름이 자체 생성 그룹 POJUN-AUTO이면, 해당 그룹의 type과 proxies를 모드/노드로 사용합니다.
func readActivePlan(configPath string) (outbound, mode string, nodes []string) {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return "", "", nil
	}
	var cfg map[string]any
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return "", "", nil
	}
	rules, _ := cfg["rules"].([]any)
	if len(rules) == 0 {
		return "", "", nil
	}
	rule, _ := rules[0].(string)
	if !strings.HasPrefix(rule, "MATCH,") {
		return "", "", nil
	}
	outbound = strings.TrimSpace(strings.TrimPrefix(rule, "MATCH,"))
	proxySet := proxyNameSet(cfg)
	groups, _ := cfg["proxy-groups"].([]any)
	inGroup := false
	for _, g := range groups {
		if m, ok := g.(map[string]any); ok {
			if n, _ := m["name"].(string); n == outbound {
				inGroup = true
				if t, _ := m["type"].(string); t != "" {
					mode = "group"
					if t == "load-balance" || t == "url-test" || t == "fallback" {
						mode = t
					}
				}
				if ps, ok := m["proxies"].([]any); ok {
					for _, x := range ps {
						if n, ok := x.(string); ok && proxySet[n] && !isDisplayNoiseName(n) {
							nodes = append(nodes, n)
						}
					}
				}
			}
		}
	}
	if !inGroup {
		// 바로 한 노드에 MATCH되었다.
		mode = "node"
		nodes = []string{outbound}
	}
	return outbound, mode, nodes
}

// isDisplayNoiseName은 구독에 끼어 있는 '가짜 노드'(공식 사이트/남은 트래픽/만료)를 필터링합니다——이들은
// 사용 가능한 출구가 아니며, 상태 페이지에 표시할 때만 제외됩니다.
func isDisplayNoiseName(name string) bool {
	for _, kw := range []string{"공식 웹사이트", "잔여 트래픽", "만료 시간", "다음 초기화", "구독 주소"} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

// proxyNameSet은 구독 proxies의 이름 집합을 반환합니다(map 항목만 인식).
func proxyNameSet(cfg map[string]any) map[string]bool {
	set := map[string]bool{}
	if proxies, ok := cfg["proxies"].([]any); ok {
		for _, p := range proxies {
			if m, ok := p.(map[string]any); ok {
				if name, _ := m["name"].(string); strings.TrimSpace(name) != "" {
					set[name] = true
				}
			}
		}
	}
	return set
}

// defaultOutboundName은 MATCH의 출구를 선택합니다: 첫 번째 proxy-group을 우선하고, 그다음 첫 번째 proxy를 선택합니다,
// 모두 없으면 DIRECT(mihomo는 여전히 시작할 수 있지만 프록시 가능한 노드가 없을 뿐이다).
func defaultOutboundName(cfg map[string]any, preferred string) string {
	preferred = strings.TrimSpace(preferred)
	if preferred != "" {
		// 사용자가 선택한 아웃바운드 그룹/노드: 존재할 때만 사용(구독 버전 변경 후 이름이 바뀔 수 있으므로 조용히 기본값으로 폴백).
		if groups, ok := cfg["proxy-groups"].([]any); ok {
			for _, g := range groups {
				if m, ok := g.(map[string]any); ok {
					if name, _ := m["name"].(string); name == preferred {
						return preferred
					}
				}
			}
		}
		if proxies, ok := cfg["proxies"].([]any); ok {
			for _, p := range proxies {
				if m, ok := p.(map[string]any); ok {
					if name, _ := m["name"].(string); name == preferred {
						return preferred
					}
				}
			}
		}
	}
	if groups, ok := cfg["proxy-groups"].([]any); ok {
		for _, g := range groups {
			if m, ok := g.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && strings.TrimSpace(name) != "" {
					return name
				}
			}
		}
	}
	if proxies, ok := cfg["proxies"].([]any); ok {
		for _, p := range proxies {
			if m, ok := p.(map[string]any); ok {
				if name, ok := m["name"].(string); ok && strings.TrimSpace(name) != "" {
					return name
				}
			}
		}
	}
	return "DIRECT"
}

// Install은 GitHub Releases에서 현재 플랫폼에 맞는 mihomo 바이너리를 다운로드합니다.
// 먼저 .sha256 검증을 시도합니다. 검증 파일을 사용할 수 없어도 설치는 진행하되, 반환되는 오류에서 조용히 넘어가지 않습니다—
// 호출자는 SourceURL/SHA256을 함께 사용자에게 다시 표시합니다.
func (m *Manager) Install(ctx context.Context, proxyURL string, mirrors []string) (InstallResult, error) {
	client, err := installClient(proxyURL)
	if err != nil {
		return InstallResult{}, err
	}
	if err := m.ensureWritable(); err != nil {
		return InstallResult{}, err
	}
	api := "https://api.github.com/repos/MetaCubeX/mihomo/releases/latest"
	apiCtx, cancelAPI := context.WithTimeout(ctx, installAPITimeout)
	defer cancelAPI()
	req, _ := http.NewRequestWithContext(apiCtx, http.MethodGet, api, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "pojun-mihomo-installer")
	resp, err := client.Do(req)
	if err != nil {
		return InstallResult{}, fmt.Errorf("mihomo 최신 버전 조회 실패: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return InstallResult{}, fmt.Errorf("mihomo 최신 버전 조회가 %d을(를) 반환했습니다", resp.StatusCode)
	}
	var rel struct {
		TagName string         `json:"tag_name"`
		Assets  []releaseAsset `json:"assets"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return InstallResult{}, fmt.Errorf("mihomo release 파싱 실패: %w", err)
	}
	asset := pickAsset(rel.Assets)
	if asset.URL == "" {
		return InstallResult{}, fmt.Errorf("release %s에 %s/%s용 mihomo 패키지가 없습니다", rel.TagName, runtime.GOOS, runtime.GOARCH)
	}
	if asset.Size > downloadLimit {
		return InstallResult{}, fmt.Errorf("mihomo 패킷이 비정상적으로 큼(%d 바이트)", asset.Size)
	}
	// GitHub API의 asset.digest는 압축 파일 SHA-256입니다. 이것이 있으면 타사 가속 미러를 안전하게 이용할 수 있습니다
	// (미러는 바이트만 옮기며, 해시가 맞지 않으면 바로 다음 소스로 전환). API에서 제공하지 않으면 .sha256 에셋으로 폴백합니다.
	wantSHA := ""
	if strings.HasPrefix(strings.ToLower(strings.TrimSpace(asset.Digest)), "sha256:") {
		wantSHA = strings.ToLower(strings.TrimSpace(asset.Digest))[len("sha256:"):]
	}
	if wantSHA == "" {
		sumCtx, cancelSum := context.WithTimeout(ctx, installAPITimeout)
		rawSum, sumErr := downloadText(sumCtx, client, asset.URL+".sha256", 4096)
		cancelSum()
		if sumErr == nil {
			if fields := strings.Fields(rawSum); len(fields) > 0 {
				wantSHA = strings.ToLower(fields[0])
			}
		}
	}

	dlCtx, cancelDL := context.WithTimeout(ctx, installOverallBudget)
	defer cancelDL()
	// 가속: 미러 우선, 공식은 폴백. 공식 해시를 확보했을 때만 미러를 사용한다(미러는 바이트만 옮기고,
	// 해시가 맞지 않으면 소스를 바꿈). 공식 CDN은 국내에서 흔히 속도 제한/블랙홀되므로, 먼저 미러를 시도하면 설치를 …에서
	// 십여 분에서 수십 초로 단축; 미러가 모두 죽으면 공식으로 복귀.
	sources := []string{}
	if wantSHA != "" {
		for _, prefix := range mirrors {
			if u := applyMirrorPrefix(prefix, asset.URL); u != "" {
				sources = append(sources, u)
			}
		}
	}
	sources = append(sources, asset.URL)
	// 동시 속도 측정, 가장 빠른 소스가 1위: 미러 간 속도 차는 최대 100배라 순차 시도는 느린 소스에서 막힙니다.
	if best := pickFastestSource(dlCtx, client, sources); best != "" {
		reordered := []string{best}
		for _, u := range sources {
			if u != best {
				reordered = append(reordered, u)
			}
		}
		sources = reordered
	}
	dlFile := filepath.Join(m.dir, "mihomo.download")
	var data []byte
	var sourceURL string
	var lastErr error
	for _, src := range sources {
		_ = os.Remove(dlFile) // 소스 변경 시 반드시 처음부터 다운로드하여 두 소스의 바이트를 이어 붙이지 않도록 합니다.
		d, err := downloadResumable(dlCtx, client, src, dlFile)
		if err != nil {
			lastErr = err
			continue
		}
		if asset.Size > 0 && int64(len(d)) != asset.Size {
			lastErr = fmt.Errorf("%s 다운로드 크기 불일치: %d바이트, release 표기 %d바이트", src, len(d), asset.Size)
			continue
		}
		if wantSHA != "" {
			sum := sha256.Sum256(d)
			if got := hex.EncodeToString(sum[:]); !strings.EqualFold(got, wantSHA) {
				lastErr = fmt.Errorf("%s 검증 실패: 예상 %s, 실제 %s", src, wantSHA, got)
				continue
			}
		}
		data, sourceURL = d, src
		break
	}
	if data == nil {
		if lastErr == nil {
			lastErr = errors.New("모든 다운로드 소스 실패")
		}
		return InstallResult{}, fmt.Errorf("%w; 미러 가속을 구성(설정 항목 proxypool_mihomo_mirrors)하거나 '서버 파일에서 설치'를 사용할 수 있음", lastErr)
	}
	checksumVerified := wantSHA != ""

	payload, err := payloadFromArchive(asset.Name, data)
	if err != nil {
		return InstallResult{}, err
	}
	res, err := m.saveInstalledBinary(payload, rel.TagName, sourceURL, "", checksumVerified)
	if err != nil {
		return InstallResult{}, err
	}
	_ = os.Remove(dlFile)
	return res, nil
}

// applyMirrorPrefix는 GitHub 자산 URL에 미러 접두사를 적용합니다. 두 가지 표기법을 지원:
//   - 접두사로 바로 이어붙임: https://ghproxy.net/https://github.com/...
//   - 자리 표시자: https://mirror.example/fetch?url={url}
func applyMirrorPrefix(prefix, raw string) string {
	prefix = strings.TrimSpace(prefix)
	if prefix == "" {
		return ""
	}
	if strings.Contains(prefix, "{url}") {
		return strings.ReplaceAll(prefix, "{url}", raw)
	}
	return strings.TrimRight(prefix, "/") + "/" + raw
}

// ParseMirrors는 설정 항목의 미러 접두사를 파싱한다(쉼표/줄바꿈/공백 구분).
func ParseMirrors(raw string) []string {
	fields := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == '\n' || r == '\r' || r == ' ' || r == '\t'
	})
	out := make([]string, 0, len(fields))
	for _, f := range fields {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

func pickAsset(assets []releaseAsset) (out releaseAsset) {
	osName := runtime.GOOS
	arch := runtime.GOARCH
	// mihomo의 명명: mihomo-windows-amd64-v1.19.0.zip / mihomo-linux-amd64-v1.19.0.gz
	// 같은 버전에는 -v1/-v2/-v3, -go120, -compatible 등의 변형이 있습니다; 접미사가 없는 것을 우선 선택하세요
	// 일반 패키지가 우선이고, 그다음이 compatible/특정 Go 버전입니다.
	want := fmt.Sprintf("mihomo-%s-%s-", osName, arch)
	generic := regexp.MustCompile(`^mihomo-` + regexp.QuoteMeta(osName) + `-` + regexp.QuoteMeta(arch) + `-v\d+\.\d+\.\d+\.(zip|gz)$`)
	bestScore := -1
	for _, a := range assets {
		name := strings.ToLower(a.Name)
		if !strings.HasPrefix(name, want) {
			continue
		}
		if !strings.HasSuffix(name, ".zip") && !strings.HasSuffix(name, ".gz") {
			continue
		}
		score := 50
		switch {
		case generic.MatchString(name):
			score = 100
		case strings.Contains(name, "compatible"):
			score = 10
		case strings.Contains(name, "-go1"):
			score = 30
		case strings.Contains(name, "-v1-"), strings.Contains(name, "-v2-"), strings.Contains(name, "-v3-"):
			score = 40
		}
		if score > bestScore {
			bestScore = score
			out = a
		}
	}
	return out
}

func downloadText(ctx context.Context, client *http.Client, url string, max int64) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, max))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(b)), nil
}

func unzipBinary(data []byte) ([]byte, error) {
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return nil, fmt.Errorf("mihomo zip 압축 해제 실패: %w", err)
	}
	for _, f := range zr.File {
		base := strings.ToLower(filepath.Base(f.Name))
		// 공식 Windows 패키지의 파일명은 mihomo-windows-amd64.exe이다; mihomo.exe만 인식하지 말 것.
		if !strings.HasPrefix(base, "mihomo") || (!strings.HasSuffix(base, ".exe") && base != "mihomo") {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		defer rc.Close()
		return io.ReadAll(io.LimitReader(rc, downloadLimit))
	}
	return nil, fmt.Errorf("mihomo zip에 mihomo 실행 파일이 없습니다")
}

func gunzip(data []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("mihomo gz 압축 해제 실패: %w", err)
	}
	defer zr.Close()
	return io.ReadAll(io.LimitReader(zr, downloadLimit))
}

func freePort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	return ln.Addr().(*net.TCPAddr).Port, nil
}

// lastPortPath는 마지막으로 성공적으로 리슨한 mixed-port를 기록하며, 재시작 시 포트를 최대한 안정적으로 유지하는 데 사용됩니다.
func (m *Manager) lastPortPath() string { return filepath.Join(m.dir, "mixed-port") }

func (m *Manager) readLastPort() int {
	raw, err := os.ReadFile(m.lastPortPath())
	if err != nil {
		return 0
	}
	port, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || port <= 0 || port > 65535 {
		return 0
	}
	return port
}

func (m *Manager) rememberPort(port int) {
	if port <= 0 {
		return
	}
	if err := os.MkdirAll(m.dir, 0o755); err != nil {
		return
	}
	_ = os.WriteFile(m.lastPortPath(), []byte(strconv.Itoa(port)), 0o600)
}

func portFree(port int) bool {
	ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.1", fmt.Sprintf("%d", port)))
	if err != nil {
		return false
	}
	_ = ln.Close()
	return true
}

func portOpen(host string, port int, timeout time.Duration) bool {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, fmt.Sprintf("%d", port)), timeout)
	if err != nil {
		return false
	}
	_ = conn.Close()
	return true
}

func probeViaHTTPProxy(ctx context.Context, proxy string) error {
	c, err := proxyprobe.ClientFor(proxy, 8*time.Second)
	if err != nil {
		return err
	}
	for _, target := range []string{
		"https://api.ipify.org?format=json",
		"http://www.gstatic.com/generate_204",
	} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			continue
		}
		resp, err := c.Do(req)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		_ = resp.Body.Close()
		if resp.StatusCode >= 200 && resp.StatusCode < 400 {
			return nil
		}
	}
	return fmt.Errorf("mixed-port를 통한 대상 활성 확인 요청 실패")
}

func detectVersion(binary string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, binary, "-v").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func tail(path string, max int) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return ""
	}
	start := st.Size() - int64(max)
	if start < 0 {
		start = 0
	}
	if _, err := f.Seek(start, io.SeekStart); err != nil {
		return ""
	}
	b, _ := io.ReadAll(io.LimitReader(f, int64(max)))
	// 로그에는 노드 주소가 포함될 수 있습니다. 마지막 구간만 반환하며, 표시 여부는 호출자가 결정합니다.
	return strings.TrimSpace(string(b))
}

// Controller는 이번 실행의 외부 컨트롤러 주소와 secret을 반환합니다(이 프로세스 수명 동안만 유효).
func (m *Manager) Controller() (addr, secret string, ok bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	running := m.cmd != nil && m.cmd.Process != nil
	if !running || m.ctrlAddr == "" || m.ctrlSecret == "" {
		return "", "", false
	}
	return m.ctrlAddr, m.ctrlSecret, true
}

func randomSecret() string {
	buf := make([]byte, 16)
	if _, err := rand.Read(buf); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(buf)
}

// DelayResult는 단일 노드의 지연 테스트 결과입니다(오류 시 DelayMS=0).
type DelayResult struct {
	Name    string `json:"name"`
	DelayMS int64  `json:"delay_ms"`
	Error   string `json:"error,omitempty"`
}

// 노드 속도 측정 상한: 1회 최대 MaxDelayNodes개 노드, 최대 DelayConcurrency개 동시.
const (
	DelayConcurrency = 8
	MaxDelayNodes    = 500
)

// NormalizeDelayTimeout은 단일 노드 속도 측정 타임아웃을 (0,15s]로 수렴시키며, 기본값은 5s입니다.
func NormalizeDelayTimeout(timeout time.Duration) time.Duration {
	if timeout <= 0 || timeout > 15*time.Second {
		return 5 * time.Second
	}
	return timeout
}

// newControllerClient는 루프백만 사용하고 환경 프록시를 우회하는 컨트롤러 HTTP 클라이언트를 생성합니다.
// 사용 후 반드시 CloseIdleConnections를 호출해야 합니다: 제로값 Transport의 IdleConnTimeout은 0이며(절대 회수하지 않음),
// 매 호출마다 새로 생성하는 client는 유휴 연결이 계속 fd를 차지하게 만든다.
func newControllerClient(timeout time.Duration) *http.Client {
	return &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: timeout}
}

// unknownNames는 requested에 있으면서 running에 없는 이름의 개수를 반환합니다.
func unknownNames(requested, running []string) int {
	known := make(map[string]bool, len(running))
	for _, n := range running {
		known[n] = true
	}
	missing := 0
	for _, n := range requested {
		if !known[n] {
			missing++
		}
	}
	return missing
}

// Delay는 mihomo의 /proxies/{name}/delay를 통해 노드의 실제 지연 테스트를 수행합니다.
// names가 비어 있으면 모든 "실제 노드"를 테스트; target이 비어 있으면 gstatic 204 사용; 동시성 8.
func (m *Manager) Delay(ctx context.Context, names []string, target string, timeout time.Duration) ([]DelayResult, error) {
	addr, secret, ok := m.Controller()
	if !ok {
		return nil, fmt.Errorf("mihomo가 실행 중이 아니거나 컨트롤러를 사용할 수 없습니다: 먼저 코어를 시작한 후 속도를 측정하세요")
	}
	if strings.TrimSpace(target) == "" {
		target = "https://www.gstatic.com/generate_204"
	}
	timeout = NormalizeDelayTimeout(timeout)
	// 먼저 실행 중인 커널의 노드 테이블을 한 번 가져옵니다: names가 비어 있을 때 열거하는 데에도 사용하고, '구독이 바뀌었
	// 커널이 여전히 이전 설정」——그렇지 않으면 모든 노드에서 404가 「타임아웃」으로 바뀌어 사용자는 화면 가득 가짜 타임아웃을 보게 됩니다.
	running, err := m.proxyNames(addr, secret)
	if err != nil {
		return nil, err
	}
	if len(names) == 0 {
		names = running
	} else if unknownNames(names, running) == len(names) {
		return nil, fmt.Errorf("실행 중인 커널 구성에 해당 노드가 없습니다: 구독 업데이트 후 먼저 「시작 및 정책 적용」을 실행한 뒤 속도를 측정하세요")
	}
	if len(names) > MaxDelayNodes {
		return nil, fmt.Errorf("한 번에 최대 %d개 노드 속도 측정(현재 %d), 범위를 좁혀 주세요", MaxDelayNodes, len(names))
	}
	known := make(map[string]bool, len(running))
	for _, n := range running {
		known[n] = true
	}
	client := newControllerClient(timeout + 3*time.Second)
	defer client.CloseIdleConnections()
	results := make([]DelayResult, len(names))
	var wg sync.WaitGroup
	sem := make(chan struct{}, DelayConcurrency)
	for i, name := range names {
		if !known[name] {
			// 새로 추가/이름 변경된 구독 노드: 이유를 바로 알려 주고, 404가 확정된 요청을 보내지 마세요(타임아웃으로 처리됨).
			results[i] = DelayResult{Name: name, Error: "노드가 현재 커널 구성에 없습니다(구독이 업데이트되었나요?)"}
			continue
		}
		// 먼저 슬롯을 선점한 뒤 goroutine 시작: 동시성 상한이 goroutine 수를 함께 제한.
		sem <- struct{}{}
		wg.Add(1)
		go func(idx int, node string) {
			defer wg.Done()
			defer func() { <-sem }()
			results[idx] = delayOne(ctx, client, addr, secret, node, target, timeout)
		}(i, name)
	}
	wg.Wait()
	return results, nil
}

// proxyNames는 mihomo /proxies를 읽고 그룹/내장 정책/가짜 노드를 걸러내 실제 노드 이름을 반환합니다.
func (m *Manager) proxyNames(addr, secret string) ([]string, error) {
	req, err := http.NewRequest(http.MethodGet, "http://"+addr+"/proxies", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	client := newControllerClient(5 * time.Second)
	defer client.CloseIdleConnections()
	var resp *http.Response
	for attempt := 0; attempt < 3; attempt++ {
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		// 막 시작할 때 컨트롤러는 mixed-port보다 수십 밀리초 늦게 준비될 수 있다.
		if attempt < 2 {
			time.Sleep(200 * time.Millisecond)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("mihomo 노드 목록 읽기 실패: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("mihomo 노드 목록 읽기 실패: HTTP %d", resp.StatusCode)
	}
	var payload struct {
		Proxies map[string]struct {
			Type string `json:"type"`
		} `json:"proxies"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&payload); err != nil {
		return nil, fmt.Errorf("mihomo 노드 목록 파싱 실패: %w", err)
	}
	skipTypes := map[string]bool{
		"selector": true, "urltest": true, "fallback": true, "loadbalance": true,
		"direct": true, "reject": true, "rejectdrop": true, "pass": true, "compatible": true,
	}
	out := make([]string, 0, len(payload.Proxies))
	for name, p := range payload.Proxies {
		t := strings.ToLower(strings.ReplaceAll(p.Type, "-", ""))
		if skipTypes[t] || isDisplayNoiseName(name) {
			continue
		}
		out = append(out, name)
	}
	return out, nil
}

func delayOne(ctx context.Context, client *http.Client, addr, secret, name, target string, timeout time.Duration) DelayResult {
	res := DelayResult{Name: name}
	u := "http://" + addr + "/proxies/" + url.PathEscape(name) + "/delay?timeout=" +
		strconv.FormatInt(timeout.Milliseconds(), 10) + "&url=" + url.QueryEscape(target)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	req.Header.Set("Authorization", "Bearer "+secret)
	resp, err := client.Do(req)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		// mihomo는 {"message":"..."}로 실패 원인을 설명합니다.
		var m struct {
			Message string `json:"message"`
		}
		_ = json.Unmarshal(body, &m)
		res.Error = strings.TrimSpace(m.Message)
		if res.Error == "" {
			res.Error = fmt.Sprintf("HTTP %d", resp.StatusCode)
		}
		return res
	}
	var payload struct {
		Delay int64 `json:"delay"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		res.Error = "지연 결과 파싱 실패"
		return res
	}
	res.DelayMS = payload.Delay
	return res
}
