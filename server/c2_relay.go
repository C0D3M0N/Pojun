// C2 이그레스 구성(선택 기능): '역연결 주소를 어떻게 채울지' 문제를 해결. 두 가지 네트워크 형태:
//
//	direct — POJUN 호스트와 대상 네트워크에 도달 가능(로컬에 공인 IP가 있거나 같은 내부 네트워크): LHOST는 로컬 머신 사용
//	          NIC 주소(net_context에 이미 있음), LPORT = 수신 대기 포트.
//	ssh    —— POJUN 호스트는 공인망이 없고, 사용자에게는 공인망 중계 머신이 하나 있습니다: POJUN이 자동으로 SSH를 수립합니다
//	          리버스 터널(ssh -R 중계 포트→로컬 수신 포트), LHOST/LPORT는 중계 머신 사용
//	          의 공인 주소. 터널은 플랫폼에서 관리하며(끊기면 재연결), 리스너가 멈추면 철거됩니다.
//	manual —— 사용자가 이미 공인망 머신에 포트 포워딩을 수동으로 설정했습니다: 플랫폼은 콜백 정보에만
//	          중계 주소를 표시하고 터널은 관리하지 않습니다.
//
// 모두 선택 사항입니다: 설정하지 않으면 direct와 동등합니다(net_context의 로컬 주소로 폴백).
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// netInterfaceAddrs는 지정된 네트워크 인터페이스의 주소를 나열합니다(CIDR 형식).
func netInterfaceAddrs(name string) ([]string, error) {
	iface, err := net.InterfaceByName(name)
	if err != nil {
		return nil, err
	}
	addrs, err := iface.Addrs()
	if err != nil {
		return nil, err
	}
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		out = append(out, a.String())
	}
	return out, nil
}

// netDialUDP는 패킷을 내보내지 않는 UDP '연결'을 만들어 기본 라우트 소스 주소를 가져옵니다.
func netDialUDP(target string) (*net.UDPConn, error) {
	raddr, err := net.ResolveUDPAddr("udp", target)
	if err != nil {
		return nil, err
	}
	return net.DialUDP("udp", nil, raddr)
}

// C2 출구 설정 키.
const (
	settingC2RelayMode  = "c2_relay_mode"  // direct | ssh | manual(기본값 direct)
	settingC2RelayHost  = "c2_relay_host"  // 중계기 공인 주소(LHOST로 역연결)
	settingC2RelaySSH   = "c2_relay_ssh"   // SSH 리버스 터널 대상 "user@host:port"
	settingC2RelayPass  = "c2_relay_pass"  // SSH 비밀번호(빈 값=key 사용); 마스킹하여 표시
	settingC2RelayKey   = "c2_relay_key"   // SSH 개인 키 경로(선택 사항, 비밀번호보다 우선)
	settingC2RelayIface = "c2_relay_iface" // direct 모드에서 네트워크 인터페이스 지정(비어 있음 = 기본 라우트 인터페이스 자동 선택)
)

// ConnectBack은 agent용 콜백 파라미터입니다(payload의 LHOST/LPORT에 무엇을 채워야 하는지).
type ConnectBack struct {
	Mode  string `json:"mode"`  // direct | ssh | manual
	LHOST string `json:"lhost"` // 대상이 연결해야 할 주소
	LPORT int    `json:"lport"` // 대상이 연결해야 할 포트
	Via   string `json:"via,omitempty"`
}

// c2RelayCfg는 파싱된 현재 구성입니다.
type c2RelayCfg struct {
	Mode  string
	Host  string
	SSH   string
	Pass  string
	Key   string
	Iface string
}

func (s *Server) c2RelayConfig() c2RelayCfg {
	cfg := c2RelayCfg{Mode: "direct"}
	if s.m == nil || s.m.pg == nil {
		return cfg
	}
	if v, _, _ := s.m.pg.GetSetting(settingC2RelayMode); strings.TrimSpace(v) != "" {
		cfg.Mode = strings.TrimSpace(v)
	}
	cfg.Host, _, _ = s.m.pg.GetSetting(settingC2RelayHost)
	cfg.SSH, _, _ = s.m.pg.GetSetting(settingC2RelaySSH)
	cfg.Pass, _, _ = s.m.pg.GetSetting(settingC2RelayPass)
	cfg.Key, _, _ = s.m.pg.GetSetting(settingC2RelayKey)
	cfg.Iface, _, _ = s.m.pg.GetSetting(settingC2RelayIface)
	return cfg
}

// ResolveConnectBack은 리스닝 포트를 대상이 연결해야 할 주소로 해석합니다.
// ssh 모드: LPORT=로컬 수신 포트(터널은 1:1로 릴레이의 같은 번호 포트로 전달—규칙이 단순,
// agent와 수동 점검 모두 표 대조 불필요); LHOST=중계기 공인 주소.
func (s *Server) ResolveConnectBack(listenerPort int) ConnectBack {
	cfg := s.c2RelayConfig()
	switch strings.TrimSpace(cfg.Mode) {
	case "ssh", "manual":
		if strings.TrimSpace(cfg.Host) != "" {
			return ConnectBack{Mode: cfg.Mode, LHOST: strings.TrimSpace(cfg.Host), LPORT: listenerPort,
				Via: "중계 " + strings.TrimSpace(cfg.Host)}
		}
	}
	return ConnectBack{Mode: "direct", LHOST: s.localIPFor(cfg.Iface), LPORT: listenerPort}
}

// localIPFor는 로컬 송신 주소를 가져온다(net_context 도구와 같은 접근의 간소화 버전):
// 지정한 네트워크 카드는 해당 주소를 사용하고, 아니면 UDP 8.8.8.8:80으로 다이얼해 기본 라우트 소스 주소를 가져옴(패킷 미전송);
// 모두 실패하면 127.0.0.1로 폴백.
func (s *Server) localIPFor(iface string) string {
	if strings.TrimSpace(iface) != "" {
		if addrs, err := netInterfaceAddrs(iface); err == nil {
			for _, a := range addrs {
				if ip := strings.Split(a, "/")[0]; ip != "" && ip != "127.0.0.1" {
					return ip
				}
			}
		}
	}
	c, err := netDialUDP("8.8.8.8:80")
	if err == nil {
		defer func() { _ = c.Close() }()
		if addr := c.LocalAddr().String(); strings.Contains(addr, ":") {
			if ip := strings.Split(addr, ":")[0]; ip != "" {
				return ip
			}
		}
	}
	return "127.0.0.1"
}

// ── SSH 리버스 터널 호스팅 ────────────────────────────────────────────────

// relayTunnels는 리스너마다 하나씩 SSH 역방향 터널 프로세스를 관리합니다.
type relayTunnels struct {
	mu      sync.Mutex
	byName  map[string]*exec.Cmd
	cancels map[string]context.CancelFunc
}

var relayTunnelMgr = &relayTunnels{byName: map[string]*exec.Cmd{}, cancels: map[string]context.CancelFunc{}}

// startRelayTunnel은 리스너를 위해 SSH 역방향 터널을 만듭니다: 중계 :port → 로컬 127.0.0.1:port.
// ExitOnForwardFailure + ServerAlive 킵얼라이브; 프로세스가 종료되면 goroutine이 지수 백오프로 재연결하고,
// 리스너가 중지될 때까지(ctx 취소).
func (s *Server) startRelayTunnel(name string, port int) error {
	cfg := s.c2RelayConfig()
	if strings.TrimSpace(cfg.SSH) == "" {
		return fmt.Errorf("ssh 릴레이가 구성되지 않았습니다(c2_relay_ssh = user@host:port)")
	}
	userHost, sshPort := cfg.SSH, "22"
	if i := strings.LastIndex(cfg.SSH, ":"); i > 0 {
		userHost, sshPort = cfg.SSH[:i], cfg.SSH[i+1:]
	}
	key, pass := strings.TrimSpace(cfg.Key), strings.TrimSpace(cfg.Pass)
	// 재연결할 때마다 Cmd를 다시 생성합니다: exec.Cmd는 한 번 사용한 뒤 재사용할 수 없습니다(값으로 복사할 수도 없습니다).
	build := func() *exec.Cmd {
		args := []string{
			"-N", "-T",
			"-o", "ExitOnForwardFailure=yes",
			"-o", "ServerAliveInterval=15",
			"-o", "ServerAliveCountMax=4",
			"-o", "StrictHostKeyChecking=accept-new",
			"-p", sshPort,
			"-R", fmt.Sprintf("0.0.0.0:%d:127.0.0.1:%d", port, port),
		}
		var cmd *exec.Cmd
		switch {
		case key != "":
			args = append(args, "-i", key, "-o", "BatchMode=yes", userHost)
			cmd = exec.Command("ssh", args...)
		case pass != "":
			// 비밀번호 인증은 sshpass를 사용한다(Kali/Ubuntu에서는 apt install sshpass 가능).
			args = append(args, userHost)
			cmd = exec.Command("sshpass", append([]string{"-e"}, args...)...)
			cmd.Env = append(cmd.Environ(), "SSHPASS="+pass)
		default:
			args = append(args, userHost)
			cmd = exec.Command("ssh", args...)
		}
		cmd.WaitDelay = time.Second
		return cmd
	}

	first := build()
	if err := first.Start(); err != nil {
		return fmt.Errorf("SSH 릴레이 시작 실패: %w", err)
	}
	// 터널 수명 주기는 리스너를 따르며 HTTP 요청 context에 묶이지 않습니다(요청 종료 시 cancel하면 터널이 죽습니다).
	tunnelCtx, cancel := context.WithCancel(context.Background())

	relayTunnelMgr.mu.Lock()
	relayTunnelMgr.byName[name] = first
	relayTunnelMgr.cancels[name] = cancel
	relayTunnelMgr.mu.Unlock()

	go func() {
		cmd := first
		backoff := 3 * time.Second
		for {
			waitErr := cmd.Wait()
			if tunnelCtx.Err() != nil {
				return // 리스너 중지: 정상 종료
			}
			log.Printf("[c2] SSH 릴레이 터널 끊김(%s :%d): %v, %s 후 재연결", name, port, waitErr, backoff)
			for {
				select {
				case <-tunnelCtx.Done():
					return
				case <-time.After(backoff):
				}
				if backoff < time.Minute {
					backoff *= 2
				}
				next := build()
				if err := next.Start(); err != nil {
					log.Printf("[c2] SSH 릴레이 재연결 실패(%s :%d): %v", name, port, err)
					continue
				}
				cmd = next
				relayTunnelMgr.mu.Lock()
				relayTunnelMgr.byName[name] = cmd
				relayTunnelMgr.mu.Unlock()
				break
			}
		}
	}()
	log.Printf("[c2] SSH 중계 터널이 설정되었습니다(%s): 중계 :%d → 로컬 127.0.0.1:%d", name, port, port)
	return nil
}

// stopRelayTunnel은 리스너에 해당하는 터널을 해체합니다: 먼저 재연결을 취소한 다음 현재 프로세스를 종료합니다.
// cancel만 하고 kill하지 않으면 ssh 프로세스가 리버스 터널을 계속 점유합니다(포트를 해제할 수 없고, 재연결된 이전 프로세스와도 충돌합니다).
func stopRelayTunnel(name string) {
	relayTunnelMgr.mu.Lock()
	cancel := relayTunnelMgr.cancels[name]
	cmd := relayTunnelMgr.byName[name]
	delete(relayTunnelMgr.byName, name)
	delete(relayTunnelMgr.cancels, name)
	relayTunnelMgr.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if cmd != nil && cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}

// ── REST ────────────────────────────────────────────────────────────

// GET /api/c2/config — 현재 C2 출구 구성을 반환(비밀번호 마스킹).
func (s *Server) c2ConfigGet(w http.ResponseWriter, r *http.Request) {
	cfg := s.c2RelayConfig()
	writeJSON(w, 200, map[string]any{
		"mode":     cfg.Mode,
		"host":     cfg.Host,
		"ssh":      cfg.SSH,
		"key":      cfg.Key,
		"iface":    cfg.Iface,
		"has_pass": cfg.Pass != "",
	})
}

// PUT /api/c2/config — C2 출구 구성을 저장합니다. 필드가 nil이면 변경하지 않습니다; mode는 다음만 받습니다
// direct/ssh/manual；password를 비우려면 빈 문자열을 사용합니다.
func (s *Server) c2ConfigPut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode  *string `json:"mode"`
		Host  *string `json:"host"`
		SSH   *string `json:"ssh"`
		Pass  *string `json:"password"`
		Key   *string `json:"key"`
		Iface *string `json:"iface"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, 400, "bad json: "+err.Error())
		return
	}
	if req.Mode != nil {
		m := strings.TrimSpace(*req.Mode)
		if m != "direct" && m != "ssh" && m != "manual" {
			writeErr(w, 400, "mode는 direct/ssh/manual만 허용됩니다")
			return
		}
		if err := s.m.pg.SetSetting(settingC2RelayMode, m); err != nil {
			writeErr(w, 500, "mode 저장 실패: "+err.Error())
			return
		}
	}
	// DB 저장 실패 시 반드시 오류를 반환해야 합니다——설정이 유실됐는데 사용자가 200을 보면, 다음 재연결 시 재접속 주소가 틀어집니다.
	put := func(key string, v *string) error {
		if v == nil {
			return nil
		}
		return s.m.pg.SetSetting(key, *v)
	}
	for _, kv := range []struct {
		key string
		val *string
	}{
		{settingC2RelayHost, req.Host},
		{settingC2RelaySSH, req.SSH},
		{settingC2RelayPass, req.Pass},
		{settingC2RelayKey, req.Key},
		{settingC2RelayIface, req.Iface},
	} {
		if err := put(kv.key, kv.val); err != nil {
			writeErr(w, 500, "저장 "+kv.key+" 실패: "+err.Error())
			return
		}
	}
	s.c2ConfigGet(w, r)
}
