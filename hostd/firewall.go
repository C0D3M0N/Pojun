package hostd

// 방화벽 임시 허용(ACME HTTP-01/TLS-ALPN-01용).
//
// 설계 요점:
//   - 80/443/TCP만 건드리며, '원래 허용되지 않은' 경우에만 추가하고 사용 후 즉시 철회합니다;
//     원래 허용된 포트는 일절 건드리지 않는다(changed=false, lease 생성 안 함).
//   - firewalld는 runtime 규칙을 사용합니다(--permanent 아님), 재시작하면 사라집니다;
//     ufw의 allow는 영구적이므로 lease를 디스크에 기록하고, hostd 재시작 후 먼저 잔여 규칙을 제거합니다.
//   - 클라우드 제공업체의 보안 그룹은 로컬에 없어 변경할 수 없습니다. 상태 인터페이스에서 안내를 제공하므로 사용자가 직접 허용해야 합니다.
//   - hostd의 systemd 유닛은 CAP_NET_ADMIN과 AF_NETLINK를 반드시 포함해야 하며, 그렇지 않으면 ufw/nft는 모두 실패합니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	fwLeaseTTLMax   = 30 * time.Minute
	fwLeaseTTLMin   = time.Minute
	fwLeaseStateDir = "/var/lib/pojun-hostd"
	fwLeaseFileName = "firewall-leases.json"
)

type fwLease struct {
	ID        string    `json:"id"`
	Port      int       `json:"port"`
	Proto     string    `json:"proto"`
	Backend   string    `json:"backend"`
	CreatedAt time.Time `json:"created_at"`
	ExpiresAt time.Time `json:"expires_at"`
	// State가 opening이면 규칙이 이미 기록됐지만 아직 확인되지 않았을 수 있음; 복구 시에도 마찬가지로 철회해야 함.
	State string `json:"state"`
}

type firewallManager struct {
	mu      sync.Mutex
	leases  map[string]*fwLease
	path    string
	backend string // ufw | firewalld | ""
	active  bool
	// runCmd는 주입 가능(테스트용): 기본적으로 로컬의 ufw/firewall-cmd를 실행합니다.
	runCmd func(ctx context.Context, name string, args ...string) (string, error)
}

func newFirewallManager() *firewallManager {
	f := &firewallManager{leases: map[string]*fwLease{}}
	dir := fwLeaseStateDir
	if err := os.MkdirAll(dir, 0o700); err != nil {
		dir = "/run/pojun"
	}
	f.path = filepath.Join(dir, fwLeaseFileName)
	f.detect()
	f.recover()
	return f
}

// detect는 로컬 방화벽 백엔드와 활성화 여부를 식별합니다.
func (f *firewallManager) detect() {
	f.backend, f.active = "", false
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ufwInstalled := false
	if _, err := exec.LookPath("ufw"); err == nil {
		ufwInstalled = true
		if out, err := f.run(ctx, "ufw", "status"); err == nil && strings.Contains(out, "Status: active") {
			f.backend, f.active = "ufw", true
			return
		}
	}
	// ufw가 설치되었지만 활성화되지 않았으면 firewalld를 계속 확인합니다. 그렇지 않으면 둘 다 설치된 머신을 잘못 판단하게 됩니다.
	// "활성화된 방화벽 없음"이면 ACME 80/443은 절대 임시로 허용되지 않음.
	if _, err := exec.LookPath("firewall-cmd"); err == nil {
		if out, err := f.run(ctx, "firewall-cmd", "--state"); err == nil && strings.TrimSpace(out) == "running" {
			f.backend, f.active = "firewalld", true
			return
		}
	}
	if ufwInstalled {
		f.backend, f.active = "ufw", false
	}
}

func (f *firewallManager) run(ctx context.Context, name string, args ...string) (string, error) {
	c, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	if f.runCmd != nil {
		return f.runCmd(c, name, args...)
	}
	cmd := exec.CommandContext(c, name, args...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s %s: %w: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

// status는 메인 서비스/프론트엔드에 반환되는 상태입니다.
func (f *firewallManager) status() map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	leases := make([]map[string]any, 0, len(f.leases))
	for _, l := range f.leases {
		leases = append(leases, map[string]any{
			"id": l.ID, "port": l.Port, "proto": l.Proto,
			"backend": l.Backend, "expires_at": l.ExpiresAt,
		})
	}
	sort.Slice(leases, func(i, j int) bool { return leases[i]["port"].(int) < leases[j]["port"].(int) })
	hint := ""
	if f.backend == "" {
		hint = "ufw/firewalld가 감지되지 않았습니다: 이 컴퓨터에 관리 가능한 방화벽이 없습니다. 클라우드 공급업체 보안 그룹에서 차단하는 경우 80/443을 직접 허용하세요"
	} else if !f.active {
		hint = f.backend + " 비활성화됨: 포트는 기본적으로 접근 가능하며, 프로그램은 방화벽을 변경하지 않습니다"
	}
	return map[string]any{
		"available": f.backend != "",
		"backend":   f.backend,
		"active":    f.active,
		"leases":    leases,
		"hint":      hint,
	}
}

func validFirewallPort(port int) error {
	if port != 80 && port != 443 {
		return fmt.Errorf("80/443(ACME 챌린지 포트)만 임시 허용할 수 있습니다. 받은 값: %d", port)
	}
	return nil
}

// open은 port/tcp를 임시로 허용합니다. changed=false는 원래 허용되어 있었고 변경이 없었음을 의미합니다.
func (f *firewallManager) open(ctx context.Context, port int, ttl time.Duration) (string, bool, error) {
	if err := validFirewallPort(port); err != nil {
		return "", false, err
	}
	if ttl < fwLeaseTTLMin {
		ttl = fwLeaseTTLMin
	}
	if ttl > fwLeaseTTLMax {
		ttl = fwLeaseTTLMax
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.backend == "" || !f.active {
		// 시작 시점에는 방화벽이 설치/활성화되지 않았을 수 있으므로 신청 전에 다시 탐지합니다(예: 방금 ufw 활성화).
		f.detect()
	}
	if f.backend == "" || !f.active {
		// 활성화된 방화벽이 없습니다: 포트는 원래 열려 있으므로 변경할 필요가 없습니다.
		return "", false, nil
	}
	allowed, err := f.allowedLocked(ctx, port)
	if err != nil {
		return "", false, err
	}
	if allowed {
		// 같은 포트에 우리 자신의 임시 임대가 이미 있으면 갱신하여 먼저 만료되는 lease를 피합니다.
		// 뒤의 ACME 챌린지가 아직 사용 중인 규칙을 철회합니다; 관리자가 수동으로 허용한 규칙은 없습니다
		// lease는 여기서 수정하지 않습니다.
		for _, l := range f.leases {
			if l.Port == port && l.Proto == "tcp" && l.State == "open" {
				l.ExpiresAt = time.Now().UTC().Add(ttl)
				_ = f.persistLocked()
				return l.ID, false, nil
			}
		}
		return "", false, nil
	}
	lease := &fwLease{
		ID:        newID(),
		Port:      port,
		Proto:     "tcp",
		Backend:   f.backend,
		CreatedAt: time.Now().UTC(),
		ExpiresAt: time.Now().UTC().Add(ttl),
		State:     "opening",
	}
	// 먼저 디스크에 기록한 뒤 규칙 변경: 크래시 후 재시작해야 어떤 규칙을 취소할지 알 수 있다.
	f.leases[lease.ID] = lease
	if err := f.persistLocked(); err != nil {
		delete(f.leases, lease.ID)
		return "", false, fmt.Errorf("방화벽 임대 기록 실패(규칙 변경 없음): %w", err)
	}
	if err := f.addLocked(ctx, port); err != nil {
		// add는 “부분 적용”될 수 있습니다(v4 성공/v6 실패, 명령 시간 초과). 먼저 철회를 시도합니다;
		// 철회할 수 없으면 임대를 유지해 recover/TTL이 계속 처리하게 합니다.
		if rmErr := f.removeBackendLocked(ctx, lease.Backend, port); rmErr != nil {
			lease.State = "opening"
			lease.ExpiresAt = time.Now().UTC().Add(5 * time.Minute)
			_ = f.persistLocked()
			time.AfterFunc(5*time.Minute, func() { f.expire(context.Background(), lease.ID) })
		} else {
			delete(f.leases, lease.ID)
			_ = f.persistLocked()
		}
		if fwPermissionError(err) {
			return "", false, fmt.Errorf("%w(도우미에 CAP_NET_ADMIN/AF_NETLINK가 없음: hostd를 재시작하세요. 그래도 적용되지 않으면 install.sh를 다시 실행해 유닛을 업데이트하세요)", err)
		}
		return "", false, err
	}
	lease.State = "open"
	_ = f.persistLocked()
	f.logf("%d/tcp 임시 허용 (%s, %s 만료) lease=%s", port, f.backend, lease.ExpiresAt.Format(time.RFC3339), lease.ID)
	time.AfterFunc(time.Until(lease.ExpiresAt), func() { f.expire(context.Background(), lease.ID) })
	return lease.ID, true, nil
}

// release 는 lease 하나를 취소합니다. 멱등: 존재하지 않는 lease 는 nil 을 반환합니다.
func (f *firewallManager) release(ctx context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	lease, ok := f.leases[id]
	if !ok {
		return nil
	}
	if lease.State == "open" || lease.State == "opening" {
		backend := lease.Backend
		if backend == "" {
			backend = f.backend
		}
		if err := f.removeBackendLocked(ctx, backend, lease.Port); err != nil {
			// 규칙 삭제에 실패하면 리스를 삭제할 수 없음: ufw allow는 지속 규칙이라 기록이 사라짐
			// 영구적으로 열린 채 아무도 추적하지 않게 됩니다. 유지하고 5분 후 재시도하세요.
			if lease.ExpiresAt.Before(time.Now().UTC()) || lease.ExpiresAt.Equal(time.Now().UTC()) {
				lease.ExpiresAt = time.Now().UTC().Add(5 * time.Minute)
			}
			_ = f.persistLocked()
			time.AfterFunc(5*time.Minute, func() { f.expire(context.Background(), lease.ID) })
			f.logf("%d/tcp 취소 실패(리스 유지 후 재시도): %v", lease.Port, err)
			return err
		}
	}
	delete(f.leases, id)
	_ = f.persistLocked()
	f.logf("임시 허용 취소됨 %d/tcp lease=%s", lease.Port, id)
	return nil
}

// expire는 TTL 만료를 처리한다: 임대는 동일 포트 갱신으로 연장될 수 있으며, 이전 timer가 만료될 때
// 직접 release하면 안 됩니다. 그렇지 않으면 아직 사용 중인 규칙을 너무 일찍 철회합니다.
func (f *firewallManager) expire(ctx context.Context, id string) {
	f.mu.Lock()
	lease, ok := f.leases[id]
	if !ok {
		f.mu.Unlock()
		return
	}
	wait := time.Until(lease.ExpiresAt)
	if wait > 0 {
		f.mu.Unlock()
		// 재타이밍에는 별도 ctx를 사용한다: 호출자(HTTP 요청/이전 리스 갱신)의 ctx가 이미 취소되었을 수 있다.
		time.AfterFunc(wait, func() { f.expire(context.Background(), id) })
		return
	}
	f.mu.Unlock()
	_ = f.release(ctx, id)
}

// recover는 hostd 재시작을 처리: 디스크에 기록된 lease를 모두 취소(규칙은 여전히 남아 있을 수 있음).
func (f *firewallManager) recover() {
	b, err := os.ReadFile(f.path)
	if err != nil {
		return
	}
	var saved []*fwLease
	if json.Unmarshal(b, &saved) != nil {
		return
	}
	ctx := context.Background()
	now := time.Now()
	for _, l := range saved {
		if l == nil || l.Port == 0 || l.ID == "" {
			continue
		}
		// 80/443만 처리: 임대 파일이 변조되었거나 다른 버전에서 온 경우 임의 포트로 처리하면 안 됩니다
		// ufw delete / firewall-cmd --remove-port, 그렇지 않으면 관리자 자신의 규칙을 삭제하게 됩니다.
		if validFirewallPort(l.Port) != nil {
			f.logf("복구: 잘못된 포트의 임대 %s 무시(port=%d)", l.ID, l.Port)
			continue
		}
		// 만료되지 않았고 규칙이 기록된 것이 확인되면: 인수 리스는 계속 유효하며, 만료 시 취소한다.
		// 이렇게 하면 hostd 자체 재시작(예: 유닛 패치)이 진행 중인 ACME 챌린지를 중단시키지 않습니다.
		if l.State == "open" && l.ExpiresAt.After(now) {
			f.mu.Lock()
			f.leases[l.ID] = l
			f.mu.Unlock()
			time.AfterFunc(time.Until(l.ExpiresAt), func() { f.expire(context.Background(), l.ID) })
			f.logf("복구: 만료되지 않은 %d/tcp 임시 허용 인계(%s 만료)", l.Port, l.ExpiresAt.Format(time.RFC3339))
			continue
		}
		if f.backend != "" && f.active {
			backend := l.Backend
			if backend == "" {
				backend = f.backend
			}
			if err := f.removeBackendLocked(ctx, backend, l.Port); err != nil {
				// 철회 실패: 메모리에 남겨 TTL까지 기다렸다가 재시도하여 규칙이 영구적으로 남지 않게 함.
				f.mu.Lock()
				l.State = "open"
				l.ExpiresAt = time.Now().UTC().Add(5 * time.Minute)
				f.leases[l.ID] = l
				f.mu.Unlock()
				f.logf("복구 시 %d/tcp 철회 실패: %v", l.Port, err)
				time.AfterFunc(5*time.Minute, func() { f.expire(context.Background(), l.ID) })
				continue
			}
			f.logf("복구: 이전에 남은 %d/tcp 임시 허용을 취소했습니다", l.Port)
		}
	}
	f.mu.Lock()
	// 백엔드가 사용 가능하고 취소 대기 항목이 없음을 확인했을 때만 레코드를 삭제합니다; 백엔드 프로브가 실패하면 파일을 유지합니다,
	// 다음 시작 때 다시 시도하여 '아직 열려 있을 수 있는 포트'를 영구히 잊지 않도록 합니다.
	// 백엔드가 활성화되지 않았을 때는 파일을 삭제할 수 없다: 규칙이 여전히 영구 규칙(ufw)일 수 있으므로 다음
	// 백엔드가 사용 가능할 때 철회합니다; 리스가 비워졌고 백엔드가 active임을 확인한 경우에만 정리합니다.
	if len(f.leases) == 0 && f.backend != "" && f.active {
		_ = os.Remove(f.path)
	}
	f.mu.Unlock()
}

func (f *firewallManager) allowedLocked(ctx context.Context, port int) (bool, error) {
	switch f.backend {
	case "ufw":
		out, err := f.run(ctx, "ufw", "status")
		if err != nil {
			return false, err
		}
		return ufwAllows(out, port), nil
	case "firewalld":
		_, err := f.run(ctx, "firewall-cmd", fmt.Sprintf("--query-port=%d/tcp", port))
		if err == nil {
			return true, nil
		}
		// query 종료 코드 1 = 허용 안 됨, 장애 아님.
		if strings.Contains(err.Error(), "exit status 1") {
			return false, nil
		}
		return false, err
	}
	return false, fmt.Errorf("지원되지 않는 방화벽 백엔드")
}

func (f *firewallManager) addLocked(ctx context.Context, port int) error {
	switch f.backend {
	case "ufw":
		_, err := f.run(ctx, "ufw", "allow", fmt.Sprintf("%d/tcp", port))
		return err
	case "firewalld":
		_, err := f.run(ctx, "firewall-cmd", fmt.Sprintf("--add-port=%d/tcp", port))
		return err
	}
	return fmt.Errorf("지원되지 않는 방화벽 백엔드")
}

func (f *firewallManager) removeLocked(ctx context.Context, port int) error {
	return f.removeBackendLocked(ctx, f.backend, port)
}

func (f *firewallManager) removeBackendLocked(ctx context.Context, backend string, port int) error {
	switch backend {
	case "ufw":
		_, err := f.run(ctx, "ufw", "delete", "allow", fmt.Sprintf("%d/tcp", port))
		if err != nil && strings.Contains(err.Error(), "Could not delete non-existent rule") {
			return nil
		}
		return err
	case "firewalld":
		_, err := f.run(ctx, "firewall-cmd", fmt.Sprintf("--remove-port=%d/tcp", port))
		if err != nil && strings.Contains(err.Error(), "NOT_ENABLED") {
			return nil
		}
		return err
	}
	return fmt.Errorf("지원되지 않는 방화벽 백엔드")
}

func (f *firewallManager) persistLocked() error {
	if len(f.leases) == 0 {
		_ = os.Remove(f.path)
		return nil
	}
	list := make([]*fwLease, 0, len(f.leases))
	for _, l := range f.leases {
		list = append(list, l)
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := f.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		f.logf("lease 파일 쓰기 실패: %v", err)
		return err
	}
	if err := os.Rename(tmp, f.path); err != nil {
		f.logf("lease 파일 교체 실패: %v", err)
		return err
	}
	return nil
}

func (f *firewallManager) logf(format string, args ...any) {
	log.Printf("[hostd/firewall] "+format, args...)
}

// ufwAllows는 `ufw status` 출력을 파싱해 port/tcp가 허용되었는지 판단합니다.
// `80/tcp`, `80`, `80,443/tcp`, `8000:8100/tcp`, `80/tcp (v6)`와 호환됩니다.
func ufwAllows(status string, port int) bool {
	for _, line := range strings.Split(status, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "Status:") || strings.HasPrefix(line, "To ") || strings.HasPrefix(line, "--") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		to, action := fields[0], fields[1]
		if !strings.EqualFold(action, "ALLOW") {
			continue
		}
		// '출처 Anywhere'인 허용만 열린 것으로 간주: 출처를 제한한 규칙은 Let's Encrypt를 막지 못한다.
		if len(fields) < 3 || !strings.HasPrefix(fields[2], "Anywhere") {
			continue
		}
		// 프로토콜 접미사는 전체 쉼표 목록에 적용됩니다(`9000,9001/udp`는 두 개의 UDP 포트입니다),
		// 먼저 제거한 뒤 쉼표로 분할해야 한다. 그렇지 않으면 첫 항목이 TCP로 오판된다.
		proto := ""
		if i := strings.Index(to, "/"); i >= 0 {
			proto = to[i+1:]
			to = to[:i]
		}
		if proto != "" && proto != "tcp" {
			continue
		}
		for _, item := range strings.Split(to, ",") {
			item = strings.TrimSpace(item)
			if strings.Contains(item, ":") {
				parts := strings.SplitN(item, ":", 2)
				lo, err1 := strconv.Atoi(parts[0])
				hi, err2 := strconv.Atoi(parts[1])
				if err1 == nil && err2 == nil && port >= lo && port <= hi {
					return true
				}
				continue
			}
			if n, err := strconv.Atoi(item); err == nil && n == port {
				return true
			}
		}
	}
	return false
}

// fwPermissionError는 능력/주소 패밀리 제한 때문에 방화벽 명령이 실패했는지 판단한다.
func fwPermissionError(err error) bool {
	if err == nil {
		return false
	}
	m := strings.ToLower(err.Error())
	return strings.Contains(m, "operation not permitted") ||
		strings.Contains(m, "permission denied") ||
		strings.Contains(m, "address family not supported") ||
		strings.Contains(m, "eafnosupport")
}
