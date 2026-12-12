// Package listener는 레드팀을 위한 TCP 콜백 수신기(콜백 수신기)를 구현합니다
// operations: catch reverse-shell callbacks and OOB connections while the agent
// does other work, and record every session as evidence.
//
// 설계 경계(의도적으로 하지 않음):
//   - 대화형 셸 관리자는 만들지 않습니다 (그건 C2 프레임워크의 일이며, Sliver/Mythic은 통합 대상이지
//     경쟁 대상). 리스너는 '연결을 받아내고 + 증거를 남기는' 역할; 대화형 작업은 agent가 Bash로
//     내부의 nc/socat가 직접 완료합니다.
//   - 캡처에는 상한이 있음(세션당 64KB 미리보기), 대상이 리스너를 데이터 펌프로 사용해 메모리를 고갈시키는 것을 방지.
//   - 포트 허용 목록 기본값 1024-65535(낮은 포트 바인딩에는 root 필요, 서비스 사용자에는 없음; 정말 80/443
//     hostd 또는 포트 포워딩을 경유).
//
// 동시성 모델: listener마다 accept goroutine 하나 + 연결마다 읽기 goroutine 하나;
// Manager.mu는 listeners map을 보호합니다. Stop은 정상 종료합니다(accept 닫기, 모든 연결 닫기).
package listener

import (
	"context"
	"fmt"
	"net"
	"sort"
	"sync"
	"time"
)

const (
	// MaxCapturePerSession은 단일 세션에서 캡처하는 바이트 상한(폭주 방지)이다.
	MaxCapturePerSession = 64 * 1024
	// MaxSessionsPerListener는 각 리스너가 보존하는 세션 상한입니다. 리스너는 설계상 공인 인터넷에 공개되며,
	// 제한이 없으면 스캐너 하나만으로 세션 목록과 goroutine을 메모리 고갈까지 쌓을 수 있다.
	MaxSessionsPerListener = 2000
	// MinPort/MaxPort는 바인딩이 허용되는 포트 범위입니다.
	MinPort = 1024
	MaxPort = 65535
)

// Session은 한 번의 재연결 기록입니다.
type Session struct {
	ID          string    `json:"id"`
	Remote      string    `json:"remote"`
	ConnectedAt time.Time `json:"connected_at"`
	LastActive  time.Time `json:"last_active"`
	BytesIn     int64     `json:"bytes_in"`
	// Preview는 캡처된 앞부분 MaxCapturePerSession 바이트(UTF-8 내결함성 디코딩)입니다.
	// 리버스 shell의 초기 출력, OOB 요청 라인, banner가 모두 여기에 있습니다.
	Preview string `json:"preview"`
	Open    bool   `json:"open"`

	conn net.Conn // 세션 초과로 제거될 때 이를 사용해 연결을 끊어 읽기 goroutine이 자연스럽게 종료되도록 합니다
}

// Listener는 실행 중인 콜백 수신기입니다.
type Listener struct {
	Name      string     `json:"name"`
	Port      int        `json:"port"`
	StartedAt time.Time  `json:"started_at"`
	Sessions  []*Session `json:"sessions"`

	mu   sync.Mutex
	ln   net.Listener
	ctx  context.Context
	stop context.CancelFunc
}

// appendSession은 새 연결을 기록하고, 세션 수가 상한에 도달하면 가장 오래된 종료된 세션부터 제거합니다,
// 모두 열려 있으면 가장 오래된 항목을 제거하고 연결을 끊어 세션 목록이 유한하게 유지되도록 합니다.
func (l *Listener) appendSession(s *Session) {
	var evicted *Session
	l.mu.Lock()
	if len(l.Sessions) >= MaxSessionsPerListener {
		drop := 0
		for i := range l.Sessions {
			if !l.Sessions[i].Open {
				drop = i
				break
			}
		}
		evicted = l.Sessions[drop]
		l.Sessions = append(l.Sessions[:drop], l.Sessions[drop+1:]...)
	}
	l.Sessions = append(l.Sessions, s)
	l.mu.Unlock()
	if evicted != nil && evicted.conn != nil {
		_ = evicted.conn.Close()
	}
}

// Snapshot은 세션 목록의 복사본을 반환합니다(연결 시간 내림차순, 최신이 앞).
func (l *Listener) Snapshot() []Session {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := make([]Session, 0, len(l.Sessions))
	for i := len(l.Sessions) - 1; i >= 0; i-- {
		out = append(out, *l.Sessions[i])
	}
	return out
}

// Manager는 모든 리스너를 관리합니다(프로세스 수준 싱글턴, server가 보유).
type Manager struct {
	mu        sync.Mutex
	listeners map[string]*Listener
}

// NewManager 생성자.
func NewManager() *Manager {
	return &Manager{listeners: map[string]*Listener{}}
}

// validateName은 리스너 이름을 검증합니다(경로 유형 주입 방지, 단지 키일 뿐).
func validateName(name string) error {
	if name == "" || len(name) > 64 {
		return fmt.Errorf("이름은 1-64자여야 합니다")
	}
	for _, r := range name {
		ok := r == '-' || r == '_' || r == '.' ||
			(r >= '0' && r <= '9') || (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')
		if !ok {
			return fmt.Errorf("이름에는 영문자, 숫자 및 -_.만 허용됩니다")
		}
	}
	return nil
}

// Start는 리스너를 시작합니다. 포트는 반드시 MinPort-MaxPort 범위여야 하며, 같은 이름이 이미 있으면 오류를 보고합니다.
func (m *Manager) Start(name string, port int) (*Listener, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	if port < MinPort || port > MaxPort {
		return nil, fmt.Errorf("포트는 %d-%d 범위여야 합니다(낮은 포트는 권한이 필요하며, 포트 포워딩을 사용합니다)", MinPort, MaxPort)
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.listeners[name]; ok {
		return nil, fmt.Errorf("리스너 %q이(가) 이미 존재합니다", name)
	}
	// 서로 다른 리스너가 같은 포트를 두고 경쟁하면 net.Listen에서 자연스럽게 실패하므로 별도 중복 검사가 필요 없다.
	ln, err := net.Listen("tcp", fmt.Sprintf(":%d", port))
	if err != nil {
		return nil, fmt.Errorf(":%d 바인딩 실패: %w", port, err)
	}
	ctx, stop := context.WithCancel(context.Background())
	l := &Listener{Name: name, Port: port, StartedAt: time.Now(), ln: ln, ctx: ctx, stop: stop}
	m.listeners[name] = l
	go l.acceptLoop()
	return l, nil
}

// acceptLoop는 역방향 연결을 수락하며, 각 연결마다 읽기 goroutine이 하나씩 있습니다.
func (l *Listener) acceptLoop() {
	for {
		conn, err := l.ln.Accept()
		if err != nil {
			return // 리스너가 닫혔습니다
		}
		if l.ctx.Err() != nil {
			_ = conn.Close()
			return
		}
		go l.handleConn(conn)
	}
}

// handleConn이 세션 하나를 캡처한다: 원격 주소, 시간, 제한된 미리보기. 연결은 열린 상태로 유지된다(재연결되는
// shell/banner는 보통 연결을 유지), 원격이 닫히거나 리스너가 중지되면 마무리한다.
func (l *Listener) handleConn(conn net.Conn) {
	s := &Session{
		ID:          fmt.Sprintf("%d", time.Now().UnixNano()),
		Remote:      conn.RemoteAddr().String(),
		ConnectedAt: time.Now(),
		Open:        true,
		conn:        conn,
	}
	l.appendSession(s)
	defer func() {
		// 필드 쓰기는 Snapshot 읽기와 같은 잠금을 사용해야 하며, 그렇지 않으면 dangling read가 발생합니다(-race에서 보고됨).
		l.mu.Lock()
		s.Open = false
		l.mu.Unlock()
		_ = conn.Close()
	}()
	buf := make([]byte, 4096)
	var captured int
	for {
		if l.ctx.Err() != nil {
			return
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
		n, err := conn.Read(buf)
		if n > 0 {
			l.mu.Lock()
			s.LastActive = time.Now()
			s.BytesIn += int64(n)
			if captured < MaxCapturePerSession {
				take := n
				if captured+take > MaxCapturePerSession {
					take = MaxCapturePerSession - captured
				}
				s.Preview += string(buf[:take])
				// 비인쇄 쓰레기를 버리는 대략적 처리는 직렬화 측에 맡긴다(JSON이 이스케이프함). 여기서는 정제하지 않는다.
				captured += take
			}
			l.mu.Unlock()
		}
		if err != nil {
			if ne, ok := err.(net.Error); ok && ne.Timeout() {
				continue // 읽기 타임아웃은 종료가 아님: 역연결 shell은 장시간 조용할 수 있음
			}
			return // 원격 종료
		}
	}
}

// Stop은 리스너 하나를 중지하고 최종 세션 스냅샷을 반환합니다.
func (m *Manager) Stop(name string) ([]Session, error) {
	m.mu.Lock()
	l, ok := m.listeners[name]
	if !ok {
		m.mu.Unlock()
		return nil, fmt.Errorf("리스너 %q이(가) 존재하지 않습니다", name)
	}
	delete(m.listeners, name)
	m.mu.Unlock()
	l.stop()
	_ = l.ln.Close()
	// 읽기 goroutine이 마무리하고 Open=false를 표시할 시간을 조금 줍니다.
	time.Sleep(200 * time.Millisecond)
	return l.Snapshot(), nil
}

// Get은 리스너의 세션 스냅샷을 반환합니다.
func (m *Manager) Get(name string) ([]Session, bool) {
	m.mu.Lock()
	l, ok := m.listeners[name]
	m.mu.Unlock()
	if !ok {
		return nil, false
	}
	return l.Snapshot(), true
}

// List는 실행 중인 모든 리스너를 이름순으로 반환합니다.
func (m *Manager) List() []*Listener {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]*Listener, 0, len(m.listeners))
	for _, l := range m.listeners {
		out = append(out, l)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}
