package server

// 작업 종료 영수증(issue #39): 작업이 Agent bundle을 빌드할 때 실제 주입된
// worker/planner/mainagent의 출력 구성을 읽기 전용 스냅샷으로 한 번 만들고 영속화:
// tasks.egress_snapshot이며, GET /api/tasks/{id}/egress를 통해 노출됩니다.
//
// 설계 경계(하드 제약):
//   - 순수 읽기 전용: 수집은 agentsForTask가 이미 계산한 세 번의 ProxyAddr()/ProxyCACert()를 재사용
//     값을 반환하며, 절대 추가로 ProxyAddr을 호출하지 않습니다(그러면 round_robin/random의 풀 커서가 진행됩니다,
//     세 역할의 출구 분배를 변경); 유일하게 추가된 부작용은 한 번의 UPDATE이다.
//   - 자격 증명 평문 제로: 주소는 DB에 쓰기 전에 구조적으로 마스킹됩니다(scheme/host/port만 유지,
//     userinfo는 바로 버리고 has_auth 불리언을 따로 제공); 파싱 실패 시 원문을 그대로 노출하지 않습니다.
//   - 거짓말하지 않기: 캡처가 켜지면 Agent 출구는 로컬 MITM 주소일 뿐이고, 실제 업스트림은 MITM이 요청마다
//     대상 host에 따라 선택하며, 빌드 시점에는 실제 출구 IP를 알 수 없음 — 회신은 업스트림 정책만 선언합니다.
//   - UA는 단일 값이 아닙니다: 실행 표면별로 「플랫폼 고정 / 런타임 기본 / 도구 내장」 세 가지 기본값과
//     진입점을 덮어쓰며, 대상 측이 실제로 받은 User-Agent를 나타내지 않음을 명시적으로 선언합니다.

import (
	"encoding/json"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
)

// 출구 유형 열거형입니다. Manager.ProxyAddr()의 분기와 일대일로 대응합니다.
const (
	egressKindRecordingProxy   = "recording_proxy"   // 트래픽 캡처 활성: 로컬 기록 프록시(MITM)
	egressKindProxyPool        = "proxy_pool"        // 캡처 오프: 프록시 풀에서 선택한 업스트림 주입
	egressKindGlobalProxy      = "global_proxy"      // 캡처 끔: 전역 이그레스 프록시 주입
	egressKindTransparentProxy = "transparent_proxy" // 캡처 관문: 투명 프록시가 전달하는 로컬 SOCKS5 주입(raw socket을 iptables로 강제 가로챔)
	egressKindDirect           = "direct"            // 프록시 없음: 실제 IP로 직접 연결
	egressKindStrictBlock      = "strict_block"      // 엄격한 출구 센티널: 요청은 반드시 실패하며 직접 연결로 절대 폴백하지 않음
)

const taskEgressSchemaVersion = 1

// TaskEgressSnapshot은 tasks.egress_snapshot의 JSON 형태다. 필드는 추가만 되고 변경되지 않는다;
// 읽기 측은 schema_version에 따라 관대하게 읽습니다. 주소 필드는 모두 마스킹되었습니다.
type TaskEgressSnapshot struct {
	SchemaVersion int                 `json:"schema_version"`
	Source        string              `json:"source"` // task_agent_build
	CapturedAt    string              `json:"captured_at"`
	BuildVersion  string              `json:"build_version,omitempty"`
	Capture       TaskEgressCapture   `json:"capture"`
	StrictEgress  bool                `json:"strict_egress"`
	Pool          TaskEgressPool      `json:"pool"`
	Upstream      *TaskEgressUpstream `json:"upstream,omitempty"` // 캡처만 켜짐: MITM 업스트림 정책
	Egress        TaskEgressRoute     `json:"egress"`             // worker의 실제 출구(주 표시 값)
	Roles         []TaskEgressRole    `json:"roles"`              // 세 Agent 각자의 주입 값
	RolesUniform  bool                `json:"roles_uniform"`
	Observed      TaskEgressObserved  `json:"observed"` // 실제 출구 IP는 빌드 시점에 얻을 수 없습니다
	Platform      TaskEgressPlatform  `json:"platform_surfaces"`
	UA            TaskEgressUA        `json:"ua"`
}

// TaskEgressPlatform은 세 역할 bundle 밖의 우회 실행면을 선언합니다: 이들의 출구는
// **매 호출 시** Manager.ProxyAddr()를 별도로 해석합니다(빌드 시점에 고정하지 않음), 따라서 ...
// roles의 값과 다름(예: 빌드 후 운영에서 풀/전역 프록시/캡처 스위치 변경). 회신은 거짓으로 말하지 않음
// 이들을 덮어쓰는 것은 「동일 판정 트리, 실시간 값 조회」만을 의미.
type TaskEgressPlatform struct {
	Surfaces []TaskEgressPlatformSurface `json:"surfaces"`
	Note     string                      `json:"note"`
}

type TaskEgressPlatformSurface struct {
	ID       string   `json:"id"`
	Scope    string   `json:"scope"`  // platform / external
	Egress   string   `json:"egress"` // live_proxy_addr: 호출할 때마다 실시간으로 해석; 고정 기록 프록시 등
	Override []string `json:"override,omitempty"`
	Note     string   `json:"note,omitempty"`
}

type TaskEgressCapture struct {
	Enabled   bool   `json:"enabled"`   // settings.traffic_capture(빌드 시)
	Injected  bool   `json:"injected"`  // 세 Agent가 실제로 기록 프록시 주소를 주입받았다(traffic 하위 시스템 존재)
	Effective bool   `json:"effective"` // 기록 에이전트가 실제로 수신 대기 중임(traffic.Running())
	CAPresent bool   `json:"ca_present"`
	Note      string `json:"note,omitempty"`
}

type TaskEgressPool struct {
	Configured bool   `json:"configured"`
	Available  int    `json:"available"` // 빌드 시 차단되지 않은 항목 수
	Strategy   string `json:"strategy,omitempty"`
}

// TaskEgressEndpoint는 마스킹된 프록시 엔드포인트입니다: scheme/host/port만 유지하고 userinfo는
// 파싱 후 즉시 버립니다; ParseOK=false는 주소를 파싱할 수 없음을 의미합니다(잘못된 프록시는 반드시 실패하며, ...와 함께할 수 없습니다
// 「직접 연결」 혼동). Address는 표시 전용이며, 이미 마스킹된 필드에서 다시 합성됩니다.
type TaskEgressEndpoint struct {
	Scheme  string `json:"scheme,omitempty"`
	Host    string `json:"host,omitempty"`
	Port    string `json:"port,omitempty"`
	Address string `json:"address,omitempty"`
	HasAuth bool   `json:"has_auth"`
	ParseOK bool   `json:"parse_ok"`
}

type TaskEgressUpstream struct {
	Kind string `json:"kind"`
	TaskEgressEndpoint
	Note string `json:"note,omitempty"`
}

type TaskEgressRoute struct {
	Kind string `json:"kind"`
	TaskEgressEndpoint
}

// TaskEgressObserved가 「빌드 시점에 얻을 수 없음」이라는 사실을 명시적으로 표현하며, 조용히 생략하지 않습니다:
// 캡처가 켜지면 Agent는 로컬 MITM에만 연결되고, 실제 출구 IP는 MITM이 요청마다 선택하며, 빌드 시
// 관측 불가. 실제 IP 수준 대조는 exchanges.task_id(#25)를 기다려야 합니다.
type TaskEgressObserved struct {
	Known  bool   `json:"known"`
	Reason string `json:"reason,omitempty"`
}

type TaskEgressRole struct {
	Role string `json:"role"` // worker / planner / mainagent
	TaskEgressRoute
}

type TaskEgressUA struct {
	TaskLevelOverride string                `json:"task_level_override"` // none: 작업 수준/전역 모두 대상 UA 구성 없음
	Observation       string                `json:"observation"`         // declaration_only: 선언이며 실측이 아님
	Surfaces          []TaskEgressUASurface `json:"surfaces"`
	Note              string                `json:"note"`
}

type TaskEgressUASurface struct {
	ID       string   `json:"id"`
	Scope    string   `json:"scope"` // native / shell / platform / external
	Class    string   `json:"class"` // platform_fixed / runtime_default / tool_own
	Value    string   `json:"value,omitempty"`
	Note     string   `json:"note,omitempty"`
	Override []string `json:"override,omitempty"`
}

// taskEgressInput은 스냅샷 구축에 필요한 모든 읽기 전용 입력입니다. 모든 값은 agentsForTask에 있습니다
// 조립 시 읽음; CapturedAt은 호출자가 주입하여 테스트에서 시간을 고정하기 쉽게 함.
type taskEgressInput struct {
	CapturedAt           time.Time
	BuildVersion         string
	CaptureEnabled       bool
	CaptureInjected      bool // ProxyAddr가 기록된 프록시 주소를 반환했습니다(traffic 존재 및 스위치 켜짐).
	CaptureEffective     bool // 프록시가 수신 대기 중임을 기록합니다(traffic.Running())
	CAPresent            bool
	StrictEgress         bool
	DirectRecordFallback bool
	PoolConfigured       bool
	PoolAvailable        int
	PoolStrategy         string
	GlobalProxy          string            // 영속 구성 값(캡처가 꺼져 있을 때 Agent가 직접 주입)
	TransparentProxy     string            // 투명 프록시 포워딩이 활성화되고 준비되면 Agent가 주입하는 로컬 SOCKS5 주소
	MITMUpstream         string            // 캡처가 켜졌을 때 MITM이 실제로 보유한 업스트림(Traffic.UpstreamProxy)
	Roles                map[string]string // role → 실제 주입된 프록시 원시값(이 함수 스택 내에서만 사용)
}

// buildTaskEgressSnapshot은 순수 함수입니다: 구성 스냅샷 → 응답 필드. 주소는 route를 구성할 때
// 즉시 마스킹하며, 원래 값은 반환 값에 포함되지 않습니다.
func buildTaskEgressSnapshot(in taskEgressInput) TaskEgressSnapshot {
	snap := TaskEgressSnapshot{
		SchemaVersion: taskEgressSchemaVersion,
		Source:        "task_agent_build",
		CapturedAt:    in.CapturedAt.UTC().Format(time.RFC3339),
		BuildVersion:  in.BuildVersion,
		Capture: TaskEgressCapture{
			Enabled:   in.CaptureEnabled,
			Injected:  in.CaptureInjected,
			Effective: in.CaptureEffective,
			CAPresent: in.CAPresent,
			Note:      egressCaptureNote(in),
		},
		StrictEgress: in.StrictEgress,
		Pool: TaskEgressPool{
			Configured: in.PoolConfigured,
			Available:  in.PoolAvailable,
			Strategy:   in.PoolStrategy,
		},
		UA:       taskEgressUA(),
		Platform: taskEgressPlatform(),
		Observed: TaskEgressObserved{
			Known:  false,
			Reason: "not_observable_at_capture",
		},
	}
	for _, role := range []string{"worker", "planner", "mainagent"} {
		snap.Roles = append(snap.Roles, TaskEgressRole{
			Role:            role,
			TaskEgressRoute: classifyEgressRoute(in.Roles[role], in),
		})
	}
	snap.Egress = snap.Roles[0].TaskEgressRoute // worker는 대상 트래픽의 주요 실행 표면입니다.
	snap.RolesUniform = egressRolesUniform(snap.Roles)
	snap.Upstream = buildTaskEgressUpstream(in)
	return snap
}

func classifyEgressRoute(raw string, in taskEgressInput) TaskEgressRoute {
	// 주입되는 것은 프록시 주소 기록(Manager.ProxyAddr 캡처 활성 분기)입니다. 여기서 보는 것은
	// 「주입 여부」가 아니라 「리스닝 여부」: 리스닝 실패 시에도 Agent는 여전히 이 주소를 갖고 있습니다,
	// 영수증에는 recording_proxy가 사실대로 표시되어야 하며, capture.effective가 녹화되지 않았음을 밝혀야 합니다.
	if in.CaptureInjected {
		return newEgressRoute(egressKindRecordingProxy, raw)
	}
	if strings.TrimSpace(raw) == "" {
		return TaskEgressRoute{Kind: egressKindDirect, TaskEgressEndpoint: TaskEgressEndpoint{ParseOK: true}}
	}
	if raw == strictEgressBlockProxy {
		return TaskEgressRoute{Kind: egressKindStrictBlock, TaskEgressEndpoint: TaskEgressEndpoint{ParseOK: true}}
	}
	// 투명 프록시 전달이 켜져 있고(캡처는 꺼짐) ProxyAddr가 로컬 SOCKS5 주소를 반환할 때: 및
	// Manager.ProxyAddr의 투명 분기는 풀/전역 판정보다 먼저 일관되게 유지합니다(그렇지 않으면 잘못 표시됩니다
	// proxy_pool）。
	if in.TransparentProxy != "" && raw == in.TransparentProxy {
		return newEgressRoute(egressKindTransparentProxy, raw)
	}
	// Manager.ProxyAddr(server/manager.go)의 분기 순서와 일치시킵니다: 캡처가 꺼져 있을 때
	// 먼저 풀(traffic 사용 가능하고 풀에 회로 차단되지 않은 항목이 있음), 그다음 엄격한 센티널/전역 프록시, 마지막으로 직접 연결.
	// 풀 가용 수 >0은 이번 호출이 풀 분기를 사용함을 의미합니다.
	if in.PoolConfigured && in.PoolAvailable > 0 {
		return newEgressRoute(egressKindProxyPool, raw)
	}
	if strings.TrimSpace(in.GlobalProxy) != "" {
		return newEgressRoute(egressKindGlobalProxy, raw)
	}
	// 폴백: 주소는 비어 있지 않으나 센티널도 전역 프록시도 아님——그래도 풀 출구로 기록(사실을 숨기지 않음).
	return newEgressRoute(egressKindProxyPool, raw)
}

func newEgressRoute(kind, raw string) TaskEgressRoute {
	return TaskEgressRoute{Kind: kind, TaskEgressEndpoint: redactEgressProxy(raw)}
}

func egressRolesUniform(roles []TaskEgressRole) bool {
	if len(roles) < 2 {
		return true
	}
	first := roles[0].TaskEgressRoute
	for _, r := range roles[1:] {
		if r.Kind != first.Kind || r.Scheme != first.Scheme || r.Host != first.Host ||
			r.Port != first.Port || r.HasAuth != first.HasAuth || r.ParseOK != first.ParseOK {
			return false
		}
	}
	return true
}

// egressCaptureNote는 capture의 경계를 명확히 한다. 유효하다는 것이 '모든 트래픽이 기록됨'을 뜻하지는 않는다.
// MITM은 가로채기에 실패한 host를 투명 터널로 통과시킴(fail-open, traffic/traffic.go 참조
// 의 pass 주석), 이 host들은 명확히 녹화를 생성하지 않습니다.
func egressCaptureNote(in taskEgressInput) string {
	switch {
	case !in.CaptureEnabled:
		return ""
	case in.CaptureInjected && !in.CaptureEffective:
		return "레코딩 프록시 주소가 Agent에 주입되었지만 리스닝이 준비되지 않았습니다(포트 점유 또는 시작 실패). 대상 트래픽은 실제로 기록되지 않습니다."
	case in.CaptureEffective:
		return "레코드 프록시 리스닝 정상. MITM 차단에 실패한 host는 투명 터널(fail-open)로 통과되며 녹화가 생성되지 않으므로 전체 대상 트래픽이 녹화되었다는 의미가 아닙니다."
	default:
		return "설정은 켜져 있지만 기록 프록시를 사용할 수 없어 실제로는 녹화되지 않았습니다."
	}
}

// buildTaskEgressUpstream은 'MITM이 어떤 정책으로 업스트림을 선택하는지'만 설명하며 실제 출구 IP는 아닙니다.
// 판정 순서는 traffic의 업스트림 훅과 동일하다: 풀 → 엄격한 출구 폴백 → 전역 프록시 → 직접 연결
// (traffic/traffic.go의 SetUpstreamProxy 콜백).
func buildTaskEgressUpstream(in taskEgressInput) *TaskEgressUpstream {
	if !in.CaptureInjected {
		return nil
	}
	up := &TaskEgressUpstream{Kind: egressKindDirect, TaskEgressEndpoint: TaskEgressEndpoint{ParseOK: true}}
	switch {
	case in.PoolConfigured && in.PoolAvailable > 0:
		up.Kind = egressKindProxyPool
		up.Note = "프록시 업스트림 기록: 프록시 풀(대상 host별 요청마다 선택; 빌드 시점에는 실제 출구 IP를 알 수 없음)"
	case in.StrictEgress && in.PoolConfigured:
		if in.DirectRecordFallback {
			up.Kind = egressKindDirect
			up.Note = "프록시 업스트림 기록: 엄격한 이그레스 폴백 직접 연결(운영자가 명시적으로 활성화; 기록 여부는 MITM이 해당 host를 성공적으로 가로채는지에 따라 결정됨)"
		} else {
			up.Kind = egressKindStrictBlock
			up.Note = "프록시 업스트림 기록: 프록시 풀이 모두 서킷 브레이커 상태이고 strict egress가 켜져 있으면 대상 요청은 빠르게 실패합니다(직접 연결로 폴백하지 않음)"
		}
	case strings.TrimSpace(in.MITMUpstream) != "":
		up.Kind = egressKindGlobalProxy
		up.TaskEgressEndpoint = redactEgressProxy(in.MITMUpstream)
		up.Note = "프록시 업스트림 기록: 전역 이그레스 프록시"
	default:
		up.Note = "프록시 업스트림 기록: 직접 연결(플랫폼 실제 IP; MITM 차단 실패한 host는 투명 터널로 통과, 기록 안 함)"
	}
	return up
}

// redactEgressProxy는 프록시 주소를 scheme/host/port + has_auth로 구조화합니다.
// 사용자명/비밀번호/경로/쿼리 스트링/프래그먼트는 모두 버리고, 표시 문자열은 마스킹된 필드로 다시 합성합니다;
// 파싱 실패 시 ParseOK=false인 빈 엔드포인트를 반환하고 원문을 절대 되울리지 않는다. 재사용하지 말 것
// maskProxy/maskProxyURL: 파싱 실패 시 원본 문자열을 반환하며, 후자는 사용자 이름을 보존함,
// issue #39「사용자 이름과 비밀번호는 마스킹해야 함」을 충족하지 않습니다.
func redactEgressProxy(raw string) TaskEgressEndpoint {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return TaskEgressEndpoint{ParseOK: true}
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return TaskEgressEndpoint{}
	}
	ep := TaskEgressEndpoint{
		Scheme:  u.Scheme,
		Host:    u.Hostname(),
		Port:    u.Port(),
		HasAuth: u.User != nil && u.User.String() != "",
		ParseOK: true,
	}
	// 구조화된 필드만으로 표시 문자열을 재구성하며, raw의 path/query/fragment는 절대 참여하지 않는다.
	host := ep.Host
	if strings.Contains(host, ":") { // IPv6 literal
		host = "[" + host + "]"
	}
	ep.Address = ep.Scheme + "://" + host
	if ep.Port != "" {
		ep.Address += ":" + ep.Port
	}
	return ep
}

// taskEgressPlatform는 세 역할 bundle에 속하지 않는 우회 실행 표면을 나열합니다. 이들은 빌드 시점을 거치지 않습니다
// 주입된 프록시가 아니라 호출할 때마다 Manager.ProxyAddr()를 다시 해석하므로, 회신의
// roles로는 이를 대표할 수 없습니다. 여기서는 '실시간 값'이라고 정직하게 선언하며, 빌드 시점 스냅샷 값은 제공하지 않습니다.
func taskEgressPlatform() TaskEgressPlatform {
	return TaskEgressPlatform{
		Note: "다음 실행 표면은 Agent bundle 내에 없으며, 출구는 매 호출 시 Manager.ProxyAddr()를 실시간으로 해석합니다(동일 판정 트리). 따라서 이 영수증에 기록된 빌드 시점 값과 다를 수 있고, 단일 도구 매개변수로 덮어써질 수도 있습니다.",
		Surfaces: []TaskEgressPlatformSurface{
			{ID: "custom_http_tool", Scope: "platform", Egress: "live_proxy_addr", Override: []string{"proxy", "use_recording_proxy"},
				Note: "사용자 지정 HTTP 도구: 기본적으로 플랫폼 이그레스(실시간 ProxyAddr)를 사용하며, proxy로 업스트림을 지정하거나 use_recording_proxy로 기록 프록시를 강제할 수 있습니다"},
			{ID: "auth_check", Scope: "platform", Egress: "live_proxy_addr",
				Note: "작업 로그인 자체 점검: 호출할 때마다 ProxyAddr + CA 실시간 조회"},
			{ID: "enrich", Scope: "platform", Egress: "live_proxy_addr",
				Note: "자산 자동 완성: 클라이언트가 proxy() 콜백을 통해 요청마다 실시간으로 값을 조회"},
			{ID: "chat_agent", Scope: "external", Egress: "live_proxy_addr",
				Note: "대화 Agent: 빌드 시 ProxyAddr를 한 번 가져오고, 구성 변경 후 다시 빌드"},
		},
	}
}

// taskEgressUA는 '기본 UA와 오버라이드 진입점'의 선언 테이블이다. 값이 비어 있으면 런타임에 결정,
// 정적으로 결정할 수 없습니다(예: curl/<version>). 어떤 항목도 대상 측에서 실제로 받은 헤더를 나타내지 않습니다.
func taskEgressUA() TaskEgressUA {
	chrome := agent.DefaultTargetUserAgent
	return TaskEgressUA{
		TaskLevelOverride: "none",
		Observation:       "declaration_only",
		Note:              "플랫폼 기본값과 재정의 진입점만 선언합니다. 단일 도구 호출에서 재정의할 수 있으며, 대상 측에서 실제로 수신한 User-Agent는 트래픽 기록을 기준으로 합니다. 작업 수준과 전역 모두 대상 UA 구성 항목이 없습니다.",
		Surfaces: []TaskEgressUASurface{
			{ID: "http_request", Scope: "native", Class: "platform_fixed", Value: chrome, Override: []string{"user_agent", "headers"}},
			{ID: "session_login", Scope: "native", Class: "platform_fixed", Value: chrome, Override: []string{"header"}},
			{ID: "js_audit", Scope: "native", Class: "platform_fixed", Value: chrome, Override: []string{"user_agent"}},
			{ID: "poc_scaffold", Scope: "native", Class: "platform_fixed", Value: chrome, Note: "스크립트 내 고정, 재정의 진입점 없음"},
			{ID: "http_probe", Scope: "native", Class: "runtime_default", Note: "curl/<실행 이미지 버전>", Override: []string{"user_agent"}},
			{ID: "api_contract", Scope: "native", Class: "runtime_default", Note: "curl/<실행 이미지 버전>", Override: []string{"user_agent"}},
			{ID: "diff_responses", Scope: "native", Class: "runtime_default", Note: "curl/<실행 이미지 버전>", Override: []string{"user_agent", "header_a", "header_b"}},
			{ID: "scan_with_nuclei", Scope: "native", Class: "tool_own", Note: "nuclei는 기본 UA를 내장하며 플랫폼은 덮어쓰지 않습니다"},
			{ID: "web_fetch", Scope: "native", Class: "tool_own", Value: "norma/0.4", Note: "SDK 고정값, 플랫폼에서 설정 불가"},
			{ID: "bash_curl", Scope: "shell", Class: "runtime_default", Note: "curl/<실행 이미지 버전>"},
			{ID: "custom_http_tool", Scope: "platform", Class: "runtime_default", Note: "Go-http-client/1.1 (HTTP/2일 때 2.0)", Override: []string{"headers"}},
			{ID: "auth_check", Scope: "platform", Class: "runtime_default", Note: "Go-http-client/1.1", Override: []string{"headers"}},
			{ID: "enrich", Scope: "platform", Class: "platform_fixed", Value: chrome, Note: "자산 자동 완성(백그라운드)"},
			{ID: "browser_mcp", Scope: "external", Class: "tool_own", Note: "Playwright가 결정하며 기본적으로 비활성화됩니다"},
		},
	}
}

// captureTaskEgress는 Agent bundle 조립이 완료될 때 스냅샷을 구성한다. 조립 시점에 이미
// 발생한 사실(실제 주입 값 3회 + 현재 이그레스 정책)이며, 추가 네트워크 또는 풀 작업을 수행하지 않는다.
func (s *Server) captureTaskEgress(workerProxy, workerCA, plannerProxy, plannerCA, mainProxy, mainCA string) *TaskEgressSnapshot {
	if s == nil || s.m == nil {
		return nil
	}
	captureEnabled := s.m.TrafficEnabled()
	in := taskEgressInput{
		CapturedAt:     time.Now(),
		BuildVersion:   BuildVersion,
		CaptureEnabled: captureEnabled,
		CAPresent:      workerCA != "" || plannerCA != "" || mainCA != "",
		GlobalProxy:    s.m.GlobalProxy(),
		Roles: map[string]string{
			"worker":    workerProxy,
			"planner":   plannerProxy,
			"mainagent": mainProxy,
		},
	}
	if s.m.traffic != nil {
		in.CaptureInjected = captureEnabled
		// Start가 반환되지 않을 때(서비스에서 리스닝 중)만 「녹화 적용됨」으로 간주; 포트가 점유됨 등
		// 시작 실패는 Start가 즉시 반환되게 할 뿐이며, UI가 「녹화 중」이라고 거짓 표시해서는 안 됩니다.
		in.CaptureEffective = captureEnabled && s.m.traffic.Running()
		in.StrictEgress = s.m.traffic.StrictEgress()
		in.DirectRecordFallback = s.m.traffic.DirectRecordFallback()
		in.PoolConfigured = s.m.traffic.ProxyPoolConfigured()
		in.PoolAvailable = s.m.traffic.ProxyPoolAvailable()
		in.PoolStrategy = s.m.traffic.ProxyPoolStrategy()
		// MITM이 실제로 보유한 업스트림을 기준으로 합니다: 시작 시 검증에서 거부된 전역 프록시는 저장된 적이 없습니다
		// traffic.upstream, 영속화된 설정을 읽으면 '직접 연결'을 '전역 프록시'로 잘못 보고합니다.
		in.MITMUpstream = s.m.traffic.UpstreamProxy()
	}
	if s.m.transparent != nil && s.m.transparent.Running() {
		in.TransparentProxy = s.m.transparent.Socks5URL()
	}
	snap := buildTaskEgressSnapshot(in)
	return &snap
}

// persistTaskEgress는 빌드 시점 스냅샷을 tasks 행에 기록합니다. 반드시 taskAgentMu가 해제된 후 호출해야 합니다:
// 쓰기 실패는 로그만 남기고 조립을 막지 않으며 작업 실행에 영향을 주지 않는다.
func (s *Server) persistTaskEgress(t *Task, snap *TaskEgressSnapshot) {
	if s == nil || s.m == nil || s.m.pg == nil || t == nil || snap == nil {
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		return
	}
	raw, err := json.Marshal(snap)
	if err != nil {
		log.Printf("[egress] task %s 스냅샷 직렬화 실패: %v", t.ID, err)
		return
	}
	if err := s.m.pg.SetTaskEgressSnapshot(id, raw); err != nil {
		log.Printf("[egress] task %s 스냅샷 저장 실패: %v", t.ID, err)
	}
}

// taskEgress는 읽기 전용 엔드포인트입니다: GET /api/tasks/{id}/egress.
//
//	404 = 작업 없음 / 삭제됨 / 보관됨(GET /api/tasks/{id}와 동일한 의미)
//	200 {built:false, reason:"not_built"} = 작업은 존재하지만 아직 Agent가 빌드된 적 없음
//	200 {built:true, snapshot:{...}}        = 빌드 시점 스냅샷(실시간 값 아님)
func (s *Server) taskEgress(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, err := strconv.ParseInt(t.ID, 10, 64)
	if err != nil {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	raw, found, err := pg.GetTaskEgressSnapshot(id)
	if err != nil {
		log.Printf("[egress] task %s 스냅샷 읽기 실패: %v", t.ID, err)
		writeErr(w, http.StatusInternalServerError, "이그레스 영수증 읽기 실패")
		return
	}
	if !found {
		writeErr(w, http.StatusNotFound, "task not found")
		return
	}
	if len(raw) == 0 {
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id": t.ID,
			"built":   false,
			"reason":  "not_built",
		})
		return
	}
	if !json.Valid(raw) {
		log.Printf("[egress] task %s 스냅샷 JSON이 잘못되었습니다", t.ID)
		writeErr(w, http.StatusInternalServerError, "이그레스 영수증 데이터가 손상되었습니다")
		return
	}
	// 관대한 읽기: schema_version만으로 이해 가능 여부를 판단한다. 구조 필드는 「추가만 하고 변경하지 않음」이지만, 만약 향후
	// 더 높은 주 버전이 나오면 프런트엔드는 모르는 스냅샷으로 렌더링해선 안 됨(필드 누락 시 크래시).
	var head struct {
		SchemaVersion int    `json:"schema_version"`
		CapturedAt    string `json:"captured_at"`
		Egress        *struct {
			Kind string `json:"kind"`
		} `json:"egress"`
	}
	if err := json.Unmarshal(raw, &head); err != nil || head.Egress == nil || head.Egress.Kind == "" {
		log.Printf("[egress] task %s 스냅샷에 필수 필드가 누락되었습니다: %v", t.ID, err)
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id":    t.ID,
			"built":      true,
			"compatible": false,
			"reason":     "malformed_snapshot",
		})
		return
	}
	if head.SchemaVersion != taskEgressSchemaVersion {
		log.Printf("[egress] task %s 스냅샷 schema v%d, 이 엔드포인트는 v%d 지원", t.ID, head.SchemaVersion, taskEgressSchemaVersion)
		writeJSON(w, http.StatusOK, map[string]any{
			"task_id":        t.ID,
			"built":          true,
			"compatible":     false,
			"reason":         "unsupported_schema_version",
			"schema_version": head.SchemaVersion,
		})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"task_id":    t.ID,
		"built":      true,
		"compatible": true,
		"snapshot":   json.RawMessage(raw),
	})
}
