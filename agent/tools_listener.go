package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/chu0119/pojun/listener"

	actool "github.com/Autumn-27/norma/tool"
)

// 콜백 수신기 도구(레드팀 킬 체인의 C2 사전 단계): reverse shell / OOB 콜백을 받아 증거를 남깁니다.
// 설계 경계는 listener 패키지 주석 참고—이 도구 모음은 '받아내기 + 세션 보기'만 담당, 대화형 shell
// agent가 Bash의 nc/socat으로 직접 완료합니다.
//
// 승인 의미론: 시작/중지는 차단 규칙 「[내장] 시작/중지 콜백 수신기」를 거칩니다(ask, 수동 확인 — 개방
// 로컬 포트는 플랫폼 기능 경계 변경입니다); 세션 조회는 읽기 전용 작업이라 인터셉트를 거치지 않습니다.

var listenerMgr *listener.Manager

// ConnectBack은 agent로의 콜백 파라미터(payload의 LHOST/LPORT)입니다.
type ConnectBack struct {
	Mode  string `json:"mode"`
	LHOST string `json:"lhost"`
	LPORT int    `json:"lport"`
	Via   string `json:"via,omitempty"`
}

// connectBackFn은 server에서 주입: 리스닝 포트를 대상이 연결해야 할 주소로 해석
// (direct=로컬 NIC; ssh/manual=공인 중계). nil=주입되지 않음(127.0.0.1로 폴백).
var connectBackFn func(port int) ConnectBack

// SetConnectBackResolver wires the C2 egress resolver.
func SetConnectBackResolver(fn func(port int) ConnectBack) { connectBackFn = fn }

// resolveConnectBack은 콜백 주소를 해석하며, 주입이 없으면 보수적 폴백을 사용.
func resolveConnectBack(port int) ConnectBack {
	if connectBackFn != nil {
		return connectBackFn(port)
	}
	return ConnectBack{Mode: "direct", LHOST: "127.0.0.1", LPORT: port,
		Via: "C2 이그레스가 구성되지 않아 127.0.0.1로 폴백합니다(동일 머신 테스트에서만 접근 가능)"}
}

// SetListenerManager wires the process-wide callback-listener manager.
func SetListenerManager(m *listener.Manager) { listenerMgr = m }

func listenerUnavailable() (actool.Result, bool) {
	if listenerMgr == nil {
		return actool.Errorf("콜백 연결 수신기 비활성화(서버 미초기화)"), true
	}
	return actool.Result{}, false
}

// listenerStart는 리스너 하나를 시작합니다(ask 게이트는 차단 규칙 계층에 있음).
func (t *ToolSet) listenerStart() actool.CoreTool {
	return writeTool(
		"listener_start",
		"【TCP 역연결 수신기】를 시작합니다: 로컬에서 포트를 열어 리버스 셸 / OOB 콜백을 받아내고, 각 세션의 출처, 시간, 캡처 내용(앞 64KB)을 기록합니다. 적합한 경우: RCE 획득 후 먼저 리스닝을 시작한 뒤 콜백 트리거, OOB 블라인드 인젝션 검증, 다중 세션 집계. 포트는 1024-65535로 제한됩니다. 대화형 셸은 Bash의 nc/socat과 함께 사용하세요(이 도구는 받아내기와 증거 보존만 담당합니다).",
		obj(map[string]any{
			"name": str("리스너 이름(영숫자, -, _, ., 전역 고유), 예: task1-shell"),
			"port": intp("수신 대기 포트(1024-65535), 예: 4444"),
		}, "name", "port"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if r, un := listenerUnavailable(); un {
				return r, nil
			}
			var a struct {
				Name string `json:"name"`
				Port int    `json:"port"`
			}
			_ = json.Unmarshal(in, &a)
			l, err := listenerMgr.Start(strings.TrimSpace(a.Name), a.Port)
			if err != nil {
				return actool.Errorf("시작 실패: " + err.Error()), nil
			}
			cb := resolveConnectBack(l.Port)
			return jsonResult(map[string]any{
				"name":         l.Name,
				"port":         l.Port,
				"started_at":   l.StartedAt,
				"connect_back": cb,
				"note": "리스너가 시작되었습니다. 대상이 콜백할 때 LHOST=" + cb.LHOST +
					"、LPORT=" + fmt.Sprint(cb.LPORT) +
					"(이를 기준으로 하고, 로컬 주소는 사용하지 마세요); 역연결 후 listener_sessions로 세션을 확인하세요; 대화형 작업은 Bash의 nc/socat로 로컬 포트에 연결하세요.",
			})
		},
	)
}

// listenerStop는 리스너를 중지하고 최종 세션 스냅샷을 가져갑니다.
func (t *ToolSet) listenerStop() actool.CoreTool {
	return writeTool(
		"listener_stop",
		"리버스 연결 수신기 하나를 중지하고 전체 세션 기록(출처/시간/캡처 내용)을 반환 — 마무리 아카이빙이나 포트 변경 시 사용.",
		obj(map[string]any{
			"name": str("중지할 리스너 이름"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if r, un := listenerUnavailable(); un {
				return r, nil
			}
			var a struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(in, &a)
			sessions, err := listenerMgr.Stop(strings.TrimSpace(a.Name))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"stopped":  a.Name,
				"sessions": sessions,
			})
		},
	)
}

// listenerSessions는 리스너가 캡처한 세션을 조회한다(읽기 전용).
func (t *ToolSet) listenerSessions() actool.CoreTool {
	return readTool(
		"listener_sessions",
		"리버스 연결 수신기가 캡처한 세션 목록 보기: 각 리버스 연결의 출발지 IP:포트, 연결 시간, 바이트 수 및 캡처 내용 미리보기. 세션을 확보한 후 Bash로 계속 심층 분석(예: socat/nc로 세션 인수)하고 핵심 내용을 증거로 보고할 수 있습니다.",
		obj(map[string]any{
			"name": str("리스너 이름"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if r, un := listenerUnavailable(); un {
				return r, nil
			}
			var a struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(in, &a)
			sessions, ok := listenerMgr.Get(strings.TrimSpace(a.Name))
			if !ok {
				return actool.Errorf(fmt.Sprintf("리스너 %q가 존재하지 않습니다(listener_start로 먼저 시작하세요)", a.Name)), nil
			}
			return jsonResult(map[string]any{
				"name":     a.Name,
				"sessions": sessions,
				"note":     "preview는 각 세션에서 캡처한 처음 64KB입니다. 대화형 인계에는 Bash nc/socat로 로컬 포트에 연결합니다",
			})
		},
	)
}
