package agent

// 네이티브 C2 도구: 스크립트 임플란트(PowerShell/Python)의 리스너, 페이로드, 세션, 승인,
// 작업과 이벤트. 공용 beacon 엔드포인트는 관리자 JWT 체계에 속하지 않습니다; 도구 호출은 여전히 작업 경계,
// 로컬 실행 게이트 및 감사 제약.
//
// 공개판 승인 경계(내부판과 차이): 임플란트 등록은 pending에만 기록; 관리자/메인 Agent
// c2_session_approve를 통해 명시적으로 허용하며, 거부하면 종료 상태로 전환합니다. 세션 승인 없이는 작업을 받을 수 없습니다.
// (서버 측 EnqueueTask도 pending 세션을 거부하므로 이중 안전장치입니다).

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

type NativeC2Store interface {
	C2CreateListener(ctx context.Context, taskID int64, name, bindHost, baseURL string, port int) (*db.C2Listener, error)
	C2StartListener(ctx context.Context, taskID, listenerID int64) error
	C2StopListener(ctx context.Context, taskID, listenerID int64) error
	C2GeneratePayload(ctx context.Context, taskID, listenerID int64, osName, format string, ttlMinutes int) (map[string]any, error)
	C2ListListeners(ctx context.Context, taskID int64) ([]db.C2Listener, error)
	C2ListSessions(ctx context.Context, taskID, listenerID int64) ([]db.C2Session, error)
	C2ApproveSession(ctx context.Context, taskID, sessionID int64) error
	C2RejectSession(ctx context.Context, taskID, sessionID int64) error
	C2EnqueueTask(ctx context.Context, taskID, sessionID int64, command string, requireApproval bool) (*db.C2Task, error)
	C2ListTasks(ctx context.Context, taskID, sessionID int64) ([]db.C2Task, error)
	C2ApproveTask(ctx context.Context, taskID, taskRowID int64, approve bool) error
	C2CancelTask(ctx context.Context, taskID, taskRowID int64) error
	C2ListEvents(ctx context.Context, taskID, listenerID int64) ([]db.C2Event, error)
}

var nativeC2 NativeC2Store

func SetNativeC2Store(s NativeC2Store) { nativeC2 = s }

func (t *ToolSet) c2nUnavailable() (actool.Result, bool) {
	if nativeC2 == nil {
		return actool.Errorf("네이티브 C2가 비활성화됨(서버 미초기화)"), true
	}
	if t.taskID <= 0 {
		return actool.Errorf("이 도구에는 작업 컨텍스트가 필요합니다"), true
	}
	return actool.Result{}, false
}

func (t *ToolSet) c2ListenerCreate() actool.CoreTool {
	return writeTool("c2_listener_create",
		"네이티브 C2 HTTP 리스너(스크립트 임플란트 콜백용)를 생성하고 즉시 시작합니다. 임플란트가 도달 가능한 base_url(리버스 프록시/TLS 종료는 직접 담당)와 1024-65535 포트를 제공해야 합니다. 리스너가 로컬 포트에 바인딩하는 것은 기능 경계 변경에 해당합니다; 생성 후 페이로드 생성에는 c2_payload를 사용합니다. 임플란트가 온라인 상태가 되면 수동 승인이 필요합니다(c2_session_approve).",
		obj(map[string]any{
			"name":      str("리스너 이름 (비워 둘 수 있음)"),
			"bind_host": str("바인딩 주소, 기본값 127.0.0.1; 대상에 직접 연결해야 할 때는 0.0.0.0을 입력하세요"),
			"port":      intp("수신 포트 1024-65535"),
			"base_url":  str("임플란트가 콜백하는 기본 주소(예: https://c2.example.com:8443) (필수)"),
		}, "port", "base_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			var a struct {
				Name     string `json:"name"`
				BindHost string `json:"bind_host"`
				Port     int    `json:"port"`
				BaseURL  string `json:"base_url"`
			}
			_ = json.Unmarshal(in, &a)
			l, err := nativeC2.C2CreateListener(ctx, t.taskID, a.Name, a.BindHost, a.BaseURL, a.Port)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			b, _ := json.Marshal(l)
			return actool.Text(string(b)), nil
		})
}

func (t *ToolSet) c2ListenerStart() actool.CoreTool {
	return writeTool("c2_listener_start", "이미 존재하지만 실행 중이 아닌 네이티브 C2 리스너를 시작합니다.",
		obj(map[string]any{"listener_id": idp("리스너 ID")}, "listener_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			id := c2Pid(in, "listener_id")
			if id <= 0 {
				return actool.Errorf("listener_id는 필수입니다"), nil
			}
			if err := nativeC2.C2StartListener(ctx, t.taskID, id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("리스너 %d이 시작되었습니다", id)), nil
		})
}

func (t *ToolSet) c2ListenerStop() actool.CoreTool {
	return writeTool("c2_listener_stop", "네이티브 C2 리스너 하나를 중지합니다. 온라인된 세션은 offline로 표시하고 이력은 유지합니다.",
		obj(map[string]any{"listener_id": idp("리스너 ID")}, "listener_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			id := c2Pid(in, "listener_id")
			if id <= 0 {
				return actool.Errorf("listener_id는 필수입니다"), nil
			}
			if err := nativeC2.C2StopListener(ctx, t.taskID, id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("리스너 %d가 중지되었습니다", id)), nil
		})
}

func (t *ToolSet) c2Payload() actool.CoreTool {
	return writeTool("c2_payload",
		"네이티브 C2 HTTP 리스너를 위한 스크립트 임플란트를 생성합니다(Windows는 PowerShell 7 사용, Linux는 Python 사용, cryptography 필요). 스크립트 본문과 만료 시간을 반환합니다. 스크립트에는 bootstrap secret이 포함되어 있으며 한 번만 반환되고, 스크립트 내용을 로그나 감사에 기록하지 마십시오. 생성 후에는 당신이 Bash/파일로 대상에 전달하고 시작합니다.",
		obj(map[string]any{
			"listener_id": idp("리스너 ID"),
			"os":          str("대상 시스템: windows / linux (스크립트 유형 결정)"),
			"format":      str("선택 가능한 format: python(기본, 크로스 플랫폼) 또는 powershell(Windows 우선)"),
			"ttl_minutes": intp("페이로드 유효 기간(분), 기본값 1440, 최대 43200"),
		}, "listener_id", "os"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			var a struct {
				ListenerID json.RawMessage `json:"listener_id"`
				OS         string          `json:"os"`
				Format     string          `json:"format"`
				TTLMinutes int             `json:"ttl_minutes"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.ListenerID)
			if id <= 0 {
				return actool.Errorf("listener_id는 필수입니다"), nil
			}
			out, err := nativeC2.C2GeneratePayload(ctx, t.taskID, id, a.OS, a.Format, a.TTLMinutes)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) c2Sessions() actool.CoreTool {
	return readTool("c2_sessions", "하나의 리스너(또는 이 작업의 전체)에 대한 네이티브 C2 세션을 나열합니다: 호스트/사용자/OS/마지막 하트비트/상태(pending=승인 대기).",
		obj(map[string]any{"listener_id": idp("선택 사항: 특정 리스너의 세션만 보기")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			rows, err := nativeC2.C2ListSessions(ctx, t.taskID, c2Pid(in, "listener_id"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"sessions": rows})
		})
}

// c2SessionApprove는 승인 대기 중인 임플란트 세션 하나를 승인/거부합니다(공개 버전 승인 경계).
func (t *ToolSet) c2SessionApprove() actool.CoreTool {
	return writeTool("c2_session_approve",
		"대기(pending) 중인 네이티브 C2 임플란트 세션 하나를 승인하거나 거부합니다. 승인 후에만 해당 세션에 작업을 내려보낼 수 있습니다. 거부는 종료 상태입니다(세션 키가 폐기되며, 임플란트가 다시 등록하면 새 대기 기록이 또 생성됩니다). 승인은 권한 범위 내에 있음이 확인된 호스트에만 하십시오.",
		obj(map[string]any{
			"session_id": idp("C2 세션 id(c2_sessions가 반환하는 id)"),
			"approve":    map[string]any{"type": "boolean", "description": "true=배포 승인, false=거부(최종 상태)"},
		}, "session_id", "approve"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			var a struct {
				SessionID json.RawMessage `json:"session_id"`
				Approve   bool            `json:"approve"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.SessionID)
			if id <= 0 {
				return actool.Errorf("session_id 필수"), nil
			}
			if a.Approve {
				if err := nativeC2.C2ApproveSession(ctx, t.taskID, id); err != nil {
					return actool.Errorf(err.Error()), nil
				}
				return actool.Text(fmt.Sprintf("세션 %d이(가) 온라인 승인되었습니다", id)), nil
			}
			if err := nativeC2.C2RejectSession(ctx, t.taskID, id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("세션 %d이(가) 거부되었습니다(최종 상태)", id)), nil
		})
}

func (t *ToolSet) c2Task() actool.CoreTool {
	return writeTool("c2_task",
		"【승인됨 온라인】 네이티브 C2 세션에 명령을 전송합니다. 기본은 즉시 전송이며, require_approval=true이면 작업이 승인 대기로 전환되어 사람 또는 c2_task_approve가 승인해야 합니다. pending(미승인) 세션에는 전송할 수 없습니다. 명령과 출력은 감사에 기록됩니다.",
		obj(map[string]any{
			"session_id":       idp("C2 세션 id(c2_sessions에서 반환된 id이며, session_id 문자열이 아님)"),
			"command":          str("실행할 명령"),
			"require_approval": map[string]any{"type": "boolean", "description": "true=승인 후 배포"},
		}, "session_id", "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			var a struct {
				SessionID       json.RawMessage `json:"session_id"`
				Command         string          `json:"command"`
				RequireApproval bool            `json:"require_approval"`
			}
			_ = json.Unmarshal(in, &a)
			sid := pid(a.SessionID)
			if sid <= 0 || strings.TrimSpace(a.Command) == "" {
				return actool.Errorf("session_id와 command는 필수입니다"), nil
			}
			task, err := nativeC2.C2EnqueueTask(ctx, t.taskID, sid, a.Command, a.RequireApproval)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(task)
		})
}

func (t *ToolSet) c2Tasks() actool.CoreTool {
	return readTool("c2_tasks", "네이티브 C2 세션 하나의 작업 이력(상태/승인/출력) 보기.",
		obj(map[string]any{"session_id": idp("C2 세션 id")}, "session_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			rows, err := nativeC2.C2ListTasks(ctx, t.taskID, c2Pid(in, "session_id"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"tasks": rows})
		})
}

func (t *ToolSet) c2TaskApprove() actool.CoreTool {
	return writeTool("c2_task_approve", "승인 대기 중인 네이티브 C2 작업 하나를 승인하거나 거부합니다.",
		obj(map[string]any{
			"task_id": idp("작업 행 id"),
			"approve": map[string]any{"type": "boolean", "description": "true=승인, false=거부"},
		}, "task_id", "approve"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			var a struct {
				TaskID  json.RawMessage `json:"task_id"`
				Approve bool            `json:"approve"`
			}
			_ = json.Unmarshal(in, &a)
			id := pid(a.TaskID)
			if id <= 0 {
				return actool.Errorf("task_id는 필수입니다"), nil
			}
			if err := nativeC2.C2ApproveTask(ctx, t.taskID, id, a.Approve); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("작업 %d 승인 상태가 업데이트되었습니다", id)), nil
		})
}

func (t *ToolSet) c2TaskCancel() actool.CoreTool {
	return writeTool("c2_task_cancel", "아직 완료되지 않은 네이티브 C2 작업 하나를 취소합니다.",
		obj(map[string]any{"task_id": idp("작업 행 id")}, "task_id"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			id := c2Pid(in, "task_id")
			if id <= 0 {
				return actool.Errorf("task_id는 필수입니다"), nil
			}
			if err := nativeC2.C2CancelTask(ctx, t.taskID, id); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(fmt.Sprintf("작업 %d 취소됨", id)), nil
		})
}

func (t *ToolSet) c2Events() actool.CoreTool {
	return readTool("c2_events", "네이티브 C2 이벤트(시작/중지/접속/작업/승인/오류)를 확인합니다.",
		obj(map[string]any{"listener_id": idp("선택 사항: 특정 리스너만 보기")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if r, bad := t.c2nUnavailable(); bad {
				return r, nil
			}
			rows, err := nativeC2.C2ListEvents(ctx, t.taskID, c2Pid(in, "listener_id"))
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{"events": rows})
		})
}

// NativeC2Tools is the shared native-C2 tool slice.
func (t *ToolSet) NativeC2Tools() []actool.CoreTool {
	return []actool.CoreTool{
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
	}
}

// c2Pid parses an optional id field from a raw tool input.
func c2Pid(in json.RawMessage, key string) int64 {
	var m map[string]json.RawMessage
	if json.Unmarshal(in, &m) != nil {
		return 0
	}
	raw, ok := m[key]
	if !ok {
		return 0
	}
	return pid(raw)
}
