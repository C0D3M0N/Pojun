package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/hosttools"
)

// AI 환경 복구(issue #104 두 번째 항목): 호스트 환경 페이지의 「AI 진단 복구」에서 원클릭으로 hostfix를 트리거
// agent. 세션은 전역 하나(task_id NULL + origin=hostenv)이며 멱등 재사용; 첫 메시지는 ...에 의해
// 프론트엔드는 반환된 first_message로 전송합니다(기존 pgSendConversationMessage 경로 사용,
// busy 잠금과 활동 스트림을 모두 재사용).
//
// 설치 실행면은 hostd 특권 도우미에 있으며; hostenv_* 도구는 hostfix(toolcatalog seed)에만 바인딩됩니다,
// 메인 대화/작업 agent는 얻을 수 없습니다—범위 축소가 승인 게이트를 대신합니다.

const hostFixAgentKey = "hostfix"
const hostFixOrigin = "hostenv"

// hostFixFirstMessage는 상태 점검 누락 목록을 첫 사용자 메시지로 조립합니다: 모델이 더는 추측할 필요가 없습니다
// "무엇을 고칠지"는 inventory 도구가 확인하고 설치 방식 세부 정보를 보도록 남겨 둡니다.
func hostFixFirstMessage() string {
	var missing []map[string]any
	var manual []map[string]any
	for _, tool := range hosttools.Inventory() {
		if tool.Available || !tool.Installable {
			continue
		}
		entry := map[string]any{"id": tool.ID, "name": tool.Name, "kind": string(tool.Kind), "category": string(tool.Category)}
		if tool.Kind == hosttools.KindManual {
			manual = append(manual, entry)
		} else {
			missing = append(missing, entry)
		}
	}
	var b strings.Builder
	b.WriteString("현재 호스트 환경을 진단하고 복구하세요. 검사 결과: 누락되었으며 자동 설치 가능 ")
	b.WriteString(hosttoolsSummaryCount(missing))
	b.WriteString(" 항목, 수동 설치 누락 ")
	b.WriteString(hosttoolsSummaryCount(manual))
	b.WriteString(" 항목.\n\n수정 요구 사항:\n1. 먼저 hostenv_inventory로 누락 목록과 설치 방식을 확인하고;\n")
	b.WriteString("2. 수정 가치에 따라 hostenv_install을 배치로 실행하고(배치당 ≤10), 설치 후 hostenv_job으로 하나씩 확인하세요;\n")
	b.WriteString("3. manual 유형은 설치하지 않고, 수동 명령을 요약해 사용자에게 제공한다; 실패 항목은 job 출력을 읽어 원인을 명확히 설명한다(네트워크 유형은 설치 에이전트 프록시/미러 소스 구성을 안내한다);\n")
	b.WriteString("4. 모두 확인한 후 「설치 완료 / 설치 실패+사유 / 수동 필요」 세 그룹으로 중국어로 보고하고, 검증 명령을 첨부한다.\n")
	if len(missing) > 0 {
		b.WriteString("\n누락됨(자동 설치 가능):")
		b.WriteString(joinToolIDs(missing))
		b.WriteString("\n")
	}
	if len(manual) > 0 {
		b.WriteString("누락(수동만):")
		b.WriteString(joinToolIDs(manual))
		b.WriteString("\n")
	}
	return b.String()
}

func hosttoolsSummaryCount(list []map[string]any) string {
	return strconv.Itoa(len(list))
}

func joinToolIDs(list []map[string]any) string {
	ids := make([]string, 0, len(list))
	for _, m := range list {
		if id, ok := m["id"].(string); ok {
			ids = append(ids, id)
		}
	}
	return strings.Join(ids, ", ")
}

// hostFixEnsure는 GET/POST /api/hostenv/fix의 구현으로, 전역 hostfix 세션을 멱등적으로 재사용합니다.
// create=true(POST)일 때 세션이 없으면 생성하고, 조립된 첫 메시지를 반환합니다.
func (s *Server) hostFixEnsure(w http.ResponseWriter, r *http.Request, create bool) {
	if s.m.pg == nil {
		writeErr(w, http.StatusServiceUnavailable, "데이터베이스가 준비되지 않았습니다")
		return
	}
	c, err := s.m.pg.FindOriginConversation(hostFixAgentKey, hostFixOrigin)
	if err != nil {
		writeInternalError(w, "api", err)
		return
	}
	if c == nil && create {
		if s.chatAgentRef() == nil {
			writeErr(w, http.StatusServiceUnavailable, s.chatUnavailableReason())
			return
		}
		c, err = s.m.pg.CreateOriginConversation(hostFixAgentKey, "AI 환경 복구", nil, hostFixOrigin)
		if err != nil {
			writeInternalError(w, "api", err)
			return
		}
	}
	out := map[string]any{"conversation": c}
	if c != nil {
		s.chatMu.Lock()
		out["busy"] = s.chatBusy[s.convBusyKey(c.ID)]
		s.chatMu.Unlock()
	}
	if create {
		out["first_message"] = hostFixFirstMessage()
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) hostFixGet(w http.ResponseWriter, r *http.Request)    { s.hostFixEnsure(w, r, false) }
func (s *Server) hostFixCreate(w http.ResponseWriter, r *http.Request) { s.hostFixEnsure(w, r, true) }

// hostEnvCallbacks는 호스트 환경 작업을 agent 도메인 도구에 노출합니다(buildDomainReg 조립).
// Inventory는 hosttools를 직접 읽고(프로세스 내 점검); Install/Job은 hostd를 통해 전달하며,
// 화이트리스트/KindManual/설치됨 거부는 모두 hostd 측에서 보완 처리.
func (s *Server) hostEnvCallbacks() *agent.HostEnvCallbacks {
	return &agent.HostEnvCallbacks{
		Inventory: func() (any, error) { return hosttools.Inventory(), nil },
		Install:   s.hostFixInstall,
		Job: func(ctx context.Context, jobID string) (any, error) {
			body, code, err := s.hostdCall(ctx, http.MethodGet, "/jobs/"+strings.TrimSpace(jobID), nil)
			if err != nil {
				return nil, err
			}
			if code/100 != 2 {
				return nil, parseHostdError(body, code)
			}
			var out map[string]any
			if err := json.Unmarshal(body, &out); err != nil {
				return map[string]any{"raw": string(body)}, nil
			}
			return out, nil
		},
	}
}

// hostFixInstall 일괄 전달 설치(hostenvInstallBatch와 동일한 체인: 화이트리스트 Lookup →
// 순서대로 전달 → 항목별 started/skipped), hostenv_install 도구 호출에 사용됩니다.
func (s *Server) hostFixInstall(ctx context.Context, ids []string) (any, error) {
	if len(ids) == 0 {
		return nil, errHostFixEmpty{}
	}
	proxy := s.installProxy()
	sources, err := s.hostInstallSources()
	if err != nil {
		return nil, err
	}
	type jobOK struct {
		JobID  string `json:"job_id"`
		ToolID string `json:"tool_id"`
	}
	type skip struct {
		ToolID string `json:"tool_id"`
		Reason string `json:"reason"`
	}
	started := []jobOK{}
	skipped := []skip{}
	seen := map[string]bool{}
	for _, id := range ids {
		id = strings.TrimSpace(id)
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		tool, ok := hosttools.Lookup(id)
		if !ok {
			skipped = append(skipped, skip{ToolID: id, Reason: "알 수 없는 도구"})
			continue
		}
		body, code, err := s.forwardHostInstall(ctx, tool, proxy, sources)
		if err != nil {
			// 어시스턴트 전체가 사용 불가: 바로 반환하며, 모델이 사용자에게 어시스턴트 오프라인을 설명합니다.
			return nil, err
		}
		if code/100 != 2 {
			skipped = append(skipped, skip{ToolID: id, Reason: strings.TrimSpace(string(body))})
			continue
		}
		var j struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(body, &j) != nil || j.ID == "" {
			skipped = append(skipped, skip{ToolID: id, Reason: "어시스턴트 응답에 작업 id가 없음"})
			continue
		}
		started = append(started, jobOK{JobID: j.ID, ToolID: id})
	}
	return map[string]any{"started": started, "skipped": skipped}, nil
}

func parseHostdError(body []byte, code int) error {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(body, &e) == nil && e.Error != "" {
		return errHostFixJob{msg: e.Error}
	}
	return errHostFixJob{msg: "HTTP " + strconv.Itoa(code)}
}

type errHostFixEmpty struct{}

func (errHostFixEmpty) Error() string { return "도구 id 목록이 비어 있습니다" }

type errHostFixJob struct{ msg string }

func (e errHostFixJob) Error() string { return e.msg }
