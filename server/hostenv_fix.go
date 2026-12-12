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

// AI 环境修复（issue #104 第二条）：宿主环境页「AI 诊断修复」一键触发 hostfix
// agent。会话是全局一条（task_id NULL + origin=hostenv），幂等复用；首条消息由
// 前端用返回的 first_message 发送（走既有 pgSendConversationMessage 链路，
// busy 锁与活动流全部复用）。
//
// 安装执行面在 hostd 特权助手；hostenv_* 工具只绑 hostfix（toolcatalog seed），
// 主对话/任务 agent 拿不到——范围收敛代替审批门。

const hostFixAgentKey = "hostfix"
const hostFixOrigin = "hostenv"

// hostFixFirstMessage 把体检缺失清单组装成首条用户消息：模型不需要再猜
// 「要修什么」，inventory 工具留给它核对与看安装方式细节。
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

// hostFixEnsure 是 GET/POST /api/hostenv/fix 的实现：幂等复用全局 hostfix 会话。
// create=true（POST）时会话不存在则创建，并回传组装好的首条消息。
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

// hostEnvCallbacks 把宿主环境操作暴露给 agent 域工具（buildDomainReg 装配）。
// Inventory 直接读 hosttools（进程内体检）；Install/Job 走 hostd 转发，
// 白名单/KindManual/已装拒全部由 hostd 侧兜底。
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

// hostFixInstall 批量转发安装（与 hostenvInstallBatch 同一条链：白名单 Lookup →
// 顺序转发 → 逐项 started/skipped），供 hostenv_install 工具调用。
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
			// 助手整体不可用：直接返回，模型会向用户解释助手离线。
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
