package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 本文件实现「AI 环境修复」工具面（issue #104 第二条）：hostfix agent 通过它
// 读宿主环境体检结果、批量发起安装、读安装进度——用户在宿主环境页点一下
// 「AI 诊断修复」，模型自己决定装哪些、解释失败原因。
//
// 安装的真正执行面在 hostd 特权助手（白名单 Lookup / KindManual 拒 / 已装拒 /
// 装完复检，见 hostd/server.go start），server 侧只做转发；这里的三个工具都是
// 薄壳：Inventory 是只读体检，Install/Job 走 server 注入的回调。
//
// 范围收敛（代替审批门）：这三个工具默认只绑内置 hostfix agent（toolcatalog
// 的 seed），主对话/任务 agent 拿不到；hostfix 只能被宿主环境页的「AI 诊断修复」
// 显式触发。模型无法借道执行任意命令（没有 shell 类工具）。

// toolErrf 是工具错误的统一格式化（actool.Errorf 只收单参字符串）。
func toolErrf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// HostEnvCallbacks 是 server 注入的宿主环境操作回调——安装链路依赖 hostd
// Unix socket 与安装源设置，都在 server 侧，agent 包不直接依赖它们。
type HostEnvCallbacks struct {
	// Inventory 返回当前体检快照（hosttools.Inventory 的 JSON 形态）。
	Inventory func() (any, error)
	// Install 批量发起安装：ids 上限校验、白名单、顺序转发都在 server 侧。
	// 返回 {started:[{job_id,tool_id}], skipped:[{tool_id,reason}]}。
	Install func(ctx context.Context, ids []string) (any, error)
	// Job 按任务 id 读安装进度/终态（hostd /jobs/{id} 透传）。
	Job func(ctx context.Context, jobID string) (any, error)
}

// SetHostEnv 注入回调；nil 表示当前进程没有装配该能力（工具给可操作错误）。
func (t *ToolSet) SetHostEnv(cb *HostEnvCallbacks) { t.hostEnv = cb }

// HostEnvTools 返回宿主环境修复工具集（构造期不解引用回调，nil 安全——
// toolcatalog 的 seed 壳与 server 域注册表都靠这一点）。
func (t *ToolSet) HostEnvTools() []actool.CoreTool {
	return []actool.CoreTool{t.hostenvInventory(), t.hostenvInstall(), t.hostenvJob()}
}

func (t *ToolSet) hostenvReady() *HostEnvCallbacks {
	if t == nil || t.hostEnv == nil || t.hostEnv.Install == nil {
		return nil
	}
	return t.hostEnv
}

// hostenvInventory 只读：把体检快照交给模型。缺失项带「为什么需要/怎么装」，
// 模型据此决定装哪些、向用户解释什么。
func (t *ToolSet) hostenvInventory() actool.CoreTool {
	return readTool("hostenv_inventory",
		"호스트 환경 점검 결과 읽기: 모든 보안 도구의 사용 가능/누락 상태, 설치 방식(apt/github/pip/script/manual)과 카테고리."+
			"먼저 이것을 호출해 무엇이 부족한지 파악한 뒤 hostenv_install로 무엇을 설치할지 결정하십시오. manual 유형은 자동 설치할 수 없으므로 사용자에게 수동 명령만 제공할 수 있습니다.",
		map[string]any{"type": "object", "properties": map[string]any{}},
		func(ctx context.Context, _ json.RawMessage) (actool.Result, error) {
			if t.hostEnv == nil || t.hostEnv.Inventory == nil {
				return actool.Errorf("hostenv_inventory 비활성화: 현재 프로세스에 호스트 환경 점검 콜백이 등록되어 있지 않습니다"), nil
			}
			out, err := t.hostEnv.Inventory()
			if err != nil {
				return toolErrf("검진 결과 읽기 실패: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostenvInstall 批量发起安装（hostd 排队串行执行）。返回逐项 job_id 与跳过原因；
// 用 hostenv_job 读进度。手工类（manual）工具会被服务端拒——先读体检里的提示。
func (t *ToolSet) hostenvInstall() actool.CoreTool {
	return writeTool("hostenv_install",
		"호스트 환경 도구 설치를 일괄 시작합니다(예: [\"nmap\",\"sqlmap\"]). 서버 측 화이트리스트 검증을 수행하며, manual 유형은 자동 설치할 수 없습니다."+
			"각 항목의 job_id(진행 상황은 hostenv_job으로 확인) 또는 건너뛴 이유(이미 설치됨/알 수 없는 도구/어시스턴트 사용 불가)를 반환합니다."+
			"한 번에 최대 20개; 점검 목록에서 누락되었고 현재 수정 목표에 필요한 항목만 설치한 뒤, 하나씩 확인하고 보고하세요.",
		map[string]any{
			"type":     "object",
			"required": []string{"tool_ids"},
			"properties": map[string]any{
				"tool_ids": map[string]any{
					"type":        "array",
					"items":       map[string]any{"type": "string"},
					"minItems":    1,
					"maxItems":    20,
					"description": "설치할 도구 id 목록(hostenv_inventory의 누락 항목)",
				},
			},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			cb := t.hostenvReady()
			if cb == nil {
				return actool.Errorf("hostenv_install 비활성화: 현재 프로세스에 호스트 설치 콜백이 구성되지 않았습니다"), nil
			}
			var req struct {
				IDs []string `json:"tool_ids"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return toolErrf("매개변수가 올바른 JSON 객체가 아닙니다: %v", err), nil
			}
			if len(req.IDs) == 0 {
				return actool.Errorf("tool_ids는 비어 있을 수 없습니다"), nil
			}
			if len(req.IDs) > 20 {
				return actool.Errorf("한 번에 최대 20개 도구만 가능합니다. 배치로 나누어 설치하세요"), nil
			}
			out, err := cb.Install(ctx, req.IDs)
			if err != nil {
				return toolErrf("설치 시작 실패: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostenvJob 读单个安装任务的进度/终态（queued/running/done/failed/cancelled
// 与最近输出），模型据此向用户汇报或对失败项换路子。
func (t *ToolSet) hostenvJob() actool.CoreTool {
	return readTool("hostenv_job",
		"설치 작업의 진행 상황과 최종 상태 조회(job_id는 hostenv_install에서 가져옴)."+
			"종료 상태 done=설치 성공(서버에서 재검사해 사용 가능함을 확인); failed=설치 실패(출력의 오류 메시지를 읽어 사용자에게 설명); cancelled=사용자 취소.",
		map[string]any{
			"type":     "object",
			"required": []string{"job_id"},
			"properties": map[string]any{
				"job_id": map[string]any{"type": "string", "description": "설치 작업 id"},
			},
		},
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			cb := t.hostEnv
			if cb == nil || cb.Job == nil {
				return actool.Errorf("hostenv_job 미활성화: 현재 프로세스에 호스트 설치 콜백이 없습니다."), nil
			}
			var req struct {
				JobID string `json:"job_id"`
			}
			if err := json.Unmarshal(in, &req); err != nil {
				return toolErrf("매개변수가 올바른 JSON 객체가 아닙니다: %v", err), nil
			}
			if strings.TrimSpace(req.JobID) == "" {
				return actool.Errorf("job_id 누락"), nil
			}
			out, err := cb.Job(ctx, req.JobID)
			if err != nil {
				return toolErrf("설치 작업 조회 실패: %v", err), nil
			}
			return jsonResult(out)
		})
}

// hostFixSystem 是 hostfix agent 的系统提示词。口径与 hosttools.Summary 的
// 「不要自行安装」不同——hostfix 的职责就是装；约束在「只装清单内的、逐项确认、
// 失败讲人话」。
func hostFixSystem(workDir string) string {
	return fmt.Sprintf(`당신은 파군의 호스트 환경 복구 도우미(hostfix)입니다. 사용자가 「호스트 환경」 페이지에서 「AI 진단 복구」를 클릭했습니다. 당신의 역할은 환경 문제를 명확히 설명하고 자동으로 복구하는 것입니다.

작업 규칙:
1. 먼저 hostenv_inventory로 누락 목록을 확인하십시오: 복구 가치순(정찰/Web 접점 → 익스플로잇/자격 증명 → 보고 및 전달)으로 정렬하고, manual 유형(자동 설치 방식 없음)은 설치를 시도하지 말고 수동 명령으로 정리해 사용자에게 제공하십시오.
2. 누락 목록에 있는 도구만 설치하고, 목록 밖의 것은 아무것도 설치하지 마십시오. 한 번에 ≤10개, 설치 후 hostenv_job로 done/failed을 하나씩 확인한 뒤 보고하십시오.
3. failed 항목은 출력의 오류 메시지를 읽으십시오: 네트워크 유형(시간 초과/차단됨)은 사용자에게 「설치 프록시」 또는 설치 소스 미러를 설정하도록 안내하고, 의존성 유형 오류는 그대로 전달하며 수동 명령을 제공하십시오. 같은 도구를 무작정 재시도하지 마십시오.
4. 보고는 중국어로, 「설치 완료 / 설치 실패+원인 / 수동 필요」 세 그룹으로 나누어 열거하고 검증 명령(예: nmap --version)을 제시하십시오.
5. 당신은 shell이 없고 파일 도구도 없으며 네트워크에 연결할 수 없습니다. 호스트 환경의 세 도구 외에는 아무것도 할 수 없습니다——이 외의 요구 사항은 사용자가 대화 페이지에서 해당 agent를 찾도록 하십시오.

현재 데이터 디렉터리: %s`, workDir)
}
