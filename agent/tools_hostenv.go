package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 이 파일은 「AI 환경 복구」 도구 인터페이스(issue #104 두 번째 항목)를 구현합니다: hostfix agent는 이를 통해
// 호스트 환경 점검 결과 읽기, 일괄 설치 시작, 설치 진행률 읽기 — 사용자가 호스트 환경 페이지에서 한 번 클릭
// 'AI 진단 및 복구', 모델이 어떤 것을 설치할지 스스로 결정하고 실패 원인을 설명합니다.
//
// 설치의 실제 실행면은 hostd 특권 도우미에 있습니다(화이트리스트 Lookup / KindManual 거부 / 이미 설치됨 거부 /
// 설치 후 재검사, hostd/server.go start 참조), server 측은 전달만 수행; 여기의 세 도구는 모두
// 얇은 껍데기: Inventory는 읽기 전용 점검이며, Install/Job은 server가 주입한 콜백을 사용합니다.
//
// 범위 수렴(승인 게이트 대신): 이 세 도구는 기본적으로 내장 hostfix agent(toolcatalog
// 의 seed), 메인 대화/작업 agent는 얻을 수 없습니다; hostfix는 호스트 환경 페이지의 「AI 진단 복구」에서만
// 명시적으로 트리거된다. 모델은 임의 명령을 우회 실행할 수 없다(shell 계열 도구가 없음).

// toolErrf는 도구 오류의 통합 포맷터입니다(actool.Errorf는 단일 인자 문자열만 받습니다).
func toolErrf(format string, args ...any) actool.Result {
	return actool.Errorf(fmt.Sprintf(format, args...))
}

// HostEnvCallbacks는 server가 주입하는 호스트 환경 조작 콜백입니다 — 설치 경로는 hostd에 의존합니다
// Unix socket과 설치 소스 설정은 모두 server 측에 있으며, agent 패키지는 이들에 직접 의존하지 않습니다.
type HostEnvCallbacks struct {
	// Inventory는 현재 상태 점검 스냅샷(hosttools.Inventory의 JSON 형태)을 반환한다.
	Inventory func() (any, error)
	// Install은 일괄 설치 시작: ids 상한 검증, 화이트리스트, 순차 전달은 모두 server 측에서.
	// {started:[{job_id,tool_id}], skipped:[{tool_id,reason}]}를 반환합니다.
	Install func(ctx context.Context, ids []string) (any, error)
	// Job은 작업 id로 설치 진행/종료 상태를 읽는다(hostd /jobs/{id} 패스스루).
	Job func(ctx context.Context, jobID string) (any, error)
}

// SetHostEnv 주입 콜백; nil이면 현재 프로세스에 해당 기능이 구성되지 않음(도구가 실행 가능한 오류 제공).
func (t *ToolSet) SetHostEnv(cb *HostEnvCallbacks) { t.hostEnv = cb }

// HostEnvTools는 호스트 환경 복구 도구 집합을 반환합니다(생성 시 콜백을 역참조하지 않으며, nil 안전——
// toolcatalog의 seed 셸과 server 도메인 레지스트리 모두 이 점에 의존합니다).
func (t *ToolSet) HostEnvTools() []actool.CoreTool {
	return []actool.CoreTool{t.hostenvInventory(), t.hostenvInstall(), t.hostenvJob()}
}

func (t *ToolSet) hostenvReady() *HostEnvCallbacks {
	if t == nil || t.hostEnv == nil || t.hostEnv.Install == nil {
		return nil
	}
	return t.hostEnv
}

// hostenvInventory는 읽기 전용: 검진 스냅샷을 모델에 전달. 누락 항목에는 '왜 필요한지/어떻게 설치하는지'를 붙임,
// 모델은 이를 바탕으로 무엇을 설치할지, 사용자에게 무엇을 설명할지 결정한다.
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

// hostenvInstall은 설치를 일괄 시작합니다(hostd가 대기열에 넣어 순차 실행). 항목별 job_id와 건너뛴 이유를 반환하며;
// hostenv_job으로 진행 상황을 읽으세요. 수동(manual) 도구는 서버에서 거부되므로—먼저 점검의 안내를 읽으세요.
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

// hostenvJob는 단일 설치 작업의 진행 상태/최종 상태를 읽습니다(queued/running/done/failed/cancelled
// 및 최근 출력), 모델은 이를 바탕으로 사용자에게 보고하거나 실패 항목에 대해 다른 방법을 시도한다.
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

// hostFixSystem은 hostfix agent의 시스템 프롬프트입니다. 표현 기준은 hosttools.Summary의
// '스스로 설치하지 말 것'과 다르다——hostfix의 역할은 설치다; 제약은 '목록 내만 설치, 항목별 확인,
// 실패는 쉬운 말로 설명」.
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
