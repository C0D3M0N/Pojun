package agent

// Payload Lab 도구: 템플릿/인코딩/해시/자체 점검. 생성물은 작업/플랫폼 디렉터리에만 저장되고,
// 실행하지 않고 자동 전달하지 않음; 대상에 사용할지는 이후 WebShell/C2 등 실행형 도구가 결정한다.
// 자체 점검 게이트: 플랫폼 식별자/개인 키 등 high 등급 발견 항목이 포함된 생성물은 디스크 기록을 거부합니다.

import (
	"context"
	"encoding/json"
	"os"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/payload"
)

type PayloadLabStore interface {
	PayloadBuild(ctx context.Context, taskID int64, in payload.BuildInput) (map[string]any, error)
	PayloadBuilds(ctx context.Context, taskID int64) ([]db.PayloadBuild, error)
}

var payloadLab PayloadLabStore

func SetPayloadLabStore(s PayloadLabStore) { payloadLab = s }

func (t *ToolSet) payloadList() actool.CoreTool {
	return readTool("payload_list",
		"Payload Lab의 사용 가능한 템플릿과 최근 빌드 기록을 나열합니다(템플릿 id/언어/매개변수; 기록에는 sha256/경로/자체 검사 요약 포함).",
		obj(map[string]any{"history_limit": intp("이력 개수, 기본값 20")}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if payloadLab == nil {
				return actool.Errorf("Payload Lab이 활성화되지 않았습니다"), nil
			}
			var a struct {
				Limit int `json:"history_limit"`
			}
			_ = json.Unmarshal(in, &a)
			rows, err := payloadLab.PayloadBuilds(ctx, t.taskID)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			limit := a.Limit
			if limit <= 0 || limit > 100 {
				limit = 20
			}
			if len(rows) > limit {
				rows = rows[:limit]
			}
			return jsonResult(map[string]any{"templates": payload.Templates(), "builds": rows})
		})
}

func (t *ToolSet) payloadGenerate() actool.CoreTool {
	return writeTool("payload_generate",
		"템플릿에 따라 인코딩/해시/정적 자체 검사를 거친 페이로드 파일을 생성합니다(실행·전송 안 함). 템플릿/매개변수는 먼저 payload_list로 조회하세요. 자체 검사를 통과하지 못하면 디스크 쓰기를 거부합니다.",
		obj(map[string]any{
			"template": str("템플릿 id, 예: php-eval / ps1-iex"),
			"params":   map[string]any{"type": "object", "description": "템플릿 매개변수, 예: {\"param\":\"c\"} 또는 {\"url\":\"https://...\"}"},
			"encoders": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "선택 사항: 단일 계층 인코딩: base64 / hex / xor:<key>"},
			"task_id":  idp("선택 사항: 작업 바인딩(기본값: 현재 작업)"),
		}, "template"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if payloadLab == nil {
				return actool.Errorf("Payload Lab이 활성화되지 않았습니다"), nil
			}
			var a struct {
				Template string            `json:"template"`
				Params   map[string]string `json:"params"`
				Encoders []string          `json:"encoders"`
				TaskID   json.RawMessage   `json:"task_id"`
			}
			_ = json.Unmarshal(in, &a)
			taskID := t.taskID
			if id := pid(a.TaskID); id > 0 {
				taskID = id
			}
			out, err := payloadLab.PayloadBuild(ctx, taskID, payload.BuildInput{
				Template: a.Template, Params: a.Params, Encoders: a.Encoders,
			})
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(out)
		})
}

func (t *ToolSet) payloadScan() actool.CoreTool {
	return readTool("payload_scan",
		"하나의 페이로드 파일(작업 디렉터리 내 상대 경로) 또는 직접 제공된 소스 코드에 대해 로컬 정적 자체 점검을 수행합니다: 플랫폼 식별자/개인 키/하드코딩된 자격 증명/실행 표면. AV 판정이 아닙니다.",
		obj(map[string]any{
			"path":   str("작업 디렉터리 내 상대 경로(source와 둘 중 하나 선택)"),
			"source": str("소스 텍스트 직접 제공(path와 택일)"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path   string `json:"path"`
				Source string `json:"source"`
			}
			_ = json.Unmarshal(in, &a)
			src := a.Source
			if strings.TrimSpace(a.Path) != "" {
				p, err := t.codeAuditResolve(a.Path)
				if err != nil {
					return actool.Errorf(err.Error()), nil
				}
				raw, err := os.ReadFile(p)
				if err != nil {
					return actool.Errorf("파일 읽기 실패: " + err.Error()), nil
				}
				if len(raw) > 2<<20 {
					return actool.Errorf("파일이 2MB를 초과하여 정적 스캔을 거부합니다"), nil
				}
				src = string(raw)
			}
			if strings.TrimSpace(src) == "" {
				return actool.Errorf("path와 source 중 최소 하나를 제공해야 합니다"), nil
			}
			return jsonResult(payload.Scan(src))
		})
}

func (t *ToolSet) PayloadLabTools() []actool.CoreTool {
	return []actool.CoreTool{t.payloadList(), t.payloadGenerate(), t.payloadScan()}
}
