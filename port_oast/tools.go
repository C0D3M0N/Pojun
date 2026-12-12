package port_oast

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"time"

	acperm "github.com/Autumn-27/norma/permission"
	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// maxToolBody는 oast_poll 결과에서 개별 콜백 본문 미리보기 상한(8KiB)입니다.
const maxToolBody = 8 << 10

// TaskIDResolver는 도구 호출의 ctx에서 현재 작업 id를 해석합니다(agent가 RunInfo를 주입해 읽음;
// 결합을 풀어 port_oast가 agent 패키지에 역으로 의존하지 않게 합니다).
type TaskIDResolver func(ctx context.Context) int64

// TokenTool builds oast_token: 현재 작업에 바인딩된 대역 외 콜백 token을 생성합니다. 구성 중에는 해석하지 않습니다.
// o 참조(seed 셸 안전); 호출 시 o가 제로값(미초기화)이면 실행 가능한 미활성 오류를 반환합니다.
func (o *OAST) TokenTool(taskIDOf TaskIDResolver) actool.CoreTool {
	allow := func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
		return acperm.Allowed()
	}
	return actool.Build(actool.Spec{
		Name: "oast_token",
		Description: "【대역 외 콜백 token】을 생성하고 주입 가능한 콜백 주소를 반환합니다: callback_url(있는" +
			"callback_host일 때 호스트 이름 형식도 사용할 수 있으며, hostname만 필요한 payload)를 대상에 넣으면 전송됩니다" +
			"HTTP 요청의 파라미터/위치 — 블라인드 SSRF, XXE, 무반향 SQLi/RCE의 HTTP 아웃오브밴드 등. 대상 또는 그 " +
			"서버 구성 요소가 리스너로 역연결되는 것만으로 요청이 성립함이 증명됩니다(에코가 WAF에 삼켜져도). '에코가 보이지 않는' " +
			"응답이 없는 시나리오에서도 확정적으로 적중합니다. token은 현재 작업에 바인딩되며 기본 60분 후 만료됩니다(최대 1440분);" +
			"알 수 없거나 만료되었거나 속도가 너무 빠른 콜백은 기록되지 않습니다. 생성 후 oast_poll로 콜백을 폴링하세요.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"label": map[string]any{"type": "string", "description": "선택 메모: token 주입 위치/용도, 추후 확인용"},
				"ttl_minutes": map[string]any{
					"type":        "integer",
					"description": "token 유효 기간(분), 기본값 60, 최대 1440",
				},
			},
		},
		ReadOnly:    func(json.RawMessage) bool { return false },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if o == nil || o.store == nil {
				return actool.Errorf("대역 외 콜백 검사가 활성화되지 않았습니다(서버가 oast 리스너를 초기화하지 않음). 먼저 config.json의 oast 섹션에서 활성화하고 재시작하세요"), nil
			}
			var a struct {
				Label      string `json:"label"`
				TTLMinutes int    `json:"ttl_minutes"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			ttl := time.Duration(a.TTLMinutes) * time.Minute
			if a.TTLMinutes <= 0 {
				ttl = DefaultTTL
			}
			taskID := int64(0)
			if taskIDOf != nil {
				taskID = taskIDOf(ctx)
			}
			tok, err := o.Mint(taskID, a.Label, ttl)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return actool.Text(marshal(tok)), nil
		},
	})
}

// PollTool은 oast_poll을 빌드합니다: token이 받은 콜백을 읽기 전용으로 나열합니다.
func (o *OAST) PollTool(taskIDOf TaskIDResolver) actool.CoreTool {
	allow := func(context.Context, json.RawMessage, acperm.Context) acperm.Decision {
		return acperm.Allowed()
	}
	return actool.Build(actool.Spec{
		Name: "oast_poll",
		Description: "특정 token이 받은 【아웃오브밴드 콜백】을 나열합니다(읽기 전용, 안전하게 반복 호출 가능: after_id에 이전 " +
			"반환된 next_after_id는 신규 항목만 선택). 콜백 수신 = 대상이 실제로 token을 포함한 요청을 보냈음, 블라인드 공격임 " +
			"시나리오(블라인드 인젝션/SSRF/XXE)의 핵심 증거 — 먼저 인젝션 지점과 연관 짓고 영향을 평가한 후 record_fact" +
			"또는 report_finding. 콜백 본문은 미리보기(최대 8KiB)입니다.",
		Schema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"token":    map[string]any{"type": "string", "description": "oast_token이 반환한 토큰"},
				"after_id": map[string]any{"type": "integer", "description": "id가 이 값보다 큰 콜백만 반환합니다. 이전에 반환된 next_after_id를 전달하세요."},
				"limit":    map[string]any{"type": "integer", "description": "최대 반환 개수, 기본값 20, 최대 100"},
			},
			"required": []any{"token"},
		},
		ReadOnly:    func(json.RawMessage) bool { return true },
		Concurrent:  func(json.RawMessage) bool { return true },
		Permissions: allow,
		Run: func(ctx context.Context, in json.RawMessage, _ *actool.ToolContext) (actool.Result, error) {
			if o == nil || o.store == nil {
				return actool.Errorf("대역 외 콜백 검사가 활성화되지 않았습니다(서버에서 oast 리스너가 초기화되지 않음)"), nil
			}
			var a struct {
				Token   string `json:"token"`
				AfterID int64  `json:"after_id"`
				Limit   int    `json:"limit"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("decode arguments: %v", err)), nil
			}
			if a.Limit <= 0 {
				a.Limit = 20
			}
			taskID := int64(0)
			if taskIDOf != nil {
				taskID = taskIDOf(ctx)
			}
			items, err := o.Poll(taskID, strings.TrimSpace(a.Token), a.AfterID, a.Limit)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			type view struct {
				db.OASTInteraction
				BodyTruncated bool `json:"body_truncated,omitempty"`
			}
			out := make([]view, 0, len(items))
			next := a.AfterID
			for _, item := range items {
				v := view{OASTInteraction: item}
				if len(v.Body) > maxToolBody {
					v.Body = v.Body[:maxToolBody]
					v.BodyTruncated = true
				}
				out = append(out, v)
				if item.ID > next {
					next = item.ID
				}
			}
			return actool.Text(marshal(map[string]any{
				"token":         a.Token,
				"interactions":  out,
				"count":         len(out),
				"next_after_id": next,
			})), nil
		},
	})
}

// Tools는 oast_token / oast_poll 두 도구를 반환합니다(순서 고정). taskIDOf가 nil이면
// 발급된 token은 작업에 바인딩되지 않습니다(테스트/seed 시나리오만).
func (o *OAST) Tools(taskIDOf TaskIDResolver) []actool.CoreTool {
	return []actool.CoreTool{o.TokenTool(taskIDOf), o.PollTool(taskIDOf)}
}

// SeedToolMetas는 제로 값 수신자에서 OAST 도구를 구성하며, 도구 카탈로그 시딩에 사용됩니다. 호출자는
// 반환된 메타데이터(Name/Description/InputSchema) 사용은 허용되며, 절대 Call해서는 안 됩니다.
func SeedToolMetas() []actool.CoreTool { return (&OAST{}).Tools(nil) }

func marshal(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return `{"error":"encode result"}`
	}
	return string(b)
}
