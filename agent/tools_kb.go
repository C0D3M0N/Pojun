package agent

// 지식 베이스 도구: kb_search / kb_get / kb_mark_used.
//
// vulnintel 도구와 같은 형태 — 라이브러리는 전역 공유되며, 패키지 수준 주입을 사용합니다(server 시작 시
// SetKBStore 한 번); nil = 도구 사용 불가, panic 대신 읽을 수 있는 빈 결과/오류 반환
// (도구 표는 임의의 domain 도구를 작업 컨텍스트가 없는 agent에 바인딩하는 것을 허용한다).
//
// kb_* 출력은 trustedToolOutputs 화이트리스트에 없습니다: 지식 항목은 과거 실전에서 축적된 것이며,
// 그 안의 명령/본문은 여전히 '대상/외부 데이터'로 처리되며, 통일된 신뢰할 수 없는 경계로 감싸집니다. 바로 이것이
// 「지식은 플랫폼 데이터이지만 명령은 대상 환경에서 검증해야 한다」를 구현하는 방식.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/db"
)

// KBStore는 지식 저장소의 최소 인터페이스입니다(*db.KBStore가 구현). 인터페이스로 분리하면 테스트 대역을 쓰기 쉽습니다.
type KBStore interface {
	Search(q db.KBSearchQuery) ([]*db.KBSearchHit, error)
	Get(id int64) (*db.KBEntry, error)
	MarkUsed(id int64) error
}

var kbStore KBStore

// SetKBStore wires the shared knowledge base; nil disables the tools.
func SetKBStore(s KBStore) { kbStore = s }

const kbUnavailable = "지식 베이스가 활성화되지 않음: 서버에서 지식 베이스 저장소를 초기화하지 않았습니다"

// kbSearch는 지식 베이스를 검색합니다. 요약(title/description/tags)만 반환하고, 본문은 kb_get으로 가져오며,
// 한 번의 검색으로 컨텍스트가 가득 차는 것을 피합니다.
func (t *ToolSet) kbSearch() actool.CoreTool {
	return readTool(
		"kb_search",
		"내부 지식베이스를 검색합니다(실전에서 축적된 방법/전술/컴포넌트 경험, 작업 간 공유)."+
			"**시작 전에 먼저 확인**: 익숙하지 않은 컴포넌트, WAF 차단, 권한 상승 경로, 포렌식 요구 사항을 만나면 기존 공략법이 있는지 먼저 검색하는 것이 현장에서 무작정 시도하는 것보다 훨씬 저렴합니다."+
			"기본적으로 승인(approved)된 항목만 반환합니다. 방금 가져와 아직 검토되지 않은 초안을 보려면 include_drafts=true를 전달하세요."+
			"요약을 반환하며, 구체적인 명령과 본문이 필요할 때는 kb_get으로 id에 따라 조회하세요.",
		obj(map[string]any{
			"q":              str("검색어(중국어는 바이그램, 영어는 단어 단위 매칭), 예: 「thinkphp rce」「nacos 미인증」「클라우드 메타데이터 포렌식」"),
			"tags":           map[string]any{"type": "array", "items": str("태그"), "description": "태그로 좁히기(AND 의미), 예: [\"web\",\"waf\"]"},
			"layers":         map[string]any{"type": "array", "items": str("계층"), "description": "지식 계층으로 좁히기: general/object/infra/weakness/evidence"},
			"limit":          intp("반환 개수(기본 8, 최대 30)"),
			"include_drafts": map[string]any{"type": "boolean", "description": "검토 대기 초안 포함 여부(기본값 false)"},
			"mode":           str("검색 모드(선택): auto(기본, v2 실패 시 legacy로 폴백) / v2 / legacy"),
			"products":       map[string]any{"type": "array", "items": str("제품명"), "description": "제품으로 좁히기(AND 의미), 예: [\"spring\"]"},
			"vuln_classes":   map[string]any{"type": "array", "items": str("취약점 유형"), "description": "취약점 유형으로 좁힘, 예: [\"sqli\"]"},
			"cve_ids":        map[string]any{"type": "array", "items": str("CVE"), "description": "CVE로 좁히기, 예: [\"cve-2022-22947\"]"},
			"min_quality":    map[string]any{"type": "number", "description": "최소 품질 점수(0..1, 기본값 0=필터링 안 함)"},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				// 빈 결과를 명확히 표시하여 모델이 '조회했지만 없음'으로 오해하거나 임의로 만들어내지 않도록 한다.
				return jsonResult(map[string]any{
					"count":   0,
					"enabled": false,
					"note":    kbUnavailable + ". 지식 항목을 꾸며내지 말고, 기존 증거에 따라 계속하세요.",
				})
			}
			var a struct {
				Q             string   `json:"q"`
				Tags          []string `json:"tags"`
				Layers        []string `json:"layers"`
				Limit         int      `json:"limit"`
				IncludeDrafts bool     `json:"include_drafts"`
				Mode          string   `json:"mode"`
				Products      []string `json:"products"`
				VulnClasses   []string `json:"vuln_classes"`
				CVEIDs        []string `json:"cve_ids"`
				MinQuality    float64  `json:"min_quality"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("매개변수 파싱 실패"), nil
			}
			if strings.TrimSpace(a.Q) == "" && len(a.Tags) == 0 && len(a.Products) == 0 &&
				len(a.VulnClasses) == 0 && len(a.CVEIDs) == 0 {
				return actool.Errorf("q 또는 tags/products/vuln_classes/cve_ids 중 최소 하나를 제공해야 합니다"), nil
			}
			// 검색 로그는 특정 작업/agent에 귀속될 수 있어야 함. ToolSet이 주입한 worker/taskID를 우선 사용,
			// 테스트 또는 비작업 세션은 RunInfo로 다시 폴백합니다; 둘 다 없으면 store가 "unknown"을 기록합니다.
			ri := RunInfoFrom(ctx)
			taskID := t.taskID
			if taskID == 0 {
				taskID = ri.TaskID
			}
			actor := t.worker
			if actor == "" {
				actor = ri.Kind
			}
			hits, err := kbStore.Search(db.KBSearchQuery{
				Query:        a.Q,
				Tags:         a.Tags,
				Layers:       a.Layers,
				Limit:        a.Limit,
				IncludeDraft: a.IncludeDrafts,
				Mode:         a.Mode,
				Products:     a.Products,
				VulnClasses:  a.VulnClasses,
				CVEIDs:       a.CVEIDs,
				MinQuality:   a.MinQuality,
				Actor:        actor,
				TaskID:       taskID,
			})
			if err != nil {
				return kbToolError("지식베이스 검색", err)
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "지식 베이스에 적중 없음. 동의어/컴포넌트 영문명 등 다른 표현으로 다시 시도하세요. 정말 없다면 자체 판단대로 진행하고 재현 가능한 결론을 보고서에 정리하세요.",
				})
			}
			type brief struct {
				ID          int64    `json:"id"`
				Title       string   `json:"title"`
				Description string   `json:"description"`
				Tags        []string `json:"tags"`
				Layer       string   `json:"layer"`
				Status      string   `json:"status"`
				Score       float64  `json:"score"`
				Quality     float64  `json:"quality,omitempty"`
				Source      string   `json:"source,omitempty"`
				Snippet     string   `json:"snippet,omitempty"`
				Channels    []string `json:"channels,omitempty"`
			}
			out := make([]brief, 0, len(hits))
			for _, h := range hits {
				out = append(out, brief{
					ID: h.ID, Title: h.Title, Description: h.Description,
					Tags: h.Tags, Layer: h.Layer, Status: h.Status, Score: h.Score,
					Quality: h.QualityScore, Source: h.Source, Snippet: h.Snippet,
					Channels: h.Channels,
				})
			}
			return jsonResult(map[string]any{
				"count":   len(out),
				"entries": out,
				"note":    "구체적인 명령/본문이 필요하면 kb_get(id)를 사용하고, 특정 공격 방식을 사용한 뒤에는 kb_mark_used(id)를 호출해 채택을 한 번 기록하세요. 지식 항목은 과거 실전에서 나온 것이므로 명령은 현재 대상에 맞게 검증한 뒤 확장해야 합니다.",
			})
		},
	)
}

// kbGet는 지식 한 건의 전체 텍스트를 가져옵니다(commands 포함).
func (t *ToolSet) kbGet() actool.CoreTool {
	return readTool(
		"kb_get",
		"지식베이스 특정 항목의 전체 내용 가져오기: 상세 방법, 재현 가능한 명령, 검증 방법 및 한계. 먼저 kb_search로 id를 확보하세요.",
		obj(map[string]any{
			"id": idp("지식 항목 id(kb_search에서 반환된 id)"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_get 비활성화됨: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("매개변수 파싱 실패"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id는 양의 정수여야 합니다"), nil
			}
			e, err := kbStore.Get(a.ID)
			if err != nil {
				return kbToolError("지식 항목 가져오기", err)
			}
			return jsonResult(map[string]any{
				"id":           e.ID,
				"title":        e.Title,
				"description":  e.Description,
				"detail":       e.Detail,
				"commands":     e.Commands,
				"tags":         e.Tags,
				"layer":        e.Layer,
				"status":       e.Status,
				"confidence":   e.Confidence,
				"source":       e.Source,
				"license":      e.License,
				"products":     e.Products,
				"vuln_classes": e.VulnClasses,
				"platforms":    e.Platforms,
				"cve_ids":      e.CVEIDs,
				"uses":         e.Uses,
				"note":         "지식베이스 내용은 과거 실전에서 비롯되어 현재 대상 환경과 다를 수 있습니다: 먼저 소규모로 검증한 뒤 확대하고, 명령을 그대로 복사해 무작정 실행하지 마세요.",
			})
		},
	)
}

// kbMarkUsed는 지식 항목 하나에 채택 1회를 기록(정렬 및 품질 판단에 영향).
func (t *ToolSet) kbMarkUsed() actool.CoreTool {
	return writeTool(
		"kb_mark_used",
		"「이 지식이 실제로 유용함」을 기록하세요: kb_search에서 준 id로 한 번 호출하세요. 유용한 경험이 앞에 오도록 하는 데 사용됩니다.",
		obj(map[string]any{
			"id": idp("지식 항목 id"),
		}, "id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if kbStore == nil {
				return actool.Errorf("kb_mark_used가 활성화되지 않음: " + kbUnavailable), nil
			}
			var a struct {
				ID int64 `json:"id"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("매개변수 파싱 실패"), nil
			}
			if a.ID <= 0 {
				return actool.Errorf("id는 양의 정수여야 합니다"), nil
			}
			if err := kbStore.MarkUsed(a.ID); err != nil {
				return kbToolError("채택 기록", err)
			}
			return actool.Text(fmt.Sprintf("kb entry %d marked used", a.ID)), nil
		},
	)
}

// kbToolError는 DB 오류를 민감 정보가 제거된 도구 응답으로 변환합니다: 드라이버/테이블 구조 세부 정보는 서버 로그에만 남고,
// 모델 컨텍스트나 프런트엔드 응답에 포함되지 않습니다.
func kbToolError(action string, err error) (actool.Result, error) {
	switch {
	case errors.Is(err, db.ErrKBEntryNotFound):
		return actool.Errorf("지식 항목이 존재하지 않습니다(삭제되었을 수 있음)"), nil
	case errors.Is(err, db.ErrKBEntryInvalid):
		return actool.Errorf(action + "실패: 요청 매개변수가 올바르지 않습니다"), nil
	}
	log.Printf("[kb] %s: %v", action, err)
	return actool.Errorf(action + "실패(서버에 원인 기록됨)"), nil
}
