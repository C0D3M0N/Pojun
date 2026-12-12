package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"text/template"
	"time"
)

// webhookChannel은 범용 Webhook 어댑터로, 사용자가 URL, 메서드, 요청 헤더, JSON 템플릿을 직접 설정합니다.
// 이것이 존재하기 때문에 이 기능은 Slack / Mattermost / Discord / 자체 구축 시스템마다 구현을 따로 작성할 필요가 없습니다—
// 그 플랫폼들은 하나의 설정 가능한 템플릿으로 모두 커버할 수 있습니다.
type webhookChannel struct{}

func (webhookChannel) Kind() string { return KindWebhook }

// 범용 Webhook에는 공식 제한이 없으며, 0을 반환하면 기본적으로 트래픽 제한 없음을 뜻하고 사용자가 상대 측 능력에 맞게 정합니다.
func (webhookChannel) DefaultRatePerMin() int { return 0 }

// url과 headers 마스킹: 대상 주소 자체에 종종 token이 있고, 사용자 지정 헤더에는 보통 인증 자격 증명이 들어 있습니다,
// 둘 다 인터페이스 에코에 나타나므로 둘 다 막아야 합니다.
// 대가는 편집 시 헤더 중 하나를 변경하려면 헤더 그룹 전체를 다시 입력해야 한다는 것(마스킹된 값은 「원래 값 유지」로 해석됨) —
// 이 선택은 의도적입니다: 한 번 더 입력하는 편이 낫지, 자격 증명을 브라우저에 다시 표시하지는 않습니다.
func (webhookChannel) SecretKeys() []string { return []string{"url", "headers"} }

// 목적지는 url입니다. url을 바꿀 때는 headers를 반드시 다시 명시해야 합니다 —— 그렇지 않으면 원래 Authorization 헤더
// 그대로 새 주소로 전송되며, 이것이 바로 마스크 우회의 주요 경로입니다.
func (webhookChannel) DestinationKeys() []string { return []string{"url"} }

// webhookDefaultTemplate는 템플릿을 채우지 않았을 때의 폴백 요청 본문입니다: 단순한 JSON 구조,
// 대부분의 'JSON 한 건을 받아 저장'하는 자체 구축 수신단을 커버합니다.
const webhookDefaultTemplate = `{
  "title": {{json .Title}},
  "batch": {{.Batch}},
  "count": {{.Count}},
  "items": [
{{- range $i, $it := .Items}}
{{- if $i}},{{end}}
    {
      "finding_id": {{$it.FindingID}},
      "name": {{json $it.Name}},
      "vulnclass": {{json $it.VulnClass}},
      "severity": {{json $it.Severity}},
      "summary": {{json $it.Summary}},
      "assets": {{json $it.Assets}},
      "detail_url": {{json $it.DetailURL}}
    }
{{- end}}
  ]
}`

// webhookTemplateData는 사용자 템플릿에 노출되는 컨텍스트다.
type webhookTemplateData struct {
	Title   string
	Batch   bool
	Count   int
	Items   []webhookItem
	HomeURL string
	// SentAt은 이번 전달 시간(RFC3339)이며, 수신 측 기록용입니다.
	SentAt string
}

type webhookItem struct {
	FindingID     int64
	Name          string
	VulnClass     string
	Severity      string
	SeverityLabel string
	Summary       string
	Assets        []string
	DetailURL     string
	FromStatus    string
	ToStatus      string
	// StatusLabel은 상태 변경의 읽기 쉬운 설명입니다. 예: '대기 중 → 수정됨'; 상태 변경이 아니면 비어 있습니다.
	StatusLabel string
}

func (webhookChannel) Validate(cfg map[string]any) error {
	raw := cfgString(cfg, "url")
	if raw == "" {
		return errors.New("대상 URL 누락")
	}
	if err := validateHTTPURL(raw); err != nil {
		return fmt.Errorf("대상 URL이 유효하지 않음: %w", err)
	}
	if m := strings.ToUpper(cfgString(cfg, "method")); m != "" && m != http.MethodGet && m != http.MethodPost && m != http.MethodPut && m != http.MethodPatch {
		return fmt.Errorf("지원하지 않는 메서드 %s(GET/POST/PUT/PATCH 사용 가능)", m)
	}
	if tpl := cfgString(cfg, "body_template"); tpl != "" {
		if _, err := parseWebhookTemplate(tpl); err != nil {
			return fmt.Errorf("요청 본문 템플릿 구문 오류: %w", err)
		}
	}
	return nil
}

func (c webhookChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	method := strings.ToUpper(cfgString(cfg, "method"))
	if method == "" {
		method = http.MethodPost
	}

	// GET은 요청 본문을 쓰지 않음: 내용을 query에 넣는 것은 템플릿 지원 범위를 넘고 GET 의미에도 맞지 않으며,
	// 따라서 GET은 '히트 즉시 훅 트리거' 같은 수신 측에만 적합함.
	var payload any
	if method != http.MethodGet {
		body, err := renderWebhookBody(cfgString(cfg, "body_template"), m)
		if err != nil {
			return 0, Permanent(err)
		}
		// 템플릿이 렌더링하는 것은 문자열 형태의 JSON이며, 여기서 json.RawMessage로 변환해 그대로 내보냅니다,
		// 사용자가 정교하게 구성한 구조가 이중 이스케이프로 하나의 JSON 문자열에 감싸지지 않도록 합니다.
		if !json.Valid([]byte(body)) {
			return 0, Permanent(errors.New("요청 본문 템플릿 렌더링 결과가 유효한 JSON이 아닙니다"))
		}
		payload = json.RawMessage(body)
	}

	headers := cfgMap(cfg, "headers")
	if ct := cfgString(cfg, "content_type"); ct != "" {
		// 덮어쓰기 허용, 단 headers 이후에 적용해 명시적 구성이 우선하도록 보장.
		if headers == nil {
			headers = map[string]string{}
		}
		headers["Content-Type"] = ct
	}
	if _, err := doJSON(ctx, method, cfgString(cfg, "url"), headers, payload); err != nil {
		return 0, err
	}
	// 일반 Webhook은 본문을 자르지 않습니다(수신 측은 사용자 자신의 서비스이며, 크기는 body_template이 결정합니다),
	// 따라서 전체 배치가 전달된 것으로 간주됩니다.
	return len(m.Items), nil
}

// renderWebhookBody는 사용자 템플릿(또는 기본 템플릿)으로 요청 본문을 렌더링합니다.
func renderWebhookBody(tpl string, m Message) (string, error) {
	if strings.TrimSpace(tpl) == "" {
		tpl = webhookDefaultTemplate
	}
	t, err := parseWebhookTemplate(tpl)
	if err != nil {
		return "", fmt.Errorf("요청 본문 템플릿 구문 오류: %w", err)
	}
	var buf bytes.Buffer
	if err := t.Execute(&buf, newWebhookTemplateData(m)); err != nil {
		return "", fmt.Errorf("요청 본문 템플릿 렌더링 실패: %w", err)
	}
	return buf.String(), nil
}

// parseWebhookTemplate가 템플릿을 파싱합니다.
//
// missingkey=zero는 누락된 map 키를 오류 대신 0값으로 렌더링하게 하지만—이 파일의 문맥은 구조체이고,
// 주요 역할은 .Items가 비어 있을 때 range에서 오류가 나지 않게 하는 것입니다. 실제로 방지해야 할 것은 .Items가 nil인 경우입니다.
func parseWebhookTemplate(tpl string) (*template.Template, error) {
	return template.New("body").Funcs(webhookTemplateFuncs).Option("missingkey=zero").Parse(tpl)
}

// webhookTemplateFuncs는 템플릿에 노출되는 보조 함수입니다.
var webhookTemplateFuncs = template.FuncMap{
	// json은 임의의 값을 JSON으로 직렬화합니다.
	//
	// 이 함수는 덤이 아니라 필수입니다: 이것을 빼면 사용자는 {{.Title}}를 직접 보간하는 것만 쓸 수 있습니다,
	// 취약점 제목에 따옴표나 줄바꿈만 있어도 전체 요청 본문이 더 이상 유효한 JSON이 아니게 됨—수신 측은
	// 거부되며, 오류 메시지는 「JSON 파싱 실패」를 가리켜 제목에 따옴표가 있다는 걸 전혀 연상할 수 없습니다.
	"json": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	},
	// jsons는 JSON 조각을 다른 JSON 문자열 값 내부에 삽입하는 데 사용됩니다(문자열 이스케이프 한 겹 수행).
	"jsons": func(v any) (string, error) {
		raw, err := json.Marshal(v)
		if err != nil {
			return "", err
		}
		quoted, err := json.Marshal(string(raw))
		if err != nil {
			return "", err
		}
		// 바깥쪽 따옴표 제거: 호출자가 따옴표를 붙일지 스스로 결정합니다.
		return string(quoted[1 : len(quoted)-1]), nil
	},
}

func newWebhookTemplateData(m Message) webhookTemplateData {
	d := webhookTemplateData{
		Title:   markdownTitle(m),
		Batch:   m.Batch,
		Count:   len(m.Items),
		HomeURL: m.HomeURL,
		SentAt:  time.Now().Format(time.RFC3339),
		Items:   make([]webhookItem, 0, len(m.Items)),
	}
	for _, it := range m.Items {
		wi := webhookItem{
			FindingID:     it.FindingID,
			Name:          it.Name,
			VulnClass:     it.VulnClass,
			Severity:      it.Severity,
			SeverityLabel: SeverityLabel(it.Severity),
			Summary:       it.Summary,
			Assets:        append([]string{}, it.Assets...),
			DetailURL:     it.DetailURL,
			FromStatus:    it.FromStatus,
			ToStatus:      it.ToStatus,
		}
		if it.IsStatusChange() {
			wi.StatusLabel = StatusLabel(it.FromStatus) + " → " + StatusLabel(it.ToStatus)
		}
		d.Items = append(d.Items, wi)
	}
	return d
}
