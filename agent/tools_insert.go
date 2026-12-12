package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/db"
)

// assetInterceptCandidates는 삽입할 자산 입력 항목에서 도메인/IP/URL 후보 문자열을 추출하여 자산 차단 매칭에 사용합니다.
// URL의 host를 분리해 분류하므로 「URL만 있는」 서비스/엔드포인트 자산도 도메인/IP 규칙에 매칭될 수 있습니다.
func assetInterceptCandidates(item assetInputItem) (domains, ips, urls []string) {
	add := func(dst *[]string, s string) {
		if s = strings.TrimSpace(s); s != "" {
			*dst = append(*dst, s)
		}
	}
	add(&domains, item.Domain)
	for _, d := range item.BoundDomains {
		add(&domains, d)
	}
	add(&ips, item.IP)
	add(&ips, item.ServiceIP)
	add(&urls, item.URL)
	if item.URL != "" {
		if u, err := url.Parse(item.URL); err == nil {
			if h := u.Hostname(); h != "" {
				if net.ParseIP(h) != nil {
					add(&ips, h)
				} else {
					add(&domains, h)
				}
			}
		}
	}
	return domains, ips, urls
}

// identityHint는 후보 문자열을 모델에게 보여줄 한 줄 신원 힌트로 압축합니다(최대 3개).
func identityHint(domains, ips, urls []string) string {
	parts := make([]string, 0, 3)
	for _, d := range domains {
		if len(parts) < 3 {
			parts = append(parts, d)
		}
	}
	for _, u := range urls {
		if len(parts) < 3 {
			parts = append(parts, u)
		}
	}
	for _, ip := range ips {
		if len(parts) < 3 {
			parts = append(parts, ip)
		}
	}
	return strings.Join(parts, ",")
}

// assetInputLabel은 삽입할 자산의 짧은 식별자를 반환하며, 가로채기 설명 메시지에 사용됩니다.
func assetInputLabel(item assetInputItem) string {
	typ := strings.TrimSpace(item.Type)
	var target string
	switch {
	case strings.TrimSpace(item.Domain) != "":
		target = strings.TrimSpace(item.Domain)
	case strings.TrimSpace(item.URL) != "":
		target = strings.TrimSpace(item.URL)
	case strings.TrimSpace(item.IP) != "":
		target = strings.TrimSpace(item.IP)
	case strings.TrimSpace(item.ServiceIP) != "":
		target = strings.TrimSpace(item.ServiceIP)
	default:
		target = "(알 수 없음)"
	}
	if typ != "" {
		return fmt.Sprintf("[%s] %s", typ, target)
	}
	return target
}

// =====================================================================
// Unified asset insertion tools
// =====================================================================

// SetAssetStore wires the asset store and company store onto this ToolSet
// so the insert_assets, add_company_scope, and list_assets tools are active.
func (t *ToolSet) SetAssetStore(as *db.AssetStore, cs *db.CompanyStore) {
	t.as = as
	t.cs = cs
}

// assetInputItem is one element of the insert_assets "assets" array.
type assetInputItem struct {
	Type string `json:"type"` // root_domain|ip|subdomain|app|service|endpoint

	// ---- root_domain / subdomain ----
	Domain      string   `json:"domain"`
	ICP         string   `json:"icp"`
	RecordType  string   `json:"record_type"`
	RecordValue []string `json:"record_value"`

	// ---- ip ----
	IP           string           `json:"ip"`
	BoundDomains []string         `json:"bound_domains"`
	OpenPorts    []db.PortService `json:"open_ports"`

	// ---- app ----
	AppName     string `json:"app_name"`
	BundleID    string `json:"bundle_id"`
	Category    string `json:"category"`
	Description string `json:"description"`
	AppICP      string `json:"app_icp"`
	CompanyID   *int64 `json:"company_id"` // explicit company link (app only; others auto-attribute via scope)

	// ---- service (http) ----
	URL           string           `json:"url"`
	Technologies  []string         `json:"technologies"`
	StatusCode    *int             `json:"status_code"`
	ContentLength *int64           `json:"content_length"`
	PageTitle     string           `json:"page_title"`
	FaviconMMH3   string           `json:"favicon_mmh3"`
	Auth          []map[string]any `json:"auth"`
	ServiceName   string           `json:"service_name"`
	ServiceIP     string           `json:"service_ip"` // optional enrichment IP

	// ---- service (other) ----
	Port  int    `json:"port"`
	Proto string `json:"proto"`

	// ---- endpoint ----
	Method string           `json:"method"`
	Params []map[string]any `json:"params"`
}

// insertAssets is the unified insert_assets agent tool.
func (t *ToolSet) insertAssets() actool.CoreTool {
	return writeTool(
		"insert_assets",
		"새로 발견된 자산을 일괄 등록하며, 한 번에 여러 유형을 혼합할 수 있습니다(type은 열거형 참조).\n"+
			"각 유형의 필수 필드: root_domain→domain; ip→ip(IPv4/IPv6여야 하며 호스트명이 아님); subdomain→domain; app→app_name; service(HTTP)→url; service(비HTTP)→service_name+port(ip/domain 중 최소 하나 기입); endpoint→url+method. 나머지 필드의 의미는 각 설명을 참조하세요.\n"+
			"auth/technologies/params는 추가 병합(append)이며 원래 값을 덮어쓰지 않습니다.\n"+
			"반환: {results:[{index,id,type}], errors:[{index,error}]}",
		obj(map[string]any{
			// task_id는 모델에 노출되지 않습니다: worker가 어느 task에 속하는지는 프로그램이 SetTaskID를 통해 권위 있게 할당합니다(handler 참조).
			"assets": map[string]any{
				"type":        "array",
				"description": "자산 배열이며, 각 요소는 하나의 자산 레코드에 대응합니다",
				"items": obj(map[string]any{
					"type": map[string]any{
						"type":        "string",
						"enum":        []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"},
						"description": "자산 유형",
					},
					// root_domain / subdomain
					"domain":      str("루트 도메인 또는 하위 도메인(root_domain/subdomain 필수)"),
					"icp":         str("ICP 등록번호(선택)"),
					"record_type": str("DNS 조회 유형: A/AAAA/CNAME/MX 등(subdomain 선택 사항)"),
					"record_value": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "DNS 확인 값 목록(subdomain 선택 사항, 예: [\"1.2.3.4\",\"2.3.4.5\"])",
					},
					// ip
					"ip": str("IP 주소는 IPv4/IPv6 주소여야 하며 호스트 이름을 입력할 수 없습니다(호스트 이름은 type=subdomain의 domain 필드를 사용하세요). ip 유형은 필수입니다. service/endpoint 유형은 선택 사항이며 IP 연결에 사용됩니다."),
					"bound_domains": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "이 IP에 바인딩된 도메인 목록(ip 유형은 선택 사항)",
					},
					"open_ports": map[string]any{
						"type":        "array",
						"description": "개방 포트 목록(IP 유형 선택 사항)",
						"items": obj(map[string]any{
							"port":    intp("포트 번호"),
							"service": str("서비스 이름, 예: http/ssh/mysql 등 (선택 사항)"),
						}, "port"),
					},
					// app
					"app_name":    str("앱 이름 (app 유형 필수)"),
					"bundle_id":   str("Bundle ID(app 유형 선택 사항)"),
					"category":    str("앱 분류(선택 사항)"),
					"description": str("앱 설명(선택 사항)"),
					"app_icp":     str("ICP 등록 신청(선택)"),
					"company_id":  intp("소속 기업 id(app 유형은 선택 사항이며, app은 scope로 자동 귀속될 수 없어 명시적으로 지정해야 합니다. id는 add_company_scope에서 반환됩니다)"),
					// service (http)
					"url":         str("프로토콜과 포트를 포함한 전체 URL (HTTP 서비스 필수; service_type은 자동으로 http로 설정됨)"),
					"status_code": intp("HTTP 응답 상태 코드, 예: 200/301/403/404 (선택 사항)"),
					"content_length": map[string]any{
						"type":        "integer",
						"description": "HTTP 응답 본문 바이트 수(선택 사항)",
					},
					"page_title":   str("페이지 <title> 내용(선택 사항)"),
					"favicon_mmh3": str("favicon MMH3 해시(선택 사항)"),
					"technologies": map[string]any{
						"type":        "array",
						"items":       map[string]any{"type": "string"},
						"description": "지문/기술 스택 목록, 예: [\"Nginx\",\"Vue\",\"Bootstrap\"] (선택 사항)",
					},
					"auth": map[string]any{
						"type":        "array",
						"description": "발견된 인증 정보 목록으로, 각 항목은 type/username/password 등의 필드를 포함합니다(선택 사항, 추가하며 덮어쓰지 않음)",
						"items":       map[string]any{"type": "object"},
					},
					// service (other, HTTP 아님)
					"service_name": str("서비스 이름, 예: ssh/mysql/redis (service가 HTTP가 아닐 때 필수)"),
					"port":         intp("포트 번호(service가 HTTP가 아닐 때 필수)"),
					// endpoint
					"method": str("HTTP 메서드: GET/POST/PUT/PATCH/DELETE 등 (endpoint 필수)"),
					"params": map[string]any{
						"type":        "array",
						"description": "요청 매개변수 목록, 각 항목은 location(query/body/header/path)/name/value/type 포함(선택 사항, 추가하며 덮어쓰지 않음)",
						"items":       map[string]any{"type": "object"},
					},
				}, "type"),
			},
		}, "assets"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("insert_assets 비활성화됨: AssetStore 초기화되지 않음"), nil
			}
			var a struct {
				Assets []assetInputItem `json:"assets"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			// task_id는 프로그램이 권위 있게 할당하며(worker: SetTaskID), 모델이 전달한 값을 받지 않습니다 — 모델의 누락/오전달을 방지합니다
			// 자산이 작업에 할당되지 않거나 잘못 할당되게 합니다. 작업 컨텍스트가 없는 호출자(auto/pentest/chat)의 t.taskID=0.
			taskID := t.taskID

			type result struct {
				Index int    `json:"index"`
				ID    int64  `json:"id"`
				Type  string `json:"type"`
			}
			type errEntry struct {
				Index int    `json:"index"`
				Error string `json:"error"`
			}

			var results []result
			var errs []errEntry

			// 자산 게이트 규칙은 한 번에 로드됩니다. 읽기 실패 시 판정을 건너뜁니다(삽입을 차단하지 않음).
			// 차단 규칙 = 전역 ∪ 작업 레벨 block; 허용 규칙 = 작업 레벨 allow.
			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			for i, item := range a.Assets {
				// 자산 게이트: 먼저 차단한 뒤 허용하며, 거부된 자산은 삽입이 금지됩니다(Upsert 및 후속 부작용 건너뜀).
				domains, ips, urls := assetInterceptCandidates(item)
				if d := db.EvaluateAssetGate(blockRules, allowRules, domains, ips, urls); !d.Allowed {
					errs = append(errs, errEntry{
						Index: i,
						Error: fmt.Sprintf("자산 %s %s, 삽입 금지됨", assetInputLabel(item), d.Reason),
					})
					continue
				}

				typ := strings.TrimSpace(item.Type)
				var id int64
				var err error

				// 인가 경계 가드(v0.4.63): 삽입/클레임 전 신원 먼저 확인—
				// 해당 자산이 이미 존재하고 다른 작업이 등록했으며 이 작업 자체 scope에 없으면 건너뜀,
				// 「닿으면 자동 클레임」이 다른 작업의 자산을 이 작업으로 몰래 가져오지 못하게 합니다.
				if t.ScopeWriteGuard && taskID > 0 {
					gd, gi, gu := assetInterceptCandidates(item)
					if fid, owners, ferr := t.as.FindForeignAssetForTask(taskID, gd, gi, gu); ferr == nil && fid > 0 {
						errs = append(errs, errEntry{
							Index: i,
							Error: fmt.Sprintf("자산 %s %s은(는) 다른 작업(작업 %s)에 속해 있으며 이 작업의 자체 범위에 없으므로 등록을 건너뛰었습니다——"+
								"작업 간 자산 혼입을 방지합니다. 정말 본 작업의 승인이라면 먼저 add_task_scope로 명시적으로 본 작업 범위에 포함한 뒤 재시도하세요.",
								assetInputLabel(item), identityHint(gd, gi, gu), owners),
						})
						continue
					}
				}

				switch typ {
				case "root_domain":
					id, err = t.as.UpsertRootDomain(db.UpsertRootDomainReq{
						Domain: item.Domain,
						ICP:    item.ICP,
						TaskID: taskID,
					})

				case "ip":
					id, err = t.as.UpsertIP(db.UpsertIPReq{
						IP:           item.IP,
						BoundDomains: item.BoundDomains,
						OpenPorts:    item.OpenPorts,
						TaskID:       taskID,
					})

				case "subdomain":
					id, err = t.as.UpsertSubdomain(db.UpsertSubdomainReq{
						Domain:      item.Domain,
						RecordType:  item.RecordType,
						RecordValue: item.RecordValue,
						ICP:         item.ICP,
						TaskID:      taskID,
					})

				case "app":
					id, err = t.as.UpsertApp(db.UpsertAppReq{
						Name:        item.AppName,
						BundleID:    item.BundleID,
						Category:    item.Category,
						Description: item.Description,
						ICP:         item.AppICP,
						CompanyID:   item.CompanyID,
						TaskID:      taskID,
					})

				case "service":
					// distinguish HTTP vs other by presence of url
					if item.URL != "" {
						// agent may send "ip" or "service_ip" for the enrichment IP; accept both
						svcIP := item.ServiceIP
						if svcIP == "" {
							svcIP = item.IP
						}
						id, err = t.as.UpsertHTTPService(db.UpsertHTTPServiceReq{
							URL:           item.URL,
							Technologies:  item.Technologies,
							StatusCode:    item.StatusCode,
							ContentLength: item.ContentLength,
							PageTitle:     item.PageTitle,
							FaviconMMH3:   item.FaviconMMH3,
							Auth:          item.Auth,
							IP:            svcIP,
							TaskID:        taskID,
						})
					} else {
						id, err = t.as.UpsertOtherService(db.UpsertOtherServiceReq{
							Domain:      item.Domain,
							IP:          item.IP,
							Port:        item.Port,
							ServiceName: item.ServiceName,
							Auth:        item.Auth,
							TaskID:      taskID,
						})
					}

				case "endpoint":
					id, err = t.as.UpsertEndpoint(db.UpsertEndpointReq{
						URL:    item.URL,
						Method: item.Method,
						Params: item.Params,
						IP:     item.ServiceIP,
						TaskID: taskID,
					})

				default:
					errs = append(errs, errEntry{Index: i, Error: "unknown type: " + typ})
					continue
				}

				if err != nil {
					errs = append(errs, errEntry{Index: i, Error: err.Error()})
					continue
				}
				results = append(results, result{Index: i, ID: id, Type: typ})
				t.writes.Assets++
				t.anchorOwner(id)
				if taskID > 0 {
					var sourceNodeID *int64
					if t.ownerNode > 0 {
						nodeID := t.ownerNode
						sourceNodeID = &nodeID
					}
					summary := "Agent는 insert_assets를 통해 등록합니다"
					if t.ownerNode > 0 {
						summary = fmt.Sprintf("Worker 의도 #%d이(가) insert_assets를 통해 등록됨", t.ownerNode)
					}
					_ = t.as.SetTaskAssetSource(taskID, id, "agent", summary, sourceNodeID)
				}
				// 자동으로 테스트 범위에 포함(source='auto'): worker 최상위에 명시적으로 삽입된 이 항목에만 해당하며, 그에 따라
				// 유형에 보수적 범위를 추가합니다; side-effect에서 파생된 자산은 여기를 거치지 않으므로 범위를 무작정 넓히지 않습니다. taskID=0이면 동작 없음.
				// 커버리지 토글과 무관: task_scope는 작업의 범위 경계(list/쿼리의 필터 기준)입니다,
				// 커버리지 스위치는 그것을 분모로 삼아 지표를 계산할지 여부만 결정하고, 범위 자체를 누적할지 여부는 결정하지 않습니다.
				{
					svcIP := item.ServiceIP
					if svcIP == "" {
						svcIP = item.IP
					}
					_ = t.as.AddAutoScope(taskID, typ, item.Domain, item.URL, svcIP)
				}
			}

			return jsonResult(map[string]any{
				"results": results,
				"errors":  errs,
			})
		},
	)
}

// addCompanyScope writes to company_scope table and triggers asset attribution.
func (t *ToolSet) addCompanyScope() actool.CoreTool {
	return writeTool(
		"add_company_scope",
		"도메인/IP/CIDR/ICP 등록/기업 키워드를 특정 회사의 【자산 범위】에 추가합니다——도메인, 네트워크 및 ICP는 일치하는 자산을 자동으로 인수하고, 키워드는 Agent에 범위 힌트로만 제공됩니다.\n"+
			"회사 이름은 고유합니다: company가 없으면 새로 만들고, 이미 있으면 재사용합니다(범위만 병합).\n"+
			"scope는 한 줄에 하나씩, 시스템이 자동 식별: 루트 도메인 / URL / 단일 IP / CIDR 대역 / ICP 등록 / 기업 키워드.\n"+
			"반드시 reason에 귀속 근거(whois/인증서/ASN 등)를 설명하세요.\n"+
			"가드레일: 단일 TLD와 지나치게 넓은 네트워크 대역(IPv4 접두사는 /16-/32, IPv6 접두사는 /32-/128이어야 함)을 거부하며, 잘못된 줄은 건너뛰고 errors에 반환됩니다.",
		obj(map[string]any{
			"company": str("회사명(없으면 새로 생성하고, 있으면 재사용; 이름은 고유)"),
			"scope":   str("자산 범위, 한 줄에 하나씩: 도메인 / URL / IP / CIDR / ICP 등록 / 기업 키워드"),
			"reason":  str("귀속 근거(증거/출처), 반드시 입력하세요"),
			"logo":    str("회사 아이콘 URL(선택 사항, 새 회사 생성 시에만 적용)"),
		}, "company", "scope"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("add_company_scope가 활성화되지 않음: CompanyStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Company string `json:"company"`
				Scope   string `json:"scope"`
				Reason  string `json:"reason"`
				Logo    string `json:"logo"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(err.Error()), nil
			}
			if strings.TrimSpace(a.Company) == "" {
				return actool.Errorf("company는 비어 있을 수 없습니다"), nil
			}
			companyID, _, err := t.cs.UpsertCompany(a.Company, a.Logo)
			if err != nil {
				return actool.Errorf("회사 생성/조회 실패: " + err.Error()), nil
			}
			lines := splitLines(a.Scope)
			added, skipped, invalid, errMsgs := t.cs.AddScope(companyID, lines, a.Reason)
			out := map[string]any{
				"company_id": companyID,
				"added":      added,
				"skipped":    skipped,
				"invalid":    invalid,
			}
			if len(errMsgs) > 0 {
				out["errors"] = errMsgs
			}
			return jsonResult(out)
		},
	)
}

// addTaskScope lets the plan agent add test scope to THE CURRENT TASK — the coverage
// denominator and the task's authorization edge. Worker discoveries are auto-scoped
// (precise host) by insertAssets; this tool is for DELIBERATELY WIDENING: pull a whole
// root domain or whole company into scope, or add a specific subdomain / ip.
func (t *ToolSet) addTaskScope() actool.CoreTool {
	return writeTool(
		"add_task_scope",
		"테스트 범위를 【본 작업】에 추가하십시오——이는 본 작업의 권한 경계이며, 자산 테스트 커버리지의 분모입니다.\n"+
			"kind 지원: company(회사 전체 명의 자산) / root_domain(전체 루트 도메인, 모든 하위 도메인 포함) / subdomain(단일 정확한 하위 도메인) / ip / cidr / icp / keyword.\n"+
			"설명: worker가 하나씩 만나는 호스트는 시스템에 의해 범위(정확한 하위 도메인)에 【자동】 추가됩니다; 이 도구는 【능동 확장】에 사용됩니다 — 전체 루트 도메인/전체 회사를 포함하거나 특정 하위 도메인/IP를 추가 지정합니다.\n"+
			"value: company에는 회사명 또는 id를 전달(회사는 이미 존재해야 함); root_domain/subdomain에는 도메인을 전달; ip/cidr에는 IP 또는 네트워크 대역을 전달; icp/keyword에는 등록번호 또는 기업 키워드를 전달.\n"+
			"반드시 reason에 근거를 설명하세요(감사 가능). 여러 개는 entries 배열을 사용하세요.",
		obj(map[string]any{
			"entries": map[string]any{"type": "array", "description": "일괄: [{kind, value}]. kind∈company/root_domain/subdomain/ip/cidr/icp/keyword.", "items": map[string]any{"type": "object"}},
			"kind":    str("[단건] company / root_domain / subdomain / ip / cidr / icp / keyword"),
			"value":   str("[단일] 회사명 또는 id / 도메인 / IP / CIDR / ICP / 키워드"),
			"reason":  str("추가 근거(감사용), 반드시 입력"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("add_task_scope 활성화되지 않음: AssetStore 초기화되지 않음"), nil
			}
			if t.taskID <= 0 {
				return actool.Errorf("add_task_scope에는 작업 컨텍스트가 필요합니다(현재 task 없음)"), nil
			}
			type scopeEntry struct {
				Kind  string `json:"kind"`
				Value string `json:"value"`
			}
			var a struct {
				Entries    []scopeEntry `json:"entries"`
				scopeEntry              // 단일 모드
				Reason     string       `json:"reason"`
			}
			_ = json.Unmarshal(in, &a)
			items := a.Entries
			if len(items) == 0 {
				items = []scopeEntry{a.scopeEntry}
			}
			var added []map[string]any
			errs := map[string]string{}
			for i, e := range items {
				ts, err := t.as.AddAgentScope(t.taskID, strings.TrimSpace(e.Kind), e.Value, a.Reason, "agent")
				if err != nil {
					errs[strconv.Itoa(i)] = err.Error()
					continue
				}
				added = append(added, map[string]any{"kind": ts.Kind, "domain": ts.Domain, "net": ts.Net, "value": ts.Value, "company_id": ts.CompanyID})
			}
			out := map[string]any{"added": added}
			if len(errs) > 0 {
				out["errors"] = errs
			}
			return jsonResult(out)
		},
	)
}

// listUntestedAssets lets the plan agent pull the current + directly inherited
// scope's not-yet-tested assets on demand (filter by type, paginated).
func (t *ToolSet) listUntestedAssets() actool.CoreTool {
	return readTool(
		"list_untested_assets",
		"【이 작업 및 직접 연관 작업】 범위 내에서 아직 사실 앵커로 커버되지 않은 자산을 조회하세요(연관 범위는 읽기 전용이며, 추가 테스트가 필요한지 스스로 판단하기 위한 참고용일 뿐, 결정을 대신하지 않습니다).\n"+
			"선택적으로 자산 유형별 필터링: root_domain/subdomain/service/app/endpoint/ip.\n"+
			"페이지네이션: page는 1부터 시작하고 page_size 기본값은 10입니다. {assets:[{id,type,label}], total, page, page_size}를 반환합니다. 작업 컨텍스트에서만 사용 가능합니다.",
		obj(map[string]any{
			"type":      str("자산 유형 필터(선택 사항): root_domain/subdomain/service/app/endpoint/ip"),
			"page":      intp("페이지 번호, 1부터 시작 (기본값 1)"),
			"page_size": intp("페이지당 수량(기본 10)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_untested_assets 비활성화됨: AssetStore 초기화되지 않음"), nil
			}
			if t.taskID <= 0 || t.ts == nil {
				return actool.Errorf("list_untested_assets에는 작업 컨텍스트가 필요합니다"), nil
			}
			var a struct {
				Type     string `json:"type"`
				Page     int    `json:"page"`
				PageSize int    `json:"page_size"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Page <= 0 {
				a.Page = 1
			}
			if a.PageSize <= 0 {
				a.PageSize = 10
			}
			offset := (a.Page - 1) * a.PageSize
			assets, total, err := t.as.ListUntestedAssetsWithSources(t.taskID, strings.TrimSpace(a.Type), a.PageSize, offset)
			if err != nil {
				return actool.Errorf(err.Error()), nil
			}
			return jsonResult(map[string]any{
				"assets": assets, "total": total, "page": a.Page, "page_size": a.PageSize,
			})
		},
	)
}

// dslHint turns a DSL error into an actionable correction. The DSL error text
// alone leaves the agent guessing the same wrong syntax again (observed: 42
// failed list_assets calls, most of them the same "ip doesn't support >="
// mistake, because nothing told it that CIDR lookups go through cidr=...).
func dslHint(errMsg string) string {
	switch {
	case strings.Contains(errMsg, "지원하지 않는 연산자"):
		return "안내: 문자열 필드(ip/domain/url 등)는 = == !=(퍼지/정확/제외)만 지원하며 > >= < <=는 지원하지 않습니다;" +
			"숫자 비교에는 숫자 필드(port/status_code)를 사용하고, 네트워크 대역 조회에는 cidr=10.10.0.0/16을 사용하세요."
	case strings.Contains(errMsg, "DSL 문법 오류"):
		return "힌트: 표현식은 필드=값 형식이며 AND/OR로 조합하고 괄호로 그룹화합니다. 필드와 연산자 사이에 공백을 두지 마세요;" +
			"값에 공백이나 특수 문자가 있으면 따옴표로 묶으세요."
	case strings.Contains(errMsg, "알 수 없는 필드"):
		return "힌트: 사용 가능한 필드: domain, root_domain, ip, cidr, url, page_title, icp, service_name," +
			"app_name、method、service_type、record_type、technology、port、status_code、company_id、task_id。"
	case strings.Contains(errMsg, "정수 값이 필요합니다"):
		return "힌트: port/status_code/company_id는 정수이며, port==443처럼 작성하세요(== 또는 = 사용, 따옴표 금지)."
	case strings.Contains(errMsg, "cidr"):
		return "안내: cidr은 네트워크 대역으로 작성해야 합니다(예: 10.10.0.0/16)."
	}
	return "힌트: DSL 형식은 필드=값이며, 여러 조건은 AND/OR로 연결합니다. 필드 목록은 이 도구 설명을 참고하세요."
}

// listAssets lets an agent query the asset table.
func (t *ToolSet) listAssets() actool.CoreTool {
	return readTool(
		"list_assets",
		"자산 라이브러리 조회: DSL 표현식 검색 또는 id/ids로 직접 조회; 페이지네이션 지원. 【본 작업 및 직접 연관된 작업】 테스트 범위 내 자산만 반환합니다.\n"+
			"DSL: field=value 퍼지(ILIKE) | field==value 정확 | field!=value 제외 | 숫자 필드는 > >= < <= 지원 | 단독 단어=전체 텍스트 퍼지; AND/OR 조합(AND 우선순위 높음), 괄호로 그룹화 가능. 자산 유형은 독립 type 파라미터를 사용하며 DSL에 쓰지 않습니다.\n"+
			"id/ids를 전달하지 않을 때 dsl은 반드시 비어 있지 않아야 합니다(조건 없는 전체 조회는 허용되지 않습니다).\n"+
			"사용 가능한 필드: domain(루트/서브/서비스 도메인), root_domain, ip, cidr(네트워크 대역, 예: 10.10.0.0/16), url, page_title, icp, service_name, app_name, method(예: GET/POST), service_type(http|other), record_type(예: A/CNAME), technology(배열, =부분 일치 ==정확 일치), port/status_code/company_id(정수).\n"+
			"**특정 네트워크 대역을 조회하려면 cidr=10.10.0.0/16을 사용하고, ip>=10.0.0.0을 사용하지 마세요**(ip는 문자열 필드이며 크기 비교를 지원하지 않습니다).\n"+
			"**빈 값 조회는 field==\"\" 사용** (정확 일치, 빈 문자열과 NULL 모두 포함); =는 유사 일치이며 빈 값은 조회되지 않습니다."+
			"「등록되었지만 아직 테스트하지 않은」 자산을 찾으려면 list_untested_assets를 사용하세요(유형별로 페이지네이션되어 제공되므로 직접 DSL을 조합하는 것보다 편합니다).\n"+
			"예: cidr=10.10.0.0/16 ; status_code>=400 AND technology=shiro ; (port==80 OR port==443) AND technology=nginx ; service_name==\"\"",
		obj(map[string]any{
			"dsl":    str(`DSL 쿼리 표현식(문법/필드는 도구 설명 참조). id/ids를 전달하지 않으면 반드시 비어 있지 않아야 합니다.`),
			"type":   str("자산 유형 필터: root_domain|ip|subdomain|app|service|endpoint (독립 필드이며 dsl과 함께 사용 가능; type만으로는 조회할 수 없고 dsl이 필요함)"),
			"id":     intp("단일 자산 id로 직접 가져오기(선택 사항, dsl/type과 상호 배타적)"),
			"ids":    map[string]any{"type": "array", "items": map[string]any{"type": "integer"}, "description": "여러 자산 id로 직접 조회(선택 사항, dsl/type과 상호 배타적)"},
			"limit":  intp("반환 상한, 기본값 10(선택 사항)"),
			"offset": intp("페이지네이션 오프셋, 기본값 0(선택 사항)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("list_assets 비활성화됨: AssetStore가 초기화되지 않음"), nil
			}
			var a struct {
				DSL    string  `json:"dsl"`
				Type   string  `json:"type"`
				ID     int64   `json:"id"`
				IDs    []int64 `json:"ids"`
				Limit  int     `json:"limit"`
				Offset int     `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Limit <= 0 {
				a.Limit = 10
			}

			var assets []*db.Asset
			var err error
			switch {
			case a.ID > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, []int64{a.ID})
			case len(a.IDs) > 0:
				assets, err = t.as.GetByIDsInScope(t.taskID, a.IDs)
			case a.DSL != "":
				assets, err = t.as.QueryDSLInScope(a.DSL, a.Type, t.taskID, a.Limit, a.Offset)
			default:
				return actool.Errorf("id/ids를 전달하지 않은 경우 dsl은 비워 둘 수 없습니다: 조건 없이 모든 자산을 조회할 수 없으므로 조회 조건을 제공하세요"), nil
			}
			if err != nil {
				// DSL 오류는 반드시 **실행 가능**해야 합니다: 「DSL 오류: 문자열 필드 ip는 연산자 >=를 지원하지 않습니다」 한 문장만 반환합니다.
				// 하면 agent는 같은 표기를 한 번 더 추측할 뿐이다(이런 오류 실측 42회). 추가하면
				// 「올바른 작성법」 힌트가 있어야 agent가 스스로 교정할 수 있다.
				return actool.Errorf("DSL 오류: " + err.Error() + "\n" + dslHint(err.Error())), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

// listCompanies lets an agent enumerate companies (기업) with their scope + asset count.
func (t *ToolSet) listCompanies() actool.CoreTool {
	return readTool(
		"list_companies",
		"자산 저장소의 【기업/회사】와 해당 자산 범위(scope), 이미 귀속된 자산 수를 나열합니다. 어떤 회사가 있는지 확인하는 데 사용되며,"+
			"company_id를 가져옵니다(insert_assets에서 app을 연결하고 list_assets에서 company_id로 필터링할 때 사용)."+
			"선택적 search는 회사명으로 대소문자 구분 없이 퍼지 필터링하며, 비워 두면 전체를 반환합니다.",
		obj(map[string]any{
			"search": str("회사명 부분 일치 필터(선택, 대소문자 구분 없음); 비워 두면 전체 반환"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.cs == nil {
				return actool.Errorf("list_companies가 활성화되지 않음: CompanyStore가 초기화되지 않음"), nil
			}
			var a struct {
				Search string `json:"search"`
			}
			_ = json.Unmarshal(in, &a)
			cos, err := t.cs.ListCompanies()
			if err != nil {
				return actool.Errorf("회사 조회 실패: " + err.Error()), nil
			}
			q := strings.ToLower(strings.TrimSpace(a.Search))
			type companyOut struct {
				ID         int64    `json:"id"`
				Name       string   `json:"name"`
				AssetCount int      `json:"asset_count"`
				Scope      []string `json:"scope"`
			}
			out := make([]companyOut, 0, len(cos))
			for _, c := range cos {
				if q != "" && !strings.Contains(strings.ToLower(c.Name), q) {
					continue
				}
				scope := make([]string, 0, len(c.Scope))
				for _, r := range c.Scope {
					scope = append(scope, r.Raw)
				}
				out = append(out, companyOut{ID: c.ID, Name: c.Name, AssetCount: c.AssetCount, Scope: scope})
			}
			return jsonResult(map[string]any{"count": len(out), "companies": out})
		},
	)
}

// splitLines splits a multi-line string into non-empty trimmed lines.
func splitLines(s string) []string {
	var out []string
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line != "" {
			out = append(out, line)
		}
	}
	return out
}

// WorkerTools returns the tool set for a work agent.
func (t *ToolSet) WorkerTools() []actool.CoreTool {
	return []actool.CoreTool{
		// list_findings 유지: 취약점을 보고하기 전에 이 작업에서 확인된 취약점을 먼저 조회해 동일 취약점 중복 보고를 피합니다.
		t.listFindings(),
		t.addFinding(), t.recordFact(),
		// asset management (handlers guard nil store internally)。
		// add_company_scope는 worker에 주지 않음: 기업 자산 범위 정의는 기획/마스터 컨트롤/Auto의 책임이며, worker는 탐색만 수행.
		t.insertAssets(), t.listAssets(),
		// work 간 되돌아보기: worker 는 다른 work 의 관찰을 재사용할 수 있어 중복 작업을 피합니다.
		// search_all_worker_traces: 먼저 intent_id를 알 필요 없이 키워드로 전역에서 일치하는 단계를 수집;
		// get_worker_trace: 특정 work를 잠근 뒤 단계 나열/즉석 검색/전체 내용 가져오기.
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		// node_detail: worker가 intent_id/노드 id를 받은 뒤 해당 노드의 전체 상세를 조회할 수 있다(위의 되돌아보기와 함께).
		t.nodeDetail(),
		// expand_digest(v0.4.50): worker는 콜드 영역에서 접힌 노드의 전체 내용을 펼칠 수 있습니다—
		// 이전에는 worker가 title/summary 요약만 볼 수 있었고, 접힌 내용은 worker에게 보이지 않았습니다.
		t.expandDigest(),
		// list_untested_assets(v0.4.50): worker도 어떤 자산이 아직 테스트되지 않았는지 알아야 합니다—
		// 자산 순회와 관련된 의도를 실행할 때 스스로 빈틈을 메울 수 있습니다.
		t.listUntestedAssets(),
		// list_goals（v0.4.50）：worker가 목표 완료 진행 상황을 알면 해당 방향을 계속 깊게 파볼 가치가 있는지 판단하는 데 도움이 됩니다.
		t.listGoals(),
		// search_vulns / get_vuln: worker가 대상 컴포넌트와 버전을 식별한 뒤 알려진 취약점을 직접 조회하고
		// 영향 범위—공개 정보가 모델이 즉석에서 떠올린 payload보다 우선한다.
		t.searchVulns(), t.getVuln(), t.getPoc(), t.scanWithNuclei(), t.netContext(),
		// search_experience(v0.4.103): 키워드/차원별로 이 작업의 최종 상태 경험과 작업 간 성공 playbook을 조회합니다.
		t.searchExperience(),
		// kb_search / kb_get / kb_mark_used: 작업 간 실전 지식 베이스(내장/수동 채택 항목).
		t.kbSearch(), t.kbGet(), t.kbMarkUsed(),
		// listener_*: 콜백 수신기(레드팀 C2 프런트엔드) — start/stop은 ask 승인을 거치고, sessions는 읽기 전용.
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		// oast_token / oast_poll: 대역 외 콜백 탐지 — worker가 payload를 주입한 뒤 콜백 연결 증거를 폴링한다.
		t.oastToken(), t.oastPoll(),
		// 네이티브 C2(스크립트 임플란트): 리스너/페이로드/세션/승인/작업/이벤트——리스너와
		// 페이로드/작업 유형은 ask 승인(기능 경계 변경)을 거치고, 조회 유형은 읽기 전용입니다.
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
		// Payload Lab: 템플릿/인코딩/해시/자체 검사—생성은 ask 승인을 거치고, 조회/스캔은 읽기 전용입니다.
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		// http_probe(v0.4.27): 일괄 활성 확인 도메인 도구—항목별 수작업 curl을 대체합니다(작업 5 실측
		// Bash가 tool_use의 57%, curl 2750회를 차지), 한 번의 왕복으로 전체 배치의 간결한 요약을 가져옵니다.
		t.httpProbe(),
		// js_audit(v0.4.59): SPA/webpack 프런트엔드 소스 유출 감사——작업 18(Vue 사이트)
		// 실측 결과 .js.map 누출을 완전히 놓쳤다; sourcemap 복원=원본 소스+키+인터페이스 목록.
		t.jsAudit(),
		// miniapp_audit(v0.4.99): WeChat 미니프로그램 언패킹 산출물 디렉터리 감사 — API/키/클라우드 환경/
		// 서명 후보/라우트/sourceMap/OSV. js_audit과 내장 Python의 --dir 분기를 공유합니다.
		t.miniappAudit(),
		// 화이트박스 감사 5종 세트(v0.9.86): 소스 코드가 작업 디렉터리 내에 있으면 먼저 map한 뒤 규칙을 정합니다,
		// sast_scan은 semgrep만 실행하며(shell 없음), code_trace/patch_variants는 정적 단서를 담당합니다.
		t.repoMap(), t.taintSpec(), t.sastScan(), t.codeTrace(), t.patchVariants(),
		// view_image: 비전 모델에서는 스크린샷/캡차를 실제 모델에 보여줌; 비전 미구성 시 조치 가능한 오류 제공.
		t.viewImage(),
		// auth_request: 자산에 등록된 자격 증명으로 인증된 요청을 구성합니다(측면 이동/권한 초과 검증의 전제).
		t.authRequest(),
		// evidence_check(v0.4.71): 고/위험 취약점 증거가 피해 결론을 뒷받침할 만큼 충분한지 재검토합니다(13개 검사 + src_ready).
		t.evidenceCheck(),
		// validate_finding(v0.4.92): 카테고리별로 프로그래밍 방식 검증 프로브를 실행합니다(XBOW validators 패러다임),
		// 출력한 기계 검증 표시 validate:<token>:pass를 evidence에 인용해 기계 검증 루프를 완료합니다.
		t.validateFinding(),
		// read_output(v0.4.92): SDK 초장문 출력이 디스크에 기록된 파일을 줄 단위 윈도로 다시 읽기(token 절약).
		t.readOutput(),
		// 네이티브 HTTP 실행기 + 세션 재사용(레드팀 버전 v0.7.0 하향): 요청을 직접 보내 구조화된 결과를 받고,
		// 로그인 상태를 작업 단위 cookie jar에 넣어 의도 간 재사용——「로그인→권한 우회→재조회」가 기본 역량이 된다.
		t.httpRequest(), t.sessionLogin(),
		// PoC 스캐폴드(레드팀 버전 v0.7.0 하향 배포): 카테고리별로 실행 가능한 검증 골격을 생성합니다.
		t.pocScaffold(),
		// 작업 수준 백그라운드 잡(레드팀 에디션 v0.7.0에서 하위 위임): 장시간 스캔이 인텐트를 넘어 존속합니다.
		t.jobStart(), t.jobStatus(), t.jobOutput(), t.jobStop(),
		// 작업 수준 공유 스크립트(레드팀 버전 v0.7.0에서 배포): 로그인 스크립트/PoC를 의도 간 재사용.
		t.saveScript(), t.runScript(),
		// diff_responses: 두 응답의 구조적 차이 비교(권한 초과/열거 가능/상태 머신 세 부류의 공통 기반).
		t.diffResponses(),
		// api_contract: 대상이 노출한 API 계약 파일을 읽어 크롤러보다 정확한 인터페이스 목록을 얻습니다.
		t.apiContractTool(),
		// search_recent_critical: 【시간】 기준으로 최근 공개된 고위험 취약점을 조회한다(구성 요소 이름/CVE 번호를 미리 알 필요 없음).
		t.searchRecentCritical(),
		// save_evidence / list_artifacts: 증거 첨부(v0.5.0)——스크린샷/데이터 샘플/로그
		// 디스크에 등록하고 보고서와 함께 증거 패키지로 내보냅니다. 보고서에서는 ![설명](artifact:<id>)로 참조합니다.
		t.saveEvidence(), t.listArtifacts(),
		// 다음 도구는 여전히 worker에게 【주지 않고】 planner/main에만 남깁니다(컨텍스트 읽기, work 간 회고는 기획 책임,
		// worker는 단일 의도의 실행과 write-back만 수행): list_facts / list_companies / list_worker_traces.
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest §6.1
		// list_worker_traces: work 인덱스(intent_id+summary+state), 먼저 발견한 뒤 확인
		// get_worker_trace——planner/main의 work 간 회고 진입점(worker에는 미제공, 아래 참고).
		t.listWorkerTraces(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		// steer_work: 사람이 실행 중인 특정 의도(work)에 실시간으로 교정 명령을 주입할 수 있습니다(중단 없이, 진행 상황 손실 없이).
		t.steerWorkTool(),
		// set_goals: 사람이 런타임에 이 작업에 새로운 최종 목표를 추가할 수 있다(플래너가 이를 근거로 달성 여부를 다시 판단).
		t.setGoals(),
		// set_constraints: 사람이 런타임에 이 작업에 운영 제약(allow/deny)을 보충/변경해 planner/worker의 탐색 경계를 제약할 수 있습니다.
		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(),
		// audit_finding(v0.4.102): finding 증거를 독립적으로 읽기 전용 재검증하며, 이를 생성한 worker에 의존하지 않습니다.
		t.auditFindingTool(),
		t.addTaskScope(),
		// list_untested_assets: 필요 시 이 작업 범위 내 미테스트 자산을 조회하고(유형+페이지네이션), 보충 테스트 여부를 스스로 결정합니다.
		t.listUntestedAssets(),
		// 출하 전 점검(v0.9.86): planner/main 사용 가능, worker는 제공하지 않음.
		t.triageFindingTool(),
		// search_vulns / get_vuln: 휴먼 인 더 루프에서도 공개 알려진 취약점 정보를 직접 조회 가능.
		t.searchVulns(), t.getVuln(), t.getPoc(), t.scanWithNuclei(), t.netContext(),
		// http_probe(v0.4.27): 일괄 활성 탐지 도메인 도구(mainagent 및 worker 공용).
		t.httpProbe(),
		// js_audit(v0.4.59): SPA/webpack 소스 코드 유출 감사(mainagent와 worker 동일).
		t.jsAudit(),
		// 화이트박스 감사 5종 세트(v0.9.86): 소스 코드가 작업 디렉터리 내에 있으면 먼저 map한 뒤 규칙을 정합니다,
		// sast_scan은 semgrep만 실행하며(shell 없음), code_trace/patch_variants는 정적 단서를 담당합니다.
		t.repoMap(), t.taintSpec(), t.sastScan(), t.codeTrace(), t.patchVariants(),
		// view_image: 메인 Agent도 작업 내 스크린샷과 캡차를 직접 볼 수 있습니다(비전 미구성 시 조치 가능한 오류 제공).
		t.viewImage(),
		// listener_*: 콜백 수신기(레드팀 C2 프런트엔드) — start/stop은 ask 승인을 거치고, sessions는 읽기 전용.
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		// oast_token / oast_poll: 대역 외 콜백 탐지 — 사람이 루프에 있어도 토큰을 발행해 블라인드 주입을 검증할 수 있습니다.
		t.oastToken(), t.oastPoll(),
		// 네이티브 C2(스크립트 임플란트): 리스너/페이로드/세션/승인/태스크/이벤트——능력 변경류는 ask 승인을 거친다.
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
		// Payload Lab: 템플릿/인코딩/해시/자체 검사 — 생성은 ask 승인을 거친다.
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		// auth_request: 자산에 등록된 자격 증명으로 인증된 요청을 구성합니다(측면 이동/권한 초과 검증의 전제).
		t.authRequest(),
		t.httpRequest(), t.sessionLogin(),
		t.diffResponses(),
		// api_contract: 대상이 노출한 API 계약 파일을 읽어 크롤러보다 정확한 인터페이스 목록을 얻습니다.
		t.apiContractTool(),
		// search_recent_critical: 【시간】 기준으로 최근 공개된 고위험 취약점을 조회한다(구성 요소 이름/CVE 번호를 미리 알 필요 없음).
		t.searchRecentCritical(),
		// search_experience(v0.4.103): 필요 시 최종 상태 경험과 작업 간 playbook을 검색합니다.
		t.searchExperience(),
		// kb_search / kb_get / kb_mark_used: 작업 간 실전 지식 베이스(내장/수동 채택 항목).
		t.kbSearch(), t.kbGet(), t.kbMarkUsed(),
	}
}

// AllDomainTools returns the union of all domain tools across all agent types,
// deduped by name (mainagent order wins). Used by the server to build a registry
// for injecting domain tools into agents (Auto, custom) that don't own a per-task
// ToolSet. The caller provides real stores; tools are callable at taskID=0 scope.
func (t *ToolSet) AllDomainTools() []actool.CoreTool {
	seen := map[string]bool{}
	var out []actool.CoreTool
	all := append(append(t.MainAgentTools(), t.PlannerTools()...), t.WorkerTools()...)
	// 호스트 환경 수정 3종(issue #104): 기본값은 hostfix에만 바인딩(toolcatalog seed 참조),
	// 하지만 도메인 레지스트리에서 보여야 합니다—server 도메인 레지스트리에 콜백을 주입한 후에야 실제로 사용할 수 있습니다.
	all = append(all, t.HostEnvTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
