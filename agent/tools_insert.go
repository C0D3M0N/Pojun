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

// assetInterceptCandidates 提取一条待插入资产输入项的 域名/IP/URL 候选串，用于资产拦截匹配。
// URL 的 host 会拆出归类，使「只带 URL」的服务/端点资产也能被 域名/IP 规则命中。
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

// identityHint 把候选串压成给模型看的一行身份提示（最多 3 个）。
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

// assetInputLabel 返回一条待插入资产的简短标识，用于拦截说明消息。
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
			// task_id 不暴露给模型：worker 归属哪个 task 由程序经 SetTaskID 权威赋值(见 handler)。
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
					// service (other，非 HTTP)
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
			// task_id 由程序权威赋值(worker: SetTaskID)，不接受模型传入——避免模型漏传/错传
			// 导致资产未归任务或归错任务。无任务上下文的调用方(auto/pentest/chat)其 t.taskID=0。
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

			// 资产闸门规则一次性载入；读取失败则跳过判定（不阻断插入）。
			// 拦截规则 = 全局 ∪ 任务级 block；允许规则 = 任务级 allow。
			blockRules, _ := t.as.ListAssetInterceptRules()
			var allowRules []db.AssetInterceptRule
			if t.taskID > 0 {
				if tb, ta, err := t.as.TaskInterceptRulesSplit(t.taskID); err == nil {
					blockRules = append(blockRules, tb...)
					allowRules = ta
				}
			}

			for i, item := range a.Assets {
				// 资产闸门：先拦截后允许，被拒的资产禁止插入（跳过 Upsert 及后续副作用）。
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

				// 授权边界守卫（v0.4.63）：插入/认领前先查身份——
				// 若该资产已存在、由其他任务登记、且不在本任务自有 scope，则跳过，
				// 防止「碰到就自动认领」把别的任务的资产悄悄拉进本任务。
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
				// 自动入测试范围(source='auto')：只对 worker 顶层显式插入的这一项，按其
				// 类型加保守范围；side-effect 派生的资产不经此处，故范围不盲目扩大。taskID=0 时无操作。
				// 与覆盖度开关无关：task_scope 是任务的范围边界(list/查询的过滤基准)，
				// 覆盖度开关只决定要不要把它当分母去算指标，不决定要不要累积范围本身。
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
				scopeEntry              // 单条模式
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
				// DSL 错误必须**可执行**：只回一句「DSL 错误: 字符串字段 ip 不支持运算符 >=」
				// 的话，agent 只会再猜一次同样的写法（实测 42 次这类错误）。补上
				// 「正确写法」提示，agent 才能自己纠正。
				return actool.Errorf("DSL 오류: " + err.Error() + "\n" + dslHint(err.Error())), nil
			}
			return jsonResult(map[string]any{
				"count":  len(assets),
				"assets": assets,
			})
		},
	)
}

// listCompanies lets an agent enumerate companies (企业) with their scope + asset count.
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
		// list_findings 保留：报漏洞前先查本任务已确认漏洞，避免重复上报同一漏洞。
		t.listFindings(),
		t.addFinding(), t.recordFact(),
		// asset management (handlers guard nil store internally)。
		// add_company_scope 不给 worker：定义企业资产范围属规划/主控/Auto 的职责，worker 只执行探索。
		t.insertAssets(), t.listAssets(),
		// 跨 work 回看：worker 也可复用其他 work 的观察，避免重复劳动。
		// search_all_worker_traces：不必先知道 intent_id，按关键字全局捞命中步骤；
		// get_worker_trace：锁定某条 work 后列步骤/就地搜/取完整内容。
		t.searchAllWorkerTraces(), t.getWorkerTrace(),
		// node_detail：worker 拿到 intent_id/节点 id 后可查该节点完整详情（配合上面的回看）。
		t.nodeDetail(),
		// expand_digest（v0.4.50）：worker 可以展开冷区折叠的节点完整内容——
		// 之前 worker 只能看到 title/summary 摘要，折叠内容对 worker 不可见。
		t.expandDigest(),
		// list_untested_assets（v0.4.50）：worker 也应该知道哪些资产还没测——
		// 在执行涉及资产遍历的意图时能自行补漏。
		t.listUntestedAssets(),
		// list_goals（v0.4.50）：worker 知道目标完成进度，有助于判断该方向值不值得继续深挖。
		t.listGoals(),
		// search_vulns / get_vuln：worker 识别出目标组件与版本后直接查已知漏洞与
		// 影响区间——公开情报优先于模型现想 payload。
		t.searchVulns(), t.getVuln(), t.getPoc(), t.scanWithNuclei(), t.netContext(),
		// search_experience（v0.4.103）：按关键词/维度查本任务终态经验与跨任务成功 playbook。
		t.searchExperience(),
		// kb_search / kb_get / kb_mark_used：跨任务实战知识库（内置/人工采纳的条目）。
		t.kbSearch(), t.kbGet(), t.kbMarkUsed(),
		// listener_*：回连接收器（红队 C2 前置）——start/stop 走 ask 审批，sessions 只读。
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		// oast_token / oast_poll：带外回调检测——worker 注入 payload 后轮询回连证据。
		t.oastToken(), t.oastPoll(),
		// 原生 C2（脚本植入体）：监听器/载荷/会话/审批/任务/事件——监听器与
		// 载荷/任务类走 ask 审批（能力边界变更），查询类只读。
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
		// Payload Lab：模板/编码/哈希/自检——生成走 ask 审批，查询/扫描只读。
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		// http_probe（v0.4.27）：批量探活领域工具——替代逐条手写 curl（任务 5 实测
		// Bash 占 tool_use 57%、curl 2750 次），一次往返拿整批紧凑摘要。
		t.httpProbe(),
		// js_audit（v0.4.59）：SPA/webpack 前端源码泄露审计——任务 18（Vue 站点）
		// 实测对 .js.map 泄漏完全漏检；sourcemap 还原=原始源码+密钥+接口清单。
		t.jsAudit(),
		// miniapp_audit（v0.4.99）：微信小程序解包产物目录审计——接口/密钥/云环境/
		// 签名候选/路由/sourceMap/OSV。与 js_audit 共用内嵌 Python 的 --dir 分支。
		t.miniappAudit(),
		// 白盒审计五件套（v0.9.86）：源码在任务目录内时先 map 再定规则，
		// sast_scan 只跑 semgrep（无 shell），code_trace/patch_variants 做静态线索。
		t.repoMap(), t.taintSpec(), t.sastScan(), t.codeTrace(), t.patchVariants(),
		// view_image：视觉模型下把截图/验证码真正交给模型看；非视觉配置给可操作错误。
		t.viewImage(),
		// auth_request：用资产上已登记的凭据组装带认证的请求（横向/越权验证的前提）。
		t.authRequest(),
		// evidence_check（v0.4.71）：复核高/危漏洞证据是否足以支撑危害结论（13 项检查 + src_ready）。
		t.evidenceCheck(),
		// validate_finding（v0.4.92）：按类别跑程序化验证探针（XBOW validators 范式），
		// 输出机验标记 validate:<token>:pass 引用进 evidence 完成机验闭环。
		t.validateFinding(),
		// read_output（v0.4.92）：SDK 超长输出落盘文件的按行窗口回读（省 token）。
		t.readOutput(),
		// 原生 HTTP 执行器 + 会话复用（红队版 v0.7.0 下放）：直接发请求拿结构化结果，
		// 登录态进任务级 cookie jar 跨意图复用——「登录→越权→回读」成为基本能力。
		t.httpRequest(), t.sessionLogin(),
		// PoC 脚手架（红队版 v0.7.0 下放）：按类别生成可运行的验证骨架。
		t.pocScaffold(),
		// 任务级后台作业（红队版 v0.7.0 下放）：长扫描跨意图存活。
		t.jobStart(), t.jobStatus(), t.jobOutput(), t.jobStop(),
		// 任务级共享脚本（红队版 v0.7.0 下放）：登录脚本/PoC 跨意图复用。
		t.saveScript(), t.runScript(),
		// diff_responses：对比两个响应的结构性差异（越权/可枚举/状态机三类的共同基础）。
		t.diffResponses(),
		// api_contract：读目标暴露的 API 契约文件，拿到比爬虫更准的接口清单。
		t.apiContractTool(),
		// search_recent_critical：按【时间】查最近披露的高危漏洞（不需先知道组件名/CVE 号）。
		t.searchRecentCritical(),
		// save_evidence / list_artifacts：证据附件（v0.5.0）——截图/数据样本/日志
		// 落盘登记，随报告导出证据包；报告里用 ![说明](artifact:<id>) 引用。
		t.saveEvidence(), t.listArtifacts(),
		// 以下工具仍【不给】worker，只留给 planner/main（读上下文、跨 work 复盘是规划职责，
		// worker 只做单条意图的执行与写回）：list_facts / list_companies / list_worker_traces。
	}
}

// MainAgentTools returns the human-interface tool set.
func (t *ToolSet) MainAgentTools() []actool.CoreTool {
	return []actool.CoreTool{
		t.graphOverview(), t.listFindings(), t.listFacts(), t.nodeDetail(),
		t.expandDigest(), // cold-digest §6.1
		// list_worker_traces：work 索引（intent_id+summary+state），先发现再看
		// get_worker_trace——planner/main 的跨 work 复盘入口（worker 不给，见下）。
		t.listWorkerTraces(),
		t.getWorkerOutput(), t.getWorkerTrace(), t.searchAllWorkerTraces(), t.addHint(), t.addIntent(),
		// steer_work：人可对某条正在运行的意图(work)实时注入纠偏指令（不打断、不丢进展）。
		t.steerWorkTool(),
		// set_goals：人可在运行时给本任务补一个新的最终目标（规划者据此重判是否达成）。
		t.setGoals(),
		// set_constraints：人可在运行时给本任务补/改操作约束（allow/deny），约束 planner/worker 的探索边界。
		t.setConstraints(),
		// asset management (handlers guard nil store internally)
		t.insertAssets(), t.addCompanyScope(), t.listAssets(),
		t.addFinding(), t.recordFact(),
		// audit_finding（v0.4.102）：独立只读复核 finding 证据，不依赖产出它的 worker。
		t.auditFindingTool(),
		t.addTaskScope(),
		// list_untested_assets：按需查本任务范围内未测资产(类型+分页)，自行决定补测。
		t.listUntestedAssets(),
		// 出货前体检（v0.9.86）：planner/main 可用，worker 不给。
		t.triageFindingTool(),
		// search_vulns / get_vuln：人在环路上也可直接查公开已知漏洞情报。
		t.searchVulns(), t.getVuln(), t.getPoc(), t.scanWithNuclei(), t.netContext(),
		// http_probe（v0.4.27）：批量探活领域工具（mainagent 与 worker 同款）。
		t.httpProbe(),
		// js_audit（v0.4.59）：SPA/webpack 源码泄露审计（mainagent 与 worker 同款）。
		t.jsAudit(),
		// 白盒审计五件套（v0.9.86）：源码在任务目录内时先 map 再定规则，
		// sast_scan 只跑 semgrep（无 shell），code_trace/patch_variants 做静态线索。
		t.repoMap(), t.taintSpec(), t.sastScan(), t.codeTrace(), t.patchVariants(),
		// view_image：主 Agent 也可直接看任务内的截图与验证码（非视觉配置给可操作错误）。
		t.viewImage(),
		// listener_*：回连接收器（红队 C2 前置）——start/stop 走 ask 审批，sessions 只读。
		t.listenerStart(), t.listenerStop(), t.listenerSessions(),
		// oast_token / oast_poll：带外回调检测——人在环路上也能铸造 token 验证盲打。
		t.oastToken(), t.oastPoll(),
		// 原生 C2（脚本植入体）：监听器/载荷/会话/审批/任务/事件——能力变更类走 ask 审批。
		t.c2ListenerCreate(), t.c2ListenerStart(), t.c2ListenerStop(), t.c2Payload(),
		t.c2Sessions(), t.c2SessionApprove(), t.c2Task(), t.c2Tasks(), t.c2TaskApprove(), t.c2TaskCancel(), t.c2Events(),
		// Payload Lab：模板/编码/哈希/自检——生成走 ask 审批。
		t.payloadList(), t.payloadGenerate(), t.payloadScan(),
		// auth_request：用资产上已登记的凭据组装带认证的请求（横向/越权验证的前提）。
		t.authRequest(),
		t.httpRequest(), t.sessionLogin(),
		t.diffResponses(),
		// api_contract：读目标暴露的 API 契约文件，拿到比爬虫更准的接口清单。
		t.apiContractTool(),
		// search_recent_critical：按【时间】查最近披露的高危漏洞（不需先知道组件名/CVE 号）。
		t.searchRecentCritical(),
		// search_experience（v0.4.103）：按需检索终态经验与跨任务 playbook。
		t.searchExperience(),
		// kb_search / kb_get / kb_mark_used：跨任务实战知识库（内置/人工采纳的条目）。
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
	// 宿主环境修复三件（issue #104）：默认只绑 hostfix（见 toolcatalog seed），
	// 但要在域注册表里可见——server 域注册表注入回调后它们才真正可用。
	all = append(all, t.HostEnvTools()...)
	for _, tool := range all {
		if !seen[tool.Name()] {
			seen[tool.Name()] = true
			out = append(out, tool)
		}
	}
	return out
}
