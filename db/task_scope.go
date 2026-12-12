package db

import (
	"database/sql"
	"fmt"
	"net"
	"strconv"
	"strings"
)

// TaskScope is one row of a task's test scope — the coverage denominator and the
// per-task authorization edge. Rows come either from insertAssets (source='auto',
// conservative, one per explicitly-inserted asset) or from the add_task_scope tool
// (source='agent', for company / domain / network / ICP / keyword scope).
type TaskScope struct {
	ID        int64  `json:"id"`
	TaskID    int64  `json:"task_id"`
	Kind      string `json:"kind"` // company|root_domain|subdomain|ip|cidr|icp|keyword
	CompanyID *int64 `json:"company_id,omitempty"`
	// CompanyName is resolved for kind=company so callers can label a scope row
	// without a second lookup. Empty when the row is not a company reference.
	CompanyName string `json:"company_name,omitempty"`
	Domain      string `json:"domain,omitempty"`
	Net         string `json:"net,omitempty"`
	Value       string `json:"value,omitempty"`
	Source      string `json:"source"`
	Reason      string `json:"reason,omitempty"`
}

// stripHostPort drops a trailing :port from a host:port / ip:port / [ipv6]:port
// value, returning the bare host. Bare hosts, bare IPs (v4 or v6, whose colons make
// them ambiguous), and anything not in host:port form are returned unchanged. Scope
// is host/net based, so the port from a target like "10.0.188.136:3000" or
// "api.example.com:8080" is simply discarded rather than baked into the key.
func stripHostPort(v string) string {
	v = strings.TrimSpace(v)
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return v
}

// ipToHostCIDR turns a bare IP into its single-host CIDR (/32 or /128). "" if invalid.
func ipToHostCIDR(ip string) string {
	ip = strings.TrimSpace(ip)
	p := net.ParseIP(ip)
	if p == nil {
		return ""
	}
	if p.To4() != nil {
		return ip + "/32"
	}
	return ip + "/128"
}

// upsertTaskScope inserts one scope row idempotently (uq_task_scope). A duplicate is
// silently ignored. taskID<=0 or empty kind → no-op.
func (s *AssetStore) upsertTaskScopeResult(ts TaskScope) (bool, error) {
	if ts.TaskID <= 0 || ts.Kind == "" {
		return false, nil
	}
	var domainVal, netVal, companyVal, valueVal any
	if ts.Domain != "" {
		domainVal = ts.Domain
	}
	if ts.Net != "" {
		netVal = ts.Net
	}
	if ts.CompanyID != nil && *ts.CompanyID > 0 {
		companyVal = *ts.CompanyID
	}
	if ts.Value != "" {
		valueVal = ts.Value
	}
	src := ts.Source
	if src == "" {
		src = "auto"
	}
	query := `
INSERT INTO task_scope(task_id, kind, company_id, domain, net, value, source, reason)
VALUES ($1,$2,$3,$4,$5::cidr,$6,$7,NULLIF($8,''))
ON CONFLICT DO NOTHING`
	var (
		result sql.Result
		err    error
	)
	if s.tx != nil {
		result, err = s.tx.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	} else {
		result, err = s.db.Exec(query, ts.TaskID, ts.Kind, companyVal, domainVal, netVal, valueVal, src, ts.Reason)
	}
	if err != nil {
		return false, err
	}
	rows, err := result.RowsAffected()
	return rows > 0, err
}

func (s *AssetStore) upsertTaskScope(ts TaskScope) error {
	_, err := s.upsertTaskScopeResult(ts)
	return err
}

// AddAutoScope records the conservative task scope implied by ONE explicitly-inserted
// asset item (source='auto'). MUST be called only from insertAssets' top-level loop —
// never from a db-layer side effect (linkHostAssets), 따라서 파생 자산이 무분별하게 범위를 넓히지 않습니다.
// Rule: scope granularity follows the asset's own type. taskID<=0 → no-op.
func (s *AssetStore) AddAutoScope(taskID int64, assetType, domain, rawURL, ip string) error {
	if taskID <= 0 {
		return nil
	}
	// 소속 게이트(v0.4.71에서 v0.9.14로 이관): 자동 범위 편입은 작업 기준선에 귀속되어야 합니다——도메인은 동일 루트 도메인,
	// IP가 기준선 네트워크 대역에 속하거나 작업이 company 범위를 선언한 경우; 공용 인프라/CDN은 수집하지 않습니다.
	// 베이스라인이 없는 기존 작업은 이전 동작(자동 확장 허용)을 유지해 기존 워크플로를 잘못 건드리지 않도록 합니다.
	if !s.autoScopeAllowed(taskID, assetType, domain, rawURL, ip) {
		return nil
	}
	switch assetType {
	case "root_domain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "root_domain", Domain: d})
		}
	case "subdomain":
		if d := DomainKey(domain); d != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: d})
		}
	case "service", "endpoint":
		host := domain
		if host == "" && rawURL != "" {
			host, _, _ = parseURL(normalizeURL(rawURL))
		}
		host = DomainKey(host)
		if host != "" && net.ParseIP(host) == nil {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "subdomain", Domain: host})
		}
		// IP-literal host or no host → fall back to ip scope if we have one.
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	case "ip":
		if c := ipToHostCIDR(ip); c != "" {
			return s.upsertTaskScope(TaskScope{TaskID: taskID, Kind: "ip", Net: c})
		}
	}
	return nil
}

// AddAgentScope parses a (kind,value) pair and records it as task scope.
// source is "agent" when called from an LLM tool, "manual" from the UI.
// company: value = company name or id (must already exist). root_domain/subdomain:
// value = a domain. ip/cidr: value = an IP or CIDR (bare IP → /32,/128).
func (s *AssetStore) AddAgentScope(taskID int64, kind, value, reason, source string) (TaskScope, error) {
	if source == "" {
		source = "agent"
	}
	ts := TaskScope{TaskID: taskID, Kind: kind, Source: source, Reason: reason}
	if taskID <= 0 {
		return ts, fmt.Errorf("task_id가 필요합니다")
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return ts, fmt.Errorf("value는 비어 있을 수 없습니다")
	}
	switch kind {
	case "company":
		if s.company == nil {
			return ts, fmt.Errorf("company store가 활성화되지 않음")
		}
		var comp *Company
		var err error
		if id, e := strconv.ParseInt(value, 10, 64); e == nil {
			comp, err = s.company.GetCompany(id)
		} else {
			comp, err = s.company.GetCompanyByName(value)
		}
		if err != nil {
			return ts, err
		}
		if comp == nil {
			return ts, fmt.Errorf("company가 존재하지 않습니다: %s (먼저 list_companies로 확인하거나 기업을 생성하세요)", value)
		}
		ts.CompanyID = &comp.ID
	case "root_domain":
		d := DomainKey(stripHostPort(value))
		root, _ := RootDomain(d)
		if root == "" {
			root = d
		}
		if root == "" {
			return ts, fmt.Errorf("유효하지 않은 루트 도메인: %s", value)
		}
		ts.Domain = root
	case "subdomain":
		d := DomainKey(stripHostPort(value))
		if d == "" {
			return ts, fmt.Errorf("잘못된 하위 도메인: %s", value)
		}
		ts.Domain = d
	case "ip", "cidr":
		v := value
		if !strings.Contains(v, "/") {
			v = ipToHostCIDR(stripHostPort(v))
			ts.Kind = "ip"
		} else {
			ts.Kind = "cidr"
		}
		if v == "" {
			return ts, fmt.Errorf("잘못된 ip/cidr: %s", value)
		}
		if _, _, err := net.ParseCIDR(v); err != nil {
			return ts, fmt.Errorf("잘못된 ip/cidr: %s", value)
		}
		ts.Net = v
	case "icp", "keyword":
		parsed, err := ParseScopeInput(ScopeInput{Kind: kind, Value: value})
		if err != nil {
			return ts, err
		}
		ts.Value = parsed.Value
	default:
		return ts, fmt.Errorf("지원하지 않는 kind: %s(company/root_domain/subdomain/ip/cidr/icp/keyword)", kind)
	}
	if err := s.upsertTaskScope(ts); err != nil {
		return ts, err
	}
	return ts, nil
}

// DeleteTaskScope removes a single scope row by id, scoped to the given task.
// Returns whether a row was actually deleted.
func (s *AssetStore) DeleteTaskScope(taskID, scopeID int64) (bool, error) {
	res, err := s.db.Exec(`DELETE FROM task_scope WHERE id=$1 AND task_id=$2`, scopeID, taskID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ListTaskScope returns all scope rows for a task.
func (s *AssetStore) ListTaskScope(taskID int64) ([]TaskScope, error) {
	rows, err := s.db.Query(`
SELECT ts.id, ts.kind, COALESCE(ts.company_id,0), COALESCE(c.name,''), COALESCE(ts.domain,''),
       COALESCE(ts.net::text,''), COALESCE(ts.value,''), ts.source, COALESCE(ts.reason,'')
FROM task_scope ts
LEFT JOIN companies c ON c.id=ts.company_id
WHERE ts.task_id=$1 ORDER BY ts.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []TaskScope{}
	for rows.Next() {
		var t TaskScope
		var cid int64
		if err := rows.Scan(&t.ID, &t.Kind, &cid, &t.CompanyName, &t.Domain, &t.Net, &t.Value, &t.Source, &t.Reason); err != nil {
			return nil, err
		}
		t.TaskID = taskID
		if cid > 0 {
			t.CompanyID = &cid
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// CoverageAsset is one in-scope asset (used for the untested backlog sample).
type CoverageAsset struct {
	ID    int64  `json:"id"`
	Type  string `json:"type"`
	Label string `json:"label"`
	// Tested는 해당 자산이 사실 앵커로 커버되었음을 나타낸다(커버리지 매트릭스용, 기존 조회는 이 컬럼을 스캔하지 않음).
	Tested bool `json:"tested,omitempty"`
}

// CoverageByType is per-asset-type coverage: total in scope vs tested.
type CoverageByType struct {
	Type   string `json:"type"`
	Total  int    `json:"total"`
	Tested int    `json:"tested"`
}

// Coverage is a task's rough asset test coverage — a reference figure for the agent,
// NOT a precise metric. Denominator = assets matching any active task_scope row;
// Tested = those anchored to at least one fact node in the exploration.
type Coverage struct {
	Enabled     bool             `json:"enabled"`     // 자산 커버리지 기능 활성화 여부; false일 때 나머지 필드는 0값
	ScopeRows   int              `json:"scope_rows"`  // 0 → 범위가 고정되지 않음
	Denominator int              `json:"denominator"` // 범위 내 자산 수
	Tested      int              `json:"tested"`      // 테스트됨(대략)
	Pct         *float64         `json:"pct"`         // 커버리지; 분모가 0이면 null
	ByType      []CoverageByType `json:"by_type"`     // 자산 유형별 총계/검사 완료
}

// CoverageEnabled reports whether a task has the asset-coverage feature turned on
// (tasks.coverage_enabled). Missing row / error → true (fail open to the default),
// so unknown/legacy tasks keep the historical behavior. taskID<=0 → true.
func (s *AssetStore) CoverageEnabled(taskID int64) bool {
	if taskID <= 0 {
		return true
	}
	var enabled bool
	if err := s.db.QueryRow(`SELECT COALESCE(coverage_enabled,true) FROM tasks WHERE id=$1`, taskID).Scan(&enabled); err != nil {
		return true
	}
	return enabled
}

// task_scope→assets match predicate, reused by the count / by-type / untested queries. $1=taskID.
const covTargetCTE = `
target AS (
  SELECT DISTINCT a.id, a.type,
         COALESCE(a.url, a.domain, a.ip, a.app_name, a.root_domain, '') AS label
  FROM assets a
  JOIN task_scope ts ON ts.task_id = $1 AND (
       (ts.kind='company'     AND a.company_id = ts.company_id)
    OR (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
    OR (ts.kind='icp' AND (
         lower(regexp_replace(COALESCE(a.icp,''), '[[:space:]]+', '', 'g')) = ts.value
         OR lower(regexp_replace(COALESCE(a.app_icp,''), '[[:space:]]+', '', 'g')) = ts.value
       ))
  )
),
tested AS (
  SELECT DISTINCT ea.asset_id
  FROM exploration_anchors ea
  JOIN exploration_nodes en ON en.id = ea.node_id
  WHERE en.exploration_id = $2 AND en.kind = 'fact'
)`

// TaskCoverage computes rough per-type coverage for a task. taskID indexes
// task_scope + assets; expID indexes the fact anchors. Reference figure only.
func (s *AssetStore) TaskCoverage(taskID, expID int64) (*Coverage, error) {
	cov := &Coverage{ByType: []CoverageByType{}}
	_ = s.db.QueryRow(`SELECT count(*) FROM task_scope WHERE task_id=$1`, taskID).Scan(&cov.ScopeRows)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.type, count(*) AS total,
       count(*) FILTER (WHERE t.id IN (SELECT asset_id FROM tested)) AS tested
FROM target t GROUP BY t.type ORDER BY t.type`, taskID, expID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var bt CoverageByType
		if err := rows.Scan(&bt.Type, &bt.Total, &bt.Tested); err != nil {
			return nil, err
		}
		cov.ByType = append(cov.ByType, bt)
		cov.Denominator += bt.Total
		cov.Tested += bt.Tested
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if cov.Denominator > 0 {
		p := float64(cov.Tested) / float64(cov.Denominator)
		cov.Pct = &p
	}
	return cov, nil
}

// ---------------------------------------------------------------------------
// Coverage graph — a force-directed view of a task's in-scope assets.
// ---------------------------------------------------------------------------

// CoverageGraphNode is one node of the asset coverage graph. Node identity is a
// string key: an asset row is "a:<id>", a company is "c:<id>", and a root domain
// with no asset row of its own is the synthetic "r:<domain>". Out-of-scope
// connector nodes (roots pulled in only to link subdomains, and the companies
// above them) carry InScope=false and are rendered gray.
type CoverageGraphNode struct {
	Key         string `json:"key"`
	Kind        string `json:"kind"` // company|root_domain|subdomain|ip|service|app|endpoint
	Label       string `json:"label"`
	Tested      bool   `json:"tested"`
	InScope     bool   `json:"in_scope"`
	AssetID     int64  `json:"asset_id,omitempty"` // 0 for company / synthetic root
	CompanyID   int64  `json:"company_id,omitempty"`
	Domain      string `json:"domain,omitempty"`
	RootDomain  string `json:"root_domain,omitempty"`
	IP          string `json:"ip,omitempty"`
	URL         string `json:"url,omitempty"`
	Port        int    `json:"port,omitempty"`
	ServiceType string `json:"service_type,omitempty"`
	AppName     string `json:"app_name,omitempty"`
	PageTitle   string `json:"page_title,omitempty"`
	StatusCode  int    `json:"status_code,omitempty"`
}

// CoverageGraphEdge is a child→parent containment link (endpoint→service→
// subdomain/ip→root_domain→company, app→company).
type CoverageGraphEdge struct {
	Src string `json:"src"`
	Dst string `json:"dst"`
}

// CoverageGraphData is the whole graph for one task.
type CoverageGraphData struct {
	Nodes []CoverageGraphNode `json:"nodes"`
	Edges []CoverageGraphEdge `json:"edges"`
}

func assetKey(id int64) string   { return "a:" + strconv.FormatInt(id, 10) }
func companyKey(id int64) string { return "c:" + strconv.FormatInt(id, 10) }

// hostPortOf returns the (host, port) a service / endpoint node hangs off — the
// domain if set, otherwise the URL host, otherwise the IP.
func hostPortOf(n *CoverageGraphNode) (string, int) {
	host, port := n.Domain, n.Port
	if host == "" && n.URL != "" {
		h, p, _ := parseURL(normalizeURL(n.URL))
		host = h
		if port == 0 {
			port = p
		}
	}
	if host == "" {
		host = n.IP
	}
	return host, port
}

// BuildCoverageGraph assembles the full coverage graph for a task and its direct
// read-only sources: every in-scope asset plus connector root domains/companies,
// with current-or-source fact anchors reflected in Tested. The legacy expID
// argument is retained for API compatibility; the task registry is authoritative.
func (s *AssetStore) BuildCoverageGraph(taskID, _ int64) (*CoverageGraphData, error) {
	g := &CoverageGraphData{Nodes: []CoverageGraphNode{}, Edges: []CoverageGraphEdge{}}
	if taskID <= 0 {
		return g, nil
	}
	rows, err := s.db.Query(`WITH `+contextCoverageCTE+`
SELECT a.id, a.type, COALESCE(a.company_id,0),
       COALESCE(a.domain,''), COALESCE(a.root_domain,''), COALESCE(a.ip,''),
       COALESCE(a.url,''), COALESCE(a.port,0), COALESCE(a.service_type,''),
       COALESCE(a.app_name,''), COALESCE(a.page_title,''), COALESCE(a.status_code,0),
       (a.id IN (SELECT asset_id FROM tested)) AS tested
FROM assets a JOIN target t ON t.id = a.id
ORDER BY a.id`, taskID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	byKey := map[string]*CoverageGraphNode{}
	rootByDomain := map[string]string{} // root domain → node key
	subByDomain := map[string]string{}  // subdomain    → node key
	ipByAddr := map[string]string{}     // ip literal   → node key
	svcByHostPort := map[string]string{}
	svcByHost := map[string]string{}
	companyIDs := map[int64]bool{} // referenced company ids (need a node)

	add := func(n CoverageGraphNode) *CoverageGraphNode {
		if _, ok := byKey[n.Key]; ok {
			return byKey[n.Key]
		}
		g.Nodes = append(g.Nodes, n)
		p := &g.Nodes[len(g.Nodes)-1]
		byKey[n.Key] = p
		return p
	}

	for rows.Next() {
		var n CoverageGraphNode
		var companyID int64
		if err := rows.Scan(&n.AssetID, &n.Kind, &companyID,
			&n.Domain, &n.RootDomain, &n.IP, &n.URL, &n.Port, &n.ServiceType,
			&n.AppName, &n.PageTitle, &n.StatusCode, &n.Tested); err != nil {
			return nil, err
		}
		n.Key = assetKey(n.AssetID)
		n.CompanyID = companyID
		n.InScope = true
		n.Label = coverageNodeLabel(&n)
		p := add(n)
		switch n.Kind {
		case "root_domain":
			if n.Domain != "" {
				rootByDomain[n.Domain] = p.Key
			}
		case "subdomain":
			if n.Domain != "" {
				subByDomain[n.Domain] = p.Key
			}
		case "ip":
			if n.IP != "" {
				ipByAddr[n.IP] = p.Key
			}
		case "service":
			host, port := hostPortOf(p)
			if host != "" {
				svcByHost[host] = p.Key
				svcByHostPort[host+"|"+strconv.Itoa(port)] = p.Key
			}
		}
		if companyID > 0 {
			companyIDs[companyID] = true
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	// Connector root domains: any subdomain whose root domain is not itself an
	// in-scope node. Pull the real asset row if one exists (so the drawer shows
	// real detail), else synthesize a bare "r:<domain>" placeholder. Both gray.
	missingRoots := map[string]bool{}
	for _, n := range g.Nodes {
		if n.Kind == "subdomain" && n.RootDomain != "" {
			if _, ok := rootByDomain[n.RootDomain]; !ok {
				missingRoots[n.RootDomain] = true
			}
		}
	}
	for root := range missingRoots {
		var id, companyID int64
		err := s.db.QueryRow(`SELECT id, COALESCE(company_id,0) FROM assets
WHERE type='root_domain' AND domain=$1 LIMIT 1`, root).Scan(&id, &companyID)
		var node CoverageGraphNode
		if err == nil && id > 0 {
			node = CoverageGraphNode{Key: assetKey(id), Kind: "root_domain", AssetID: id,
				CompanyID: companyID, Domain: root, Label: root}
			if companyID > 0 {
				companyIDs[companyID] = true
			}
		} else {
			node = CoverageGraphNode{Key: "r:" + root, Kind: "root_domain", Domain: root, Label: root}
		}
		add(node)
		rootByDomain[root] = node.Key
	}

	// Company nodes for every referenced company id — always gray context.
	for id := range companyIDs {
		key := companyKey(id)
		if _, ok := byKey[key]; ok {
			continue
		}
		var name string
		if err := s.db.QueryRow(`SELECT name FROM companies WHERE id=$1`, id).Scan(&name); err != nil {
			continue
		}
		add(CoverageGraphNode{Key: key, Kind: "company", CompanyID: id,
			Label: name, AssetID: 0})
	}

	// Derived containment edges (only when the parent node exists).
	link := func(childKey, parentKey string) {
		if parentKey == "" || parentKey == childKey {
			return
		}
		if _, ok := byKey[parentKey]; !ok {
			return
		}
		g.Edges = append(g.Edges, CoverageGraphEdge{Src: childKey, Dst: parentKey})
	}
	firstOf := func(keys ...string) string {
		for _, k := range keys {
			if k != "" {
				if _, ok := byKey[k]; ok {
					return k
				}
			}
		}
		return ""
	}
	for i := range g.Nodes {
		n := &g.Nodes[i]
		switch n.Kind {
		case "subdomain":
			link(n.Key, rootByDomain[n.RootDomain])
		case "root_domain", "app", "ip":
			if n.CompanyID > 0 {
				link(n.Key, companyKey(n.CompanyID))
			}
		case "service":
			link(n.Key, firstOf(subByDomain[n.Domain], ipByAddr[n.IP], rootByDomain[n.RootDomain]))
		case "endpoint":
			host, port := hostPortOf(n)
			parent := firstOf(
				svcByHostPort[host+"|"+strconv.Itoa(port)], svcByHost[host],
				subByDomain[host], subByDomain[n.Domain], ipByAddr[host], ipByAddr[n.IP],
				rootByDomain[n.RootDomain])
			link(n.Key, parent)
		}
	}
	return g, nil
}

// coverageNodeLabel picks the human label for a coverage-graph node.
func coverageNodeLabel(n *CoverageGraphNode) string {
	switch n.Kind {
	case "endpoint", "service":
		if n.URL != "" {
			return n.URL
		}
	case "app":
		if n.AppName != "" {
			return n.AppName
		}
	}
	for _, v := range []string{n.URL, n.Domain, n.IP, n.AppName, n.RootDomain} {
		if v != "" {
			return v
		}
	}
	return n.Key
}

// ListUntestedAssets returns a task's in-scope, not-yet-tested assets, optionally
// filtered by asset type, paginated. Returns the page + the total count. limit<=0 → 10.
func (s *AssetStore) ListUntestedAssets(taskID, expID int64, typ string, limit, offset int) ([]CoverageAsset, int, error) {
	if limit <= 0 {
		limit = 10
	}
	if offset < 0 {
		offset = 0
	}
	typeFilter := ""
	args := []any{taskID, expID}
	if typ != "" {
		typeFilter = " AND t.type = $3"
		args = append(args, typ)
	}
	var total int
	_ = s.db.QueryRow(`WITH `+covTargetCTE+`
SELECT count(*) FROM target t WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter, args...).Scan(&total)
	pageArgs := append(append([]any{}, args...), limit, offset)
	limPos := strconv.Itoa(len(args) + 1)
	offPos := strconv.Itoa(len(args) + 2)
	rows, err := s.db.Query(`WITH `+covTargetCTE+`
SELECT t.id, t.type, t.label FROM target t
WHERE t.id NOT IN (SELECT asset_id FROM tested)`+typeFilter+`
ORDER BY t.id LIMIT $`+limPos+` OFFSET $`+offPos, pageArgs...)
	if err != nil {
		return nil, total, err
	}
	defer rows.Close()
	out := []CoverageAsset{}
	for rows.Next() {
		var a CoverageAsset
		if err := rows.Scan(&a.ID, &a.Type, &a.Label); err != nil {
			return nil, total, err
		}
		out = append(out, a)
	}
	return out, total, rows.Err()
}

// ScopeCompanyDistribution 통계 작업은 현재(company 유형 제외) 범위 자산의 회사 귀속 분포를,
// 작업 시작 시「회사 자동 귀속」판단에 사용됩니다.
func (d *DB) ScopeCompanyDistribution(taskID int64) (map[int64]int, int, error) {
	rows, err := d.Query(`
WITH target AS (
  SELECT DISTINCT a.id, a.company_id
  FROM assets a
  JOIN task_scope ts ON (
       (ts.kind='root_domain' AND a.root_domain = ts.domain)
    OR (ts.kind='subdomain'   AND a.domain = ts.domain)
    OR (ts.kind IN ('ip','cidr') AND ts.net >>= try_inet(a.ip))
  )
  JOIN tasks t ON t.id=ts.task_id
  WHERE ts.task_id=$1 AND ts.kind<>'company'
)
SELECT COALESCE(company_id,0), count(*) FROM target GROUP BY company_id`, taskID)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	dist := map[int64]int{}
	total := 0
	for rows.Next() {
		var cid int64
		var n int
		if err := rows.Scan(&cid, &n); err != nil {
			return nil, 0, err
		}
		dist[cid] = n
		total += n
	}
	return dist, total, rows.Err()
}

// CompanyScopeAssetCount는 특정 회사의 현재 자산 총수를 반환합니다(작업에 포함되지 않은 자산 포함).
func (d *DB) CompanyScopeAssetCount(companyID int64) (int, error) {
	var n int
	err := d.QueryRow(`SELECT count(*) FROM assets WHERE company_id=$1`, companyID).Scan(&n)
	return n, err
}

// AddCompanyScopeAuto는 작업을 특정 회사에 자동 귀속합니다: task_scope(kind=company, source=auto)에 기록
// 그리고 해당 회사의 기존 자산을 작업에 스냅샷합니다(생성 시 연결된 기업과 동일한 의미 체계).
func (d *DB) AddCompanyScopeAuto(taskID, companyID int64, reason string) error {
	tx, err := d.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.Exec(`
INSERT INTO task_scope(task_id, kind, company_id, source, reason)
VALUES ($1, 'company', $2, 'auto', $3)
ON CONFLICT DO NOTHING`, taskID, companyID, reason); err != nil {
		return err
	}
	if _, err := tx.Exec(`
UPDATE assets
SET task_ids=CASE WHEN $1=ANY(task_ids) THEN task_ids ELSE array_append(task_ids,$1) END
WHERE company_id=$2`, taskID, companyID); err != nil {
		return err
	}
	if _, err := tx.Exec(`
INSERT INTO task_asset_links(task_id, asset_id, source, source_summary)
SELECT $1, a.id, 'auto', $3
FROM assets a WHERE a.company_id=$2 AND $1=ANY(a.task_ids)
ON CONFLICT (task_id, asset_id) DO UPDATE
SET source=EXCLUDED.source, source_summary=EXCLUDED.source_summary, source_node_id=NULL`, taskID, companyID, reason); err != nil {
		return err
	}
	return tx.Commit()
}

// HasCompanyScope는 작업에 연결된 기업 범위가 있는지 보고합니다.
func (d *DB) HasCompanyScope(taskID int64) (bool, error) {
	var exists bool
	err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM task_scope WHERE task_id=$1 AND kind='company')`, taskID).Scan(&exists)
	return exists, err
}

var autoScopeInfra = []string{
	"min.io", "github.com", "githubusercontent.com", "githubassets.com",
	"cloudflare.com", "cdnjs.cloudflare.com", "jsdelivr.net", "unpkg.com",
	"googleapis.com", "gstatic.com", "google.com", "googletagmanager.com",
	"bootstrapcdn.com", "fontawesome.com", "jquery.com", "w3.org", "schema.org",
	"mozilla.org", "mozilla.net", "apache.org", "nginx.org", "openssl.org",
	"microsoft.com", "windows.net", "amazonaws.com", "cloudfront.net",
	"aliyuncs.com", "alicdn.com", "bdstatic.com", "qhimg.com", "gtimg.com",
	"byteimg.com", "volccdn.com", "tencent-cloud.com", "huaweicloud.com",
}

type scopeBaseline struct {
	domains    []string
	nets       []*net.IPNet
	hasCompany bool
}

// loadScopeBaseline은 작업의 「기준 범위」를 읽습니다: source가 auto가 아닌 행(수동/agent
// 명시적으로 등록된 대상). auto 행 자체는 참여하지 않아 자동 확장된 자산이 스스로 합법화되는 것을 방지합니다.
func (s *AssetStore) loadScopeBaseline(taskID int64) scopeBaseline {
	var b scopeBaseline
	rows, err := s.db.Query(`SELECT kind, COALESCE(domain,''), COALESCE(net::text,'') FROM task_scope
WHERE task_id=$1 AND (source <> 'auto' OR kind = 'company')`, taskID)
	if err != nil {
		return b
	}
	defer rows.Close()
	for rows.Next() {
		var kind, domain, netText string
		if err := rows.Scan(&kind, &domain, &netText); err != nil {
			continue
		}
		switch kind {
		case "company":
			b.hasCompany = true
		case "ip", "cidr":
			if _, n, err := net.ParseCIDR(netText); err == nil {
				b.nets = append(b.nets, n)
			}
		default:
			if domain != "" {
				b.domains = append(b.domains, domain)
			}
		}
	}
	return b
}

// allowsDomain: 기준선에 도메인 유형 범위가 하나도 없으면 허용한다(기존 작업 동작 유지); 기준선이 있으면 요구한다
// 동일 루트 도메인이거나 작업이 company 범위를 선언함(회사 자산 귀속은 자산 계층에서 판정하며 여기서 잘못 걸러내지 않음).
func (b scopeBaseline) allowsDomain(host string) bool {
	if len(b.domains) == 0 {
		return true
	}
	root, _ := RootDomain(host)
	for _, d := range b.domains {
		if rd, _ := RootDomain(d); rd == root {
			return true
		}
	}
	return b.hasCompany
}

// allowsIP: 기준선에 네트워크 대역이 없으면 허용하고, 있으면 IP가 대역 안에 있어야 합니다.
func (b scopeBaseline) allowsIP(ipText string) bool {
	p := net.ParseIP(strings.TrimSpace(ipText))
	if p == nil || len(b.nets) == 0 {
		return true
	}
	for _, n := range b.nets {
		if n.Contains(p) {
			return true
		}
	}
	return false
}

// autoScopeAllowed는 자동 발견이 작업 기준선 범위에 속하는지 판단합니다.
func (s *AssetStore) autoScopeAllowed(taskID int64, assetType, domain, rawURL, ipText string) bool {
	host := DomainKey(domain)
	if host == "" && rawURL != "" {
		host, _, _ = parseURL(normalizeURL(rawURL))
		host = DomainKey(host)
	}
	isIP := host != "" && net.ParseIP(host) != nil
	if assetType == "ip" || isIP {
		if isIP {
			ipText = host
		}
		if h := strings.TrimSpace(ipText); h != "" {
			return s.loadScopeBaseline(taskID).allowsIP(h)
		}
		// IP-only 인 service/endpoint(domain/url 모두 비어 있음): 기준 네트워크 대역이 없으면 기존 의미대로 허용
		//(AddAutoScope의 ipToHostCIDR 폴백과 일치), 서브넷이 있으면 일치해야 합니다.
		return s.loadScopeBaseline(taskID).allowsIP(ipText)
	}
	if host == "" {
		// 도메인/IP가 모두 비어 있음: 명시적 IP가 있을 때는 여전히 네트워크 대역 판정을 거친다(service/endpoint의 흔한 형태),
		// 그렇지 않으면 거부합니다(아무것도 알 수 없는 자산은 범위에 들어가면 안 됩니다).
		return s.loadScopeBaseline(taskID).allowsIP(ipText)
	}
	// 블랙리스트는 등록 가능 도메인 기준으로 매칭: play.min.io는 min.io에 매칭됩니다.
	root, _ := RootDomain(host)
	for _, bad := range autoScopeInfra {
		if root == bad || strings.HasSuffix(root, "."+bad) || strings.HasSuffix(DomainKey(host), "."+bad) {
			return false
		}
	}
	return s.loadScopeBaseline(taskID).allowsDomain(host)
}

// AutoScopeAudit는 「기존 항목 자동 범위 감사」의 한 줄 결과입니다(읽기 전용, 데이터 삭제 없음).
type AutoScopeAudit struct {
	TaskID  int64  `json:"task_id"`
	Kind    string `json:"kind"`
	Domain  string `json:"domain,omitempty"`
	Net     string `json:"net,omitempty"`
	Allowed bool   `json:"allowed"`
	Reason  string `json:"reason"` // ok / infra-blacklist / outside-baseline / no-baseline
}

// AuditAutoScope는 v0.9.14의 귀속 규칙에 따라 모든 source=auto 범위 행을 재생하여 제공.
// 「새 규칙에 따라 유지해야 할 / 정리해야 할」 목록. 읽기 전용; 삭제는 반드시 백업 후 수동 확인.
func (s *AssetStore) AuditAutoScope() ([]AutoScopeAudit, error) {
	rows, err := s.db.Query(`SELECT task_id, kind, COALESCE(domain,''), COALESCE(net::text,'') FROM task_scope WHERE source='auto' ORDER BY task_id, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	baselines := map[int64]scopeBaseline{}
	out := make([]AutoScopeAudit, 0)
	for rows.Next() {
		var (
			item    AutoScopeAudit
			domain  string
			netText string
		)
		if err := rows.Scan(&item.TaskID, &item.Kind, &domain, &netText); err != nil {
			return nil, err
		}
		item.Domain = domain
		item.Net = netText
		b, ok := baselines[item.TaskID]
		if !ok {
			b = s.loadScopeBaseline(item.TaskID)
			baselines[item.TaskID] = b
		}
		noBaseline := len(b.domains) == 0 && len(b.nets) == 0 && !b.hasCompany
		if noBaseline {
			item.Allowed = true
			item.Reason = "no-baseline"
			out = append(out, item)
			continue
		}
		switch item.Kind {
		case "ip", "cidr", "company":
			host := netText
			if i := strings.IndexByte(host, '/'); i > 0 {
				host = host[:i]
			}
			if item.Kind == "company" || b.allowsIP(host) {
				item.Allowed = true
				item.Reason = "ok"
			} else {
				item.Reason = "outside-baseline"
			}
		default:
			root, _ := RootDomain(domain)
			bad := false
			for _, infra := range autoScopeInfra {
				if root == infra || strings.HasSuffix(root, "."+infra) {
					bad = true
					break
				}
			}
			if bad {
				item.Reason = "infra-blacklist"
			} else if b.allowsDomain(domain) {
				item.Allowed = true
				item.Reason = "ok"
			} else {
				item.Reason = "outside-baseline"
			}
		}
		out = append(out, item)
	}
	return out, rows.Err()
}
