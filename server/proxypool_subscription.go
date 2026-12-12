package server

// 프록시 구독 가져오기: 프록시 서비스 구독 주소에서 노드 목록을 가져옵니다.
//
// 실제 공항 구독에는 두 가지 유형의 응답이 있습니다:
//  1. URI 목록: http:// / https:// / socks5:// / vmess:// / ss:// ...
//  2. Clash / mihomo YAML：proxies + proxy-groups + rules + mixed-port。
//
// 이전 구현은 1번 유형만 인식하고, 2번 유형을 만나면 노드를 0개로 파싱합니다(사용자가 보는 '임포트 안 됨').
// 여기서는 두 가지 유형을 동시에 지원한다:
//   - YAML에서 type=http/https/socks5인 노드는 이 프로젝트의 업스트림으로 직접 사용할 수 있다;
//   - vmess/ss/trojan/vless 등 노드를 mihomo 커널에 넘깁니다(/api/proxypool/mihomo/start
//     시작한 뒤 mixed-port로 프록시 풀에 접속);
//   - YAML에 내장된 mixed-port/port/socks-port를 “로컬 Clash 포트” 후보로 반환합니다.
//
// 보안: 구독 주소는 관리자가 명시적으로 입력하지만, 여전히 SSRF 방어를 수행한다—루프백/사설망/링크 로컬 주소를 거부한다,
// 플랫폼을 내부망 탐색 점프 호스트로 사용하지 않도록 합니다.

import (
	"context"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/traffic"
	"gopkg.in/yaml.v3"
)

type subscriptionFetchResult struct {
	Format string `json:"format"` // clash / uri
	// Supported는 항상 non-nil 배열입니다: nil은 null로 인코딩되어 프런트엔드 .length가 바로 깨집니다
	//(2026-11-13 실측: 전부 vmess인 Clash 구독 → supported:null → 페이지 렌더링 이상).
	Supported   []string `json:"supported"`
	Text        string   `json:"text"`
	Unsupported int      `json:"unsupported"`
	Invalid     int      `json:"invalid"`
	// Ignored는 구독에 섞여 들어온 '비노드 정보' 항목 수입니다: 남은 트래픽/만료 시간/공식 웹사이트 주소 등.
	// 이들은 프록시가 아니며 별도로 집계되고, 더 이상 invalid에 포함되지 않습니다(구 버전에서는 유효하지 않은 노드로 보고했습니다).
	Ignored int    `json:"ignored"`
	Note    string `json:"note,omitempty"`

	// Clash YAML 전용 필드. ClashYAML은 인증된 관리 측에만 반환; 이는 전체 구성이며,
	// 노드 자격 증명이 포함되어 있으므로 로그에 쓰지 않고 진단 패키지에도 남기지 않습니다.
	ClashYAML string `json:"clash_yaml,omitempty"`
	Proxies   int    `json:"proxies,omitempty"`
	// DirectNodes 0은 의미 있는 값이며(모든 노드에 커널 필요), omitempty할 수 없습니다. 그렇지 않으면 프런트엔드
	// supported.length로 폴백하면 null을 만나게 됩니다.
	DirectNodes int   `json:"direct_nodes"`
	LocalPorts  []int `json:"local_ports,omitempty"`
	ProxyGroups int   `json:"proxy_groups,omitempty"`
	// GroupNames는 Clash proxy-groups의 이름으로, 프런트엔드에서 「어느 출구 그룹으로 MATCH할지」 선택하는 데 쓴다.
	GroupNames     []string `json:"group_names,omitempty"`
	ProxyProviders int      `json:"proxy_providers,omitempty"`
	// Nodes/Groups는 「Clash 노드 관리」 하위 페이지에서 사용: 이름과 유형만 반환,
	// server/비밀번호 등 노드 자격 증명은 반환하지 않습니다.
	Nodes  []subNodeInfo  `json:"nodes,omitempty"`
	Groups []subGroupInfo `json:"groups,omitempty"`
}

type subNodeInfo struct {
	Name string `json:"name"`
	Type string `json:"type"`
}

type subGroupInfo struct {
	Name    string   `json:"name"`
	Type    string   `json:"type"`
	Members []string `json:"members,omitempty"`
}

type clashProxy struct {
	Name     string `yaml:"name"`
	Type     string `yaml:"type"`
	Server   string `yaml:"server"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password"`
	TLS      bool   `yaml:"tls"`
}

type clashConfig struct {
	MixedPort          int              `yaml:"mixed-port"`
	Port               int              `yaml:"port"`
	SocksPort          int              `yaml:"socks-port"`
	RedirPort          int              `yaml:"redir-port"`
	TProxyPort         int              `yaml:"tproxy-port"`
	ExternalController string           `yaml:"external-controller"`
	Secret             string           `yaml:"secret"`
	AllowLan           bool             `yaml:"allow-lan"`
	Proxies            []clashProxy     `yaml:"proxies"`
	ProxyGroups        []map[string]any `yaml:"proxy-groups"`
	ProxyProviders     map[string]any   `yaml:"proxy-providers"`
	Rules              []string         `yaml:"rules"`
}

// isBlockedIP는 SSRF의 통합 판정입니다: 루프백 / 사설망 / 링크 로컬 / 미지정 / 멀티캐스트 모두 거부합니다.
func isBlockedIP(ip net.IP) bool {
	return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsInterfaceLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified()
}

func privateHost(host string) bool {
	if host == "" {
		return true
	}
	ips, err := net.LookupIP(host)
	if err != nil {
		return false // 파싱 실패는 요청 단계에서 오류로 보고
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			return true
		}
	}
	return false
}

// envProxyAddr는 환경에 구성된 HTTP(S)/ALL 프록시 주소(host:port)를 반환하며, 없으면 빈 값을 반환합니다.
// 구독 수집이 시스템 프록시를 사용할 때 DialContext의 대상은 구독 사이트가 아닌 프록시이므로 허용해야 합니다.
func envProxyAddr() string {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		v := strings.TrimSpace(os.Getenv(k))
		if v == "" {
			continue
		}
		u, err := url.Parse(v)
		if err != nil || u.Host == "" {
			continue
		}
		host := u.Host
		if u.Port() == "" {
			port := "80"
			if u.Scheme == "https" {
				port = "443"
			}
			host = net.JoinHostPort(u.Hostname(), port)
		}
		return host
	}
	return ""
}

// ssrfSafeDialContext는 실제 연결을 맺을 때 다시 리졸브하여 공인 IP로만 연결합니다.
//
// '요청 전 LookupIP + 요청 시 도메인 사용'만 하면 DNS rebinding 창이 남습니다: 검증 시 공인 IP로 해석되고,
// 연결 시 127.0.0.1로 다시 해석합니다. 여기서 해석 결과를 dial 단계에 고정하여 차단된 모든 주소를 건너뜁니다.
func ssrfSafeDialContext(ctx context.Context, network, addr string) (net.Conn, error) {
	// 송신 프록시를 명시적으로 설정한 경우 연결 대상은 프록시 자체입니다(흔히 127.0.0.1:7897),
	// SSRF 규칙에 걸리면 안 됨 — 프록시는 운영자가 직접 설정한 신뢰할 수 있는 출구임.
	if p := envProxyAddr(); p != "" && strings.EqualFold(p, addr) {
		return (&net.Dialer{}).DialContext(ctx, network, addr)
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	dialer := &net.Dialer{}
	var lastErr error
	tried := false
	for _, ip := range ips {
		if isBlockedIP(ip.IP) {
			continue
		}
		tried = true
		conn, derr := dialer.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
		if derr == nil {
			return conn, nil
		}
		lastErr = derr
	}
	if !tried {
		return nil, fmt.Errorf("구독 주소가 루프백/사설망/예약 주소로만 확인되어 거부했습니다(SSRF 방지)")
	}
	return nil, lastErr
}

// decodeSubscriptionBase64는 '텍스트에 scheme도 없고 YAML 구조도 없을' 때만 시도하며,
// 일반 텍스트를 base64로 잘못 판단하지 않도록 방지합니다.
func decodeSubscriptionBase64(raw string) string {
	if strings.Contains(raw, "://") || strings.Contains(raw, "proxies:") ||
		strings.Contains(raw, "proxy-groups:") || strings.Contains(raw, "mixed-port:") {
		return raw
	}
	// 공항 구독의 base64에는 표준/패딩 없음/URL-safe 등 여러 표기법이 있다(URL-safe는 토큰이 없는 공항에서 흔함),
	// Standard만 시도하면 해석되지 않아 결국 원문 텍스트로 0개 노드가 파싱됩니다.
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		dec, err := enc.DecodeString(raw)
		if err != nil {
			continue
		}
		s := strings.TrimSpace(string(dec))
		if strings.Contains(s, "://") || strings.Contains(s, "proxies:") || strings.Contains(s, "mixed-port:") {
			return s
		}
	}
	return raw
}

// 구독에는 흔히 ‘잔여 트래픽/만료 시간/공식 사이트’ 같은 정보 행이나 가짜 노드가 섞여 있습니다. 이들은 프록시가 아닙니다.
// 판단은 보수적이어야 함—실제 노드 이름에도 「트래픽」이 포함될 수 있으므로 Clash 노드 이름에는 다음만 인정
// 맨 앞에 나타나는 명확한 정보 단어; URI 목록에서 "://"를 포함하지 않는 줄에는 더 넓은 키워드를 허용합니다.
var infoLineRE = regexp.MustCompile(`(?i)(剩余流量|剩余|距下次|下次重置|到期|过期|有效期|套餐|官网|订阅|重置|流量|已用|总量|traffic|expire|expiry|reset|website|official|\d+(\.\d+)?\s*(GB|TB|MB)|20\d{2}[-/年]\d{1,2})`)

var infoNodeNameRE = regexp.MustCompile(`(?i)^\s*(剩余|到期|过期|有效期|套餐|官网|订阅|重置|流量\s*[:：]|traffic|expire|expiry|reset|website|official)`)

// isSubscriptionInfoLine은 URI 목록의 한 줄이 노드가 아니라 '정보 행'인지 판단합니다.
func isSubscriptionInfoLine(line string) bool {
	return infoLineRE.MatchString(strings.TrimSpace(line))
}

// isInfoNodeName은 Clash proxies의 이름이 구독에 딸린 가짜 노드인지 판단합니다.
func isInfoNodeName(name string) bool {
	name = strings.TrimSpace(name)
	if infoNodeNameRE.MatchString(name) {
		return true
	}
	// 이름 앞에 emoji/장식 기호가 붙을 수 있어(예: 「🌐︎ 공식 사이트: ...」) 시작 앵커가 일치하지 않습니다;
	// 이 단어들은 실제 노드 이름에 거의 나타나지 않으므로 포함 판정으로 폴백합니다.
	for _, kw := range []string{"공식 웹사이트", "잔여 트래픽", "만료 시간", "다음 초기화", "구독 주소"} {
		if strings.Contains(name, kw) {
			return true
		}
	}
	return false
}

// parseClashSubscription은 Clash / mihomo YAML을 식별하고 파싱합니다.
// ok=false는 이 텍스트가 Clash 설정이 아님을 나타냅니다(URI 목록 파서에 넘깁니다).
func parseClashSubscription(body string) (subscriptionFetchResult, bool) {
	raw := strings.TrimSpace(body)
	var cfg clashConfig
	if err := yaml.Unmarshal([]byte(raw), &cfg); err != nil {
		return subscriptionFetchResult{}, false
	}
	// Clash의 구조화 키가 있을 때만 YAML 구독으로 간주; 일반 YAML(예: k8s 구성)
	// 프록시로 잘못 간주되어서는 안 된다.
	if len(cfg.Proxies) == 0 && len(cfg.ProxyGroups) == 0 && len(cfg.ProxyProviders) == 0 &&
		cfg.MixedPort == 0 && cfg.Port == 0 && cfg.SocksPort == 0 {
		return subscriptionFetchResult{}, false
	}

	res := subscriptionFetchResult{
		Format:         "clash",
		Supported:      []string{},
		ClashYAML:      raw,
		Proxies:        len(cfg.Proxies),
		ProxyGroups:    len(cfg.ProxyGroups),
		ProxyProviders: len(cfg.ProxyProviders),
	}
	for _, g := range cfg.ProxyGroups {
		name, _ := g["name"].(string)
		if strings.TrimSpace(name) == "" {
			continue
		}
		res.GroupNames = append(res.GroupNames, name)
		gi := subGroupInfo{Name: name, Type: strings.TrimSpace(fmt.Sprint(g["type"]))}
		if members, ok := g["proxies"].([]any); ok {
			for _, m := range members {
				if s, ok := m.(string); ok && strings.TrimSpace(s) != "" {
					gi.Members = append(gi.Members, s)
				}
			}
		}
		res.Groups = append(res.Groups, gi)
	}
	seenPort := map[int]bool{}
	addPort := func(p int) {
		if p > 0 && !seenPort[p] {
			seenPort[p] = true
			res.LocalPorts = append(res.LocalPorts, p)
		}
	}
	addPort(cfg.MixedPort)
	addPort(cfg.Port)
	addPort(cfg.SocksPort)
	addPort(cfg.RedirPort)
	addPort(cfg.TProxyPort)

	for _, p := range cfg.Proxies {
		if isInfoNodeName(p.Name) {
			res.Ignored++
			continue
		}
		res.Nodes = append(res.Nodes, subNodeInfo{Name: p.Name, Type: strings.ToLower(strings.TrimSpace(p.Type))})
		typ := strings.ToLower(strings.TrimSpace(p.Type))
		scheme := ""
		switch typ {
		case "http":
			scheme = "http"
			if p.TLS {
				scheme = "https"
			}
		case "https":
			scheme = "https"
		case "socks5", "socks":
			scheme = "socks5"
		default:
			res.Unsupported++
			continue
		}
		if strings.TrimSpace(p.Server) == "" || p.Port <= 0 || p.Port > 65535 {
			res.Invalid++
			continue
		}
		u := &url.URL{Scheme: scheme, Host: net.JoinHostPort(p.Server, strconv.Itoa(p.Port))}
		if p.Username != "" || p.Password != "" {
			u.User = url.UserPassword(p.Username, p.Password)
		}
		norm, err := traffic.ValidateProxyURL(u.String())
		if err != nil {
			res.Invalid++
			continue
		}
		res.Supported = append(res.Supported, norm.String())
	}
	res.DirectNodes = len(res.Supported)
	res.Text = strings.Join(res.Supported, "\n")

	// 그룹 구성원에는 '그룹 참조', '가상 노드'가 있을 수 있습니다. 노드 관리 페이지에서는 실제 노드만 표시합니다.
	real := make(map[string]bool, len(res.Nodes))
	for _, n := range res.Nodes {
		real[n.Name] = true
	}
	for i := range res.Groups {
		kept := res.Groups[i].Members[:0]
		for _, m := range res.Groups[i].Members {
			if real[m] {
				kept = append(kept, m)
			}
		}
		res.Groups[i].Members = kept
	}

	var notes []string
	if cfg.MixedPort > 0 {
		notes = append(notes, fmt.Sprintf("설정에 mixed-port=%d가 포함되어 있어 로컬 Clash 포트로 바로 사용할 수 있습니다", cfg.MixedPort))
	}
	if res.Ignored > 0 {
		notes = append(notes, fmt.Sprintf("노드가 아닌 정보 %d건을 무시했습니다(잔여 트래픽/만료 시간/공식 사이트 등)", res.Ignored))
	}
	if res.Unsupported > 0 {
		notes = append(notes, fmt.Sprintf("vmess/ss/trojan/vless 등 노드가 %d개 있으므로 mihomo 커널을 시작해야 사용할 수 있습니다", res.Unsupported))
	}
	if res.ProxyProviders > 0 {
		notes = append(notes, fmt.Sprintf("설정에 %d개의 proxy-providers가 포함되어 있으며, 노드는 mihomo 런타임에서 가져옵니다", res.ProxyProviders))
	}
	if res.Proxies == 0 && res.ProxyProviders == 0 {
		notes = append(notes, "Clash 구성에 proxies / proxy-providers가 없습니다: 구독이 만료되었거나 특정 UA가 필요하거나 템플릿이 반환되었을 수 있습니다. 구독 상태를 확인하세요")
	}
	if res.DirectNodes == 0 && res.Unsupported > 0 {
		notes = append(notes, "이 구독에는 HTTP/SOCKS5 업스트림으로 직접 사용할 수 있는 노드가 없습니다. 「mihomo 시작」 또는 「로컬 Clash 감지」를 사용하세요")
	}
	res.Note = strings.Join(notes, "；")
	return res, true
}

func parseSubscriptionText(body string) subscriptionFetchResult {
	raw := strings.TrimSpace(decodeSubscriptionBase64(strings.TrimSpace(body)))
	if res, ok := parseClashSubscription(raw); ok {
		return res
	}

	res := subscriptionFetchResult{Format: "uri", Supported: []string{}}
	for _, ln := range strings.Split(raw, "\n") {
		ln = strings.TrimSpace(ln)
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		low := strings.ToLower(ln)
		switch {
		case strings.HasPrefix(low, "vmess://"), strings.HasPrefix(low, "vless://"),
			strings.HasPrefix(low, "ss://"), strings.HasPrefix(low, "trojan://"),
			strings.HasPrefix(low, "hysteria"), strings.HasPrefix(low, "tuic://"),
			strings.HasPrefix(low, "wireguard://"):
			res.Unsupported++
		case strings.HasPrefix(low, "http://"), strings.HasPrefix(low, "https://"), strings.HasPrefix(low, "socks5://"), strings.HasPrefix(low, "socks5h://"):
			res.Supported = append(res.Supported, ln)
		case strings.HasPrefix(low, "socks://"):
			res.Supported = append(res.Supported, "socks5://"+ln[len("socks://"):])
		case isSubscriptionInfoLine(ln):
			// 「남은 트래픽: 100GB」「만료 시간: 2026-12-01」「공식 사이트: …」 등은 노드가 아닙니다.
			res.Ignored++
		default:
			// host:port 또는 host:port:user:pass
			if strings.Count(ln, ":") >= 1 && !strings.ContainsAny(ln, " \t") {
				res.Supported = append(res.Supported, ln)
			} else {
				res.Invalid++
			}
		}
	}
	res.DirectNodes = len(res.Supported)
	res.Text = strings.Join(res.Supported, "\n")
	if res.Ignored > 0 {
		res.Note = fmt.Sprintf("노드 정보가 아닌 %d개 항목(잔여 트래픽/만료 시간/공식 사이트 등)을 무시했습니다.", res.Ignored)
	}
	if res.Unsupported > 0 {
		note := fmt.Sprintf("%d개의 노드가 vmess/ss/trojan/vless 등의 프로토콜이므로 로컬 mihomo 코어가 필요합니다. http/https/socks5 노드는 직접 가져오거나 mihomo로 전체 구독을 시작하세요.", res.Unsupported)
		if res.Note != "" {
			res.Note += " " + note
		} else {
			res.Note = note
		}
	}
	// 가장 흔한 「가져오기 실패」: 구독이 만료되었거나 특정 UA가 필요할 때 로그인 페이지나 오류 페이지(HTML)를 반환하며,
	// 파싱 결과가 노드 0개이고 아무 안내도 없어, 사용자는 「사용 가능한 노드 없음」만 보게 됩니다.
	lower := strings.ToLower(raw)
	switch {
	case strings.TrimSpace(raw) == "":
		res.Note = "구독이 빈 내용을 반환함: 구독 만료 여부, 특정 UA 요구 여부 또는 주소가 제공자 리스크 컨트롤에 걸렸는지 확인하세요"
	case res.DirectNodes == 0 && res.Unsupported == 0 && (strings.Contains(lower, "<html") || strings.Contains(lower, "<!doctype html")):
		res.Note = "구독이 노드 구성 대신 웹 페이지를 반환합니다(구독 만료, 로그인 페이지 또는 UA 리스크 제어에서 흔함). 구독 상태를 확인하거나 UA를 변경하세요"
	}
	return res
}

// subscriptionUserAgents는 공항 구독의 UA 순환 테이블입니다.
//
// 현장 실측(2026-11-12, 실제 구독): 동일한 구독 URL
//   - 브라우저 UA → HTTP 403 (구독 사이트는 UA로 리스크 제어)
//   - clash.meta → 200 + 전체 Clash YAML(29 proxies)
//   - mihomo/1.19.34 → 200 + 간소화된 설정
//
// 기존 구현은 브라우저 UA를 하드코딩해서 '사용자가 사용 가능함을 확인한 구독'을 플랫폼에 가져올 수 없다.
// '반환 노드가 가장 많은' 순서로 시도하고, 첫 번째 200을 채택한다.
var subscriptionUserAgents = []string{
	"clash.meta",
	"ClashMetaForAndroid/2.10.1",
	"mihomo/1.19.34",
	"ClashforWindows/0.20.39",
	"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36",
}

// fetchSubscriptionBody는 구독 원문을 가져온다. 모든 호출자는 동일한 SSRF 규칙을 공유한다:
// 첫 홉과 모든 리디렉션 홉에서 루프백/사설망/링크 로컬 주소를 거부합니다.
//
// subscriptionUserAgents 기준으로 UA를 순환하세요: 구독 사이트는 UA에 따라 403이나 다른 형식의 구성을 반환하는 경우가 많으므로,
// 브라우저 UA로 Clash 노드를 얻을 수 있다고 가정할 수 없습니다. 200만 성공으로 간주하며, 403/401이면 계속 UA를 바꿉니다,
// 기타 비 200 응답도 한 번 교체합니다(일부 사이트는 UA에 따라 다른 상태 코드를 반환).
func fetchSubscriptionBody(ctx context.Context, rawURL string) ([]byte, string, error) {
	u, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, "", fmt.Errorf("구독 주소는 http(s) 절대 주소여야 합니다.")
	}
	if privateHost(u.Hostname()) {
		return nil, "", fmt.Errorf("구독 주소가 루프백/사설 네트워크 주소로 확인되어 거부됨(SSRF 방지)")
	}
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           ssrfSafeDialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 15 * time.Second,
	}
	client := &http.Client{
		Transport: transport,
		Timeout:   20 * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return fmt.Errorf("리디렉션이 너무 많음")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return fmt.Errorf("http(s)가 아닌 주소로 리디렉션")
			}
			if privateHost(req.URL.Hostname()) {
				return fmt.Errorf("루프백/사설망 주소로의 리디렉션이 거부되었습니다")
			}
			return nil
		},
	}

	var lastErr error
	for _, ua := range subscriptionUserAgents {
		hr, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, "", err
		}
		hr.Header.Set("User-Agent", ua)
		hr.Header.Set("Accept", "*/*")
		resp, err := client.Do(hr)
		if err != nil {
			lastErr = fmt.Errorf("구독 가져오기 실패(UA=%s): %w", uaLabel(ua), err)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 2048))
			_ = resp.Body.Close()
			lastErr = fmt.Errorf("구독이 %d을(를) 반환했습니다(UA=%s; 구독 만료 여부, 특정 UA 요구 여부 또는 프록시 제공자 리스크 제어 여부를 확인하십시오)",
				resp.StatusCode, uaLabel(ua))
			continue
		}
		body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		contentType := resp.Header.Get("Content-Type")
		_ = resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("구독 읽기 실패(UA=%s): %w", uaLabel(ua), err)
			continue
		}
		return body, contentType, nil
	}
	if lastErr == nil {
		lastErr = fmt.Errorf("구독 가져오기 실패: 사용 가능한 UA가 없습니다")
	}
	return nil, "", lastErr
}

// uaLabel은 UA의 제품명만 오류에 넣습니다(전체 UA/구독 URL을 로그에 쓰지 않도록).
func uaLabel(ua string) string {
	if i := strings.IndexByte(ua, '/'); i > 0 {
		return ua[:i]
	}
	if i := strings.IndexByte(ua, ' '); i > 0 {
		return ua[:i]
	}
	return ua
}

func (s *Server) proxyPoolSubscriptionFetch(w http.ResponseWriter, r *http.Request) {
	var req struct {
		URL         string `json:"url"`
		IncludeYAML *bool  `json:"include_yaml"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	body, contentType, err := fetchSubscriptionBody(ctx, req.URL)
	if err != nil {
		writeErr(w, 502, err.Error())
		return
	}
	res := parseSubscriptionText(string(body))
	if res.Note == "" && strings.Contains(strings.ToLower(contentType), "yaml") && res.Format != "clash" {
		res.Note = "구독이 YAML을 반환했지만 Clash 구조를 인식하지 못했습니다. URI 목록으로 파싱했습니다"
	}
	if req.IncludeYAML != nil && !*req.IncludeYAML {
		res.ClashYAML = ""
	}
	writeJSON(w, 200, res)
}
