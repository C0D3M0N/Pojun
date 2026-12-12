package egress

// iptables REDIRECT 규칙 생성(크로스 플랫폼 순수 함수, Windows에서 테스트 가능).
// 규칙의 실제 적용/정리(exec iptables)는 Linux에서만 존재합니다(tproxy_linux.go),
// Transparent.Open/Close가 tproxySupported 가드 아래에서 호출함.

import (
	"net"
	"net/url"
	"strings"
)

// IPTablesRule은 하나의 iptables 규칙입니다 (생성, 적용, 정리 세 가지 용도).
type IPTablesRule struct {
	Table string   // nat
	Chain string   // OUTPUT / POJUN_TPROXY
	Args  []string // 예: {"-p","tcp","-j","REDIRECT","--to-ports","1081"}
}

// buildRedirectRules는 날 TCP와 UDP/53을 투명 프록시로 강제 가로채는 nat 규칙 그룹을 생성합니다.
// 규칙은 자체 구축 체인 POJUN_TPROXY에 들어가며(OUTPUT의 나머지 규칙을 오염시키지 않음), 애플리케이션 함수가 삽입합니다
// OUTPUT 1번째 위치(Docker 등 자체 규칙보다 먼저 실행).
//
// 루프 방지 설계(3계층):
//  1. 루프백 및 면제 대역 RETURN——플랫폼 자체와 사용자 지정 내부망 대상의 직접 연결은 영향 없음;
//  2. 업스트림 호스트 RETURN — 프록시 체인 다이얼은 자기 자신에게 절대 도달하지 못한다(업스트림이 리터럴 IP일 때);
//  3. 폴백: 규칙이 누락되어도 투명 리스너의 Drop 루프 감지가 업스트림을 가리키는 연결을 버린다.
func buildRedirectRules(cfg TransparentConfig) []IPTablesRule {
	rules := []IPTablesRule{
		{Table: "nat", Chain: "POJUN_TPROXY", Args: []string{"-d", "127.0.0.0/8", "-j", "RETURN"}},
	}
	for _, cidr := range cfg.ExcludeCIDRs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}
		rules = append(rules, IPTablesRule{Table: "nat", Chain: "POJUN_TPROXY", Args: []string{"-d", cidr, "-j", "RETURN"}})
	}
	if ip := upstreamHostIP(cfg.Upstream); ip != nil {
		rules = append(rules, IPTablesRule{Table: "nat", Chain: "POJUN_TPROXY", Args: []string{"-d", ip.String(), "-j", "RETURN"}})
	}
	// 원시 TCP (nmap 반개방 SYN 포함) → 투명 TCP 리스닝.
	rules = append(rules, IPTablesRule{Table: "nat", Chain: "POJUN_TPROXY", Args: []string{"-p", "tcp", "-j", "REDIRECT", "--to-ports", portOf(cfg.ListenTCP)}})
	// DNS(UDP 53) → 로컬 DNS 포워더(포워더가 다시 프록시 체인을 거쳐 TCP DNS로 원격 해석).
	rules = append(rules, IPTablesRule{Table: "nat", Chain: "POJUN_TPROXY", Args: []string{"-p", "udp", "--dport", "53", "-j", "REDIRECT", "--to-ports", portOf(cfg.ListenDNS)}})
	return rules
}

// portOf는 host:port에서 포트를 추출합니다(파싱 실패 시 원본 문자열을 반환해 iptables가 읽을 수 있는 오류를 내도록 함).
func portOf(addr string) string {
	_, p, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return strings.TrimSpace(addr)
	}
	return p
}

// upstreamHostIP는 업스트림 구성에서 리터럴 IP 호스트를 가져옵니다(socks5://10.0.0.1:7890 또는
// 맨 10.0.0.1:7890); 도메인/키워드(예: "mihomo")는 nil을 반환—정적 규칙으로는 예외 불가
// 때, 루프 방지는 투명 리스너의 Drop 루프 감지에 맡깁니다.
func upstreamHostIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	hostPort := raw
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		hostPort = u.Host
	}
	host, _, err := net.SplitHostPort(hostPort)
	if err != nil {
		return nil
	}
	return net.ParseIP(strings.Trim(host, "[]"))
}
