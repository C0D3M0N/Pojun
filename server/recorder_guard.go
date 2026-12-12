package server

// 녹화 프록시 자기 루프 방지(내부 565570fe 이식): 프록시 풀 항목/전역 프록시/mihomo 포트가 만약
// 녹화 프록시 자신을 가리키면 「녹화 프록시 → 자기 자신」 요청 루프가 생겨 502 / 녹화 불가로 나타납니다
// 트래픽. 저장과 시작 두 경로 모두 이 구성을 거부합니다.

import (
	"net"
	"net/url"
	"strings"
)

// proxyHostPort는 프록시 주소를 «소문자 호스트:포트»로 정규화하고, 맨 host:port는 http로 보완합니다.
// '녹화 프록시 자체를 가리키는지' 비교에만 사용하며, 전체 검증은 수행하지 않습니다.
func proxyHostPort(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", false
	}
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "", false
	}
	host := strings.ToLower(u.Hostname())
	if host == "localhost" || host == "::1" {
		host = "127.0.0.1"
	}
	port := u.Port()
	if port == "" {
		if strings.EqualFold(u.Scheme, "https") {
			port = "443"
		} else {
			port = "80"
		}
	}
	return host + ":" + port, true
}

// sameProxyEndpoint는 a, b가 동일한 로컬 루프백 host:port를 가리키는지 판단합니다.
// 레코딩 프록시는 로컬 루프백에서 수신합니다. 풀 항목 또는 전역 프록시를 자기 자신으로 지정하면 요청 루프가 발생합니다.
// (기록 프록시 → 자신), 502 / 트래픽 기록 불가로 나타남.
func sameProxyEndpoint(a, b string) bool {
	ha, oka := proxyHostPort(a)
	hb, okb := proxyHostPort(b)
	if !oka || !okb || ha != hb {
		return false
	}
	host, _, err := net.SplitHostPort(ha)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// proxyLoopsToRecorder reports whether raw points at the recording proxy itself.
func (s *Server) proxyLoopsToRecorder(raw string) bool {
	if s == nil || s.m == nil {
		return false
	}
	rec := s.m.RecorderAddr()
	return rec != "" && sameProxyEndpoint(raw, rec)
}
