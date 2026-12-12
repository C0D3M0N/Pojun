package db

import (
	"strings"
	"testing"
)

// cidr는 침투에서 가장 빈번한 자산 조회('이 서브넷에 어떤 호스트가 있는가')입니다. 기존 DSL에는 이것이 없었습니다,
// agent는 `ip >= 10.0.0.0`만 시도할 수 있지만, ip는 문자열 필드라 비교 연산자를 지원하지 않습니다—
// 실측 24회 '문자열 필드 ip는 연산자 >=를 지원하지 않음' + 11회 구문 오류, 전부 이 하나의
// 기능 부재가 어쩔 수 없이 만들어낸 것입니다.
func TestValidateDSLAcceptsCidr(t *testing.T) {
	for _, ok := range []string{
		"cidr=10.10.0.0/16",
		"cidr==192.168.1.0/24",
		"cidr=10.0.0.0/8 AND port==443",
		"cidr=10.0.0.0/8 OR cidr=172.16.0.0/12",
	} {
		if err := ValidateDSL(ok); err != nil {
			t.Errorf("ValidateDSL(%q) 应通过: %v", ok, err)
		}
	}
}

// cidr 값은 네트워크 대역이어야 하며, 단일 IP나 깨진 문자열이면 안 됨.
func TestValidateDSLRejectsBadCidr(t *testing.T) {
	for _, bad := range []string{
		"cidr=192.0.2.17",      // 단일 IP, 네트워크 대역 아님
		"cidr=not-a-network",   // 글자 깨짐
		"cidr=10.10.0.0/16/24", // 문단 하나 더
	} {
		if err := ValidateDSL(bad); err == nil {
			t.Errorf("ValidateDSL(%q) 应报错", bad)
		}
	}
}

// cidr로 생성된 SQL은 inet 포함 연산(>>=)을 사용해야 하며, IP가 아닌 ip 값에도 안전해야 합니다
// (try_inet는 22P02를 던지는 대신 NULL을 반환합니다).
func TestBuildDSLWhereCidrUsesInetContainment(t *testing.T) {
	node, err := ParseDSL("cidr=10.10.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "try_inet(ip)") || !strings.Contains(where, ">>=") {
		t.Errorf("where=%q 应当用 try_inet(ip) >>= 网段", where)
	}
	if len(args) != 1 || args[0] != "10.10.0.0/16" {
		t.Errorf("args=%v 应当只有一个网段参数", args)
	}
}

// cidr != 의 의미: 네트워크 대역에 속하지 않는 모든 것(NUL도 포함, ip가 호스트명일 수 있으므로).
func TestBuildDSLWhereCidrNotEqual(t *testing.T) {
	node, err := ParseDSL("cidr!=10.10.0.0/16")
	if err != nil {
		t.Fatal(err)
	}
	where, _, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(where, "NOT") {
		t.Errorf("where=%q 应当带 NOT", where)
	}
}
