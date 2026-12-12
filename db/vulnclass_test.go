package db

import "testing"

func TestNormalizeVulnClass(t *testing.T) {
	cases := []struct{ in, want string }{
		// 별칭 표: 중/영 변형은 모두 표준 카테고리로 통합
		{"SQLi", "注入"}, {"sql_injection", "注入"}, {"SQL注入", "注入"},
		{"idor", "未授权访问"}, {"IDOR", "未授权访问"}, {"水平越权", "未授权访问"},
		{"WeakPassword", "弱口令"}, {"默认凭据", "弱口令"},
		{"path traversal", "任意文件读取"}, {"LFI", "任意文件读取"},
		{"RCE", "RCE"}, {"远程代码执行", "RCE"}, {"cmd_injection", "注入"},
		{"SSRF", "SSRF"}, {"永恒之蓝", "已知漏洞"}, {"CVE-2017-0144", "已知漏洞"},
		// 대소문자/공백/구분자 무시
		{"XSS", "XSS"}, {" xss ", "XSS"},
		// 화이트리스트 구성원은 원형 그대로(표준 표기법은 자기 자신으로)
		{"注入", "注入"}, {"未授权访问", "未授权访问"}, {"其他", "其他"},
		// 미스: TrimSpace 원본 값 유지(정보 파괴 없음)
		{"永恒蓝屏", "永恒蓝屏"}, {"自定义类别", "自定义类别"},
		// 비어 있음
		{"", ""}, {"  ", ""},
	}
	for _, c := range cases {
		if got := NormalizeVulnClass(c.in); got != c.want {
			t.Errorf("NormalizeVulnClass(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}
