package db

// 漏洞类别(vulnclass)标准枚举与归一。
// 背景:模型上报的 vulnclass 是自由文本,同一漏洞类出现 SQLi/SQL注入/sql_injection
// 等十几种写法,聚合视图与指纹去重都被同义词稀释。这里定义一份稳定白名单 +
// 别名归一表,在写入层(RecordFindingTx/add_goal)把变体折到标准类别;
// 白名单之外的输入保留原值(不销毁信息),聚合时同值自然折叠。

import "strings"

// VulnClassList 标准类别白名单(给提示词引导模型用,顺序即报告展示顺序)。
var VulnClassList = []string{
	"주입", // SQL/命令/LDAP/XPath/模板注入等
	"XSS",
	"권한 없는 접근", // 越权/IDOR/broken access control
	"약한 비밀번호",  // 默认凭据/简单密码
	"임의 파일 업로드",
	"임의 파일 읽기", // 路径穿越/LFI/任意下载
	"역직렬화",
	"RCE", // 远程代码/命令执行
	"SSRF",
	"XXE",
	"정보 유출", // 敏感信息/源码/备份/目录列表
	"권한 상승", // 本地提权
	"인증 우회",
	"로직 취약점", // 支付/验证码/竞态等业务逻辑
	"서비스 거부",
	"중간자 공격",  // 明文传输/弱加密/证书问题
	"알려진 취약점", // CVE/NDay 命中,具体编号放 name
	"설정 오류",   // CORS/服务错误配置等
	"기타",
}

// vulnClassAliases 变体→标准类别。键一律小写、去空格去连字符后匹配;
// 未命中的输入原样保留(TrimSpace),让新类别也能自洽存在。
var vulnClassAliases = map[string]string{
	// 注入
	"sqli": "주입", "sql注入": "주입", "sql_injection": "주입", "sql injection": "주입",
	"sqlinjection": "주입", "commandinjection": "주입", "명령 주입": "주입", "ldap注入": "주입",
	"템플릿 주입": "주입", "ssti": "주입", "injection": "주입", "nosql注入": "주입",
	"xpath注入": "주입", "注入漏洞": "주입", "promptinjection": "주입",
	"cmdinjection": "주입",
	// XSS
	"xss": "XSS", "crosssitescripting": "XSS", "存储型xss": "XSS", "反射型xss": "XSS",
	"domxss": "XSS", "크로스 사이트 스크립팅": "XSS",
	// 未授权访问
	"idor": "권한 없는 접근", "권한 초과": "권한 없는 접근", "水平越权": "권한 없는 접근", "垂直越权": "권한 없는 접근",
	"권한 없음": "권한 없는 접근", "unauthorized": "권한 없는 접근", "unauthorizedaccess": "권한 없는 접근",
	"brokenaccesscontrol": "권한 없는 접근", "访问控制": "권한 없는 접근", "권한 우회": "권한 없는 접근",
	// 弱口令
	"weakpassword": "약한 비밀번호", "默认凭据": "약한 비밀번호", "defaultcredentials": "약한 비밀번호",
	"默认密码": "약한 비밀번호", "弱密码": "약한 비밀번호", "口令爆破": "약한 비밀번호", "bruteforce": "약한 비밀번호",
	// 文件上传
	"파일 업로드": "임의 파일 업로드", "任意文件上传漏洞": "임의 파일 업로드", "unrestrictedfileupload": "임의 파일 업로드",
	"fileupload": "임의 파일 업로드", "上传漏洞": "임의 파일 업로드", "webshell": "임의 파일 업로드",
	// 文件读取
	"lfi": "임의 파일 읽기", "경로 순회": "임의 파일 읽기", "目录穿越": "임의 파일 읽기", "pathtraversal": "임의 파일 읽기",
	"任意文件下载": "임의 파일 읽기", "任意文件包含": "임의 파일 읽기", "파일 포함": "임의 파일 읽기",
	"fileread": "임의 파일 읽기", "localfileinclusion": "임의 파일 읽기",
	// 反序列化
	"deserialization": "역직렬화", "反序列化漏洞": "역직렬화", "java反序列化": "역직렬화",
	"insecuredeserialization": "역직렬화",
	// RCE
	"rce": "RCE", "remotecodeexecution": "RCE", "원격 코드 실행": "RCE", "远程命令执行": "RCE",
	"명령 실행": "RCE", "코드 실행": "RCE", "命令注入漏洞": "RCE", "oscommandinjection": "RCE",
	// SSRF
	"ssrf": "SSRF", "serversiderequestforgery": "SSRF", "서버 측 요청 위조": "SSRF",
	// XXE
	"xxe": "XXE", "xmlexternalentity": "XXE", "xml实体注入": "XXE",
	// 信息泄露
	"informationdisclosure": "정보 유출", "민감 정보 유출": "정보 유출", "信息泄漏": "정보 유출",
	"源码泄露": "정보 유출", "备份文件": "정보 유출", "目录列表": "정보 유출", "directorylisting": "정보 유출",
	"堆栈泄露": "정보 유출", "debug信息泄露": "정보 유출", "유출": "정보 유출",
	// 权限提升
	"권한 상승": "권한 상승", "privesc": "권한 상승", "privilegeescalation": "권한 상승",
	"本地提权": "권한 상승", "提权漏洞": "권한 상승",
	// 认证绕过
	"authbypass": "인증 우회", "authenticationbypass": "인증 우회", "登陆绕过": "인증 우회",
	"登录绕过": "인증 우회", "身份认证绕过": "인증 우회",
	// 逻辑漏洞
	"业务逻辑": "로직 취약점", "businesslogic": "로직 취약점", "支付逻辑": "로직 취약점",
	"验证码绕过": "로직 취약점", "逻辑缺陷": "로직 취약점", "重放攻击": "로직 취약점", "竞态": "로직 취약점",
	// 拒绝服务
	"dos": "서비스 거부", "ddos": "서비스 거부", "denialofservice": "서비스 거부", "慢速攻击": "서비스 거부",
	// 中间人劫持
	"mitm": "중간자 공격", "中间人攻击": "중간자 공격", "明文传输": "중간자 공격", "弱加密": "중간자 공격",
	"证书问题": "중간자 공격", "https降级": "중간자 공격", "arp欺骗": "중간자 공격",
	// 已知漏洞
	"cve": "알려진 취약점", "nday": "알려진 취약점", "knownvulnerability": "알려진 취약점",
	"永恒之蓝": "알려진 취약점", "历史漏洞": "알려진 취약점", "组件漏洞": "알려진 취약점",
	// 配置错误
	"misconfiguration": "설정 오류", "错误配置": "설정 오류", "cors": "설정 오류",
	"安全配置": "설정 오류", "服务配置": "설정 오류",
	// 其他
	"other": "기타", "uncategorized": "기타", "未知": "기타",
}

// chineseVulnAliases 兼容历史中文值（DB 旧数据、旧提示词输出）→ 韩文标准类别。
var chineseVulnAliases = map[string]string{
	"注入": "주입", "未授权访问": "권한 없는 접근", "弱口令": "약한 비밀번호",
	"任意文件上传": "임의 파일 업로드", "任意文件读取": "임의 파일 읽기", "反序列化": "역직렬화",
	"信息泄露": "정보 유출", "权限提升": "권한 상승", "认证绕过": "인증 우회",
	"逻辑漏洞": "로직 취약점", "拒绝服务": "서비스 거부", "中间人劫持": "중간자 공격",
	"已知漏洞": "알려진 취약점", "配置错误": "설정 오류", "其他": "기타",
}

// NormalizeVulnClass 把上报的漏洞类别归一到标准枚举:
// 大小写/空白/连字符不敏感;命中别名表→标准类别;未命中→TrimSpace 原值保留。
// 空串归一后仍是空串(上游校验必填)。
func NormalizeVulnClass(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return s
	}
	key := strings.ToLower(strings.NewReplacer("-", "", "_", "", " ", "", "　", "").Replace(s))
	if v, ok := chineseVulnAliases[s]; ok {
		return v
	}
	if v, ok := vulnClassAliases[key]; ok {
		return v
	}
	// CVE/MS 编号当类别写 → 已知漏洞(具体编号进 name 才是正道,但不销毁这类输入的归类)
	if strings.HasPrefix(key, "cve") || strings.HasPrefix(key, "ms") && isDigits(key[2:]) {
		return "알려진 취약점"
	}
	// 白名单成员本身(含大小写变体如 "xss"/"RCE"/"주입")直接回标准写法
	for _, c := range VulnClassList {
		if strings.EqualFold(c, s) {
			return c
		}
	}
	return s
}

// VulnClassPromptText 提示词用白名单文本(schema description 引用,单一出处)。
func VulnClassPromptText() string {
	return strings.Join(VulnClassList, "/")
}

// isDigits 纯数字判断(CVE/MS 编号前缀归一用)。
func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}
