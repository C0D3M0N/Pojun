package db

// 취약점 분류(vulnclass) 표준 열거와 정규화.
// 배경: 모델이 보고한 vulnclass는 자유 텍스트라 같은 취약점 클래스가 SQLi/SQL 삽입/sql_injection으로 나타남
// 등 십여 가지 표기법 때문에 집계 뷰와 지문 중복 제거가 동의어에 희석됩니다. 여기서 안정적인 화이트리스트 +를 정의합니다
// 별칭 정규화 표, 쓰기 계층(RecordFindingTx/add_goal)에서 변형을 표준 범주로 접습니다;
// 화이트리스트 밖 입력은 원값 유지(정보 손실 없음), 집계 시 같은 값은 자연스럽게 접힘.

import "strings"

// VulnClassList 표준 범주 허용 목록(프롬프트로 모델을 유도하는 용도, 순서가 곧 보고서 표시 순서).
var VulnClassList = []string{
	"주입", // SQL/명령/LDAP/XPath/템플릿 주입 등
	"XSS",
	"권한 없는 접근", // 권한 초과/IDOR/접근 제어 결함
	"약한 비밀번호",  // 기본 자격 증명/간단한 비밀번호
	"임의 파일 업로드",
	"임의 파일 읽기", // 경로 순회/LFI/임의 다운로드
	"역직렬화",
	"RCE", // 원격 코드/명령 실행
	"SSRF",
	"XXE",
	"정보 유출", // 민감 정보/소스 코드/백업/디렉터리 목록
	"권한 상승", // 로컬 권한 상승
	"인증 우회",
	"로직 취약점", // 결제/인증번호/경쟁 상태 등 비즈니스 로직
	"서비스 거부",
	"중간자 공격",  // 평문 전송/취약한 암호화/인증서 문제
	"알려진 취약점", // CVE/NDay 적중, 구체 번호는 name에 둠
	"설정 오류",   // CORS/서비스 오설정 등
	"기타",
}

// vulnClassAliases 변형→표준 카테고리. 키는 모두 소문자로, 공백과 하이픈을 제거한 뒤 매칭합니다;
// 매칭되지 않은 입력은 그대로 유지하고(TrimSpace), 새 범주도 일관되게 존재할 수 있게 한다.
var vulnClassAliases = map[string]string{
	// 주입
	"sqli": "주입", "sql注入": "주입", "sql_injection": "주입", "sql injection": "주입",
	"sqlinjection": "주입", "commandinjection": "주입", "명령 주입": "주입", "ldap注入": "주입",
	"템플릿 주입": "주입", "ssti": "주입", "injection": "주입", "nosql注入": "주입",
	"xpath注入": "주입", "注入漏洞": "주입", "promptinjection": "주입",
	"cmdinjection": "주입",
	// XSS
	"xss": "XSS", "crosssitescripting": "XSS", "存储型xss": "XSS", "反射型xss": "XSS",
	"domxss": "XSS", "크로스 사이트 스크립팅": "XSS",
	// 권한 없는 접근
	"idor": "권한 없는 접근", "권한 초과": "권한 없는 접근", "水平越权": "권한 없는 접근", "垂直越权": "권한 없는 접근",
	"권한 없음": "권한 없는 접근", "unauthorized": "권한 없는 접근", "unauthorizedaccess": "권한 없는 접근",
	"brokenaccesscontrol": "권한 없는 접근", "访问控制": "권한 없는 접근", "권한 우회": "권한 없는 접근",
	// 약한 비밀번호
	"weakpassword": "약한 비밀번호", "默认凭据": "약한 비밀번호", "defaultcredentials": "약한 비밀번호",
	"默认密码": "약한 비밀번호", "弱密码": "약한 비밀번호", "口令爆破": "약한 비밀번호", "bruteforce": "약한 비밀번호",
	// 파일 업로드
	"파일 업로드": "임의 파일 업로드", "任意文件上传漏洞": "임의 파일 업로드", "unrestrictedfileupload": "임의 파일 업로드",
	"fileupload": "임의 파일 업로드", "上传漏洞": "임의 파일 업로드", "webshell": "임의 파일 업로드",
	// 파일 읽기
	"lfi": "임의 파일 읽기", "경로 순회": "임의 파일 읽기", "目录穿越": "임의 파일 읽기", "pathtraversal": "임의 파일 읽기",
	"任意文件下载": "임의 파일 읽기", "任意文件包含": "임의 파일 읽기", "파일 포함": "임의 파일 읽기",
	"fileread": "임의 파일 읽기", "localfileinclusion": "임의 파일 읽기",
	// 역직렬화
	"deserialization": "역직렬화", "反序列化漏洞": "역직렬화", "java反序列化": "역직렬화",
	"insecuredeserialization": "역직렬화",
	// RCE
	"rce": "RCE", "remotecodeexecution": "RCE", "원격 코드 실행": "RCE", "远程命令执行": "RCE",
	"명령 실행": "RCE", "코드 실행": "RCE", "命令注入漏洞": "RCE", "oscommandinjection": "RCE",
	// SSRF
	"ssrf": "SSRF", "serversiderequestforgery": "SSRF", "서버 측 요청 위조": "SSRF",
	// XXE
	"xxe": "XXE", "xmlexternalentity": "XXE", "xml实体注入": "XXE",
	// 정보 유출
	"informationdisclosure": "정보 유출", "민감 정보 유출": "정보 유출", "信息泄漏": "정보 유출",
	"源码泄露": "정보 유출", "备份文件": "정보 유출", "目录列表": "정보 유출", "directorylisting": "정보 유출",
	"堆栈泄露": "정보 유출", "debug信息泄露": "정보 유출", "유출": "정보 유출",
	// 권한 상승
	"권한 상승": "권한 상승", "privesc": "권한 상승", "privilegeescalation": "권한 상승",
	"本地提权": "권한 상승", "提权漏洞": "권한 상승",
	// 인증 우회
	"authbypass": "인증 우회", "authenticationbypass": "인증 우회", "登陆绕过": "인증 우회",
	"登录绕过": "인증 우회", "身份认证绕过": "인증 우회",
	// 논리 취약점
	"业务逻辑": "로직 취약점", "businesslogic": "로직 취약점", "支付逻辑": "로직 취약점",
	"验证码绕过": "로직 취약점", "逻辑缺陷": "로직 취약점", "重放攻击": "로직 취약점", "竞态": "로직 취약점",
	// 서비스 거부
	"dos": "서비스 거부", "ddos": "서비스 거부", "denialofservice": "서비스 거부", "慢速攻击": "서비스 거부",
	// 중간자 가로채기
	"mitm": "중간자 공격", "中间人攻击": "중간자 공격", "明文传输": "중간자 공격", "弱加密": "중간자 공격",
	"证书问题": "중간자 공격", "https降级": "중간자 공격", "arp欺骗": "중간자 공격",
	// 알려진 취약점
	"cve": "알려진 취약점", "nday": "알려진 취약점", "knownvulnerability": "알려진 취약점",
	"永恒之蓝": "알려진 취약점", "历史漏洞": "알려진 취약점", "组件漏洞": "알려진 취약점",
	// 설정 오류
	"misconfiguration": "설정 오류", "错误配置": "설정 오류", "cors": "설정 오류",
	"安全配置": "설정 오류", "服务配置": "설정 오류",
	// 기타
	"other": "기타", "uncategorized": "기타", "未知": "기타",
}

// chineseVulnAliases는 과거 중국어 값(DB 구 데이터, 이전 프롬프트 출력)을 → 한국어 표준 카테고리로 호환합니다.
var chineseVulnAliases = map[string]string{
	"注入": "주입", "未授权访问": "권한 없는 접근", "弱口令": "약한 비밀번호",
	"任意文件上传": "임의 파일 업로드", "任意文件读取": "임의 파일 읽기", "反序列化": "역직렬화",
	"信息泄露": "정보 유출", "权限提升": "권한 상승", "认证绕过": "인증 우회",
	"逻辑漏洞": "로직 취약점", "拒绝服务": "서비스 거부", "中间人劫持": "중간자 공격",
	"已知漏洞": "알려진 취약점", "配置错误": "설정 오류", "其他": "기타",
}

// NormalizeVulnClass는 보고된 취약점 클래스를 표준 열거형으로 정규화합니다:
// 대소문자/공백/하이픈 미구분; 별칭 표에 매칭→표준 카테고리; 미매칭→TrimSpace 원값 유지.
// 빈 문자열을 정규화해도 여전히 빈 문자열입니다(업스트림 검증은 필수).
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
	// CVE/MS 번호를 범주로 작성 → 알려진 취약점(구체 번호는 name에 넣는 게 정석이지만 이런 입력의 분류를 없애지는 않음)
	if strings.HasPrefix(key, "cve") || strings.HasPrefix(key, "ms") && isDigits(key[2:]) {
		return "알려진 취약점"
	}
	// 화이트리스트 멤버 자체(대소문자 변형 포함, 예: "xss"/"RCE"/"주입")는 표준 표기로 바로 반환합니다.
	for _, c := range VulnClassList {
		if strings.EqualFold(c, s) {
			return c
		}
	}
	return s
}

// VulnClassPromptText 프롬프트는 화이트리스트 텍스트를 사용한다(schema description 참조, 단일 출처).
func VulnClassPromptText() string {
	return strings.Join(VulnClassList, "/")
}

// isDigits 순수 숫자 판별(CVE/MS 번호 접두사 정규화용).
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
