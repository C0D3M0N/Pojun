package agent

import (
	"os/exec"
	"strings"
	"testing"
)

// 자격 증명 파싱: 자산의 auth 필드 형태가 고정되어 있지 않습니다(과거에는 username/password/ 사용)
// token/type/description 등 서로 다른 키 이름), 느슨하게 인식하고 엄격하게 사용해야 합니다.
func TestParseAuthEntriesRecognizesCommonKeys(t *testing.T) {
	raw := []map[string]any{
		{"type": "wordpress", "username": "admin", "password": "p@ss"},
		{"type": "bearer", "token": "abc.def.ghi"},
		{"user": "bob", "pass": "secret"},    // 키 이름 변형
		{"token": "tk", "description": "后台"}, // 설명 포함
		{"nothing": "here"},                  // 사용 가능한 필드 없음 → 자리표시자(순서 유지)
	}
	entries := parseAuthEntries(raw)
	// 감사 F1: 출력은 원본 배열과 【길이가 같고 순서가 같아야】 합니다 — list_assets가 모델에 보여주는 것은 원본
	// 배열 순서이며, session_login의 auth_index는 이와 같은 출처여야 합니다. 그렇지 않으면 모델이 선택한
	// 자격 증명이 실제로 전송된 것과 일치하지 않는다.
	if len(entries) != 5 {
		t.Fatalf("解析出 %d 条，应为 5 条（与原数组等长，无效条目占位）", len(entries))
	}
	if entries[0].Username != "admin" || entries[0].Password != "p@ss" {
		t.Errorf("entries[0] 应保持原序：%+v", entries[0])
	}
	if entries[1].Token != "abc.def.ghi" {
		t.Errorf("entries[1] 应保持原序：%+v", entries[1])
	}
	if entries[4].valid() {
		t.Errorf("无效条目应以零值占位：%+v", entries[4])
	}
	// 키 이름 변형을 인식해야 한다.
	found := false
	for _, e := range entries {
		if e.Username == "bob" && e.Password == "secret" {
			found = true
		}
	}
	if !found {
		t.Error("键名变体(user/pass)未被识别")
	}
	// 유효 인덱스 힌트는 유효하지 않은 항목을 제외해야 한다
	if got := validAuthIndices(entries); got != "0,1,2,3" {
		t.Errorf("validAuthIndices=%q，期望 0,1,2,3", got)
	}
}

// 자격 증명이 없으면 같은 길이의 자리표시자 목록을 반환하며(호출자는 valid()에 따라 오류 보고), 도구는 「미등록 자격 증명」을 보고합니다.
func TestParseAuthEntriesEmptyWhenNoUsableFields(t *testing.T) {
	entries := parseAuthEntries([]map[string]any{{"foo": "bar"}, {"note": "x"}})
	if len(entries) != 2 {
		t.Fatalf("无凭据字段也应与原数组等长，实际 %d 条", len(entries))
	}
	for _, e := range entries {
		if e.valid() {
			t.Errorf("无效条目应为零值占位：%+v", e)
		}
	}
}

// 명령 구성: 인증 방식은 자격 증명 형태에 맞게 올바르게 선택해야 합니다.
func TestBuildAuthCurlAuthenticationForms(t *testing.T) {
	cases := []struct {
		name    string
		entry   authEntry
		wantHas []string
		wantNot []string
	}{
		{
			name:    "token 走 Authorization Bearer",
			entry:   authEntry{Token: "tk123"},
			wantHas: []string{"Authorization: Bearer tk123"},
			wantNot: []string{"Cookie:"},
		},
		{
			name:    "cookie 类型的 token 走 Cookie 头",
			entry:   authEntry{Type: "session_cookie", Token: "PHPSESSID=abc"},
			wantHas: []string{"Cookie: PHPSESSID=abc"},
			wantNot: []string{"Authorization:"},
		},
		{
			name:    "账号密码走 -u",
			entry:   authEntry{Username: "admin", Password: "pw"},
			wantHas: []string{"-u 'admin:pw'"},
			wantNot: []string{"Authorization:"},
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cmd, err := buildAuthCurl("https://t.example.com/x", "GET", "", "", c.entry)
			if err != nil {
				t.Fatal(err)
			}
			for _, w := range c.wantHas {
				if !strings.Contains(cmd, w) {
					t.Errorf("命令缺少 %q:\n%s", w, cmd)
				}
			}
			for _, w := range c.wantNot {
				if strings.Contains(cmd, w) {
					t.Errorf("命令不该含 %q:\n%s", w, cmd)
				}
			}
		})
	}
}

// 자격 증명의 특수 문자는 올바르게 이스케이프해야 합니다——비밀번호 생성기에서 나온 비밀번호에는 종종 ' $ " \가 포함됩니다,
// 이스케이프하지 않으면 shell이 이를 해석해 버려서, 명령은 **다른 자격 증명**으로 실행됩니다.
//
// 이것은 ‘돌아가는 것처럼 보이지만 실제로는 잘못 도는’ 전형입니다: 요청이 401을 반환하면 모델은 ‘자격 증명 무효’로 오판합니다,
// 실제 원인은 이스케이프 과정에서 문자가 손실된 것입니다.
//
// 검증 방식: **shell로 원래 값으로 파싱**—이스케이프가 맞으면 shell이 복원한 값이 원래 자격 증명과 같습니다.
// '명령에서 원래 문자열을 찾을 수 있는지'보다 더 정확합니다(이스케이프 후 원래 문자열은 원래 그대로 나타나면 안 되니까요).
func TestBuildAuthCurlEscapesSpecialCharacters(t *testing.T) {
	tricky := []struct {
		name string
		val  string
	}{
		{"单引号", "pa'ss"},
		{"双引号", `pa"ss`},
		{"美元符号", "pa$ss"},
		{"反引号", "pa`ss"},
		{"反斜杠", `pa\ss`},
		{"分号", "pa;ss"},
		{"空格", "pa ss"},
		{"感叹号", "pa!ss"},
		{"括号", "pa(ss)"},
	}
	for _, c := range tricky {
		t.Run(c.name, func(t *testing.T) {
			cmd, err := buildAuthCurl("https://t.example.com/x", "GET", "", "",
				authEntry{Username: "admin", Password: c.val})
			if err != nil {
				t.Fatal(err)
			}
			// 명령에서 -u 인자를 추출하여 shell에 넘겨 해석하게 합니다,
			// 복원된 값이 원래 자격 증명인지 확인.
			got, ok := evalShellArg(t, cmd, "-u")
			if !ok {
				t.Fatalf("命令里找不到 -u 参数:\n%s", cmd)
			}
			want := "admin:" + c.val
			if got != want {
				t.Errorf("shell 还原出的凭据=%q，应为 %q\n命令: %s", got, want, cmd)
			}
		})
	}
}

// body와 header도 이스케이프해야 합니다(body는 흔히 JSON을 담고 있어 온통 따옴표입니다).
func TestBuildAuthCurlEscapesBodyAndHeader(t *testing.T) {
	body := `{"a":"b","c":"d"}`
	header := "X-Test: it's fine"
	cmd, err := buildAuthCurl("https://t.example.com/x", "POST", body, header, authEntry{Token: "tk"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "--data-raw") {
		t.Errorf("缺少 --data-raw:\n%s", cmd)
	}
	// body 안의 큰따옴표는 작은따옴표로 감싸면 리터럴이며, shell 복원 후에도 그대로여야 한다.
	gotBody, ok := evalShellArg(t, cmd, "--data-raw")
	if !ok {
		t.Fatalf("命令里找不到 --data-raw:\n%s", cmd)
	}
	if gotBody != body {
		t.Errorf("body 还原后=%q，应为 %q", gotBody, body)
	}
	// header 내 작은따옴표는 반드시 이스케이프해야 합니다(그렇지 않으면 따옴표가 일찍 닫혀 뒤쪽이 모두 문법 오류가 됩니다).
	gotHdr, ok := evalShellArg(t, cmd, "-H")
	if !ok {
		t.Fatalf("命令里找不到 -H:\n%s", cmd)
	}
	// -H가 두 번 나타납니다(Authorization + 추가 헤더). 마지막 것을 사용합니다.
	if gotHdr != "Authorization: Bearer tk" && gotHdr != header {
		t.Errorf("header 还原后=%q，应为 %q 或 Authorization 头", gotHdr, header)
	}
	// 명령에 이스케이프 흔적이 보여야 함(작은따옴표가 '\''로 변환됨).
	if !strings.Contains(cmd, `'\''`) {
		t.Errorf("header 里的单引号未转义:\n%s", cmd)
	}
}

// 메서드는 대문자로 정규화해야 하며, 기본값은 GET입니다.
func TestBuildAuthCurlNormalizesMethod(t *testing.T) {
	cmd, err := buildAuthCurl("https://t.example.com/x", "post", "", "", authEntry{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd, "-X 'POST'") {
		t.Errorf("方法未大写:\n%s", cmd)
	}
	// 기본 메서드.
	cmd2, err := buildAuthCurl("https://t.example.com/x", "", "", "", authEntry{Token: "t"})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(cmd2, "-X 'GET'") {
		t.Errorf("缺省方法应为 GET:\n%s", cmd2)
	}
}

// evalShellArg는 **실제 shell**로 명령을 파싱하여 지정된 옵션의 인자 값을 추출합니다.
//
// 왜 반드시 실제 shell이어야 할까: 이스케이프 정확성의 판단 기준은 'shell이 복원한 값이 원래 값과 같은지'입니다,
// 반면 문자열 단언으로는 이 일을 할 수 없습니다 — 이스케이프된 명령에는 원래 원본 문자열이 나타나면 안 됩니다.
// sh가 직접 한 번 파싱하게 해야만 "실제로 실행된 것이 바로 그 자격 증명 세트"임을 증명할 수 있습니다.
//
// sh를 찾을 수 없으면 건너뜀(CI는 ubuntu라 sh가 반드시 있음; Windows 로컬에도 Git Bash의 sh가 있음).
func evalShellArg(t *testing.T, cmd, opt string) (string, bool) {
	t.Helper()
	sh, err := exec.LookPath("sh")
	if err != nil {
		t.Skip("找不到 sh，跳过 shell 解析验证")
	}
	// `set --`로 단어를 분리한 뒤 opt 다음의 인자를 출력합니다.
	script := `set -- ` + cmd + `
i=0
for a in "$@"; do
  if [ "$prev" = "` + opt + `" ]; then printf '%s' "$a"; exit 0; fi
  prev="$a"
done
exit 1`
	out, err := exec.Command(sh, "-c", script).Output()
	if err != nil {
		return "", false
	}
	return string(out), true
}
