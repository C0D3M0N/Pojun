package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/db"
	"os"
	"path/filepath"
)

// 자격 증명 재사용 도구: 「자산에 이미 등록된 자격 증명」을 「바로 실행 가능한 인증 요청」으로 바꿉니다.
//
// ## 왜 필요한가
//
// 자산 테이블에 `auth` 필드가 있습니다(username / password / token / type / description),
// `list_assets`로도 읽을 수 있음. 하지만 **읽어낸 것은 텍스트일 뿐** — 모델이 어느 자격 증명인지 스스로 판단해야
// 어느 사이트에 해당하는지, 계정 비밀번호인지 token인지, Cookie에 넣을지 Authorization 헤더에 넣을지,
// 그다음 curl 을 직접 작성합니다. 형식이 한 군데라도 틀리면(`token` 을 `Cookie: token=xxx` 에 넣어야 하는지 아니면
// `Authorization: Bearer xxx`) 요청이 401이면 모델이 '자격 증명 무효'로 오판합니다.
//
// 그리고 수평 테스트에서 **권한 우회 탐색의 전제는 바로 「두 개의 신원」**입니다: A의 자격 증명을 획득해 B의 객체에 접근하는 것.
// 이 도구가 없으면 모델은 자격 증명 문자열을 수작업으로 옮겨야 해서 오류가 나기 쉽고 증거도 남지 않는다.
//
// ## 설계 원칙
//
// **명령만 구성하고 직접 요청을 보내지 않음** — scan_with_nuclei와 같은 패턴. 명령은 Bash에 넘김
// 도구 실행이므로 트래픽 기록, 승인 통제, 감사가 모두 자동 적용된다. 플랫폼이 직접 요청을 보내면 우회한다
// 전체 통제 체인.
//
// **자격 증명 값은 기본적으로 반환되지 않습니다**. 도구가 반환하는 것은 **실행 가능한 명령**이며, 자격 증명 자체는 셸 변수의
// 형태로 명령에 나타나며(모델이 실행해야 하므로 볼 수 있음), 구조화된 반환에는 나타나지 않습니다
// 필드에—자격 증명이 fact/보고서/그래프에 기록되지 않도록 한다.
//
// **추측하지 않고 보완하지 않음**: 자산에 없는 자격 증명은 도구가 생성하거나 사용자에게 추측을 요구하지 않고, 사실대로만 말합니다
// 「이 자산에는 등록된 자격 증명이 없습니다」.

// authEntry는 자산의 자격 증명 레코드 하나이다(구조는 db.Asset.Auth와 일치).
type authEntry struct {
	Type        string `json:"type"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Token       string `json:"token"`
	Description string `json:"description"`
}

// authRequest는 인증이 포함된 요청 명령을 하나 조립합니다.
func (t *ToolSet) authRequest() actool.CoreTool {
	return readTool(
		"auth_request",
		"【자산에 등록된 자격 증명】으로 인증된 HTTP 요청 명령을 만들어 Bash로 실행"+
			"（이 도구는 명령만 구성하고 실행하지 않습니다）。\n"+
			"시나리오: 측면 테스트와 권한 초과 검증 — 하나의 신원을 가진 상태에서 **다른** 신원(자산에 등록된)을 사용해야 함"+
			"동일한 리소스에 접근하여 대조하거나, 이미 발견한 token을 재사용해 세션이 아직 유효한지 검증합니다.\n"+
			"asset_id(자격 증명이 등록된 자산) + url(접근할 주소) + 선택적 method/를 입력하세요"+
			"body/header/auth_index(어떤 자격 증명을 사용하는지).\n"+
			"반환되는 것은 Bash에 바로 붙여 실행할 수 있는 curl 명령입니다. **명령에는 평문 자격 증명이 포함되어 있습니다**—실행 후에는 ...하지 마십시오"+
			"명령 원문을 fact 또는 보고서에 기록하세요（자격 증명은 「자산#123의 token」으로 지칭하면 됩니다）。\n"+
			"자격 증명이 없는 자산은 '미등록 자격 증명'으로 명확히 보고하며, 임의로 추측하지 않습니다.",
		obj(map[string]any{
			"asset_id":   intp("자격 증명이 등록된 자산(list_assets에서 반환된 service 유형 자산 id)"),
			"url":        str("접근할 URL(절대 주소)"),
			"method":     str("HTTP 메서드, 기본값 GET"),
			"body":       str("요청 본문(선택, POST/PUT 등)"),
			"header":     str("추가 요청 헤더(선택, 형식 'Key: Value', 여러 줄은 \\n으로 구분)"),
			"auth_index": intp("해당 자산에서 사용할 자격 증명 순번(0부터 시작, 전달하지 않으면 첫 번째 사용 가능한 자격 증명 사용)"),
		}, "asset_id", "url"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if t.as == nil {
				return actool.Errorf("auth_request가 활성화되지 않음: AssetStore가 초기화되지 않았습니다"), nil
			}
			var a struct {
				AssetID   int64  `json:"asset_id"`
				URL       string `json:"url"`
				Method    string `json:"method"`
				Body      string `json:"body"`
				Header    string `json:"header"`
				AuthIndex int    `json:"auth_index"`
			}
			_ = json.Unmarshal(in, &a)
			if a.AssetID <= 0 {
				return actool.Errorf("asset_id는 양의 정수여야 합니다"), nil
			}
			if strings.TrimSpace(a.URL) == "" {
				return actool.Errorf("url은 비워 둘 수 없음"), nil
			}
			if !strings.HasPrefix(a.URL, "http://") && !strings.HasPrefix(a.URL, "https://") {
				return actool.Errorf("url은 절대 주소여야 합니다 (http:// 또는 https://로 시작)"), nil
			}

			// 자산 가져오기(이 작업 범위 내로 제한——다른 작업의 자격 증명을 가져올 수 없음).
			assets, err := t.as.GetByIDsInScope(t.taskID, []int64{a.AssetID})
			if err != nil {
				return actool.Errorf("자산 읽기 실패: " + err.Error()), nil
			}
			if len(assets) == 0 {
				return actool.Errorf(fmt.Sprintf("자산 %d은(는) 이 작업 범위에 없거나 존재하지 않습니다", a.AssetID)), nil
			}
			asset := assets[0]

			entries := parseAuthEntries(asset.Auth)
			if len(entries) == 0 {
				return actool.Errorf(fmt.Sprintf(
					"자산 %d에 등록된 자격 증명이 없습니다—먼저 인증 정보가 수집되었는지 확인하세요. 이 도구는 추측하거나 자격 증명을 생성하지 않습니다",
					a.AssetID)), nil
			}
			idx := a.AuthIndex
			if idx < 0 {
				// 감사 F1: 인덱스를 전달하지 않으면 첫 번째 【유효】 자격 증명을 선택합니다(기존 동작의 편의성 유지).
				first := -1
				for i, e := range entries {
					if e.valid() {
						first = i
						break
					}
				}
				if first < 0 {
					return actool.Errorf(fmt.Sprintf(
						"자산 %d에 유효한 자격 증명 항목이 없습니다(총 %d개 자리 표시자)", a.AssetID, len(entries))), nil
				}
				idx = first
			}
			if idx >= len(entries) {
				return actool.Errorf(fmt.Sprintf(
					"자산 %d에는 자격 증명이 %d개만 있어 auth_index=%d가 범위를 벗어났습니다", a.AssetID, len(entries), idx)), nil
			}
			entry := entries[idx]
			if !entry.valid() {
				return actool.Errorf(fmt.Sprintf(
					"자산 %d의 auth_index=%d는 유효한 자격 증명 항목이 아닙니다; 유효 인덱스: %s", a.AssetID, idx, validAuthIndices(entries))), nil
			}

			method := strings.ToUpper(strings.TrimSpace(a.Method))
			if method == "" {
				method = "GET"
			}
			cmd, err := buildAuthCurl(a.URL, method, a.Body, a.Header, entry)
			if err != nil {
				return actool.Errorf("명령 조립 실패: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"auth_kind":     authKind(entry),
				"auth_source":   fmt.Sprintf("자산 #%d의 %d번째 자격 증명", a.AssetID, idx),
				"note": "Bash 도구로 위 명령을 실행하세요. **명령에 평문 자격 증명이 포함되어 있습니다** — 명령 원문을 그대로 쓰지 마세요" +
					"fact/보고서에 기록하고, 「자산#<id>의 <유형> 자격 증명」으로 지칭한다. 401/403 응답은 설명한다" +
					"자격 증명 또는 인증 방식이 올바르지 않습니다. 자산의 다른 자격 증명으로 시도하세요(auth_index).",
			})
		},
	)
}

// parseAuthEntries는 자산의 auth 필드를 구조화된 자격 증명 목록으로 변환합니다.
//
// 자산의 auth는 []map[string]any입니다(키 이름이 고정되지 않았고, 과거에는 username/
// password/token/type/description). 여기서는 관대하게 파싱합니다: 인식하면 사용하고, 인식하지 못한
// 키는 무시되지만 **최소한 하나의 사용 가능한 필드**가 있어야 하나의 자격 증명으로 인정됩니다.
// parseAuthEntries는 자산 auth 배열을 [원래 배열과 길이가 같고 순서가 같은] 자격 증명 목록으로 변환한다.
//
// 감사 F1: 이전에는 빈 항목을 필터링하고 token을 우선 재정렬했습니다. list_assets가 모델에 보여주는 것은 원본입니다.
// 배열 순서이며, session_login/auth_request는 parseAuthEntries의 인덱스로 가져오므로 양쪽
// 불일치가 생기면 모델이 선택한 자격 증명과 실제 전송된 자격 증명이 달라집니다(자격 증명 무효 오판, 로그인 서킷 브레이커 오계산).
// 이제 원래 순서를 유지: 무효 항목은 0값으로 자리 표시하고, 호출자는 authEntry.valid()로 판별해 오류를 냅니다.
func parseAuthEntries(raw []map[string]any) []authEntry {
	out := make([]authEntry, 0, len(raw))
	for _, m := range raw {
		var e authEntry
		if m == nil {
			out = append(out, e)
			continue
		}
		for k, v := range m {
			s, _ := v.(string)
			s = strings.TrimSpace(s)
			switch strings.ToLower(k) {
			case "type", "kind", "auth_type":
				e.Type = s
			case "username", "user", "account", "login":
				e.Username = s
			case "password", "pass", "pwd":
				e.Password = s
			case "token", "session", "cookie", "jwt", "bearer":
				e.Token = s
			case "description", "desc", "note", "comment":
				e.Description = s
			}
		}
		out = append(out, e)
	}
	return out
}

// valid는 이 자격 증명에 사용 가능한 필드가 하나 이상 있는지 판단합니다.
func (e authEntry) valid() bool {
	return e.Username != "" || e.Password != "" || e.Token != ""
}

// validAuthIndices는 유효한 자격 증명의 인덱스 목록을 반환합니다(자산 auth 배열의 원래 인덱스와 일치).
// 오류 힌트가 모델이 다시 선택하도록 안내하는 데 사용됩니다.
func validAuthIndices(entries []authEntry) string {
	ids := make([]string, 0, len(entries))
	for i, e := range entries {
		if e.valid() {
			ids = append(ids, strconv.Itoa(i))
		}
	}
	return strings.Join(ids, ",")
}

// authKind는 이 자격 증명의 형태를 설명한다(반환 결과의 설명에 사용되며, 자격 증명 값은 포함하지 않는다).
func authKind(e authEntry) string {
	switch {
	case e.Token != "":
		if e.Type != "" {
			return e.Type + "(token)"
		}
		return "token"
	case e.Username != "" && e.Password != "":
		if e.Type != "" {
			return e.Type + "(계정 비밀번호)"
		}
		return "계정 비밀번호"
	case e.Username != "":
		return "사용자 이름만"
	default:
		return "알 수 없는 형태"
	}
}

// buildAuthCurl은 인증이 포함된 curl 명령 한 줄을 조립합니다.
//
// 인증 방식 선택:
//   - token이 있으면: 기본적으로 `Authorization: Bearer <token>`에 넣습니다. type에 다음이 있으면
//     "cookie"는 `Cookie: <token>`에 넣습니다(일부 시스템의 세션 값이 곧 cookie 값입니다).
//   - 계정과 비밀번호만 있는 경우: `-u user:pass` 사용(curl이 Basic/Digest/NTLM을 직접 협상).
//
// 이스케이프: 자격 증명과 URL 안의 따옴표, 백슬래시, $를 모두 처리해야 한다——자격 증명에 `'`나 `$`가 나타나는 것은
// 일반적인 형태(비밀번호 생성기에서 나온)라, 이스케이프하지 않은 명령은 잘못 실행됩니다.
func buildAuthCurl(rawURL, method, body, extraHeader string, e authEntry) (string, error) {
	// 모든 값은 작은따옴표로 감싸고 내부 작은따옴표를 이스케이프합니다(POSIX sh 표준 방식:
	// ' -> '\''）。이렇게 하면 자격 증명의 $ ` " \ 는 shell에서 해석되지 않는다.
	q := func(s string) string {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if method == "" {
		method = "GET"
	}
	parts := []string{"curl", "-sS", "-i", "--max-time", "20"}
	parts = append(parts, "-X", q(method))
	parts = append(parts, q(rawURL))

	if e.Token != "" {
		lowerType := strings.ToLower(e.Type)
		if strings.Contains(lowerType, "cookie") || strings.Contains(lowerType, "session") {
			parts = append(parts, "-H", q("Cookie: "+e.Token))
		} else if strings.Contains(lowerType, "basic") {
			parts = append(parts, "-u", q(e.Token))
		} else {
			parts = append(parts, "-H", q("Authorization: Bearer "+e.Token))
		}
	} else if e.Username != "" && e.Password != "" {
		parts = append(parts, "-u", q(e.Username+":"+e.Password))
	} else if e.Username != "" {
		parts = append(parts, "-u", q(e.Username))
	}

	// issue #52: header 값은 normalizeHeaderValue를 거칩니다(출력 가능 ASCII + @ 접두사 거부).
	if strings.TrimSpace(extraHeader) != "" {
		for _, line := range strings.Split(extraHeader, "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			if _, err := normalizeHeaderValue(line); err != nil {
				return "", fmt.Errorf("header 검증 실패: %v", err)
			}
			parts = append(parts, "-H", q(line))
		}
	}
	if strings.TrimSpace(body) != "" {
		parts = append(parts, "--data-raw", q(body))
	}
	return strings.Join(parts, " "), nil
}

// 컴파일 시 db 패키지 사용 확인(authEntry 필드가 db.Asset.Auth와 대응).
var _ = db.Asset{}

// sessionJarPath는 작업 수준 cookie jar 경로(tasks/<id>/shared/sessions/<name>.jar)를 반환합니다.
// 빈 runDir / 잘못된 세션 이름은 빈 문자열을 반환합니다. 여러 의도에서 동일한 태스크 디렉터리를 재사용하며, 한 번 로그인하면 여러 곳에서 사용할 수 있습니다.
// (레드팀 버전 v0.7.0과 동일한 구현으로, http_request/session_login과 함께 배포됩니다.)
func (t *ToolSet) sessionJarPath(name string) string {
	name = strings.TrimSpace(name)
	if name == "" || t.runDir == "" {
		return ""
	}
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return -1
	}, name)
	if clean == "" || len(clean) > 64 {
		return ""
	}
	root := filepath.Dir(t.runDir)
	if filepath.Base(root) == "shared" {
		root = filepath.Dir(root)
	}
	dir := filepath.Join(root, "shared", "sessions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	return filepath.Join(dir, clean+".jar")
}
