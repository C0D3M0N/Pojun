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

// 凭据复用工具：把「资产上已经登记的凭据」变成「可直接执行的带认证请求」。
//
// ## 为什么需要它
//
// 资产表有 `auth` 字段（username / password / token / type / description），
// `list_assets` 也能把它读出来。但**读出来只是文本**——模型要自己判断哪个凭据
// 对应哪个站点、是账号密码还是 token、该放 Cookie 还是 Authorization 头，
// 然后手写 curl。格式错一个地方（`token` 该放 `Cookie: token=xxx` 还是
// `Authorization: Bearer xxx`）请求就 401，模型会误判成「凭据无效」。
//
// 而横向测试里**越权挖掘的前提就是「两个身份」**：拿到 A 的凭据去访问 B 的对象。
// 没有这个工具，模型只能手工搬运凭据字符串，既容易错也留不下证据。
//
// ## 设计原则
//
// **只组命令，不自己发请求**——与 scan_with_nuclei 同一个模式。命令交给 Bash
// 工具执行，于是流量录制、审批管控、审计全部自动生效；平台自己发请求会绕过
// 整条管控链。
//
// **凭据值默认不返回**。工具返回的是**可执行的命令**，凭据本身以 shell 变量的
// 形式出现在命令里（模型看得到，因为它要执行），但不会出现在结构化返回的
// 字段里——避免凭据被写进 fact/报告/图谱。
//
// **不猜、不补全**：资产上没有的凭据，工具不生成、不提示用户去猜，只如实说
// 「这个资产没有登记凭据」。

// authEntry 是资产上一条凭据记录（结构与 db.Asset.Auth 一致）。
type authEntry struct {
	Type        string `json:"type"`
	Username    string `json:"username"`
	Password    string `json:"password"`
	Token       string `json:"token"`
	Description string `json:"description"`
}

// authRequest 组装一条带认证的请求命令。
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

			// 取资产（限定在本任务范围内——不能拿别的任务的凭据）。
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
				// 审计 F1：未传索引时选第一条【有效】凭据（保持旧行为的便利性）。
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

// parseAuthEntries 把资产上的 auth 字段转成结构化凭据列表。
//
// 资产上的 auth 是 []map[string]any（键名不固定，历史上用过 username/
// password/token/type/description）。这里做宽松解析：认得就用，不认得的
// 键忽略，但**至少要有一个可用字段**才算一条凭据。
// parseAuthEntries 把资产 auth 数组转成与【原数组等长同序】的凭据列表。
//
// 审计 F1：此前会过滤空条目并把 token 优先重排——list_assets 给模型看的是原始
// 数组顺序，而 session_login/auth_request 按 parseAuthEntries 的索引取用，两边
// 错位会让模型选中的凭据与实际发出的不一致（误判凭据无效、误计登录熔断）。
// 现在保持原序：无效条目以零值占位，调用方用 authEntry.valid() 判断并报错。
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

// valid 判断这条凭据是否至少有一个可用字段。
func (e authEntry) valid() bool {
	return e.Username != "" || e.Password != "" || e.Token != ""
}

// validAuthIndices 返回有效凭据的下标列表（与资产 auth 数组原始下标一致），
// 供错误提示引导模型改选。
func validAuthIndices(entries []authEntry) string {
	ids := make([]string, 0, len(entries))
	for i, e := range entries {
		if e.valid() {
			ids = append(ids, strconv.Itoa(i))
		}
	}
	return strings.Join(ids, ",")
}

// authKind 描述这条凭据的形态（用于返回结果里的说明，不含凭据值）。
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

// buildAuthCurl 组装一条带认证的 curl 命令。
//
// 认证方式的选择：
//   - 有 token：默认放 `Authorization: Bearer <token>`；若 type 里出现
//     "cookie" 则放 `Cookie: <token>`（有些系统的会话值就是 cookie 值）。
//   - 只有账号密码：用 `-u user:pass`（curl 自己去协商 Basic/Digest/NTLM）。
//
// 转义：凭据与 URL 里的引号、反斜杠、$ 都要处理——凭据里出现 `'` 或 `$` 是
// 常态（密码生成器出来的），不做转义命令会跑错。
func buildAuthCurl(rawURL, method, body, extraHeader string, e authEntry) (string, error) {
	// 全部值用单引号包裹并转义内部单引号（POSIX sh 的标准做法：
	// ' -> '\''）。这样凭据里的 $ ` " \ 都不会被 shell 解释。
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

	// issue #52：header 值过 normalizeHeaderValue（可打印 ASCII + 拒 @ 前缀）。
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

// 编译期确认 db 包被使用（authEntry 的字段与 db.Asset.Auth 对应）。
var _ = db.Asset{}

// sessionJarPath 返回任务级 cookie jar 路径（tasks/<id>/shared/sessions/<name>.jar）。
// 空 runDir / 非法会话名返回空串。跨意图复用同一任务目录，登录一次即可多处使用。
// （红队版 v0.7.0 同款实现，随 http_request/session_login 一并下放。）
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
