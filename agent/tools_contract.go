package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/intercept"
)

// API 契约枚举工具：从目标暴露的 OpenAPI/Swagger/Postman 契约文件里读出
// **接口清单**（路径、方法、参数、是否需要鉴权）。
//
// ## 为什么需要它
//
// 我们现在发现接口靠两条路：
//   - 爬虫（katana）——猜路径，漏掉前端没链到的接口；
//   - 前端 JS 静态/运行时分析（api-recon skill）——准，但依赖前端代码可读，
//     且只看得到「前端调了哪些」，看不到「后端支持哪些」。
//
// **契约文件是第三路，而且往往最准**：它直接回答「有哪些接口、哪些参数、
// 哪些方法、哪些要鉴权」。Strix（开源同类）就走这条路——直读
// OpenAPI/Swagger/Postman。
//
// 常见情形：目标有 `/swagger-ui/`、`/api-docs`、`/openapi.json`、
// `/v2/api-docs`（Swagger 2.0）、`/v3/api-docs`（OpenAPI 3）等。路径是
// **约定俗成**的，扫这几个就能覆盖大部分。
//
// ## 为什么解析在脚本里做
//
// 契约文件动辄几千行。原始内容进模型上下文既费 token 又容易看漏——
// 「漏掉一个带鉴权的接口」正好是越权挖掘最容易丢的地方。
// 解析后的清单是**结构化的、可枚举的**，这才是模型需要的。
//
// 但解析是纯本地计算（下载走 Bash → 走记录代理与审批管控；解析在本地跑）。
// 与 diff_responses 同一模式：脚本写在本次 run 的工作目录，命令交给 Bash。
//
// ## 边界
//
// 只做**读契约**（GET 契约文件）。不 fuzz、不改包、不发业务请求。
// 拿到清单后要不要打、怎么打，是后续的挖掘动作（vuln-hunting 的事）。

// apiContractTool 组装 API 契约枚举工具。
func (t *ToolSet) apiContractTool() actool.CoreTool {
	return readTool(
		"api_contract",
		"대상이 노출한 【API 계약 파일】에서 인터페이스 목록(경로, 메서드, 파라미터, 인증 필요 여부)을 읽어낸다.\n"+
			"사용법: base_url(대상 사이트 루트, 예: https://t.example.com)을 주면 도구가 일반적인 계약 경로를 탐지합니다"+
			"(/openapi.json, /swagger.json, /v3/api-docs, /api-docs 등)을 파싱하여 인터페이스 목록을 추출합니다.\n"+
			"**왜 할 가치가 있는가**: 크롤러가 경로를 추측하면 인터페이스를 놓치고, 프런트엔드 JS 분석은 '프런트엔드가 무엇을 호출했는지'만 볼 수 있습니다;"+
			"계약 파일은 「백엔드가 무엇을 지원하는지」를 직접 제시하므로 더 정확한 인터페이스 목록의 출처입니다.\n"+
			"출력: 각 엔드포인트의 path / method / 매개변수(필수 표시 포함) / 인증 필요 여부(security 필드),"+
			"그리고 「인증 표시가 있는 인터페이스」를 별도로 나열합니다——그것이 권한 초과 취약점 탐색에서 가장 먼저 봐야 할 부류입니다.\n"+
			"목록을 확보한 뒤, 이를 vuln-hunting의 방법론에 넘겨 권한 우회/열거 가능성/상태 머신 판단을 수행합니다.\n"+
			"**이 도구는 명령을 조합만 하고 실행하지 않습니다** (다운로드 요청은 기록 프록시와 승인 관리를 거칩니다).",
		obj(map[string]any{
			"base_url":   str("대상 사이트 루트 주소, 예: https://t.example.com(경로 없음)"),
			"paths":      str("사용자 지정 컨트랙트 경로(선택 사항), 쉼표로 구분; 지정하지 않으면 일반 경로를 탐색합니다"),
			"user_agent": str("사용자 정의 User-Agent(선택 사항; 생략하면 curl 기본 UA를 그대로 사용하며 동작은 변경되지 않음. User-Agent 헤더만 덮어쓰고 Accept/Accept-Language/Accept-Encoding 등 다른 헤더는 변경하지 않음; 한 번 주입하면 전체 리디렉션 체인에 적용됨; 인쇄 가능한 ASCII만 가능, ≤1024 바이트)"),
		}, "base_url"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				BaseURL   string `json:"base_url"`
				Paths     string `json:"paths"`
				UserAgent string `json:"user_agent"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("파라미터 파싱 실패: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}
			base := strings.TrimSpace(a.BaseURL)
			if base == "" {
				return actool.Errorf("base_url은 비워 둘 수 없습니다"), nil
			}
			if !strings.HasPrefix(base, "http://") && !strings.HasPrefix(base, "https://") {
				return actool.Errorf("base_url은 절대 주소여야 합니다(http:// 또는 https://로 시작)"), nil
			}
			base = strings.TrimRight(base, "/")

			// 解析脚本要落在本次 run 的工作目录（平台规约：中间产物不落 /tmp）。
			workDir := intercept.ReviewWorkingDirectory(ctx)
			if workDir == "" {
				return actool.Errorf("이번 run에 작업 디렉터리가 바인딩되지 않아 계약 파싱 스크립트를 작성할 수 없습니다—" +
					"대신 katana로 경로를 크롤링하거나 api-recon skill을 사용하세요"), nil
			}
			if err := os.MkdirAll(workDir, 0o755); err != nil {
				return actool.Errorf("작업 디렉터리 생성 실패: " + err.Error()), nil
			}
			scriptPath, err := WriteContractScript(workDir)
			if err != nil {
				return actool.Errorf("계약 파싱 스크립트 작성 실패: " + err.Error()), nil
			}
			paths := resolveContractPaths(a.Paths)
			cmd := buildContractCmd(base, paths, scriptPath, workDir, ua)
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"script_path":   scriptPath,
				"probing":       paths,
				"note": "Bash 도구로 위 명령을 실행하세요(컨트랙트 경로를 탐지하고 다운로드 및 파싱합니다). 출력은 JSON입니다:" +
					"찾은 계약 파일 경로 + 인터페이스 목록(path/method/파라미터/인증 필요 여부)." +
					"계약 파일을 찾지 못하는 것은 흔합니다(많은 사이트가 노출하지 않음) — 그러면 katana 크롤링 경로 또는 api-recon skill로 돌아가세요." +
					"**목록 자체는 취약점이 아니지만**, 권한 초과/열거 가능성 판단의 대상 목록입니다.",
			})
		},
	)
}

// contractPaths 是常见的 API 契约文件路径。
//
// 覆盖三大家族：
//   - OpenAPI 3：/openapi.json、/openapi.yaml、/v3/api-docs
//   - Swagger 2：/swagger.json、/v2/api-docs、/api-docs、/api/swagger.json
//   - Postman：/postman_collection.json
//
// 顺序有意义：先探 JSON（好解析），后探 YAML。
var contractPaths = []string{
	"/openapi.json",
	"/v3/api-docs",
	"/api-docs",
	"/swagger.json",
	"/v2/api-docs",
	"/api/swagger.json",
	"/api/openapi.json",
	"/docs/openapi.json",
	"/openapi.yaml",
	"/postman_collection.json",
}

// resolveContractPaths 处理自定义路径参数；为空时用默认清单。
func resolveContractPaths(custom string) []string {
	parts := strings.Split(custom, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		if !strings.HasPrefix(p, "/") {
			p = "/" + p
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return contractPaths
	}
	return out
}

// buildContractCmd 生成「探测 + 下载 + 解析」的命令。
//
// 流程：逐个路径 curl 探测（只看 200）→ 第一个命中的下载下来 → 交给解析脚本。
// 契约文件落在工作目录（不是 /tmp——平台规约）。
//
// ua 非空时只给探测用的 curl 追加 -A（不是 -H：-A 语义最窄，且没有 @file 读取）。
// uaArg 只能作为 Sprintf 的参数，不能拼进格式串——UA 里的 % 会被二次解释。
func buildContractCmd(base string, paths []string, scriptPath, workDir, ua string) string {
	quoted := make([]string, 0, len(paths))
	for _, p := range paths {
		quoted = append(quoted, quoteShell(base+p))
	}
	uaArg := ""
	if ua != "" {
		uaArg = " -A " + quoteShell(ua)
	}
	contractFile := filepath.Join(workDir, "api_contract.json")
	// 第一步：逐个探测，命中就下载到工作目录并停。
	probe := fmt.Sprintf(
		"for u in %s; do code=$(curl -sS%s -o %s -w '%%{http_code}' --max-time 20 \"$u\"); "+
			"if [ \"$code\" = \"200\" ]; then echo \"CONTRACT $u\"; break; fi; done",
		strings.Join(quoted, " "), uaArg, quoteShell(contractFile))
	// 第二步：交给解析脚本。
	return probe + " ; " + fmt.Sprintf("python3 %s %s", quoteShell(scriptPath), quoteShell(contractFile))
}

// contractScriptName 是契约解析脚本的文件名。
const contractScriptName = "api_contract.py"

// WriteContractScript 把契约解析脚本写到工作目录，返回脚本路径。
func WriteContractScript(dir string) (string, error) {
	path := filepath.Join(dir, contractScriptName)
	if err := os.WriteFile(path, []byte(contractScriptSource), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// contractScriptSource 是契约解析脚本的源码（纯标准库，无第三方依赖）。
//
// 输出结构：
//
//	{
//	  "contract": "https://t/openapi.json",   // 命中的契约文件（没找到则空）
//	  "found": true/false,
//	  "api_count": 12,                          // 接口总数
//	  "endpoints": [ {path, method, summary, auth_required, params:[{name,in,required}]} ],
//	  "auth_endpoints": [ ... ],                // 需要鉴权的那批（越权挖掘先看这批）
//	  "auth_schemes": ["bearer","apiKey"],     // 契约里声明的鉴权方式
//	}
//
// 为什么把「需要鉴权的接口」单列：越权/未授权挖掘的入口就是这批接口。
// 混在几百个接口里，模型大概率只看前几个。
const contractScriptSource = `#!/usr/bin/env python3
"""API 계약 파싱 (api_contract 도구의 실행 측).

사용법: api_contract.py <계약 파일>
OpenAPI 3 / Swagger 2.0(JSON) 지원; YAML은 파싱하지 않음(추가 의존성 필요),
Postman collection은 최대한 파싱.
JSON 출력: 매칭된 계약, 인터페이스 목록, 인증이 필요한 인터페이스.
"""
import json, sys


def load(path):
    try:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", "replace")
    except OSError:
        return ""


def params_of(op):
    """한 작업의 파라미터 목록을 가져온다 (OpenAPI3: parameters + requestBody; Swagger2: parameters)."""
    out = []
    for p in (op.get("parameters") or []):
        name = p.get("name")
        if not name:
            continue
        sch = p.get("schema") or {}
        out.append({
            "name": name,
            "in": p.get("in", ""),
            "required": bool(p.get("required", False)),
            "type": sch.get("type", "") or p.get("type", ""),
        })
    rb = op.get("requestBody") or {}
    for name, sch in (rb.get("content") or {}).items():
        if isinstance(sch, dict):
            for pn in (sch.get("properties") or {}):
                out.append({
                    "name": pn,
                    "in": "body:" + name,
                    "required": bool(((sch.get("properties") or {}).get(pn) or {}).get("required", False)),
                    "type": (((sch.get("properties") or {}).get(pn) or {}).get("type", "")),
                })
    return out


def auth_required(op, spec):
    """해당 작업에 인증이 필요한지 여부.

    판단 기준: 작업 자체의 security가 우선; 없으면 전역 security 사용.
    빈 security 배열 []은 【명시적으로 공개 선언】을 의미 — 그러면 인증 필요로 보지 않음.
    """
    sec = op.get("security", spec.get("security"))
    if sec is None:
        return False
    if isinstance(sec, list) and len(sec) == 0:
        return False
    return bool(sec)


def auth_schemes(spec):
    out = []
    comps = ((spec.get("components") or {}).get("securitySchemes")
             or spec.get("securityDefinitions") or {})
    for name, sch in comps.items():
        t = (sch or {}).get("type", "")
        if t:
            out.append(t if t != "apiKey" else "apiKey:" + str((sch or {}).get("name", "")))
    return out


def parse_openapi(spec):
    endpoints = []
    paths = spec.get("paths") or {}
    for path, item in paths.items():
        if not isinstance(item, dict):
            continue
        common = item.get("parameters") or []
        for method, op in item.items():
            if method.lower() not in ("get", "post", "put", "delete", "patch",
                                      "head", "options", "trace"):
                continue
            if not isinstance(op, dict):
                continue
            op = dict(op)
            op["parameters"] = (op.get("parameters") or []) + common
            endpoints.append({
                "path": path,
                "method": method.upper(),
                "summary": (op.get("summary") or op.get("description") or "")[:120],
                "auth_required": auth_required(op, spec),
                "params": params_of(op),
                "tags": op.get("tags") or [],
            })
    return endpoints


def parse_postman(spec):
    endpoints = []
    def walk(items, prefix=""):
        for it in items or []:
            if not isinstance(it, dict):
                continue
            if "item" in it:
                walk(it.get("item"), prefix)
            else:
                req = it.get("request") or {}
                url = req.get("url")
                if isinstance(url, dict):
                    raw = url.get("raw") or ""
                else:
                    raw = url or ""
                path = raw.split("?")[0]
                # 절대 URL도 origin을 제거해야 함 — 목록에 필요한 것은 path이며 전체 URL이 아님.
                if path.startswith("http://") or path.startswith("https://"):
                    rest = path.split("://", 1)[1]
                    slash = rest.find("/")
                    path = rest[slash:] if slash >= 0 else "/"
                if path and not path.startswith("http"):
                    path = prefix + path
                endpoints.append({
                    "path": path,
                    "method": (req.get("method") or "GET").upper(),
                    "summary": (it.get("name") or "")[:120],
                    "auth_required": bool(req.get("auth")),
                    "params": [],
                    "tags": [],
                })
    walk(spec.get("item"))
    return endpoints


def main():
    if len(sys.argv) < 2:
        print(json.dumps({"error": "사용법: api_contract.py <계약 파일>"}))
        return 1
    raw = load(sys.argv[1])
    out = {
        "contract": sys.argv[1],
        "found": False,
        "api_count": 0,
        "endpoints": [],
        "auth_endpoints": [],
        "auth_schemes": [],
    }
    if not raw.strip():
        out["error"] = "계약 파일이 비었거나 읽을 수 없음"
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    try:
        spec = json.loads(raw)
    except ValueError as e:
        out["error"] = "JSON 형식이 아님(YAML 계약이면 수동으로 읽어야 함): %s" % e
        print(json.dumps(out, ensure_ascii=False, indent=2))
        return 0
    if "paths" in spec:
        eps = parse_openapi(spec)
        out["auth_schemes"] = auth_schemes(spec)
    elif "item" in spec:
        eps = parse_postman(spec)
    else:
        eps = []
        out["error"] = "인식되지 않은 계약 형식(paths도 item도 없음)"
    out["found"] = bool(eps)
    out["api_count"] = len(eps)
    out["endpoints"] = eps
    out["auth_endpoints"] = [e for e in eps if e.get("auth_required")]
    print(json.dumps(out, ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
`
