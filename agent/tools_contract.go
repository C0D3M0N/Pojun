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

// API 계약 열거 도구: 대상이 노출한 OpenAPI/Swagger/Postman 계약 파일에서 읽어낸다
// **인터페이스 목록**(경로, 메서드, 매개변수, 인증 필요 여부).
//
// ## 왜 필요한가
//
// 우리는 이제 두 경로로 인터페이스를 발견한다:
//   - 크롤러(katana) — 경로를 추측해 프런트엔드에서 링크되지 않은 API를 놓침;
//   - 프런트엔드 JS 정적/런타임 분석(api-recon skill) — 정확하지만 프런트엔드 코드 가독성에 의존,
//     또한 「프런트엔드가 무엇을 호출했는지」만 보이고 「백엔드가 무엇을 지원하는지」는 볼 수 없다.
//
// **계약 파일은 세 번째 경로이며 대개 가장 정확합니다**: '어떤 인터페이스와 어떤 파라미터가 있는지'를 직접 답합니다.
// 어떤 메서드, 어떤 인증이 필요한지». Strix(오픈소스 동종)도 이 경로를 갑니다—직접 읽기
// OpenAPI/Swagger/Postman。
//
// 흔한 경우: 대상에 `/swagger-ui/`, `/api-docs`, `/openapi.json`,
// `/v2/api-docs`(Swagger 2.0), `/v3/api-docs`(OpenAPI 3) 등. 경로는
// **관례적으로** 이 몇 개를 스캔하면 대부분을 커버할 수 있습니다.
//
// ## 파싱을 스크립트에서 수행하는 이유
//
// 계약 파일은 흔히 수천 줄입니다. 원본 내용을 모델 컨텍스트에 넣으면 token이 많이 들고 놓치기 쉽습니다—
// '인증이 필요한 인터페이스 하나를 놓치는 것'이 바로 권한 상승 탐색에서 가장 쉽게 빠뜨리는 부분입니다.
// 파싱된 목록은 **구조화되고 열거 가능하며**, 이것이 바로 모델에 필요한 것.
//
// 하지만 파싱은 순수 로컬 연산입니다(다운로드는 Bash → 기록 프록시와 승인 관리를 거치고, 파싱은 로컬에서 실행).
// diff_responses와 동일한 패턴: 스크립트는 이번 run의 작업 디렉터리에 작성하고, 명령은 Bash에 맡긴다.
//
// ## 경계
//
// **읽기 계약**만 수행합니다(GET 계약 파일). fuzz하지 않고, 패킷을 변경하지 않으며, 비즈니스 요청을 보내지 않습니다.
// 목록을 얻은 뒤 공격할지, 어떻게 공격할지는 후속 탐색 작업(vuln-hunting)의 몫입니다.

// apiContractTool은 API 계약 열거 도구를 조립합니다.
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

			// 파싱 스크립트는 이번 run의 작업 디렉터리에 두어야 한다(플랫폼 규약: 중간 산출물은 /tmp에 두지 않음).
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

// contractPaths는 일반적인 API 계약 파일 경로입니다.
//
// 세 주요 계열을 포함합니다:
//   - OpenAPI 3：/openapi.json、/openapi.yaml、/v3/api-docs
//   - Swagger 2：/swagger.json、/v2/api-docs、/api-docs、/api/swagger.json
//   - Postman：/postman_collection.json
//
// 순서가 중요합니다: JSON(파싱하기 쉬움)을 먼저 탐색하고 YAML을 나중에 탐색합니다.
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

// resolveContractPaths는 사용자 지정 경로 매개변수를 처리합니다. 비어 있으면 기본 목록을 사용합니다.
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

// buildContractCmd는 '프로브 + 다운로드 + 파싱' 명령을 생성합니다.
//
// 흐름: 경로별로 curl로 탐색(200만 확인) → 첫 번째로 맞은 것을 다운로드 → 파싱 스크립트에 전달.
// 계약 파일은 작업 디렉터리에 둡니다(/tmp 아님 — 플랫폼 규약).
//
// ua가 비어 있지 않을 때는 탐지용 curl에만 -A를 추가합니다(-H가 아님: -A가 의미가 가장 좁고 @file 읽기가 없습니다).
// uaArg는 Sprintf의 인자로만 사용할 수 있고, 형식 문자열에 이어 붙이면 안 됩니다——UA의 %가 다시 해석됩니다.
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
	// 첫 단계: 하나씩 탐지하고, 적중하면 작업 디렉터리에 다운로드한 뒤 중지합니다.
	probe := fmt.Sprintf(
		"for u in %s; do code=$(curl -sS%s -o %s -w '%%{http_code}' --max-time 20 \"$u\"); "+
			"if [ \"$code\" = \"200\" ]; then echo \"CONTRACT $u\"; break; fi; done",
		strings.Join(quoted, " "), uaArg, quoteShell(contractFile))
	// 두 번째 단계: 파싱 스크립트에 넘깁니다.
	return probe + " ; " + fmt.Sprintf("python3 %s %s", quoteShell(scriptPath), quoteShell(contractFile))
}

// contractScriptName은 계약 파싱 스크립트의 파일 이름이다.
const contractScriptName = "api_contract.py"

// WriteContractScript는 계약 파싱 스크립트를 작업 디렉터리에 기록하고 스크립트 경로를 반환합니다.
func WriteContractScript(dir string) (string, error) {
	path := filepath.Join(dir, contractScriptName)
	if err := os.WriteFile(path, []byte(contractScriptSource), 0o644); err != nil {
		return "", err
	}
	return path, nil
}

// contractScriptSource는 계약 파싱 스크립트의 소스 코드입니다(순수 표준 라이브러리, 서드파티 의존성 없음).
//
// 출력 구조:
//
//	{
//	  "contract": "https://t/openapi.json",   // 일치한 계약 파일(없으면 비어 있음)
//	  "found": true/false,
//	  "api_count": 12,                          // 인터페이스 총수
//	  "endpoints": [ {path, method, summary, auth_required, params:[{name,in,required}]} ],
//	  "auth_endpoints": [ ... ],                // 인증이 필요한 항목들(권한 우회 탐색 시 이 항목들을 먼저 봄)
//	  "auth_schemes": ["bearer","apiKey"],     // 계약에 선언된 인증 방식
//	}
//
// ‘인증이 필요한 인터페이스’를 따로 나열하는 이유: 권한 초과/미인가 탐색의 진입점이 바로 이 인터페이스들이다.
// 수백 개 인터페이스에 섞여 있으면 모델은 아마 앞의 몇 개만 봅니다.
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
