package agent

// http_probe: 도메인 일괄 활성 탐지 도구(v0.4.27).
//
// ## 왜 필요한가
//
// 작업 5 실측: Bash가 전체 tool_use의 57%(6833회)를 차지하며, 그중 curl 생존 확인 2750회,
// python3 글루 2105회 — worker가 건별로 손수 curl을 작성하고, 각 응답 전문이 대화에 들어감(단일 의도는 모두
// ≈300만 input). 일괄 활성 탐지는 가장 빈번하고 정형화된 동작이라 도메인 도구 하나가 아깝지 않다:
// 1회 호출 → 명령 1개 → 각 줄에 압축 JSON(상태 코드/바이트/title/server/유형/리다이렉트/소요 시간),
// N회의 Bash 왕복을 1회로 줄이고, 응답 본문도 '전체 페이지 HTML'에서 '한 줄 요약'으로 압축한다.
//
// ## 설계 원칙 (auth_request / diff_responses와 동일)
//
// **스크립트 생성 + 명령 조합만 하고 스스로 요청을 보내지 않음** — 트래픽 녹화, 승인 제어, 감사는 모두 Bash를 통해
// 자동 적용되며, 플랫폼이 직접 요청을 보내면 전체 제어 체인을 우회합니다.
//
// 스크립트는 멱등하게 디스크에 기록되며(runDir/probe.sh), 이후 호출은 URL 목록만 전달해 명령을 최소로 유지합니다.
// --noproxy 없이: 실행 환경에 기록 프록시(http(s)_proxy 환경 변수)가 있으면 curl이 자동으로 경유한다
// 프록시가 있으면 트래픽은 평소처럼 트래픽 뷰어로 들어가고, 없으면 직접 연결하여 수동 curl -k와 동일하게 동작합니다.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// probeScriptName은 Agent 작업 디렉터리에 있는 활성 확인 스크립트의 파일 이름입니다.
const probeScriptName = "probe.sh"

const httpProbeScript = `#!/usr/bin/env bash
# probe: 각 URL마다 한 줄의 압축 JSON 출력 (url/status/bytes/time_ms/title/server/content_type/redirect)
# 선택적 --ua <value>: User-Agent만 덮어쓰고 나머지 동작은 그대로.
ua_args=()
if [ "$1" = "--ua" ] && [ $# -ge 2 ]; then
  ua_args=(-A "$2")
  shift 2
fi
for u in "$@"; do
  f=$(mktemp); h=$(mktemp)
  out=$(curl -sS -k -L --max-time 10 "${ua_args[@]}" -w '%{http_code} %{time_total}' -o "$f" -D "$h" "$u" 2>/dev/null)
  code=${out%% *}; tt=${out##* }
  bytes=$(wc -c < "$f" | tr -d ' ')
  ms=$(awk -v t="$tt" 'BEGIN{printf "%d", t*1000}')
  python3 - "$u" "${code:-000}" "${bytes:-0}" "${ms:-0}" "$f" "$h" <<'PYEOF'
import sys, json, re
u, code, bs, ms, body, hdr = sys.argv[1:7]
title = srv = ct = loc = ""
try:
    s = open(body, 'rb').read(65536).decode('utf-8', 'replace')
    m = re.search(r'<title[^>]*>(.*?)</title>', s, re.S | re.I)
    if m:
        title = re.sub(r'\s+', ' ', m.group(1)).strip()[:120]
except Exception:
    pass
try:
    for line in open(hdr, encoding='utf-8', errors='replace'):
        k = line.split(':', 1)
        if len(k) == 2:
            key = k[0].strip().lower()
            if key == 'server':
                srv = k[1].strip()[:80]
            elif key == 'content-type':
                ct = k[1].strip()[:80]
            elif key == 'location':
                loc = k[1].strip()[:200]
except Exception:
    pass
print(json.dumps({"url": u, "status": code, "bytes": int(bs) if bs.isdigit() else 0,
                  "time_ms": int(ms) if ms.isdigit() else 0, "title": title, "server": srv,
                  "content_type": ct, "redirect": loc}, ensure_ascii=False))
PYEOF
  rm -f "$f" "$h"
done
`

// ensureProbeScript는 프로브 스크립트를 멱등적으로 저장합니다; 실패하면 빈 문자열을 반환합니다(호출 측은 모델이 직접 작성하는 것으로 대체).
func (t *ToolSet) ensureProbeScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 매번 덮어쓰기로 기록하고, 기존 동일 이름 파일을 재사용하지 않습니다: runDir는 동시에 모델이 중간 산출물을 쓰는 디렉터리이며,
	// 모델이 먼저 동일한 이름의 파일을 생성했다면, 재사용하면 도구가 플랫폼 스크립트 대신 모델의 스크립트를 실행하게 됩니다.
	p := filepath.Join(t.runDir, probeScriptName)
	if err := os.WriteFile(p, []byte(httpProbeScript), 0o755); err != nil {
		return ""
	}
	return p
}

// httpProbe 일괄 상태 확인: URL 목록을 주면 바로 실행 가능한 Bash 명령 한 줄을 반환.
func (t *ToolSet) httpProbe() actool.CoreTool {
	return readTool(
		"http_probe",
		"일괄 HTTP 활성 탐지(curl을 하나씩 직접 작성하는 대신 권장): 한 번에 여러 URL을 탐지하고 각 URL마다 한 줄의 간결한 JSON을 출력"+
			"（status/bytes/time_ms/title/server/content_type/redirect）。\n"+
			"이 도구는 run_with_bash 명령 하나를 반환하므로 Bash로 실행하면 됩니다(트래픽 녹화/승인은 평소대로 적용됩니다)."+
			"적합: 미검사 endpoint의 생존 여부 일괄 확인, 빠른 핑거프린트(server/title/content_type),"+
			"대조 탐지(동일 경로 다중 host). 전체 응답 본문으로 심층 분석이 필요할 때는 여전히 curl로 수동 추출,"+
			"이 도구는 요약만 제공합니다.",
		obj(map[string]any{
			"urls": map[string]any{
				"type":        "array",
				"items":       map[string]any{"type": "string"},
				"description": "탐색할 URL 목록(1-40개, 절대 주소)",
			},
			"user_agent": str("사용자 정의 User-Agent(선택 사항; 생략하면 curl 기본 UA를 그대로 사용하며 동작은 변경되지 않음. User-Agent 헤더만 덮어쓰고 Accept/Accept-Language/Accept-Encoding 등 다른 헤더는 변경하지 않음; 한 번 주입하면 전체 리디렉션 체인에 적용됨; 인쇄 가능한 ASCII만 가능, ≤1024 바이트)"),
		}, "urls"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				URLs      []string `json:"urls"`
				UserAgent string   `json:"user_agent"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("파라미터 파싱 실패: " + err.Error()), nil
			}
			ua, uaErr := normalizeToolUserAgent(a.UserAgent)
			if uaErr != nil {
				return actool.Errorf(uaErr.Error()), nil
			}
			urls := make([]string, 0, len(a.URLs))
			seen := map[string]bool{}
			for _, u := range a.URLs {
				u = strings.TrimSpace(u)
				if u == "" || seen[u] || (!strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://")) {
					continue
				}
				seen[u] = true
				urls = append(urls, u)
				if len(urls) >= 40 {
					break
				}
			}
			if len(urls) == 0 {
				return actool.Errorf("urls에는 유효한 http(s) 절대 주소가 최소 하나 있어야 합니다"), nil
			}
			script := t.ensureProbeScript()
			if script == "" {
				return actool.Errorf("http_probe 비활성화됨: 이번 run에 사용 가능한 작업 디렉터리가 없습니다"), nil
			}
			quoted := make([]string, len(urls))
			for i, u := range urls {
				quoted[i] = quoteShell(u)
			}
			cmd := fmt.Sprintf("bash %s %s", script, strings.Join(quoted, " "))
			if ua != "" {
				cmd = fmt.Sprintf("bash %s --ua %s %s", script, quoteShell(ua), strings.Join(quoted, " "))
			}
			return jsonResult(map[string]any{
				"run_with_bash": cmd,
				"count":         len(urls),
				"note":          "각 줄마다 JSON 하나 출력: url/status/bytes/time_ms/title/server/content_type/redirect. 결론은 평소대로 record_fact(적중 자산에 자동으로 앵커링됨).",
			})
		})
}
