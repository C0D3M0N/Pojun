package agent

// http_probe：批量探活领域工具（v0.4.27）。
//
// ## 为什么需要它
//
// 任务 5 实测：Bash 占全部 tool_use 的 57%（6833 次），其中 curl 探活 2750 次、
// python3 胶水 2105 次——worker 逐条手写 curl，每个响应全文进对话（单意图均
// ≈300 万 input）。批量探活是最高频、最模式化的动作，值得一个领域工具：
// 一次调用 → 一条命令 → 每行一个紧凑 JSON（状态码/字节/title/server/类型/跳转/耗时），
// 既把 N 次 Bash 往返压成 1 次，也把响应体从「整页 HTML」压成「一行摘要」。
//
// ## 设计原则（与 auth_request / diff_responses 同款）
//
// **只落脚本 + 组命令，不自己发请求**——流量录制、审批管控、审计全部经由 Bash
// 自动生效，平台自己发请求会绕过整条管控链。
//
// 脚本幂等落盘（runDir/probe.sh），后续调用只传 URL 列表，命令保持最短。
// 不带 --noproxy：运行环境若有录制代理（http(s)_proxy 环境变量），curl 自动走
// 代理，流量照常进流量查看器；没有则直连，与手写 curl -k 行为一致。

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// probeScriptName 是探活脚本在 Agent 工作目录里的文件名。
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

// ensureProbeScript 幂等落盘探活脚本；失败返回空串（调用方退化为让模型手写）。
func (t *ToolSet) ensureProbeScript() string {
	if strings.TrimSpace(t.runDir) == "" {
		return ""
	}
	// 每次覆盖写，不复用既有同名文件：runDir 同时是模型写中间产物的目录，
	// 若模型先创建了同名文件，复用会让工具执行模型的脚本而不是平台脚本。
	p := filepath.Join(t.runDir, probeScriptName)
	if err := os.WriteFile(p, []byte(httpProbeScript), 0o755); err != nil {
		return ""
	}
	return p
}

// httpProbe 批量探活：给 URL 列表，返回一条可直接执行的 Bash 命令。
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
