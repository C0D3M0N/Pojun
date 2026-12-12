package validators

import (
	"context"
	"net/http"
	"strings"
)

// RunXSS 验证 XSS 类（v1=反射+上下文机械断言，执行确认留给浏览器步骤）：
//  1. 反射探针——注入带唯一标记的 SVG/onload payload，断言响应含「未转义」的
//     payload 关键片段（<svg 原样出现、&lt;svg 不算）且与标记同现（排除静态误配）；
//  2. CSP 核查——严格 CSP（script-src/default-src 且无 unsafe-inline）时
//     verdict 降为 warn：反射确认但执行大概率被拦。
//
// verdict：原始反射+宽松 CSP → pass；原始反射+严格 CSP → warn；
// 仅转义反射（&lt;svg）→ fail（带「已转义」结论）；无反射 → fail。
// XSSOptions 是 XSS 验证的可选项：Browser=true 时反射命中后自动跑无头浏览器
// 执行断言（本机无浏览器自动跳过）；ProxyURL 让浏览器探针走平台出口（OPSEC）。
type XSSOptions struct {
	Browser  bool
	ProxyURL string
}

func RunXSS(ctx context.Context, client *http.Client, targetURL, param, token string, opts ...XSSOptions) *Result {
	var xo XSSOptions
	for _, o := range opts {
		xo = o
	}
	marker := "px" + token // 探针标记（payload 内嵌 token，排除响应里恰好同串的误配）
	payloads := []string{
		"\"><svg/onload=alert(1)>" + marker + "<",
		"'-alert(1)-'" + marker,
		"<img src=x onerror=alert(1)>" + marker,
	}
	var probes []ProbeResult
	rawReflection := false
	escapedReflection := false
	strict := false

	for _, v := range payloads {
		for _, u := range probeURLs(targetURL, param, []string{v}) {
			body, hdr, _, err := probeGet(ctx, client, u)
			name := "reflection_raw"
			if err != nil {
				probes = append(probes, ProbeResult{Name: name, Injected: v, Detail: "요청 실패: " + err.Error()})
				continue
			}
			if strings.Contains(body, marker) {
				if strings.Contains(body, "<svg/onload=alert(1)>") || strings.Contains(body, "<img src=x onerror=alert(1)>") {
					rawReflection = true
					csp := hdr.Get("Content-Security-Policy")
					strict = strictCSP(csp)
					probes = append(probes, ProbeResult{
						Name: name, Injected: v, Hit: !strict,
						Detail: verdictText(!strict,
							"payload가 이스케이프되지 않고 그대로 반사됨(포함 "+marker+" 표시); CSP "+cspNote(strict, csp),
							"payload가 이스케이프되지 않고 그대로 반사됨(포함 "+marker+" 표시), 그러나 CSP가 엄격("+csp+"）——인라인 실행은 대부분 차단되어 verdict가 warn으로 낮아집니다",
						),
					})
				} else {
					escapedReflection = true
					probes = append(probes, ProbeResult{
						Name: name, Injected: v, Hit: false,
						Detail: "반사가 표시되었지만 payload가 HTML 이스케이프됨(&lt;svg 등) — 실행 불가",
					})
				}
			} else {
				probes = append(probes, ProbeResult{Name: name, Injected: v, Detail: "마커 반사 없음"})
			}
		}
	}

	switch {
	case rawReflection && !strict:
		// 浏览器执行断言（v0.4.93 能力域 #14）：反射命中后用无头浏览器实测
		// alert() 是否真触发——执行级证据直接把 verdict 升 pass。
		if xo.Browser {
			probeURL := ""
			for _, p := range probes {
				if p.Hit {
					continue
				}
			}
			if u, err := inject(targetURL, param, payloads[0]); err == nil {
				probeURL = u
			}
			if probeURL != "" {
				bres := ProbeBrowserExec(ctx, probeURL, xo.ProxyURL)
				probes = append(probes, ProbeResult{
					Name: "browser_exec", Injected: payloads[0], Hit: bres.Executed, Detail: bres.Detail,
				})
				if bres.Executed {
					return joinProbes("xss", token, probes, "브라우저 실행 어설션 통과: alert()가 실제로 트리거되었고 XSS 실행 수준 증거가 완전합니다.")
				}
				if bres.Skipped {
					r := joinProbes("xss", token, probes, "")
					r.Verdict = VerdictWarn
					r.Marker = ""
					r.Note = "리플렉션이 확인되었지만 실행 어설션은 건너뜀 (" + bres.Detail + "）。"
					return r
				}
				r := joinProbes("xss", token, probes, "")
				r.Verdict = VerdictFail
				r.Note = "반사 확인됐지만 브라우저 실측에서 팝업이 발생하지 않음—payload가 실제 DOM에서 실행되지 않아 의심으로 강등."
				return r
			}
		}
		return joinProbes("xss", token, probes, "리플렉션+컨텍스트 검증 통과; 실행 수준 확인은 브라우저 MCP로 해당 payload를 실행하거나 Browser 옵션을 켜는 것을 권장합니다.")
	case rawReflection && strict:
		r := joinProbes("xss", token, probes, "")
		r.Verdict = VerdictWarn
		r.Marker = "" // warn 不发 pass 标记
		r.Note = "리플렉션 확인됨, 그러나 CSP 엄격: 실행 불확실, 브라우저 MCP로 실측 후 수동 등급 지정."
		return r
	case escapedReflection:
		r := joinProbes("xss", token, probes, "")
		r.Note = "파라미터가 반사되지만 이스케이프됨 — 이 프로브 그룹으로는 XSS를 확인할 수 없습니다."
		return r
	}
	return joinProbes("xss", token, probes, "")
}

func cspNote(strict bool, csp string) string {
	if strict {
		return "엄격"
	}
	if csp == "" {
		return "누락(CSP 제한 없음)"
	}
	return "느슨함"
}
