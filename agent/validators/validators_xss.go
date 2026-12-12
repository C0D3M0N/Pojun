package validators

import (
	"context"
	"net/http"
	"strings"
)

// RunXSS는 XSS 유형 검증(v1=반사+컨텍스트 기계적 단언, 실행 확인은 브라우저 단계로 위임):
//  1. 반사 프로브—고유 마커가 있는 SVG/onload payload를 주입하고, 응답에 '이스케이프되지 않은' ...이 포함된다고 단언
//     payload 핵심 조각(<svg는 그대로 나타나고 &lt;svg는 제외)이며 마커와 동시에 나타남(정적 오매칭 제외);
//  2. CSP 점검—엄격한 CSP(script-src/default-src이고 unsafe-inline 없음)일 때
//     verdict가 warn으로 하향: 반사 확인되지만 실행은 대부분 차단됨.
//
// verdict: 원시 반사 + 느슨한 CSP → pass; 원시 반사 + 엄격한 CSP → warn;
// 이스케이프 전용 반사(&lt;svg) → fail('이스케이프됨' 결론 포함); 반사 없음 → fail.
// XSSOptions는 XSS 검증의 선택 항목이다: Browser=true이면 리플렉션 적중 후 자동으로 헤드리스 브라우저를 실행한다
// 어서션 실행(로컬에 브라우저가 없으면 자동 건너뜀); ProxyURL은 브라우저 프로브를 플랫폼 출구로 보냅니다(OPSEC).
type XSSOptions struct {
	Browser  bool
	ProxyURL string
}

func RunXSS(ctx context.Context, client *http.Client, targetURL, param, token string, opts ...XSSOptions) *Result {
	var xo XSSOptions
	for _, o := range opts {
		xo = o
	}
	marker := "px" + token // 프로브 표식（payload에 token 내장, 응답 내 우연히 동일 문자열의 오매칭 제외）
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
		// 브라우저 실행 어설션(v0.4.93 기능 영역 #14): 리플렉션 적중 후 헤드리스 브라우저로 실측
		// alert()가 실제로 트리거되는지 — 실행 수준 증거는 verdict를 바로 pass로 올립니다.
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
		r.Marker = "" // warn은 pass 표시를 보내지 않는다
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
