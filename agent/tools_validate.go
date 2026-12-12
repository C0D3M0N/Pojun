package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent/validators"
	"github.com/chu0119/pojun/db"

	actool "github.com/Autumn-27/norma/tool"
)

// validate_finding(v0.4.92 검증 계층 스프린트): 취약점 범주별로 프로그래매틱 검증 프로브를 실행하고 응답에 대해
// 기계적 단언——XBOW validators / AIxCC PoV 패러다임의 플랫폼 구현. evidence_check의
// 정적 13개 항목과 상호 보완: 여기서 실제 프로브를 보내고(출구 프록시 경유+트래픽 기록), 기계가 판정 가능한 출력을
// verdict와 증거 마커 validate:<token>:pass를 report_finding에 인용하면 기계 검증 루프가 완료됩니다.
//
// 도구로서(server 내부 훅이 아니라) 의도된 것입니다: 프로브는 대상에 대한 능동적 요청이며, guard를 거칩니다
// 의 PreToolUse 검토 체인(규칙+Judge), 프로브 응답은 증거 재검증 원장에 들어가며, 전부 일반 도구와
// 동일한 규율. v1 비차단: validator 결과는 가산 증거이며, 보고 경로에 영향을 주지 않습니다.
func (t *ToolSet) validateFinding() actool.CoreTool {
	return writeTool("validate_finding",
		"취약점 카테고리별로 프로그래매틱 검증 프로브를 자동 실행(XBOW validators 패러다임): 고유 token 변형을 주입하고 응답에 기계적 assertion을 수행하여 기계 판정 가능한 pass/warn/fail과 증거 마커를 출력합니다."+
			"현재 지원: RCE/명령 주입(에코 token+지연), XSS(반사+컨텍스트+CSP 검증), SSRF(OOB 콜백+파일 읽기/클라우드 메타데이터 응답 검증)."+
			"pass 시 증거 마커 validate:<token>:pass를 출력하세요——이를 report_finding의 evidence에 그대로 기록하면 기계 검증 루프가 완료됩니다."+
			"프로브는 플랫폼 출구(프록시/녹화)를 거치고 검토 체인을 통과합니다. 동일 대상의 동일 유형 검증은 매번 token이 달라 요청 간 연관을 피합니다.",
		obj(map[string]any{
			"vulnclass": map[string]any{
				"type":        "string",
				"description": "취약점 카테고리(report_finding과 동일한 허용 목록, 자동 정규화): RCE/인젝션→명령 주입 검증; XSS→반사 검증; SSRF→대역 외+응답 검증. 나머지 카테고리는 아직 자동 validator 없음.",
			},
			"url":   map[string]any{"type": "string", "description": "파라미터가 포함된 대상 URL(예: http://target/ping?host=x); 프로브는 param으로 지정한 파라미터에 주입"},
			"param": map[string]any{"type": "string", "description": "주입할 파라미터 이름"},
			"payload": map[string]any{
				"type":        "string",
				"description": "선택 사항: 이미 트리거 가능함을 검증한 접두사 payload(예: 알려진 ; 결합이 유효함); 기본값은 runner 내장 프로브 세트 사용",
			},
			"wait_seconds": map[string]any{
				"type":        "integer",
				"description": "선택 사항: SSRF OOB 콜백 대기 시간(초) (기본 8, 3-30)",
			},
			"insecure": map[string]any{
				"type":        "boolean",
				"description": "선택 사항: TLS 인증서 검증 건너뛰기(자체 서명 대상용)",
			},
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				VulnClass   string `json:"vulnclass"`
				URL         string `json:"url"`
				Param       string `json:"param"`
				Payload     string `json:"payload"`
				WaitSeconds int    `json:"wait_seconds"`
				Insecure    bool   `json:"insecure"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("매개변수 파싱 실패: %v", err)), nil
			}
			vc := db.NormalizeVulnClass(a.VulnClass)
			if strings.TrimSpace(a.URL) == "" || strings.TrimSpace(a.Param) == "" {
				return actool.Errorf("url과 param은 필수입니다"), nil
			}
			var runner string
			switch vc {
			case "RCE", "주입", "명령 주입", "코드 주입":
				runner = "rce"
			case "XSS":
				runner = "xss"
			case "SSRF":
				runner = "ssrf"
			default:
				return actool.Errorf(fmt.Sprintf("범주 %q(%q에서 정규화됨)에는 아직 자동 validator가 없습니다; 현재 RCE/인젝션/XSS/SSRF를 지원합니다. 나머지 범주는 독립 재현 의도로 증거를 보완하세요", vc, a.VulnClass)), nil
			}

			client, err := t.buildHTTPClient(nil, false, a.Insecure, 30*time.Second)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("프로브 클라이언트 생성 실패: %v", err)), nil
			}

			token := validators.NewToken()
			var res *validators.Result
			switch runner {
			case "rce":
				res = validators.RunRCE(ctx, client, a.URL, a.Param, token)
			case "xss":
				res = validators.RunXSS(ctx, client, a.URL, a.Param, token, validators.XSSOptions{
					Browser:  true,
					ProxyURL: t.egressProxy,
				})
			case "ssrf":
				res = t.runSSRFValidate(ctx, client, a.URL, a.Param, token, a.WaitSeconds)
			}

			out, _ := json.Marshal(map[string]any{
				"class":   res.Class,
				"verdict": string(res.Verdict),
				"token":   res.Token,
				"marker":  res.Marker,
				"probes":  res.Probes,
				"note":    res.Note,
				"hint":    hintFor(res),
			})
			return actool.Text(string(out)), nil
		})
}

func hintFor(res *validators.Result) string {
	switch res.Verdict {
	case validators.VerdictPass:
		return "증거 표시 " + res.Marker + " report_finding의 evidence에 그대로 기록하고(기계 검증 폐쇄 루프), 프로브 결과 요약을 증거 설명에 병합합니다."
	case validators.VerdictWarn:
		return "일부 신호는 확인되었으나 실행 수준 증거가 부족함:" + res.Note + " 브라우저 MCP/대역 외 수단으로 보강한 뒤 보고하세요."
	default:
		return "이 그룹의 프로브가 적중하지 않았습니다(취약점이 없다는 뜻은 아님): 주입 컨텍스트/인코딩 방식을 바꿔 재시도하거나, 독립 재현 의도로 수동 증거를 보완하세요."
	}
}

// runSSRFValidate는 listener 콜백 채널을 validators.RunSSRF에 연결합니다(도구 계층 책임:
// 임시 리스닝을 열고, 콜백 주소를 해석하고, token으로 세션 Preview를 조회한 뒤 검증이 끝나면 즉시 중지합니다).
// 리스닝 불가 시 차단하지 않음 — OOB 프로브는 건너뛰고 응답형 프로브는 계속 실행.
func (t *ToolSet) runSSRFValidate(ctx context.Context, client *http.Client, targetURL, param, token string, waitSeconds int) *validators.Result {
	wait := 8 * time.Second
	if waitSeconds > 0 {
		wait = time.Duration(min(max(waitSeconds, 3), 30)) * time.Second
	}
	name := "ssrf-val-" + token
	if listenerMgr == nil {
		return validators.RunSSRF(ctx, client, targetURL, param, token, validators.SSRFOOB{
			Note: "콜백 리스너를 사용할 수 없어 OOB 프로브를 건너뛰고 응답형 프로브만 실행합니다.",
		})
	}
	ln, err := listenerMgr.Start(name, 0)
	if err != nil {
		return validators.RunSSRF(ctx, client, targetURL, param, token, validators.SSRFOOB{
			Note: "임시 리스너 시작 실패 (" + err.Error() + "), 응답형 프로브만 실행",
		})
	}
	defer listenerMgr.Stop(name)
	cb := resolveConnectBack(ln.Port)
	cbBase := "http://" + cb.LHOST + ":" + strconv.Itoa(ln.Port)
	return validators.RunSSRF(ctx, client, targetURL, param, token, validators.SSRFOOB{
		Base: cbBase,
		Wait: wait,
		WaitOOB: func(tok string, timeout time.Duration) bool {
			deadline := time.Now().Add(timeout)
			for time.Now().Before(deadline) {
				if sessions, ok := listenerMgr.Get(name); ok {
					for _, s := range sessions {
						if strings.Contains(s.Preview, tok) {
							return true
						}
					}
				}
				time.Sleep(500 * time.Millisecond)
			}
			return false
		},
	})
}
