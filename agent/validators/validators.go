// Package validators는 취약점 카테고리별 프로그래매틱 검증을 구현합니다(v0.4.92 검증 계층 스프린트, 방향 조사
// 합의①: 침투 agent의 신뢰도는 harness에 달려 있음—XBOW validators / AIxCC PoV 패러다임).
//
// evidence_check(사람이 읽을 수 있는 13개 정적 검사)와 상호 보완적입니다: 여기서는 실제 프로브를 실행하고 응답에 대해
// 기계적 단언으로, 기계가 판정할 수 있는 verdict와 증거 표시(validate:<token>:pass)를 출력하며,
// agent가 마커를 report_finding의 evidence에 참조시키면 '기계 검증 폐쇄 루프'가 완료됩니다.
//
// v1은 세 가지를 다룬다: RCE/명령 주입(에코 token + 지연), XSS(반사+컨텍스트+CSP 검사),
// SSRF(OOB 콜백 + 응답 특성). 모두 비차단——validator는 가산 증거이며 대체하지 않습니다
// evidence_check의 필수 통과 항목이며, 어떤 보고 경로도 차단하지 않는다.
package validators

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// Verdict는 단일 검증의 기계 판정입니다: pass=프로브 assertion 적중; warn=일부 신호는 있으나 실행 레벨이 부족
// 증거(예: XSS는 반사만 확인, 실행 미확인); fail=프로브 미히트(취약점 부재를 의미하지 않음,
// 이는 이 그룹의 프로브가 결과를 내지 못했음을 나타낼 뿐입니다).
type Verdict string

const (
	VerdictPass Verdict = "pass"
	VerdictWarn Verdict = "warn"
	VerdictFail Verdict = "fail"
)

// ProbeResult는 단일 프로브의 어서션 결과입니다.
type ProbeResult struct {
	Name     string `json:"name"`     // 프로브 이름(echo_token / sleep_timing / reflection_raw ...)
	Injected string `json:"injected"` // 실제로 주입된 파라미터 값
	Detail   string `json:"detail"`   // 단언 결론(사람용)
	Hit      bool   `json:"hit"`      // 기계적 어서션 적중 여부
}

// Result는 한 번의 validate 전체 결과입니다. Marker는 Verdict==VerdictPass일 때만 비어 있지 않습니다:
// `validate:<token>:pass` 형식이며, agent가 이를 report_finding의 evidence에 인용합니다,
// evidence_check의 기계 검증 검사 항목은 이에 따라 판정됩니다.
type Result struct {
	Class   string        `json:"class"`
	Verdict Verdict       `json:"verdict"`
	Token   string        `json:"token"`
	Probes  []ProbeResult `json:"probes"`
	Marker  string        `json:"marker,omitempty"`
	Note    string        `json:"note,omitempty"`
	// Credentials는 클라우드 메타데이터 심층 추출에서 얻은 자격 증명입니다(대상 측 유출물, 평문 원본 유지).
	Credentials []CloudCredentials `json:"credentials,omitempty"`
}

// NewToken은 8바이트 hex 프로브 마커를 생성함(64bit 엔트로피로 동시 검증 구분에 충분).
func NewToken() string {
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buf)
}

// MarkerOf는 evidence의 기계 검증 마커를 조립합니다(pass일 때만 evidence에 기록).
func MarkerOf(token string) string { return "validate:" + token + ":pass" }

// inject는 probeValue를 targetURL의 param 파라미터에 주입(있으면 교체, 없으면 추가).
// 나머지 매개변수는 그대로 유지; 주입 후 전체 URL을 반환합니다.
func inject(targetURL, param, probeValue string) (string, error) {
	u, err := url.Parse(targetURL)
	if err != nil {
		return "", fmt.Errorf("대상 URL 파싱 실패: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("http/https 대상만 지원: %s", targetURL)
	}
	q := u.Query()
	q.Set(param, probeValue)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// probeGet는 프로브 GET을 한 번 보내고 (body, 응답 헤더, elapsed, err)를 반환합니다. 실패해도 panic하지 않고,
// 재시도하지 않습니다——프로브 실패 자체가 fail 신호의 하나입니다.
func probeGet(ctx context.Context, client *http.Client, probeURL string) (string, http.Header, time.Duration, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
	if err != nil {
		return "", nil, 0, err
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, time.Since(start), err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, limitBody))
	return string(body), resp.Header, time.Since(start), nil
}

// joinProbes는 프로브 결과를 verdict로 집계: hit가 하나라도 있으면 → pass; 전부 미적중이지만 일부 신호가 있으면 → fail.
func joinProbes(class string, token string, probes []ProbeResult, note string) *Result {
	r := &Result{Class: class, Token: token, Probes: probes, Note: note}
	for _, p := range probes {
		if p.Hit {
			r.Verdict = VerdictPass
			r.Marker = MarkerOf(token)
			return r
		}
	}
	r.Verdict = VerdictFail
	return r
}

// baselineElapsed 먼저 원래 파라미터 값으로 한 번 실행하여 기준 지연 시간을 측정합니다(지연형 프로브의 대조군).
func baselineElapsed(ctx context.Context, client *http.Client, targetURL string) time.Duration {
	_, _, el, err := probeGet(ctx, client, targetURL)
	if err != nil {
		return 0
	}
	return el
}

// probeValuesFor는 주입 값을 프로브 URL로 만듭니다. 실패하면 빈 슬라이스를 반환합니다(호출자가 fail을 보고).
func probeURLs(targetURL, param string, values []string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		if u, err := inject(targetURL, param, v); err == nil {
			out = append(out, u)
		}
	}
	return out
}

// limitBody 상수: 프로브 응답은 최대 1MB까지 읽습니다(probeGet 참조).
const limitBody = 1 << 20
