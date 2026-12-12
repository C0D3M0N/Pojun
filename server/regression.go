package server

// 결정적 회귀 검사(v0.4.119 / P2-7).
//
// finding에 이미 바인딩된 proof 트래픽만 재생합니다: 요청 헤더/본문은 traffic store에서 즉석으로 가져오며, ...에 남기지 않습니다.
// regression 테이블에 저장합니다(Cookie/자격 증명의 이중 저장 방지). 단언은 validator token을 우선 사용하며,
// 다음으로 diff를 대조하고, 마지막으로 약한 상태 코드를 봅니다. POST/PUT/PATCH/DELETE는 기본적으로 재생을 거부하며, 반드시
// 명시적 allow_write=true; 자동 스케줄링 없음, 자동 재시도 없음.

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
)

const regressionMaxBody = 2 << 20

func (s *Server) findingRegression(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, http.StatusBadRequest, "finding id가 유효하지 않습니다")
		return
	}
	pg := s.pg(w)
	if pg == nil {
		return
	}
	finding, err := pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	reg, err := pg.GetFindingRegression(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"finding_id": finding.ID, "regression": reg})
}

func (s *Server) checkFindingRegression(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "finding id가 유효하지 않습니다")
		return
	}
	var body struct {
		AllowWrite bool `json:"allow_write"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&body)
	pg := s.pg(w)
	if pg == nil {
		return
	}
	finding, err := pg.GetFinding(id)
	if err != nil || finding == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	reg, err := pg.GetFindingRegression(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if reg == nil {
		writeErr(w, 404, "이 finding에는 재생 가능한 회귀 spec이 없습니다")
		return
	}
	if !safeReplayMethod(reg.Method) && !body.AllowWrite {
		writeErr(w, 400, "이 spec은 상태 변경 요청입니다 ("+reg.Method+"）；대상이 리플레이 가능함을 확인한 후 allow_write=true를 전달하세요")
		return
	}
	if s.m.traffic == nil {
		writeErr(w, 503, "트래픽 라이브러리가 활성화되지 않아 재생할 수 없습니다")
		return
	}
	// 작업 수준 Program Profile의 allow/deny/시간 창도 수동 재생을 제약한다.
	if finding.TaskID != nil && *finding.TaskID > 0 {
		if profile, found, _ := pg.GetTaskProgramProfile(strconv.FormatInt(*finding.TaskID, 10)); found && profile != nil {
			if u, err := url.Parse(reg.URL); err == nil {
				if err := agent.CheckProgramEgressProfile(u.Hostname(), profile, time.Now()); err != nil {
					writeErr(w, 403, err.Error())
					return
				}
			}
		}
	}
	res := s.replayRegression(r.Context(), reg)
	if err := pg.RecordFindingRegressionResult(id, res.Verdict, res.Note); err != nil {
		// 결과 쓰기 실패는 이번 판정에 영향 없음; 로그만 남기면 됨.
	}
	writeJSON(w, 200, map[string]any{
		"finding_id": id, "verdict": res.Verdict, "note": res.Note,
		"status": res.Status, "matched": res.Matched, "assertion": reg.Assertion,
		"regression": reg,
	})
}

type regressionResult struct {
	Verdict string
	Note    string
	Status  int
	Matched bool
}

func safeReplayMethod(m string) bool {
	switch strings.ToUpper(strings.TrimSpace(m)) {
	case "", "GET", "HEAD", "OPTIONS":
		return true
	}
	return false
}

func (s *Server) replayRegression(ctx context.Context, reg *db.FindingRegression) regressionResult {
	reqText, _, err := s.m.traffic.Get(reg.ProofTrafficID)
	if err != nil || strings.TrimSpace(reqText) == "" {
		return regressionResult{Verdict: "not_replayable", Note: "proof 트래픽이 삭제되었거나 읽을 수 없음; 결론을 지어내지 마십시오"}
	}
	status, body, err := s.replayRawRequest(ctx, reg.URL, reqText)
	if err != nil {
		return regressionResult{Verdict: "inconclusive", Note: "리플레이 실패: " + err.Error()}
	}
	switch reg.Assertion {
	case "token":
		if reg.Token == "" {
			return regressionResult{Verdict: "inconclusive", Status: status, Note: "spec에 token 누락"}
		}
		if strings.Contains(body, reg.Token) {
			return regressionResult{Verdict: "pass", Status: status, Matched: true, Note: "응답에 여전히 validator token이 포함되어 있습니다"}
		}
		return regressionResult{Verdict: "fail", Status: status, Note: "응답에 더 이상 validator token이 포함되지 않습니다"}
	case "diff":
		if strings.TrimSpace(reg.BaselineTrafficID) == "" {
			return regressionResult{Verdict: "inconclusive", Status: status, Note: "diff spec에 baseline 트래픽이 없음"}
		}
		baseReq, _, err := s.m.traffic.Get(reg.BaselineTrafficID)
		if err != nil || strings.TrimSpace(baseReq) == "" {
			return regressionResult{Verdict: "not_replayable", Status: status, Note: "baseline 트래픽이 정리되었습니다"}
		}
		baseStatus, baseBody, err := s.replayRawRequest(ctx, reg.URL, baseReq)
		if err != nil {
			return regressionResult{Verdict: "inconclusive", Status: status, Note: "baseline 재생 실패: " + err.Error()}
		}
		if status != baseStatus || body != baseBody {
			return regressionResult{Verdict: "pass", Status: status, Matched: true, Note: "proof와 baseline 간에 여전히 차이가 있습니다"}
		}
		return regressionResult{Verdict: "fail", Status: status, Note: "proof와 baseline 응답이 일치하여 차이가 재현되지 않았습니다"}
	default: // status
		if status == reg.ExpectedStatus {
			return regressionResult{Verdict: "pass", Status: status, Matched: true, Note: "상태 코드가 레코드와 일치(약한 검증; validator/token 보완 권장)"}
		}
		return regressionResult{Verdict: "fail", Status: status, Note: fmt.Sprintf("상태 코드 %d != 기록 %d", status, reg.ExpectedStatus)}
	}
}

// replayRawRequest parses the raw captured request (request line + headers +
// body) and replays it through the same egress as native HTTP tools.
func (s *Server) replayRawRequest(ctx context.Context, fallbackURL, raw string) (int, string, error) {
	method, target, headers, body := parseRawHTTPRequest(raw)
	if method == "" {
		return 0, "", fmt.Errorf("요청 라인을 파싱할 수 없습니다")
	}
	targetURL := strings.TrimSpace(target)
	if strings.HasPrefix(targetURL, "/") {
		// baseline/proof의 path는 다를 수 있다: 각자의 요청 라인 path + Host로 재구성한다,
		// 일률적으로 proof의 fallback URL로 폴백해서는 안 됩니다.
		if base, err := url.Parse(fallbackURL); err == nil && base.Host != "" {
			host := headers.Get("Host")
			if host == "" {
				host = base.Host
			}
			targetURL = base.Scheme + "://" + host + targetURL
		}
	}
	if !strings.HasPrefix(strings.ToLower(targetURL), "http://") && !strings.HasPrefix(strings.ToLower(targetURL), "https://") {
		targetURL = fallbackURL
	}
	u, err := url.Parse(targetURL)
	if err != nil || u.Host == "" {
		return 0, "", fmt.Errorf("URL이 유효하지 않습니다")
	}
	client, err := s.regressionHTTPClient()
	if err != nil {
		return 0, "", err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), strings.NewReader(body))
	if err != nil {
		return 0, "", err
	}
	for k, vs := range headers {
		ck := strings.ToLower(k)
		switch ck {
		case "host", "content-length", "connection", "proxy-connection", "transfer-encoding":
			continue
		}
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if host := headers.Get("Host"); host != "" {
		req.Host = host
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, regressionMaxBody))
	if err != nil {
		return resp.StatusCode, "", err
	}
	return resp.StatusCode, string(b), nil
}

func parseRawHTTPRequest(raw string) (string, string, http.Header, string) {
	raw = strings.ReplaceAll(raw, "\r\n", "\n")
	head, body, _ := strings.Cut(raw, "\n\n")
	lines := strings.Split(head, "\n")
	if len(lines) == 0 {
		return "", "", nil, ""
	}
	parts := strings.Fields(strings.TrimSpace(lines[0]))
	if len(parts) < 2 {
		return "", "", nil, ""
	}
	h := http.Header{}
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.TrimSpace(k) == "" {
			continue
		}
		h.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	return strings.ToUpper(parts[0]), parts[1], h, body
}

func (s *Server) regressionHTTPClient() (*http.Client, error) {
	tr := &http.Transport{
		MaxIdleConns: 4, IdleConnTimeout: 30 * time.Second,
		TLSHandshakeTimeout: 15 * time.Second, ForceAttemptHTTP2: true,
		TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true},
	}
	if addr := s.m.ProxyAddr(); addr != "" {
		pu := addr
		if !strings.Contains(pu, "://") {
			pu = "http://" + pu
		}
		u, err := url.Parse(pu)
		if err != nil {
			return nil, fmt.Errorf("출구 프록시 구문 분석 실패: %w", err)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	if ca := s.m.ProxyCACert(); ca != "" {
		if pem, err := os.ReadFile(ca); err == nil {
			pool, _ := x509.SystemCertPool()
			if pool == nil {
				pool = x509.NewCertPool()
			}
			if pool.AppendCertsFromPEM(pem) {
				tr.TLSClientConfig.RootCAs = pool
			}
		}
	}
	return &http.Client{
		Transport: tr, Timeout: 30 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
