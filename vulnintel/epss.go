package vulnintel

// EPSS(FIRST Exploit Prediction Scoring System) 일일 점수 동기화.
//
// 데이터 형태(공식 일일 CSV, 현재 .csv.gz로 배포):
//
//	#model_version:v2025.03.14,score_date:2026-11-23T00:00:00Z
//	cve,epss,percentile
//	CVE-2021-44228,0.99999,1.00000
//
// 메타데이터만 수행: EPSS는 「향후 30일 내 악용될 확률」이며, 어떤 악용 코드도 포함하지 않습니다. 동기화는 업데이트만 합니다.
// 이미 존재하는 CVE——CPE가 없는 stub 행은 search_vulns에 가치가 없고, 30만 건을 억지로 삽입하면 오히려
// 테이블 팽창. 동기화 실패/점수 누락은 NVD/KEV 주 흐름에 영향을 주지 않습니다(독립 예산, sync.go 참고).

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
)

// defaultEPSSURL은 FIRST 공식 일일 점수 주소입니다(gz 형식, 약 2.8MB).
const defaultEPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"

// EPSSScore는 CSV의 한 행 점수입니다.
type EPSSScore struct {
	CVE        string
	Score      float64
	Percentile float64
	Date       time.Time
}

// ParseEPSS는 공식 CSV를 파싱합니다(gzip magic 및 # 주석 줄 호환). date는 주석의 ...에서
// score_date 추출, 없을 때는 제로 값(쓰기 시 기존 epss_date 유지).
func ParseEPSS(r io.Reader) ([]EPSSScore, error) {
	// 프로덕션 경로 호출자는 이미 압축 해제됨(syncEPSS는 gzip.Reader를 직접 전달); 테스트/수동 디버깅은 전달할 수 있음
	// 원시 *os.File, 여기서는 magic 표식에 따라 폴백 압축 해제하여 gzip 바이너리를 CSV로 읽지 않도록 합니다.
	if f, ok := r.(*os.File); ok {
		var magic [2]byte
		if _, err := io.ReadFull(f, magic[:]); err == nil {
			if _, err := f.Seek(0, io.SeekStart); err != nil {
				return nil, err
			}
			if magic[0] == 0x1f && magic[1] == 0x8b {
				gz, err := gzip.NewReader(f)
				if err != nil {
					return nil, err
				}
				defer gz.Close()
				r = gz
			}
		}
	}
	cr := csv.NewReader(r)
	cr.FieldsPerRecord = -1
	cr.LazyQuotes = true
	var out []EPSSScore
	var scoreDate time.Time
	headerSeen := false
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("EPSS CSV 구문 분석: %w", err)
		}
		if len(rec) == 0 {
			continue
		}
		first := strings.TrimSpace(rec[0])
		if strings.HasPrefix(first, "#") {
			// 주석 줄의 쉼표는 CSV에서 여러 열로 분리되므로, 다시 합친 뒤 key:value로 파싱합니다.
			if d := epssDateFromComment(strings.Join(rec, ",")); !d.IsZero() {
				scoreDate = d
			}
			continue
		}
		if !headerSeen {
			if strings.EqualFold(first, "cve") {
				headerSeen = true
				continue
			}
		}
		if len(rec) < 3 {
			continue
		}
		cve := strings.ToUpper(strings.TrimSpace(rec[0]))
		if !strings.HasPrefix(cve, "CVE-") {
			continue
		}
		score, err1 := strconv.ParseFloat(strings.TrimSpace(rec[1]), 64)
		pct, err2 := strconv.ParseFloat(strings.TrimSpace(rec[2]), 64)
		if err1 != nil || err2 != nil {
			continue
		}
		// NaN/±Inf는 ParseFloat를 통과하지만 JSON으로 인코딩할 수 없음: 배치 upsert는 전체 배치가
		// 실패하고 해당 배치 이후의 모든 행을 버립니다(잘못된 데이터 하나가 전체 feed를 망가뜨림). 여기서 건너뜁니다.
		if math.IsNaN(score) || math.IsInf(score, 0) || math.IsNaN(pct) || math.IsInf(pct, 0) {
			continue
		}
		out = append(out, EPSSScore{CVE: cve, Score: score, Percentile: pct, Date: scoreDate})
	}
	return out, nil
}

func epssDateFromComment(s string) time.Time {
	for _, part := range strings.Split(strings.TrimPrefix(s, "#"), ",") {
		kv := strings.SplitN(part, ":", 2)
		if len(kv) != 2 || strings.TrimSpace(kv[0]) != "score_date" {
			continue
		}
		v := strings.TrimSpace(kv[1])
		for _, layout := range []string{time.RFC3339, "2006-01-02T15:04:05", "2006-01-02"} {
			if t, err := time.Parse(layout, v); err == nil {
				return t
			}
		}
	}
	return time.Time{}
}

// UpsertEPSS는 기존 CVE의 EPSS 필드를 배치로 업데이트하고 실제 업데이트된 행 수를 반환합니다.
//
// 반환되는 count는 '실제 적중한 행 수'이지 '제출한 행 수'가 아니다: CSV에 30만 건이 있고, DB에는
// 동기화된 CVE 중 해당 부분만——커버리지율은 이 숫자로 판단하며, 허위 보고는 상태 페이지를 왜곡합니다.
func (s *Store) UpsertEPSS(ctx context.Context, scores []EPSSScore) (int64, error) {
	const batch = 5000
	var updated int64
	for start := 0; start < len(scores); start += batch {
		end := start + batch
		if end > len(scores) {
			end = len(scores)
		}
		n, err := s.upsertEPSSBatch(ctx, scores[start:end])
		if err != nil {
			return updated, err
		}
		updated += n
	}
	return updated, nil
}

func (s *Store) upsertEPSSBatch(ctx context.Context, scores []EPSSScore) (int64, error) {
	type row struct {
		CVE   string  `json:"cve"`
		Score float64 `json:"epss"`
		Pct   float64 `json:"pct"`
		Date  *string `json:"dt"`
	}
	rows := make([]row, 0, len(scores))
	for _, sc := range scores {
		r := row{CVE: sc.CVE, Score: sc.Score, Pct: sc.Percentile}
		if !sc.Date.IsZero() {
			d := sc.Date.UTC().Format("2006-01-02")
			r.Date = &d
		}
		rows = append(rows, r)
	}
	raw, err := json.Marshal(rows)
	if err != nil {
		return 0, err
	}
	// 한 문장으로 전체 배치 업데이트: 41만 건의 EPSS를 한 건씩 Exec하면 같은 수의 왕복과 WAL이 발생함,
	// 여기서 json_to_recordset로 PG가 직접 join하게 한다. 빈 날짜는 기존 epss_date를 유지한다.
	res, err := s.db.ExecContext(ctx, `UPDATE vuln_cves v
		SET epss=s.epss, epss_percentile=s.pct,
		    epss_date=COALESCE(s.dt, v.epss_date)
		FROM json_to_recordset($1::json) AS s(cve text, epss double precision, pct double precision, dt date)
		WHERE v.cve_id=s.cve`, string(raw))
	if err != nil {
		return 0, fmt.Errorf("EPSS 배치 업데이트: %w", err)
	}
	n, _ := res.RowsAffected()
	return n, nil
}

// syncEPSS는 매일 CSV를 가져와 기존 CVE의 EPSS 필드를 업데이트합니다.
//
// 실패 의미론: 어느 단계든 오류가 나면 last_error를 쓰고 오류를 반환합니다(거짓 성공 없음); 오직 '파싱해 낸
// 기록하고 최소 0행까지 업데이트」해야 완료로 간주한다——후자는 정상 현상이다(라이브러리가 아직 해당 CVE에 동기화되지 않음),
// 다만 파싱 레코드가 0건이면 분명히 오류로 기록해, 상태 페이지가 「동기화 성공」을 표시하면서 데이터가 전혀 없는 일을 피한다.
func syncEPSS(ctx context.Context, st *Store, cfg Config) error {
	u := strings.TrimSpace(cfg.EPSSURL)
	if u == "" {
		u = defaultEPSSURL
	}
	transport, err := newFallbackTransport(cfg.ProxyURL)
	if err != nil {
		_ = st.recordError(ctx, "epss", err)
		return err
	}
	client := &http.Client{Timeout: 3 * time.Minute, Transport: transport}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		_ = st.recordError(ctx, "epss", err)
		return err
	}
	req.Header.Set("Accept", "application/gzip,text/csv,*/*")
	resp, err := client.Do(req)
	if err != nil {
		_ = st.recordError(ctx, "epss", err)
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		err := fmt.Errorf("epss status %d", resp.StatusCode)
		_ = st.recordError(ctx, "epss", err)
		return err
	}
	body, err := maybeGunzip(resp.Body)
	if err != nil {
		_ = st.recordError(ctx, "epss", err)
		return fmt.Errorf("epss gzip: %w", err)
	}
	scores, err := ParseEPSS(body)
	if err != nil {
		_ = st.recordError(ctx, "epss", err)
		return err
	}
	updated, err := st.UpsertEPSS(ctx, scores)
	state, stateErr := st.GetSyncState(ctx, "epss")
	if stateErr != nil {
		return stateErr
	}
	state.LastSyncAt = nowPtr()
	state.TotalSynced = updated
	state.Enabled = true
	switch {
	case err != nil:
		state.LastError = err.Error()
	case len(scores) == 0:
		state.LastError = "EPSS CSV에 유효한 레코드가 없습니다"
	case ctx.Err() != nil:
		state.LastError = ctx.Err().Error()
	default:
		state.LastError = ""
	}
	if saveErr := st.SaveSyncState(ctx, state); saveErr != nil && err == nil {
		err = saveErr
	}
	log.Printf("[vulnintel] epss synced: parsed=%d updated=%d", len(scores), updated)
	return err
}

// maybeGunzip은 magic으로 응답 본문이 gzip인지 판단한다. 공식 주소는 .gz이지만 미러/프록시는
// 평문 CSV로 바로 응답; 두 가지 모두 허용하여 「주소 형식이 바뀌었다고 전체 라운드가 실패」하는 것을 피한다.
func maybeGunzip(r io.Reader) (io.Reader, error) {
	br := bufio.NewReader(r)
	magic, err := br.Peek(2)
	if err != nil && err != io.EOF {
		return nil, err
	}
	if len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		return gzip.NewReader(br)
	}
	return br, nil
}
