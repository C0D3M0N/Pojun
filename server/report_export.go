// 보고서 내보내기 API: 작업 전체 보고서(docx/md) 및 단일 취약점 보고서(docx).
// 내용은 findings 테이블에서 가져옴(report 본문/증거 포함); docx는 report 패키지 내장 템플릿으로 렌더링.
// v0.3.93부터: 전달 시 기본적으로 오탐/중복/무시/위험 수용(A7)을 제외하고, 자산 읽기 가능 이름(A8),
// 재시험 기록(A9), 트래픽 증거(A10)를 함께 Word에 연결.
package server

import (
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/report"
)

// reportCoverage builds the «커버리지 및 제외» section from the same matrix used by
// the planner/nudge/autopilot (v0.4.100). Returns nil when the task has no
// scoped assets or the matrix query fails — reports must never fail on advisory
// coverage data.
func (s *Server) reportCoverage(t *Task) *report.CoverageSection {
	if t == nil || t.Store == nil {
		return nil
	}
	tid, _ := strconv.ParseInt(t.ID, 10, 64)
	m := agent.CoverageMatrixForTask(s.m.Assets(), t.Store, tid)
	if m == nil || m.Assets == 0 {
		return nil
	}
	rows := make([]report.CoverageRow, 0, len(m.TopGaps))
	for _, g := range m.TopGaps {
		rows = append(rows, report.CoverageRow{
			Dimension: agent.DimensionLabel(g.Dimension),
			AssetType: g.AssetType,
			Untested:  g.Untested,
			Samples:   strings.Join(g.Samples, "、"),
		})
	}
	return &report.CoverageSection{
		Assets: m.Assets, Tested: m.Tested, InProgress: m.InProgress,
		Findings: m.Findings, Rows: rows,
		Note: "커버리지는 「자산 × 차원」 기준으로 계산됩니다; 미측정은 취약점이 있음을 의미하지 않으며, 산출이 0인 방향도 제외 범위에 포함됩니다.",
	}
}

// exportExcludeStatuses: 산출물에서 기본적으로 제외되는 분류 상태입니다.
// false_positive/duplicate/ignored/risk_accepted는 모두 '고객 앞에 나타나서는 안 되는' 항목입니다
// 3상태; pending/in_progress/confirmed/resolved/fixed 정상 전달.
var exportExcludeStatuses = []string{
	db.FindingFalsePositive, db.FindingDuplicate, db.FindingIgnored, db.FindingRiskAccepted,
}

// reportAssetNames는 자산 id를 일괄 해석해 읽을 수 있는 이름(도메인/IP/URL, A8)으로 변환합니다.
func (s *Server) reportAssetNames(findings []*db.DBFinding) map[int64]string {
	seen := map[int64]bool{}
	var ids []int64
	for _, f := range findings {
		for _, a := range f.AssetIDs {
			if a > 0 && !seen[a] {
				seen[a] = true
				ids = append(ids, a)
			}
		}
	}
	if len(ids) == 0 {
		return nil
	}
	list, err := s.m.pg.Assets().GetByIDs(ids)
	if err != nil {
		return nil
	}
	out := make(map[int64]string, len(list))
	for _, a := range list {
		out[a.ID] = assetDisplayName(a)
	}
	return out
}

// assetDisplayName 자산 표시 이름: 유형에 따라 가장 식별하기 쉬운 필드를 사용합니다.
func assetDisplayName(a *db.Asset) string {
	switch a.Type {
	case "endpoint", "app", "service":
		if a.URL != "" {
			return a.URL
		}
		if a.Domain != "" && a.Port != nil {
			return fmt.Sprintf("%s:%d", a.Domain, *a.Port)
		}
		if a.IP != "" && a.Port != nil {
			return fmt.Sprintf("%s:%d", a.IP, *a.Port)
		}
	case "subdomain", "root_domain":
		if a.Domain != "" {
			return a.Domain
		}
	case "ip":
		if a.IP != "" {
			return a.IP
		}
	}
	// 폴백: 각 타입에서 아직 값이 있는 필드를 순차적으로 시도
	if a.URL != "" {
		return a.URL
	}
	if a.Domain != "" {
		return a.Domain
	}
	if a.IP != "" {
		return a.IP
	}
	if a.RootDomain != "" {
		return a.RootDomain
	}
	return ""
}

// reportRetests는 각 finding의 재테스트 기록을 일괄 조회합니다(A9; 최신순, ListFindingRetests는 이미 id DESC).
func (s *Server) reportRetests(findings []*db.DBFinding) map[int64][]*db.FindingRetest {
	out := make(map[int64][]*db.FindingRetest)
	for _, f := range findings {
		rs, err := s.m.pg.ListFindingRetests(f.ID)
		if err != nil || len(rs) == 0 {
			continue
		}
		out[f.ID] = rs
	}
	return out
}

// exportTaskDocx 작업 총 보고서(Word).
func (s *Server) exportTaskDocx(w http.ResponseWriter, r *http.Request) {
	t := s.m.ResolveTask(r.URL.Query().Get("task"))
	if t == nil {
		writeErr(w, 404, "no active task")
		return
	}
	findings, err := s.m.pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID, ExcludeStatuses: exportExcludeStatuses}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	taskID, _ := strconv.ParseInt(t.ID, 10, 64)
	counts := map[string]int{}
	appendix := map[string][]string{}
	for _, ty := range []string{"root_domain", "ip", "subdomain", "app", "service", "endpoint"} {
		// 보고 자산은 작업별로 가져와야 합니다: 전역 QueryByType은 다른 작업의 자산을 섞어 들입니다
		// 부록 및 카운트(다중 작업 배포에서 보고서 숫자가 섞이는 문제, 내부 버전 v0.10.25 동일 수정).
		ns, _ := s.m.Assets().QueryByTask(taskID, ty, 100000, 0)
		if len(ns) == 0 {
			continue
		}
		counts[ty] = len(ns)
		names := make([]string, 0, len(ns)) // 부록 A 자산 목록(A16)
		for _, a := range ns {
			if n := assetDisplayName(a); n != "" {
				names = append(names, n)
			}
		}
		appendix[ty] = names
	}
	goals, _ := t.Store.ListByKind(db.KindGoal, 1000)
	doc := report.BuildTaskDocx(report.TaskDocxInput{
		Title:          fmt.Sprintf("침투 테스트 보고서 — %s", t.Description),
		Goal:           t.Goal,
		GeneratedAt:    time.Now(),
		AssetCounts:    counts,
		Findings:       findings,
		Goals:          report.GoalLines(goals),
		AssetNames:     s.reportAssetNames(findings),
		Retests:        s.reportRetests(findings),
		Customer:       s.taskCustomerNames(t),
		TestWindow:     taskTestWindow(t),
		AppendixAssets: appendix,
		PageHeader:     fmt.Sprintf("침투 테스트 보고서 — %s", t.Description),
		ArtifactImage:  s.artifactImageResolver(t.ID, 0),
		Coverage:       s.reportCoverage(t),
	})
	name := fmt.Sprintf("pojun-report-task%s-%s.docx", t.ID, time.Now().Format("20060102"))
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", attachmentDisposition(name))
	w.WriteHeader(200)
	_ = doc.Encode(w)
}

// artifactImageResolver는 증거 첨부 이미지 리졸버를 구성합니다(v0.5.0): 이 작업 내의 것만 대상으로 합니다.
// 이미지 첨부: 이미지 아님/작업 간/파일 유실 모두 ok=false를 반환합니다(보고서는 텍스트 설명으로 강등).
func (s *Server) artifactImageResolver(taskID string, onlyFindingID int64) func(int64) ([]byte, string, bool) {
	if taskID == "" {
		return nil
	}
	return func(id int64) ([]byte, string, bool) {
		pg := s.m.PG()
		if pg == nil {
			return nil, "", false
		}
		a, err := pg.GetTaskArtifact(id)
		if err != nil || a == nil || a.TaskID != taskID {
			return nil, "", false
		}
		// 단일 취약점 보고서에는 '해당 취약점의 이미지'만 포함하며, 다른 취약점 소속이거나 작업 수준인 자료는 일절 포함하지 않습니다.
		// 대상을 혼동하지 않도록 한다.
		if onlyFindingID > 0 && a.FindingID != onlyFindingID {
			return nil, "", false
		}
		data, ok := s.artifactImageData(a)
		caption := a.Note
		if caption == "" {
			caption = a.Name
		}
		// 문서 첨부(v0.4.21): 문서를 인용할 때 첫 페이지 미리보기 이미지를 삽입해 보고서에서도 '볼 수' 있게 함.
		if !ok && a.PreviewState == "ready" && a.PreviewPages > 0 {
			p := filepath.Join(s.previewDir(a.TaskID, a.ID), "page-1.jpg")
			if b, err := os.ReadFile(p); err == nil && len(b) > 0 {
				data, ok = b, true
				caption = caption + "(문서 1페이지 미리보기)"
			}
		}
		if !ok {
			return nil, "", false
		}
		// 큰 이미지는 먼저 1600px JPEG로 압축: 20MB 원본을 그대로 docx에 넣으면 보고서가 수십 MB로 불어남.
		if len(data) > 2<<20 {
			if small, ok := s.shrinkDocxImage(data); ok {
				data = small
			}
		}
		return data, caption, true
	}
}

// shrinkDocxImage는 큰 이미지를 긴 변 1600의 JPEG로 축소하며, 실패하면 false를 반환하고 호출자가 원본 이미지를 사용합니다.
// findingDocName은 단일 취약점 보고서 다운로드 이름을 구성합니다(#140): 번호와 취약점 이름 포함
// （pojun-finding-122-sql注入.docx），替代只有编号+日期的难分辨格式。
// 이름을 파일 시스템 안전화: 경로 구분자/제어 문자/예약 문자를 공백으로 바꾸고, 공백을 압축하며,
// 전체 길이 클램프(번호 구간 유지); 이름이 비면 기존 날짜 형식으로 폴백.
func findingDocName(id int64, title string) string {
	const maxNameRunes = 60
	var b strings.Builder
	for _, r := range strings.Map(func(r rune) rune {
		switch r {
		case '/', '\\', ':', '*', '?', '"', '<', '>', '|', '\t', '\n', '\r':
			return ' '
		}
		if r < 0x20 {
			return -1
		}
		return r
	}, strings.TrimSpace(title)) {
		b.WriteRune(r)
		if b.Len() >= maxNameRunes {
			break
		}
	}
	name := strings.TrimSpace(b.String())
	if name == "" {
		return fmt.Sprintf("pojun-finding-%d-%s.docx", id, time.Now().Format("20060102"))
	}
	return fmt.Sprintf("pojun-finding-%d-%s.docx", id, name)
}

func (s *Server) shrinkDocxImage(data []byte) ([]byte, bool) {
	f, err := os.CreateTemp("", "pojun-embed-*.img")
	if err != nil {
		return nil, false
	}
	src := f.Name()
	defer os.Remove(src)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return nil, false
	}
	if err := f.Close(); err != nil {
		return nil, false
	}
	dst := src + ".jpg"
	defer os.Remove(dst)
	if err := writeThumbnail(src, dst, 1600); err != nil {
		return nil, false
	}
	out, err := os.ReadFile(dst)
	if err != nil || len(out) == 0 || len(out) >= len(data) {
		return nil, false
	}
	return out, true
}

// taskCustomerNames 작업 관련 기업명(표지 '의뢰자' 행; A12).
func (s *Server) taskCustomerNames(t *Task) string {
	if len(t.CompanyIDs) == 0 {
		return ""
	}
	names := make([]string, 0, len(t.CompanyIDs))
	for _, id := range t.CompanyIDs {
		c, err := s.m.pg.Companies().GetCompany(id)
		if err != nil || c == nil {
			continue
		}
		names = append(names, c.Name)
	}
	return strings.Join(names, "、")
}

// taskTestWindow 테스트 창 설명(표지/방법론 장; A12).
func taskTestWindow(t *Task) string {
	if t.FirstRunAt <= 0 {
		return ""
	}
	start := time.Unix(t.FirstRunAt, 0).UTC().Format("2006-01-02 15:04 UTC")
	if t.CompletedAt > 0 {
		return start + " ~ " + time.Unix(t.CompletedAt, 0).UTC().Format("2006-01-02 15:04 UTC")
	}
	return start + " 부터(작업 미완료, 데이터는 보고서 생성 시점 기준)"
}

// exportFindingDocx 단일 취약점 보고서(Word).
func (s *Server) exportFindingDocx(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "bad finding id")
		return
	}
	f, err := s.m.pg.GetFinding(id)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	if f == nil {
		writeErr(w, 404, "finding not found")
		return
	}
	names := s.reportAssetNames([]*db.DBFinding{f})
	retests, _ := s.m.pg.ListFindingRetests(f.ID)
	customer := ""
	classification := ""
	if f.TaskID != nil && *f.TaskID > 0 {
		if t := s.m.ResolveTask(strconv.FormatInt(*f.TaskID, 10)); t != nil {
			customer = s.taskCustomerNames(t)
			classification = "내부 자료 · 인가된 측만"
		}
	}
	doc := report.BuildFindingDocx(report.FindingDocxInput{
		Finding:        f,
		GeneratedAt:    time.Now(),
		AssetNameMap:   names,
		Retests:        retests,
		Customer:       customer,
		Classification: classification,
		ArtifactImage: func() func(int64) ([]byte, string, bool) {
			if f.TaskID == nil || *f.TaskID <= 0 {
				return nil
			}
			// 단일 취약점 보고서는 엄격히 이 취약점에 속한 그래프만 포함합니다(v0.4.20): 더 이상 작업 수준 그래프로 폴백하지 않습니다;
			// 과거 사진은 작업 '증거 첨부'에서 일괄 귀속 변경할 수 있습니다.
			return s.artifactImageResolver(strconv.FormatInt(*f.TaskID, 10), f.ID)
		}(),
	})
	name := findingDocName(f.ID, f.Name)
	w.Header().Set("Content-Type", "application/vnd.openxmlformats-officedocument.wordprocessingml.document")
	w.Header().Set("Content-Disposition", attachmentDisposition(name))
	w.WriteHeader(200)
	_ = doc.Encode(w)
}
