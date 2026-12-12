package server

// 지능형 연관(v0.4.42): 작업 수준 데이터/로그 증거가 취약점에 자동 귀속됩니다.
//
// 데이터 프로파일링(5 작업): data/log 증거 중 약 25%가 finding에 연결되지 않음 — worker가 증거를 저장할 때의 허점
// 아직 보고되지 않았고, 나중에도 아무도 보충 등록하지 않았습니다. 여기서는 '호스트 교차'에 따라 자동으로 보충 등록합니다: 증거의 name/note/
// source_url/storage에서 도메인을 추출해 취약점 앵커 자산의 도메인/url과 교집합을 구합니다—
// · 정확히 1개의 취약점에 매칭 → 자동 바인딩(source에 auto-bind 표시, 소속은 수동 변경 가능);
// · 여러 개 일치 → 건너뜀(모호하므로 차라리 건드리지 않음);
// · 적중 0건 → 건너뜀.
// 전 과정에서 finding_id만 쓰고 내용은 바꾸지 않습니다; 사용자는 증거 카드에서 언제든 태스크 수준으로 되돌릴 수 있습니다.

import (
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"github.com/chu0119/pojun/db"
)

var hostInTextRe = regexp.MustCompile(`(?i)(?:https?://)?([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)(?::\d+)?`)

func extractHosts(text string) map[string]bool {
	out := map[string]bool{}
	for _, m := range hostInTextRe.FindAllStringSubmatch(text, 24) {
		h := strings.ToLower(m[1])
		if h != "" && strings.Contains(h, ".") {
			out[h] = true
		}
	}
	return out
}

func (s *Server) autoBindArtifacts(w http.ResponseWriter, r *http.Request) {
	t, ok := s.m.Task(r.PathValue("id"))
	if !ok {
		writeErr(w, 404, "task not found")
		return
	}
	pg := s.m.pg
	arts, err := pg.ListTaskArtifacts(t.ID)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}
	findings, err := pg.ListFindingsForExport(db.FindingFilter{TaskID: t.ID}, nil)
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	// 취약점 → 호스트 집합(앵커 자산 + 보고서/증거 텍스트 내 호스트)
	findingHosts := map[int64]map[string]bool{}
	findingInfo := map[int64]string{}
	for _, f := range findings {
		if f.ID == 0 {
			continue
		}
		hosts := map[string]bool{}
		text := f.Name + "\n" + f.Summary + "\n" + f.Evidence
		for h := range extractHosts(text) {
			hosts[h] = true
		}
		findingHosts[f.ID] = hosts
		findingInfo[f.ID] = f.Name
	}

	bound := 0
	skipped := 0
	details := []string{}
	for _, a := range arts {
		if a.FindingID != 0 || (a.Kind != "data" && a.Kind != "log") {
			continue
		}
		text := a.Name + "\n" + a.Note + "\n" + a.SourceURL + "\n" + a.Storage
		hosts := extractHosts(text)
		if len(hosts) == 0 {
			skipped++
			continue
		}
		matches := []int64{}
		for fid, fhosts := range findingHosts {
			for h := range hosts {
				if fhosts[h] {
					matches = append(matches, fid)
					break
				}
			}
		}
		if len(matches) != 1 {
			skipped++
			continue
		}
		fid := matches[0]
		if _, err := pg.UpdateTaskArtifactFinding(a.ID, fid); err != nil {
			skipped++
			continue
		}
		bound++
		details = append(details, fmt.Sprintf("%s → #%d %s", a.Name, fid, truncateRunes(findingInfo[fid], 40)))
	}
	sort.Strings(details)
	writeJSON(w, 200, map[string]any{"bound": bound, "skipped": skipped, "details": details})
}

func truncateRunes(s string, n int) string {
	r := []rune(strings.TrimSpace(s))
	if len(r) <= n {
		return string(r)
	}
	return string(r[:n]) + "…"
}
