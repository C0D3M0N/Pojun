package report

// 보고서 내보내기 docx 조립: 작업 종합 보고서 + 단일 취약점 보고서.
// 데이터는 findings 테이블(ListFindingsForExport/GetFinding, report 본문과 증거 포함)에서 가져옵니다,
// 여기서는 레이아웃만 담당합니다; 내장 템플릿의 두 가지 레이아웃은 BuildTaskDocx / BuildFindingDocx를 참고하세요.

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// TaskDocxInput은 종합 보고서의 입력이다.
type TaskDocxInput struct {
	TaskID      int64
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.DBFinding
	// Goals는 항목별 작업 목표 및 달성 상태입니다(레드팀 버전 v0.6.31에서 하달); nil = 보고서에서 「목표 달성 상황」 생략.
	Goals []GoalLine
	// AssetNames 자산 id → 읽을 수 있는 이름(도메인/IP/URL). nil/누락 항목은 "id:N"으로 폴백(A8).
	AssetNames map[int64]string
	// Retests finding id → 재검증 기록(최신순). 보고서에는 '재검증 기록' 섹션(A9)이 포함됨.
	Retests map[int64][]*db.FindingRetest
	// Customer 위탁자 (기업명, 쉼표 연결; 비어 있음 = 표지에서 해당 행 생략). A12
	Customer string
	// TestWindow 테스트 윈도 설명(예: 「2026-10-29 ~ 2026-10-31」; 비어 있음 = 생성 시간만 제공). A12
	TestWindow string
	// AppendixAssets 부록 자산 목록: 유형 → 읽기 가능한 이름 목록(A16; nil = 부록 없음).
	AppendixAssets map[string][]string
	// Classification 보안 등급/용도 자리표시자(비어 있음 = 기본 「내부 자료 · 승인된 주체만」). A12
	Classification string
	// PageHeader 헤더 텍스트(빈 값 = 「침투 테스트 보고서」).
	PageHeader string
	// ArtifactImage 증거 첨부 이미지 파서(v0.5.0): Markdown 안에
	// ![설명](artifact:<id>)는 이미지로 포함됩니다. nil = 텍스트 설명으로 대체됩니다.
	ArtifactImage func(id int64) (data []byte, caption string, ok bool)
	// Coverage는 '커버리지 및 제외' 섹션(v0.4.100); nil = 생략.
	Coverage *CoverageSection
}

func sevRankKey(f *db.DBFinding) int {
	switch strings.ToLower(f.Severity) {
	case "critical":
		return 0
	case "high":
		return 1
	case "medium":
		return 2
	case "low":
		return 3
	default:
		return 4
	}
}

// BuildTaskDocx 작업 총 보고서 렌더링:
// 표지 페이지(가운데 제목/의뢰자/기밀 등급/날짜) → 목차 페이지(TOC 필드) → 1. 평가 개요 →
// 2. 테스트 범위와 방법론 → 3. 취약점 상세(카테고리별 접기 그룹화+색상 표시+재테스트+트래픽 증거) →
// 4. 수정 우선순위 로드맵 → 부록 A 자산 목록.
// 동일 유형 취약점×다중 호스트의 중복 보고는 카테고리 계층에서 접혀 표시됩니다.
func BuildTaskDocx(in TaskDocxInput) *Docx {
	d := NewDocx()
	embedGongwenFonts(d) // 공문서 글꼴을 문서와 함께 임베드(GB/T 9704 전 구간)
	d.SetArtifactImageResolver(in.ArtifactImage)
	if in.PageHeader != "" {
		d.SetHeaderText(in.PageHeader)
	}

	// ── 표지 페이지(A3): 중앙 큰 제목 + 메타 정보, 기존 첫 줄 H1을 대체 ──
	for i := 0; i < 6; i++ {
		d.CoverLine("", 0, false) // 수직 아래로 누르기
	}
	d.CoverLine(in.Title, 52, true)
	d.CoverLine("", 0, false)
	if in.Customer != "" {
		d.CoverLine("의뢰자:"+in.Customer, 28, false)
	}
	classification := in.Classification
	if classification == "" {
		classification = "내부 자료 · 인가된 측만"
	}
	d.CoverLine(classification, 24, false)
	d.CoverLine("", 0, false)
	d.CoverLine("보고서 생성 시간:"+FormatTimeUTC(in.GeneratedAt), 24, false)
	d.CoverLine(fmt.Sprintf("취약점 총계:%d(심각 %d / 높음 %d / 중간 %d / 낮음 %d)",
		len(in.Findings), countSev(in.Findings, "critical"), countSev(in.Findings, "high"),
		countSev(in.Findings, "medium"), countSev(in.Findings, "low")), 24, false)
	d.PageBreak()

	// ── 목차 페이지(A4): TOC 필드, settings.xml updateFields 자동 새로 고침 켜기 ──
	d.TOC()
	d.PageBreak()

	// ── 1. 평가 개요 ──
	d.H1("1. 평가 개요")
	if len(in.AssetCounts) > 0 {
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		rows := make([][]string, 0, len(types))
		total := 0
		for _, ty := range types {
			rows = append(rows, []string{assetTypeCN(ty), fmt.Sprint(in.AssetCounts[ty])})
			total += in.AssetCounts[ty]
		}
		d.Table([]string{"자산 유형", "수량"}, rows)
		d.P(fmt.Sprintf("자산 합계:%d", total))
	}
	// 심각도 분포 표(행 배경색은 심각도에 따름, A2)
	d.H2("취약점 심각도 분포")
	rows := make([][]string, 0, 4)
	fills := make([]string, 0, 4)
	for _, sev := range []string{"critical", "high", "medium", "low"} {
		n := countSev(in.Findings, sev)
		if n > 0 {
			rows = append(rows, []string{SeverityCN(sev), fmt.Sprint(n)})
			fills = append(fills, SeverityHexSoft(sev))
		}
	}
	d.TableFills([]string{"심각도", "수량"}, rows, fills)

	// 취약점 유형 분포(같은 유형의 다중 호스트 보고는 여기서 한 줄로 접힘—'이터널블루×16 호스트'
	// 개요에서는 숫자 하나이며, 16페이지 세부 내역을 넘길 필요가 없다)
	if groups := groupByClass(in.Findings); len(groups) > 0 {
		d.H2("취약점 유형 분포")
		rows := make([][]string, 0, len(groups))
		for _, g := range groups {
			rows = append(rows, []string{g.class, fmt.Sprint(len(g.items)), fmt.Sprint(len(g.assets))})
		}
		d.Table([]string{"취약점 카테고리", "건수", "관련 자산 수"}, rows)
	}
	d.PageBreak()

	// ── 2. 테스트 범위와 방법론(A14: 데이터는 모두 있으니 장만 구성하면 됨)──
	d.H1("2. 테스트 범위 및 방법론")
	if in.Goal != "" {
		d.H2("작업 목표")
		d.P(in.Goal)
	}
	// 목표 달성 상황(레드팀 버전 v0.6.31 하향): 항목별로 증명 여부를 나열하고, 전부 달성되지 않았을 때 명확히 표시한다.
	if len(in.Goals) > 0 {
		met, total := GoalTally(in.Goals)
		d.H2("목표 달성 현황")
		if met < total {
			d.P(fmt.Sprintf("총 %d개의 작업 목표 중 %d개 달성 입증됨. 미달성 목표는 사실대로 기록하고, 이번 작업은 '미완료'로 보관합니다.", total, met))
		} else {
			d.P(fmt.Sprintf("총 %d개의 작업 목표, 모두 재현 가능한 증거로 달성 입증됨.", total))
		}
		rows := make([][]string, 0, len(in.Goals))
		for _, g := range in.Goals {
			state := "미달성"
			if g.Met() {
				state = "달성됨"
			}
			rows = append(rows, []string{g.Text, state, nz(g.Criteria, "—")})
		}
		d.Table([]string{"대상", "상태", "인수 기준"}, rows)
	}
	d.H2("테스트 창")
	if in.TestWindow != "" {
		d.P("테스트 실행 창:" + in.TestWindow)
	}
	d.P("보고서 생성 시간:" + FormatTimeUTC(in.GeneratedAt))
	// 커버리지와 제외(v0.4.100): planner 상황/엔진 알림과 같은 소스로, "무엇을 테스트하지 않았는지"를 명확히 합니다.
	if c := in.Coverage; c != nil {
		d.H2("커버리지 및 제외")
		d.P(fmt.Sprintf("범위 내 자산 %d개, 도달 %d개, 진행 중 %d개, 확인된 취약점 %d개.", c.Assets, c.Tested, c.InProgress, c.Findings))
		if len(c.Rows) > 0 {
			rows := make([][]string, 0, len(c.Rows))
			for _, r := range c.Rows {
				rows = append(rows, []string{r.Dimension, assetTypeCN(r.AssetType), fmt.Sprint(r.Untested), nz(r.Samples, "—")})
			}
			d.Table([]string{"미측정 차원", "자산 유형", "미테스트 수량", "샘플 자산"}, rows)
		}
		if c.Note != "" {
			d.P(c.Note)
		}
	}
	if len(in.AssetCounts) > 0 {
		d.H2("테스트 범위")
		d.P("이번 테스트는 다음 자산 유형을 포함합니다(세부 내용은 부록 A 참조):")
		types := make([]string, 0, len(in.AssetCounts))
		for k := range in.AssetCounts {
			types = append(types, k)
		}
		sort.Strings(types)
		parts := make([]string, 0, len(types))
		for _, ty := range types {
			parts = append(parts, fmt.Sprintf("%s ×%d", assetTypeCN(ty), in.AssetCounts[ty]))
		}
		d.Bullet(strings.Join(parts, "；"))
	}
	d.H2("방법론")
	d.P("이번 평가는 AI 멀티 Agent 자율 침투 플랫폼 POJUN이 수행: 계획 Agent가 목표와 자산 상황에 따라 탐색을 배포" +
		"의도 테스트, 실제 도구(nmap/httpx/nuclei/ffuf/sqlmap 등)로 Agent를 실행해 정찰·취약점 검증 완료" +
		"및 악용, 전체 트래픽은 기록 프록시를 거쳐 흔적이 남습니다; 취약점 결론은 모두 재현 가능한 증거(PoC 명령/요청 응답)로 뒷받침되어야 합니다," +
		"critical/high 등급 발견 사항은 재검사 기록에 따라 독립적으로 재검증할 것을 권장합니다.")
	d.P("심각도 평가는 CVSS v3.1을 참조하고 비즈니스 영향과 함께 수동 보정; 수정 우선순위 제안은 4장 참조.")
	d.PageBreak()

	// ── 3. 취약점 상세: 카테고리별 그룹 접기(카테고리 내 심각도 내림차순), 카테고리는 건수 내림차순 ──
	d.H1("3. 취약점 상세")
	groups := groupByClass(in.Findings)
	for gi, g := range groups {
		d.H2(fmt.Sprintf("3.%d %s(총 %d건)", gi+1, g.class, len(g.items)))
		for fi, f := range g.items {
			// 심각도 색상 표시(A2): 제목 색상이 등급에 따라 달라져 한눈에 분류
			if hex := SeverityHex(f.Severity); hex != "" {
				d.headingColored(fmt.Sprintf("3.%d.%d [%s] %s", gi+1, fi+1, SeverityCN(f.Severity), findingTitle(f)), 3, hex)
			} else {
				d.H3(fmt.Sprintf("3.%d.%d [%s] %s", gi+1, fi+1, SeverityCN(f.Severity), findingTitle(f)))
			}
			d.P(fmt.Sprintf("취약점 유형:%s", nz(f.VulnClass, "미분류")))
			if len(f.AssetIDs) > 0 {
				d.P(fmt.Sprintf("영향 자산:%s", assetNames(f.AssetIDs, in.AssetNames)))
			}
			d.P(fmt.Sprintf("발견 시간:%s · 발견자:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
			if strings.TrimSpace(f.Summary) != "" {
				d.H4("요약")
				d.P(f.Summary)
			}
			if body := strings.TrimSpace(f.Report); body != "" {
				d.H4("상세 보고서")
				writeMarkdownish(d, body)
			}
			if ev := strings.TrimSpace(f.Evidence); ev != "" {
				d.H4("증거 / PoC")
				d.Code(ev)
			}
			writeTrafficEvidenceDocx(d, f)
			writeRetestDocx(d, f, in.Retests)
			d.P("")
		}
	}
	d.PageBreak()

	// ── 4. 수정 우선순위 로드맵(A15: 즉시/계획/적기 3단계) ──
	d.H1("4. 수정 우선순위 로드맵")
	writeRemediationRoadmap(d, in.Findings)

	// ── 부록 A: 자산 목록(A16) ──
	if len(in.AppendixAssets) > 0 {
		d.PageBreak()
		d.H1("부록 A 자산 목록")
		types := make([]string, 0, len(in.AppendixAssets))
		for k := range in.AppendixAssets {
			types = append(types, k)
		}
		sort.Strings(types)
		const appendixCap = 200 // 단일 유형은 최대 200개까지 나열하며, 초과 시 플랫폼에서 확인하라는 안내를 표시
		for _, ty := range types {
			names := in.AppendixAssets[ty]
			if len(names) == 0 {
				continue
			}
			d.H2(assetTypeCN(ty) + fmt.Sprintf("(총 %d)", len(names)))
			shown := names
			if len(shown) > appendixCap {
				shown = shown[:appendixCap]
			}
			rows := make([][]string, 0, len(shown))
			for i, n := range shown {
				rows = append(rows, []string{fmt.Sprint(i + 1), n})
			}
			d.Table([]string{"#", "자산"}, rows)
			if len(names) > appendixCap {
				d.P(fmt.Sprintf("(나머지 %d개는 생략, 플랫폼 '자산' 페이지에서 전체 확인 가능.)", len(names)-appendixCap))
			}
		}
	}
	return d
}

// writeRemediationRoadmap은 수정 우선순위 3단계 표(A15)를 작성합니다.
// v1은 「목록+공통 가이드」 형태를 사용합니다—각 취약점별 전용 수정 권고는 상세 보고서 본문의
// '수정 권장' 섹션에서는 '무엇을 먼저 고칠지'의 순서 문제를 해결합니다.
func writeRemediationRoadmap(d *Docx, fs []*db.DBFinding) {
	tiers := []struct {
		title  string
		sevs   []string
		advice string
	}{
		{"즉시 시정(7일 이내 권장)", []string{"critical", "high"},
			"직접 악용/데이터 유출 위험이 있으므로 즉시 수정 배정과 임시 완화(WAF 규칙/서비스 중단/접근 제어 강화)를 권장합니다.",
		},
		{"단기 계획(30일 이내 권장)", []string{"medium"},
			"특정 조건에서만 악용 가능하거나 영향이 제한적이므로 일반 반복 수정에 포함하고, 수정 후 재테스트 검증을 거칩니다.",
		},
		{"적절한 시점에 배치", []string{"low", "info"},
			"위험이 낮거나 보안 강화 권고 사항이므로 버전 업데이트에 따라 처리하며, 구성 관련 항목은 먼저 조정할 수 있습니다.",
		},
	}
	for _, tier := range tiers {
		var items []*db.DBFinding
		for _, f := range fs {
			for _, s := range tier.sevs {
				if strings.EqualFold(f.Severity, s) {
					items = append(items, f)
					break
				}
			}
		}
		d.H2(tier.title)
		if len(items) == 0 {
			d.P("현재 항목 없음.")
			continue
		}
		d.P(tier.advice)
		sort.SliceStable(items, func(i, j int) bool { return sevRankKey(items[i]) < sevRankKey(items[j]) })
		rows := make([][]string, 0, len(items))
		for i, f := range items {
			rows = append(rows, []string{fmt.Sprint(i + 1), findingTitle(f), SeverityCN(f.Severity), statusCN(f.Status)})
		}
		d.TableFills([]string{"#", "취약점", "심각도", "현재 상태"}, rows, nil)
	}
}

// statusCN 분류 상태 중국어(로드맵 차트용).
func statusCN(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "pending":
		return "처리 대기"
	case "in_progress":
		return "처리 중"
	case "confirmed":
		return "확인됨"
	case "resolved":
		return "처리됨"
	case "fixed":
		return "수정 완료"
	case "false_positive":
		return "오탐"
	case "ignored":
		return "무시"
	case "duplicate":
		return "중복"
	case "risk_accepted":
		return "위험 수용"
	default:
		return nz(s, "-")
	}
}

// assetNames 자산 id 목록 → 읽을 수 있는 이름(A8). 매핑이 없으면 "id:N"으로 폴백.
func assetNames(ids []int64, names map[int64]string) string {
	parts := make([]string, 0, len(ids))
	for _, id := range ids {
		if n, ok := names[id]; ok && strings.TrimSpace(n) != "" {
			parts = append(parts, n)
			continue
		}
		parts = append(parts, fmt.Sprintf("id:%d", id))
	}
	return strings.Join(parts, ", ")
}

// retestVerdictCN 재검증 결론 중국어(A9).
func retestVerdictCN(v string) string {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "reproduced":
		return "재현됨"
	case "fixed":
		return "수정 완료"
	case "inconclusive":
		return "결론을 내릴 수 없음"
	default:
		return nz(v, "-")
	}
}

// writeRetestDocx 재테스트 기록 하위 섹션(A9): 최신 결론을 먼저 두고, 과거 건수는 주석으로 표기합니다.
func writeRetestDocx(d *Docx, f *db.DBFinding, retests map[int64][]*db.FindingRetest) {
	rs := retests[f.ID]
	if len(rs) == 0 {
		return
	}
	latest := rs[0]
	d.H4("재검증 기록")
	line := fmt.Sprintf("최근 재테스트:%s · %s", retestVerdictCN(latest.Verdict), FormatTimeUTC(latest.CreatedAt))
	if s := strings.TrimSpace(latest.Summary); s != "" {
		line += " · " + s
	}
	d.P(line)
	if len(rs) > 1 {
		d.P(fmt.Sprintf("과거 재테스트 총 %d회(플랫폼 「발견 → 재테스트」에서 전 과정 확인 가능).", len(rs)))
	}
}

// trafficRoleCN 트래픽 증거 역할 중국어(A10).
func trafficRoleCN(role string) string {
	switch strings.ToLower(strings.TrimSpace(role)) {
	case "baseline":
		return "정상 대조"
	case "proof":
		return "취약점 증명"
	case "verification":
		return "추가 검증"
	case "supporting":
		return "보조 증거"
	default:
		return nz(role, "-")
	}
}

// writeTrafficEvidenceDocx 트래픽 증거 섹션(A10): md 내보내기(report/findings.go)는 이미 있음
// 이 로직은 여기서 Word 측에 동형으로 표시됩니다. 바인딩 메타정보 + 요청/응답 헤더 코드 블록. 메시지 본문
// 부피가 크고 바이너리 형태를 포함하므로, 전달물은 헤더와 스냅샷 메타정보를 유지합니다(본문은 md로 내보낸 첨부 파일로 전달).
func writeTrafficEvidenceDocx(d *Docx, f *db.DBFinding) {
	if len(f.TrafficBindings) == 0 {
		return
	}
	stale := f.Report != "" && f.EvidenceVersion != f.ReportEvidenceVersion
	d.H4("연관 트래픽 증거")
	d.P(fmt.Sprintf("증거 버전:%d · 바인딩 %d건", f.EvidenceVersion, len(f.TrafficBindings)))
	if stale {
		d.P("⚠ 증거가 변경되어 상세 보고서 업데이트 예정입니다.")
	}
	for i, b := range f.TrafficBindings {
		d.P(fmt.Sprintf("%d. 증거 #%d · %s — %s %s · 상태 코드 %d",
			i+1, b.ID, trafficRoleCN(b.Role), nz(b.Snapshot.Method, "GET"), b.Snapshot.URL, b.Snapshot.Status))
		if n := strings.TrimSpace(b.Note); n != "" {
			d.PRich("   설명:" + n)
		}
		if h := strings.TrimSpace(b.Snapshot.ReqHead); h != "" {
			d.P("요청 헤더:")
			d.Code(h)
		}
		if h := strings.TrimSpace(b.Snapshot.RespHead); h != "" {
			d.P("응답 헤더:")
			d.Code(h)
		}
	}
}

// classGroup은 같은 취약점 카테고리의 발견 항목을 집계합니다(중복 제거된 자산 집합 포함).
// 정규화에는 db.NormalizeVulnClass를 사용합니다: 쓰기 계층에서는 새 레코드가 이미 정규화됨, 과거 변형(SQLi vs 인젝션)
// 읽기 측에서도 동일하게 접어, 전체 보고서가 오래된 데이터 때문에 빈 구멍이 생기지 않게 합니다.
type classGroup struct {
	class  string
	items  []*db.DBFinding
	assets map[int64]struct{}
}

func groupByClass(fs []*db.DBFinding) []classGroup {
	idx := map[string]*classGroup{}
	var order []string
	for _, f := range fs {
		c := db.NormalizeVulnClass(f.VulnClass)
		if c == "" {
			c = "미분류"
		}
		g, ok := idx[c]
		if !ok {
			g = &classGroup{class: c, assets: map[int64]struct{}{}}
			idx[c] = g
			order = append(order, c)
		}
		g.items = append(g.items, f)
		for _, a := range f.AssetIDs {
			g.assets[a] = struct{}{}
		}
	}
	sort.SliceStable(order, func(i, j int) bool {
		gi, gj := idx[order[i]], idx[order[j]]
		// 개수 내림차순, 같은 개수는 범주명 사전순으로 정렬하여 안정성 보장
		if len(gi.items) != len(gj.items) {
			return len(gi.items) > len(gj.items)
		}
		return gi.class < gj.class
	})
	out := make([]classGroup, 0, len(order))
	for _, c := range order {
		g := idx[c]
		sort.SliceStable(g.items, func(i, j int) bool { return sevRankKey(g.items[i]) < sevRankKey(g.items[j]) })
		out = append(out, *g)
	}
	return out
}

// FindingDocxInput는 단일 취약점 보고서의 입력입니다(v0.4.0: 총 보고서와 같은 수준의 표지/머리글).
type FindingDocxInput struct {
	Finding *db.DBFinding
	// ArtifactImage 증거 첨부 이미지 파서(v0.5.0, TaskDocxInput.ArtifactImage 참조).
	ArtifactImage  func(id int64) (data []byte, caption string, ok bool)
	GeneratedAt    time.Time
	AssetNameMap   map[int64]string
	Retests        []*db.FindingRetest
	Customer       string // 의뢰자 (비어 있으면 해당 행 생략)
	Classification string // 보안 등급 자리표시자(비어 있음 = 기본 '내부 자료 · 승인된 사용자만')
}

// BuildFindingDocx는 단일 취약점 보고서(재현 단계/증거/수정 제안을 포함하는 자체 포함 문서)를 렌더링합니다.
// v0.4.0: 실제 표지 페이지 추가(가운데 제목/의뢰자/기밀 등급/날짜) + 머리글(취약점명) — 종합 보고서와
// 동일한 전달 기준; 본문의 요청/응답/재테스트 섹션은 v0.3.93 렌더링을 따릅니다.
func BuildFindingDocx(in FindingDocxInput) *Docx {
	f := in.Finding
	generatedAt := in.GeneratedAt
	d := NewDocx()
	embedGongwenFonts(d) // 공문서 글꼴을 문서와 함께 임베드(GB/T 9704 전 구간)
	d.SetArtifactImageResolver(in.ArtifactImage)
	d.SetHeaderText("침투 테스트 보고서 — " + findingTitle(f))

	// 표지 페이지(총 보고서와 동일한 레이아웃)
	for i := 0; i < 6; i++ {
		d.CoverLine("", 0, false)
	}
	if hex := SeverityHex(f.Severity); hex != "" {
		d.CoverLineColored(fmt.Sprintf("[%s] %s", SeverityCN(f.Severity), findingTitle(f)), 44, hex, true)
	} else {
		d.CoverLine(fmt.Sprintf("[%s] %s", SeverityCN(f.Severity), findingTitle(f)), 44, true)
	}
	d.CoverLine("", 0, false)
	if in.Customer != "" {
		d.CoverLine("의뢰자:"+in.Customer, 28, false)
	}
	classification := in.Classification
	if classification == "" {
		classification = "내부 자료 · 인가된 측만"
	}
	d.CoverLine(classification, 24, false)
	d.CoverLine("", 0, false)
	d.CoverLine("보고서 생성 시간:"+FormatTimeUTC(generatedAt), 24, false)
	d.PageBreak()

	// 목차 페이지(전체 보고서와 일치: TOC 필드, settings updateFields에서 자동 새로고침 켜기)
	d.TOC()
	d.PageBreak()

	d.P(fmt.Sprintf("취약점 분류:%s · 심각도:%s · 상태:%s", nz(f.VulnClass, "미분류"), SeverityCN(f.Severity), statusCN(f.Status)))
	if len(f.AssetIDs) > 0 {
		d.P(fmt.Sprintf("영향 자산:%s", assetNames(f.AssetIDs, in.AssetNameMap)))
	}
	d.P(fmt.Sprintf("발견 시간:%s · 발견자:%s", FormatTimeUTC(f.CreatedAt), nz(f.Worker, "-")))
	if s := strings.TrimSpace(f.Summary); s != "" {
		d.Hei1("1. 취약점 개요")
		d.P(s)
	}
	if body := strings.TrimSpace(f.Report); body != "" {
		d.Hei1("2. 상세 보고서")
		writeMarkdownish(d, body)
	}
	if ev := strings.TrimSpace(f.Evidence); ev != "" {
		d.Hei1("3. 증거 / PoC")
		d.Code(ev)
	}
	// 4. 트래픽 증거 / 5. 재측정 기록 — 종합 보고서와 동일 출처(A9/A10)
	writeTrafficEvidenceDocx(d, f)
	if len(in.Retests) > 0 {
		d.Hei1("재검증 기록")
		latest := in.Retests[0]
		line := fmt.Sprintf("최근 재테스트:%s · %s", retestVerdictCN(latest.Verdict), FormatTimeUTC(latest.CreatedAt))
		if s := strings.TrimSpace(latest.Summary); s != "" {
			line += " · " + s
		}
		d.P(line)
		if len(in.Retests) > 1 {
			d.P(fmt.Sprintf("과거 재테스트 총 %d회.", len(in.Retests)))
		}
	} else {
		// 재검 미실시 표시(v0.4.27): pending이며 재검 기록이 전혀 없는 취약점은 보고서에 명확히 표시
		// 「수동 검토 대기」로, 보고서를 읽는 사람이 모델 결론을 검증된 사실로 착각하지 않도록 합니다.
		if strings.EqualFold(f.Status, "pending") {
			d.P("재테스트 기록: 미실시(수동 검토 대기)")
		}
	}
	return d
}

// writeMarkdownish는 finding.report의 Markdown을 Word에 배치합니다(A5 리치 렌더링):
// - '# '/'## '/'### ' → H3/H4/H4(취약점 제목은 이미 H3이므로 본문 소절은 더 이상 평탄화하지 않음)
// - '- '/'* ' → 불릿(numbering.xml 수정 후 실제 렌더링)
// - '```' 펜스 → 코드 블록
// - '| |' 표 블록 → 실제 OOXML 표(둘째 행 구분 행은 자동 제거)
// - '**굵게**' → 리치 텍스트 run(단락과 목록 항목 모두 지원)
// 나머지는 문단 단위로. Markdown 완전성을 추구하지 않음—보고서 본문은 모델 산출물이므로 일반적인 하위 집합만 커버하면 됩니다.
func writeMarkdownish(d *Docx, md string) {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inCode := false
	// 표 블록 수집: 연속된 |로 시작하는 행
	var tableBuf []string
	flushTable := func() {
		if len(tableBuf) == 0 {
			return
		}
		rows := make([][]string, 0, len(tableBuf))
		for _, ln := range tableBuf {
			cells := splitMarkdownRow(ln)
			if isTableSeparator(cells) {
				continue // |---|---| 구분 행
			}
			rows = append(rows, cells)
		}
		if len(rows) > 0 {
			header := rows[0]
			body := rows[1:]
			if len(body) == 0 {
				// 헤더 행만 있는 비정상 표는 일반 문단으로 출력됩니다.
				d.P(strings.Join(header, " | "))
			} else {
				d.Table(header, body)
			}
		}
		tableBuf = tableBuf[:0]
	}
	// 펜스 코드 블록 수집: 전체 블록이 하나의 Code 문단(줄 사이 w:br) — 줄마다 문단으로 만들면 긴
	// JSON/curl이 수십 개의 독립 단락으로 쪼개져 한 덩어리로 쌓였다(v0.4.1).
	var codeBuf []string
	flushCode := func() {
		if len(codeBuf) > 0 {
			d.Code(strings.Join(codeBuf, "\n"))
			codeBuf = codeBuf[:0]
		}
	}
	for _, ln := range lines {
		trimmed := strings.TrimSpace(ln)
		if strings.HasPrefix(trimmed, "```") {
			flushTable()
			flushCode()
			inCode = !inCode
			continue
		}
		if inCode {
			codeBuf = append(codeBuf, ln)
			continue
		}
		if strings.HasPrefix(trimmed, "|") && strings.HasSuffix(trimmed, "|") {
			tableBuf = append(tableBuf, trimmed)
			continue
		}
		flushTable()
		// 증거 첨부 이미지: ![설명](artifact:<id>) → 내장 스크린샷 + 캡션(v0.5.0).
		if artRe.MatchString(trimmed) {
			m := artRe.FindStringSubmatch(trimmed)
			alt, rawID := strings.TrimSpace(m[1]), m[2]
			id, _ := strconv.ParseInt(rawID, 10, 64)
			inserted := false
			if id > 0 && d.artifactImage != nil {
				if data, caption, ok := d.artifactImage(id); ok {
					if caption == "" {
						caption = alt
					}
					inserted = d.Image(data, caption)
				}
			}
			if !inserted {
				// 첨부 누락/이미지 아님/환경 미지원: 한 줄 설명으로 강등하고 보고서를 중단하지 않음.
				d.P("(증거 이미지:" + alt + ", 첨부 파일 누락 또는 임베드 불가)")
			}
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "### "):
			d.H4(strings.TrimPrefix(trimmed, "### "))
		case strings.HasPrefix(trimmed, "## "):
			// 공문 2급 제목: 카이체 3호(v0.4.3 정렬 참조본)
			d.Kai2(strings.TrimPrefix(trimmed, "## "))
		case strings.HasPrefix(trimmed, "# "):
			// 공문 1급 제목: 흑체 3호(v0.4.3 참조 문서 정렬)
			d.Hei1(strings.TrimPrefix(trimmed, "# "))
		case strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* "):
			// 중첩 목록: 줄 앞의 공백 2칸마다 한 단계(reporter는 흔히 2단계 목록을 작성), ilvl은 ...에 맡깁니다
			// numbering.xml의 다단계 정의; 평탄화하면 계층 관계가 전부 사라집니다(v0.4.0).
			indent := len(ln) - len(strings.TrimLeft(ln, " 	"))
			lvl := indent / 2
			if lvl > 2 {
				lvl = 2
			}
			fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:numPr><w:ilvl w:val="%d"/><w:numId w:val="1"/></w:numPr><w:ind w:firstLine="0" w:left="%d"/><w:jc w:val="both"/></w:pPr>`, lvl, 720+lvl*360)
			d.buf.WriteString(runsXML(parseRich(strings.TrimPrefix(strings.TrimPrefix(trimmed, "- "), "* "))))
			d.buf.WriteString(`</w:p>`)
		case trimmed == "":
			// 단락 사이 빈 줄, 단락 간격은 스타일이 제공하므로 건너뜀
		default:
			// 공문 일련번호 제목 인식(v0.4.3 정렬 참조본): reporter 본문에 자주 나타남
			// 「1. 조사 경과」(고딕체 1급)와 「(1) 현장 증거 수집.」(해서체 2급),
			// 짧은 줄은 제목으로 조판하고, 긴 줄은 여전히 본문으로(내용이 있는 문단을 잘못 건드리지 않도록).
			if gongwenHeiRe.MatchString(trimmed) && len([]rune(trimmed)) <= 40 {
				d.Hei1(trimmed)
				continue
			}
			if gongwenKaiRe.MatchString(trimmed) && len([]rune(trimmed)) <= 30 {
				d.Kai2(trimmed)
				continue
			}
			d.PRich(trimmed)
		}
	}
	flushTable()
	flushCode()
}

// 공문 번호 제목 인식: 1、/2、…로 시작(흑체 1급), (1)/(2)…로 시작(해서체 2급).
// 【전체 줄 구문】에만 적용됩니다——본문 내용이 있는 단락에는 영향을 주지 않습니다.
var (
	gongwenHeiRe = regexp.MustCompile(`^[一二三四五六七八九十]{1,3}、`)
	gongwenKaiRe = regexp.MustCompile(`^（[一二三四五六七八九十]{1,3}）`)
	// artRe가 보고서 내 증거 이미지 참조를 매칭: ![설명](artifact:12)
	artRe = regexp.MustCompile(`^!\[(.*?)\]\(artifact:(\d+)\)$`)
)

// splitMarkdownRow는 한 줄 | a | b | → [a, b]를 분리합니다.
func splitMarkdownRow(ln string) []string {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ln), "|"), "|")
	parts := strings.Split(trimmed, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// isTableSeparator는 |---|:---:| 구분 행을 인식한다.
func isTableSeparator(cells []string) bool {
	if len(cells) == 0 {
		return false
	}
	for _, c := range cells {
		t := strings.TrimSpace(c)
		if t == "" {
			return false
		}
		for _, r := range t {
			if r != '-' && r != ':' && r != ' ' {
				return false
			}
		}
	}
	return true
}

func countSev(fs []*db.DBFinding, sev string) int {
	n := 0
	for _, f := range fs {
		if strings.EqualFold(f.Severity, sev) {
			n++
		}
	}
	return n
}

// assetTypeCN 자산 유형 중국어(개요 표용).
func assetTypeCN(ty string) string {
	switch ty {
	case "root_domain":
		return "루트 도메인"
	case "subdomain":
		return "서브도메인"
	case "ip":
		return "IP"
	case "service":
		return "서비스"
	case "endpoint":
		return "엔드포인트"
	case "app":
		return "적용"
	default:
		return ty
	}
}
