package report

// 报告导出的 docx 组装:任务总报告 + 单漏洞报告。
// 数据从 findings 表(ListFindingsForExport/GetFinding,含 report 正文与证据)来,
// 这里只负责排版;内置模板的两套版式见 BuildTaskDocx / BuildFindingDocx。

import (
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
)

// TaskDocxInput 是总报告的输入。
type TaskDocxInput struct {
	TaskID      int64
	Title       string
	Goal        string
	GeneratedAt time.Time
	AssetCounts map[string]int
	Findings    []*db.DBFinding
	// Goals 是逐条任务目标及其达成状态（红队版 v0.6.31 下放）；nil = 报告省略「目标达成情况」。
	Goals []GoalLine
	// AssetNames 资产 id → 可读名（域名/IP/URL）。nil/缺项回退 "id:N"（A8）。
	AssetNames map[int64]string
	// Retests finding id → 复测记录（最新在前）。报告带「复测记录」小节（A9）。
	Retests map[int64][]*db.FindingRetest
	// Customer 委托方（企业名，逗号连接；空 = 封面省略该行）。A12
	Customer string
	// TestWindow 测试窗口描述（如「2026-10-29 ~ 2026-10-31」；空 = 只给生成时间）。A12
	TestWindow string
	// AppendixAssets 附录资产清单：类型 → 可读名列表（A16；nil = 无附录）。
	AppendixAssets map[string][]string
	// Classification 密级/用途占位（空 = 默认「内部资料 · 仅限授权方」）。A12
	Classification string
	// PageHeader 页眉文字（空 = 「渗透测试报告」）。
	PageHeader string
	// ArtifactImage 证据附件图片解析器（v0.5.0）：Markdown 里
	// ![说明](artifact:<id>) 会内嵌为图片；nil = 降级为文字说明。
	ArtifactImage func(id int64) (data []byte, caption string, ok bool)
	// Coverage 是「覆盖与排除」小节（v0.4.100）；nil = 省略。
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

// BuildTaskDocx 渲染任务总报告:
// 封面页（居中标题/委托方/密级/日期）→ 目录页（TOC 字段）→ 一、评估概览 →
// 二、测试范围与方法论 → 三、漏洞明细（按类别折叠分组+着色+复测+流量证据）→
// 四、修复优先级路线图 → 附录 A 资产清单。
// 同类漏洞×多主机的重复上报在类别层折叠呈现。
func BuildTaskDocx(in TaskDocxInput) *Docx {
	d := NewDocx()
	embedGongwenFonts(d) // 公文字体随文档嵌入（GB/T 9704 全链路）
	d.SetArtifactImageResolver(in.ArtifactImage)
	if in.PageHeader != "" {
		d.SetHeaderText(in.PageHeader)
	}

	// ── 封面页（A3）：居中大标题 + 元信息，替代原来的首行 H1 ──
	for i := 0; i < 6; i++ {
		d.CoverLine("", 0, false) // 垂直下压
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

	// ── 目录页（A4）：TOC 字段，settings.xml updateFields 打开自动刷新 ──
	d.TOC()
	d.PageBreak()

	// ── 一、评估概览 ──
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
	// 严重度分布表（行底色随严重度，A2）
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

	// 漏洞类别分布(同类别多主机上报在这里折叠成一行——"永恒之蓝×16 主机"
	// 在总览就是一个数字,不用翻 16 页明细)
	if groups := groupByClass(in.Findings); len(groups) > 0 {
		d.H2("취약점 유형 분포")
		rows := make([][]string, 0, len(groups))
		for _, g := range groups {
			rows = append(rows, []string{g.class, fmt.Sprint(len(g.items)), fmt.Sprint(len(g.assets))})
		}
		d.Table([]string{"취약점 카테고리", "건수", "관련 자산 수"}, rows)
	}
	d.PageBreak()

	// ── 二、测试范围与方法论（A14：数据都在，组章即可）──
	d.H1("2. 테스트 범위 및 방법론")
	if in.Goal != "" {
		d.H2("작업 목표")
		d.P(in.Goal)
	}
	// 目标达成情况（红队版 v0.6.31 下放）：逐条列出是否被证明，未全部达成时明确标注。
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
	// 覆盖与排除（v0.4.100）：与 planner 态势/引擎提醒同源，明确“没测什么”。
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

	// ── 三、漏洞明细:按类别分组折叠(类内按严重度降序),类别按条数降序──
	d.H1("3. 취약점 상세")
	groups := groupByClass(in.Findings)
	for gi, g := range groups {
		d.H2(fmt.Sprintf("3.%d %s(총 %d건)", gi+1, g.class, len(g.items)))
		for fi, f := range g.items {
			// 严重度着色（A2）：标题颜色随级别，一眼分诊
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

	// ── 四、修复优先级路线图（A15：立即/计划/择机三档）──
	d.H1("4. 수정 우선순위 로드맵")
	writeRemediationRoadmap(d, in.Findings)

	// ── 附录 A：资产清单（A16）──
	if len(in.AppendixAssets) > 0 {
		d.PageBreak()
		d.H1("부록 A 자산 목록")
		types := make([]string, 0, len(in.AppendixAssets))
		for k := range in.AppendixAssets {
			types = append(types, k)
		}
		sort.Strings(types)
		const appendixCap = 200 // 单类型最多列 200 条,超出提示去平台查看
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

// writeRemediationRoadmap 修复优先级三档表（A15）。
// v1 用「清单+通用指引」形态——每条漏洞的专项修复建议已在详细报告正文的
// 「修复建议」节，这里解决的是“先修哪个”的排序问题。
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

// statusCN 分拣状态中文（路线图表用）。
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

// assetNames 资产 id 列表 → 可读名（A8）。缺映射的回退 "id:N"。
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

// retestVerdictCN 复测结论中文（A9）。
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

// writeRetestDocx 复测记录小节（A9）：最新一次结论在前，历史条数附注。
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

// trafficRoleCN 流量证据角色中文（A10）。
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

// writeTrafficEvidenceDocx 流量证据小节（A10）：md 导出（report/findings.go）已有
// 此逻辑，这里在 Word 侧同构呈现——绑定元信息 + 请求/响应头代码块。报文正文
// 体积大且含二进制形态，交付件保留头部与快照元信息（正文走 md 导出的附件文件）。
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

// classGroup 同一漏洞类别的发现聚合(含去重资产集合)。
// 归一用 db.NormalizeVulnClass:写入层已归一新记录,历史变体(SQLi vs 注入)
// 在读取侧同样折叠,总报告不因旧数据开天窗。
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
		// 条数降序,同条数按类别名字典序保证稳定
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

// FindingDocxInput 是单漏洞报告的输入（v0.4.0：与总报告同级的封面/页眉）。
type FindingDocxInput struct {
	Finding *db.DBFinding
	// ArtifactImage 证据附件图片解析器（v0.5.0，见 TaskDocxInput.ArtifactImage）。
	ArtifactImage  func(id int64) (data []byte, caption string, ok bool)
	GeneratedAt    time.Time
	AssetNameMap   map[int64]string
	Retests        []*db.FindingRetest
	Customer       string // 委托方（空 = 省略该行）
	Classification string // 密级占位（空 = 默认「内部资料 · 仅限授权方」）
}

// BuildFindingDocx 渲染单漏洞报告(复现步骤/证据/修复建议的自包含文档)。
// v0.4.0：补真封面页（居中标题/委托方/密级/日期）+ 页眉（漏洞名）——与总报告
// 同一交付标准；正文里的请求/响应/复测章节沿用 v0.3.93 的渲染。
func BuildFindingDocx(in FindingDocxInput) *Docx {
	f := in.Finding
	generatedAt := in.GeneratedAt
	d := NewDocx()
	embedGongwenFonts(d) // 公文字体随文档嵌入（GB/T 9704 全链路）
	d.SetArtifactImageResolver(in.ArtifactImage)
	d.SetHeaderText("침투 테스트 보고서 — " + findingTitle(f))

	// 封面页（与总报告同版式）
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

	// 目录页（与总报告一致：TOC 字段，settings updateFields 打开自动刷新）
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
	// 四、流量证据 / 五、复测记录 —— 与总报告同源（A9/A10）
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
		// 未复测标注（v0.4.27）：pending 且没有任何复测记录的漏洞，报告里明确标出
		// 「待人工复核」，避免读报告的人把模型结论当成已验证事实。
		if strings.EqualFold(f.Status, "pending") {
			d.P("재테스트 기록: 미실시(수동 검토 대기)")
		}
	}
	return d
}

// writeMarkdownish 把 finding.report 的 Markdown 排进 Word（A5 富渲染）：
// - '# '/'## '/'### ' → H3/H4/H4（漏洞标题已是 H3，正文小节不再压平）
// - '- '/'* ' → 项目符号（numbering.xml 修复后真实渲染）
// - '```' 围栏 → 代码块
// - '| |' 表格块 → 真 OOXML 表格（第二行分隔行自动剔除）
// - '**加粗**' → 富文本 run（段落与列表项都支持）
// 其余按段落。不追求 Markdown 完整性——报告正文是模型产物，覆盖常用子集即可。
func writeMarkdownish(d *Docx, md string) {
	lines := strings.Split(strings.ReplaceAll(md, "\r\n", "\n"), "\n")
	inCode := false
	// 表格块收集：连续的 | 开头行
	var tableBuf []string
	flushTable := func() {
		if len(tableBuf) == 0 {
			return
		}
		rows := make([][]string, 0, len(tableBuf))
		for _, ln := range tableBuf {
			cells := splitMarkdownRow(ln)
			if isTableSeparator(cells) {
				continue // |---|---| 分隔行
			}
			rows = append(rows, cells)
		}
		if len(rows) > 0 {
			header := rows[0]
			body := rows[1:]
			if len(body) == 0 {
				// 只有表头一行的退化表格按普通段落打出来
				d.P(strings.Join(header, " | "))
			} else {
				d.Table(header, body)
			}
		}
		tableBuf = tableBuf[:0]
	}
	// 围栏代码块收集：整块一个 Code 段落（行间 w:br）——逐行成段会让长
	// JSON/curl 被拆成几十个独立段落堆成一片（v0.4.1）。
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
		// 证据附件图片：![说明](artifact:<id>) → 内嵌截图 + 图注（v0.5.0）。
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
				// 附件缺失/非图片/环境不支持：降级成一行说明，不中断报告。
				d.P("(증거 이미지:" + alt + ", 첨부 파일 누락 또는 임베드 불가)")
			}
			continue
		}
		switch {
		case strings.HasPrefix(trimmed, "### "):
			d.H4(strings.TrimPrefix(trimmed, "### "))
		case strings.HasPrefix(trimmed, "## "):
			// 公文二级标题：楷体三号（v0.4.3 对齐参考件）
			d.Kai2(strings.TrimPrefix(trimmed, "## "))
		case strings.HasPrefix(trimmed, "# "):
			// 公文一级标题：黑体三号（v0.4.3 对齐参考件）
			d.Hei1(strings.TrimPrefix(trimmed, "# "))
		case strings.HasPrefix(trimmed, "- ") || strings.HasPrefix(trimmed, "* "):
			// 嵌套列表：行首每 2 个空格一级（reporter 常写二级清单），ilvl 交给
			// numbering.xml 的多级定义；压平会让层级关系全丢（v0.4.0）。
			indent := len(ln) - len(strings.TrimLeft(ln, " 	"))
			lvl := indent / 2
			if lvl > 2 {
				lvl = 2
			}
			fmt.Fprintf(&d.buf, `<w:p><w:pPr><w:numPr><w:ilvl w:val="%d"/><w:numId w:val="1"/></w:numPr><w:ind w:firstLine="0" w:left="%d"/><w:jc w:val="both"/></w:pPr>`, lvl, 720+lvl*360)
			d.buf.WriteString(runsXML(parseRich(strings.TrimPrefix(strings.TrimPrefix(trimmed, "- "), "* "))))
			d.buf.WriteString(`</w:p>`)
		case trimmed == "":
			// 段间空行,段落间距已由样式给,跳过
		default:
			// 公文序号标题识别（v0.4.3 对齐参考件）：reporter 正文里常出现
			// 「一、排查经过」（黑体一级）与「（一）现场证据采集。」（楷体二级），
			// 短行按标题排版，长行仍按正文（避免误伤带内容的段落）。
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

// 公文序号标题识别：一、/二、… 开头（黑体一级）、（一）/（二）… 开头（楷体二级）。
// 只对【整行短语】生效——带正文内容的段落不误伤。
var (
	gongwenHeiRe = regexp.MustCompile(`^[一二三四五六七八九十]{1,3}、`)
	gongwenKaiRe = regexp.MustCompile(`^（[一二三四五六七八九十]{1,3}）`)
	// artRe 匹配报告里的证据图片引用：![说明](artifact:12)
	artRe = regexp.MustCompile(`^!\[(.*?)\]\(artifact:(\d+)\)$`)
)

// splitMarkdownRow 拆一行 | a | b | → [a, b]。
func splitMarkdownRow(ln string) []string {
	trimmed := strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(ln), "|"), "|")
	parts := strings.Split(trimmed, "|")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		out = append(out, strings.TrimSpace(p))
	}
	return out
}

// isTableSeparator 识别 |---|:---:| 分隔行。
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

// assetTypeCN 资产类型中文(概览表用)。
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
