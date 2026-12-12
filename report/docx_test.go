package report

import (
	"archive/zip"
	"bytes"
	"encoding/xml"
	"strings"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

func TestDocxStructure(t *testing.T) {
	d := NewDocx()
	d.H1("渗透测试报告 — 测试任务")
	d.P("生成时间:2026-10-18")
	d.H2("一、概览")
	d.Table([]string{"资产类型", "数量"}, [][]string{{"IP", "770"}, {"服务", "712"}})
	d.Bullet("要点一")
	d.Code("curl http://target/ -H 'X-Test: 1'")
	d.H3("3.1 子标题 <特殊字符> & 引号")
	d.PageBreak()
	d.H2("二、漏洞明细")
	d.P("含 & 尖括号 < > 的段落")

	var buf bytes.Buffer
	if err := d.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("empty docx")
	}

	// zip 구조와 핵심 구성 요소
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatalf("not a valid zip: %v", err)
	}
	want := map[string]bool{
		"[Content_Types].xml":          false,
		"_rels/.rels":                  false,
		"word/document.xml":            false,
		"word/styles.xml":              false,
		"word/_rels/document.xml.rels": false,
	}
	for _, f := range zr.File {
		if _, ok := want[f.Name]; ok {
			want[f.Name] = true
		}
	}
	for name, found := range want {
		if !found {
			t.Errorf("missing part: %s", name)
		}
	}

	// document.xml 내용: 이스케이프 정확, 요소 존재
	for _, f := range zr.File {
		if f.Name != "word/document.xml" {
			continue
		}
		rc, _ := f.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		rc.Close()
		doc := b.String()
		for _, frag := range []string{
			"渗透测试报告 — 测试任务",
			"&lt;特殊字符&gt; &amp; 引号",
			"X-Test: 1",
			"<w:tbl>",
			`w:type="page"`,
			"Heading2",
		} {
			if !strings.Contains(doc, frag) {
				t.Errorf("document.xml missing %q", frag)
			}
		}
		if strings.Contains(doc, "<w:t>unclosed") {
			t.Error("escaping broken")
		}
	}
}

func TestBuildTaskDocxAndFindingDocx(t *testing.T) {
	f := &db.DBFinding{
		ID: 42, VulnClass: "未授权访问", Name: "Admin console exposed",
		Severity: "critical", Summary: "console reachable", Evidence: "curl /admin → 200",
		Worker: "work#1", AssetIDs: []int64{5, 2}, CreatedAt: time.Now(),
		Report: "## 复现步骤\n1. 打开 /admin\n```\ncurl -i http://x/admin\n```\n### 影响\n全量接管",
	}
	in := TaskDocxInput{
		Title: "T", Goal: "G", GeneratedAt: time.Now(),
		AssetCounts: map[string]int{"ip": 3},
		Findings:    []*db.DBFinding{f},
		AssetNames:  map[int64]string{5: "10.0.0.5", 2: "admin.example.com"},
		Retests: map[int64][]*db.FindingRetest{
			42: {{FindingID: 42, Verdict: "reproduced", Summary: "PoC 复现成功", CreatedAt: time.Now()}},
		},
		Customer:       "예시 고객",
		AppendixAssets: map[string][]string{"ip": {"10.0.0.5", "10.0.0.6"}},
	}
	var buf bytes.Buffer
	if err := BuildTaskDocx(in).Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("empty task docx")
	}
	// 콘텐츠 수준 어서션(A2/A8/A9/A10)
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var doc string
	for _, zf := range zr.File {
		if zf.Name == "word/document.xml" {
			rc, _ := zf.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			rc.Close()
			doc = b.String()
		}
	}
	for _, frag := range []string{
		"영향 자산:10.0.0.5, admin.example.com", // A8 읽기 가능 이름
		"최근 재테스트:재현됨",                       // A9 재테스트 섹션
		"<w:color w:val=\"C00000\"/>",       // A2 critical 제목 색상 적용
	} {
		if !strings.Contains(doc, frag) {
			t.Errorf("document.xml missing %q", frag)
		}
	}
	if strings.Contains(doc, "影响资产 id:") {
		t.Error("legacy 影响资产 id: 形态仍在（A8 未生效）")
	}
	// A3/A12/A16
	for _, frag := range []string{"의뢰자:예시 고객", "부록 A 자산 목록", "internal 集别"} {
		_ = frag // 실수 변경 방지용 자리표시자; 실제 어서션은 아래에 있음
	}
	if !strings.Contains(doc, "의뢰자:예시 고객") {
		t.Error("missing cover customer line (A12)")
	}
	if !strings.Contains(doc, "부록 A 자산 목록") {
		t.Error("missing appendix A (A16)")
	}
	if !strings.Contains(doc, "10.0.0.6") {
		t.Error("appendix asset rows missing")
	}
	buf.Reset()
	if err := BuildFindingDocx(FindingDocxInput{
		Finding:      f,
		GeneratedAt:  time.Now(),
		AssetNameMap: map[int64]string{5: "10.0.0.5"},
	}).Encode(&buf); err != nil {
		t.Fatal(err)
	}
	if buf.Len() == 0 {
		t.Fatal("empty finding docx")
	}
}

// TestDocxBulletNumbering A1: 패키지에 numbering.xml이 있어야 하고 numId=1이 존재해야 합니다 —
// 이전에 이 구성 요소가 없어 Word에서 글머리 기호가 조용히 렌더링되지 않았습니다.
func TestDocxBulletNumbering(t *testing.T) {
	d := NewDocx()
	d.Bullet("要点一")
	var buf bytes.Buffer
	if err := d.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	found := map[string]string{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		var b bytes.Buffer
		_, _ = b.ReadFrom(rc)
		rc.Close()
		found[f.Name] = b.String()
	}
	num, ok := found["word/numbering.xml"]
	if !ok {
		t.Fatal("missing word/numbering.xml（bullet 会静默不渲染）")
	}
	if !strings.Contains(num, `<w:num w:numId="1">`) {
		t.Error("numbering.xml missing <w:num w:numId=1>")
	}
	rels := found["word/_rels/document.xml.rels"]
	if !strings.Contains(rels, "numbering.xml") {
		t.Error("document.xml.rels missing numbering relationship")
	}
	// 모든 파트의 XML 정형성 검사: 수작성 템플릿에 문법 오류가 있으면 Word가 전체 파일 열기를 곧바로 거부합니다
	// ——「bullet 하나 부족」보다 훨씬 심각하므로 테스트에서 반드시 막아야 합니다.
	for name, body := range found {
		if !strings.HasSuffix(name, ".xml") && !strings.HasSuffix(name, ".rels") {
			continue
		}
		if err := xml.Unmarshal([]byte(body), new(any)); err != nil {
			t.Errorf("part %s is not well-formed XML: %v", name, err)
		}
	}
}

// TestWriteMarkdownishRich A5: 표/굵게/계층.
func TestWriteMarkdownishRich(t *testing.T) {
	d := NewDocx()
	md := "## 复现步骤\n- 打开 **/admin** 面板\n\n| 字段 | 值 |\n|---|---|\n| path | /admin |\n| auth | 无 |\n"
	writeMarkdownish(d, md)
	var buf bytes.Buffer
	if err := d.Encode(&buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var doc string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			rc.Close()
			doc = b.String()
		}
	}
	for _, frag := range []string{
		"<w:tbl>",  // 표의 실제 OOXML화
		"<w:b/>",   // run을 굵게
		"Heading2", // ## → 공문 2급 카이체 제목(H3로 더 이상 평탄화하지 않음)
		"w:numId",  // bullet 번호 참조
	} {
		if !strings.Contains(doc, frag) {
			t.Errorf("document.xml missing %q", frag)
		}
	}
	// 구분 행 |---|---|은 표 내용에 들어갈 수 없다
	if strings.Contains(doc, "---") {
		t.Error("table separator row leaked into document")
	}
}

// TestTaskDocxAggregation 동일 유형의 다중 호스트 보고는 총 보고서에서 접힘: 카테고리 분포 한 줄 +
// 상세 내역은 범주별로 그룹화합니다(변형 표기 SQLi/SQL 주입도 같은 그룹으로 접어야 합니다).
func TestTaskDocxAggregation(t *testing.T) {
	mk := func(id int64, class, sev string) *db.DBFinding {
		return &db.DBFinding{
			ID: id, VulnClass: class, Name: "MS17-010", Severity: sev,
			Summary: "smb reachable", Evidence: "nmap -p445",
			AssetIDs: []int64{id * 10}, CreatedAt: time.Now(),
		}
	}
	findings := []*db.DBFinding{
		mk(1, "永恒之蓝", "high"), mk(2, "CVE-2017-0144", "high"), mk(3, "已知漏洞", "high"),
		mk(4, "SQLi", "critical"), mk(5, "sql注入", "medium"),
		mk(6, "未授权访问", "low"),
	}
	in := TaskDocxInput{Title: "T", GeneratedAt: time.Now(), Findings: findings}
	var buf bytes.Buffer
	if err := BuildTaskDocx(in).Encode(&buf); err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	var doc string
	for _, f := range zr.File {
		if f.Name == "word/document.xml" {
			rc, _ := f.Open()
			var b bytes.Buffer
			_, _ = b.ReadFrom(rc)
			rc.Close()
			doc = b.String()
		}
	}
	if doc == "" {
		t.Fatal("no document.xml")
	}
	// 알려진 취약점 그룹(3건, 변형은 접힘)이 첫 번째 그룹이고, 주입 그룹(2건)이 그다음입니다.
	for _, frag := range []string{
		"3.1 알려진 취약점(총 3건)", "3.2 주입(총 2건)", "3.3 권한 없는 접근(총 1건)",
		"취약점 유형 분포", "관련 자산 수",
	} {
		if !strings.Contains(doc, frag) {
			t.Errorf("document.xml missing %q", frag)
		}
	}
}
