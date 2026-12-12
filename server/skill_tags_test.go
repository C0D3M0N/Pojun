package server

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// 태그 파싱: 표준 frontmatter 형식.
func TestParseSkillTags(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "SKILL.md")
	content := `---
name: demo
description: 测试用
tags:
  cwe: [cwe-269, CWE-862, " cwe-639 "]
  attack: [t1190, T1210]
  class: [Authz, IDOR]
---
# body
`
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	tags := ParseSkillTags(p)
	if len(tags.CWE) != 3 {
		t.Fatalf("应解析出 3 个 CWE，实际 %v", tags.CWE)
	}
	// 대소문자 정규화: CWE는 대문자 관례를 따릅니다.
	for _, want := range []string{"CWE-269", "CWE-862", "CWE-639"} {
		found := false
		for _, c := range tags.CWE {
			if c == want {
				found = true
			}
		}
		if !found {
			t.Errorf("应含规范化后的 %s，实际 %v", want, tags.CWE)
		}
	}
	// ATT&CK도 대문자입니다.
	if tags.Attack[0] != "T1190" || tags.Attack[1] != "T1210" {
		t.Errorf("ATT&CK 应大写规范化，实际 %v", tags.Attack)
	}
	// class 소문자 관례.
	if tags.Class[0] != "authz" || tags.Class[1] != "idor" {
		t.Errorf("class 应小写规范化，实际 %v", tags.Class)
	}
	if tags.Empty() {
		t.Error("有标签不该判空")
	}
	// 번호로 매칭(대소문자 구분 없음).
	if !tags.MatchesCWE("cwe-269") {
		t.Error("MatchesCWE 应大小写不敏感")
	}
	if tags.MatchesCWE("CWE-0000") {
		t.Error("不存在的 CWE 不该匹配")
	}
}

// 태그 없음 / frontmatter 손상 → 빈 태그(오류 아님).
//
// 서드파티가 업로드한 skill에는 종종 태그가 없다 — 태그는 선택적 메타데이터다.
func TestParseSkillTagsOptional(t *testing.T) {
	dir := t.TempDir()
	cases := map[string]string{
		"无标签":           "---\nname: a\ndescription: x\n---\nbody",
		"无 frontmatter": "# just a body",
		"损坏的 YAML":      "---\nname: [broken\n---\nbody",
		"文件不存在":         "",
	}
	for name, content := range cases {
		t.Run(name, func(t *testing.T) {
			p := filepath.Join(dir, "SKILL.md")
			if content != "" {
				if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
					t.Fatal(err)
				}
			} else {
				_ = os.Remove(p)
			}
			tags := ParseSkillTags(p)
			if !tags.Empty() {
				t.Errorf("应返回空标签，实际 %+v", tags)
			}
		})
	}
}

// LoadSkillTags는 전체 디렉터리를 파싱하며, 키는 **디렉터리 이름**입니다(agent_skill_visibility와
// 의 바인딩 키와 일치——frontmatter의 name이 아님).
func TestLoadSkillTagsKeysByDirName(t *testing.T) {
	dir := t.TempDir()
	// frontmatter name을 디렉터리 이름과 일부러 다르게 함 — 바인딩 키는 반드시 디렉터리 이름이어야 함.
	if err := os.MkdirAll(filepath.Join(dir, "my-skill"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "my-skill", "SKILL.md"), []byte(
		"---\nname: totally-different-name\ntags:\n  class: [demo]\n---\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// SKILL.md가 없는 디렉터리는 항목을 생성하지 않습니다.
	if err := os.MkdirAll(filepath.Join(dir, "no-skill-md"), 0o755); err != nil {
		t.Fatal(err)
	}
	tags := LoadSkillTags(dir)
	if _, ok := tags["my-skill"]; !ok {
		t.Fatalf("键应为目录名 my-skill，实际 %v", tags)
	}
	if _, ok := tags["totally-different-name"]; ok {
		t.Error("不该用 frontmatter name 做键")
	}
	if _, ok := tags["no-skill-md"]; ok {
		t.Error("没 SKILL.md 的目录不该有条目")
	}
}

// **게이트 테스트**: 태그가 지정된 skill은 여전히 norma에 의해 정상적으로 로드되어야 합니다.
//
// 이는 태그 메커니즘의 보안 전제입니다: norma의 frontmatter 파싱은 알 수 없는 필드를 무시하므로
// tags는 skill 로딩을 깨뜨리지 않습니다. 하지만 '깨뜨리지 않음'은 이 테스트가 지켜 주고 있습니다—
// norma를 업그레이드하거나 SKILL.md 형식을 바꾸면 여기서 먼저 빨간불이 켜집니다.
func TestTaggedSkillsStillLoadWithNorma(t *testing.T) {
	// 저장소에서 skills 디렉터리를 찾습니다(이 테스트 파일과 같은 계층의 ../skills).
	skillDir := filepath.Join("..", "skills")
	if _, err := os.Stat(skillDir); err != nil {
		t.Skip("找不到 skills 目录（可能不是从仓库根跑的测试）")
	}
	reg, err := skill.LoadDir(skillDir)
	if err != nil {
		t.Fatal(err)
	}
	loaded := map[string]bool{}
	for _, s := range reg.List() {
		loaded[s.Name] = true
		if s.Description == "" {
			t.Errorf("skill %s 加载后 description 为空——frontmatter 可能被 tags 破坏", s.Name)
		}
	}
	// 네 개의 내장 skill 모두 로드에 성공해야 함.
	for _, name := range []string{"vuln-hunting", "api-recon", "scopesentry-mcp"} {
		if !loaded[name] {
			t.Errorf("打了标签的 skill %s 未被 norma 加载", name)
		}
	}
}

// 내장 skill의 태그 내용은 실질적 범위를 가져야 함(역량 매트릭스의 출발점).
//
// 이 테스트는 '태그가 실제로 기록됐는지'도 함께 지킵니다——SKILL.md를 수동으로 편집할 때 누락되면
// tags 블록, 여기서 빨간색이 된다.
func TestShippedSkillsHaveSubstantiveTags(t *testing.T) {
	skillDir := filepath.Join("..", "skills")
	if _, err := os.Stat(skillDir); err != nil {
		t.Skip("找不到 skills 目录")
	}
	tags := LoadSkillTags(skillDir)
	vh, ok := tags["vuln-hunting"]
	if !ok {
		t.Fatal("vuln-hunting 应有标签")
	}
	// 권한 우회/IDOR/경쟁 조건은 7차원 방법론의 핵심이며, CWE 태그가 반드시 포함되어야 합니다.
	for _, want := range []string{"CWE-269", "CWE-862", "CWE-639", "CWE-362"} {
		if !vh.MatchesCWE(want) {
			t.Errorf("vuln-hunting 应覆盖 %s（越权/鉴权/IDOR/竞态的核心 CWE），实际 %v", want, vh.CWE)
		}
	}
	if len(vh.Class) < 4 {
		t.Errorf("vuln-hunting 的 class 标签应覆盖至少 4 个维度，实际 %v", vh.Class)
	}
	if ar, ok := tags["api-recon"]; !ok || len(ar.Class) == 0 {
		t.Error("api-recon 应有 class 标签")
	}
}

// BuildCweSkillIndex의 역색인 형태: 같은 skill의 여러 CWE가 각각 키가 됩니다;
// 태그 없는 디렉터리는 인덱스에 들어가지 않습니다; 빈 디렉터리가 nil 대신 빈 map을 반환하는 동작 차이는 중요하지 않습니다,
// 중요한 점은 '읽기 실패로 panic이 나면 안 된다'는 것(연동 누락은 단지 알림이 없을 뿐).
func TestBuildCweSkillIndex(t *testing.T) {
	dir := t.TempDir()
	mk := func(name string, cwes string) {
		t.Helper()
		d := filepath.Join(dir, name)
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
		body := "---\nname: " + name + "\ndescription: test\n"
		if cwes != "" {
			body += "tags:\n  cwe: [" + cwes + "]\n"
		}
		body += "---\n\nbody\n"
		if err := os.WriteFile(filepath.Join(d, "SKILL.md"), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	mk("authz-skill", "CWE-862, CWE-639")
	mk("inj-skill", "CWE-89")
	mk("untagged", "")

	idx := BuildCweSkillIndex(dir)
	if got := idx["CWE-862"]; len(got) != 1 || got[0] != "authz-skill" {
		t.Fatalf("CWE-862 → %v，应为 [authz-skill]", got)
	}
	if got := idx["CWE-89"]; len(got) != 1 || got[0] != "inj-skill" {
		t.Fatalf("CWE-89 → %v，应为 [inj-skill]", got)
	}
	if _, ok := idx["CWE-999"]; ok {
		t.Fatal("无命中的 CWE 不应出现在索引里")
	}
}
