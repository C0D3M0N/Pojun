package server

import (
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// skill의 표준화 태그(CWE / ATT&CK / 카테고리).
//
// ## 태그가 필요한 이유
//
// 태그가 없는 skill은 '고립된 섬'이다: CWE로 '이런 취약점에 우리가 방법론이 있는가'를 검색할 수 없고,
// 커버리지(역량 매트릭스)를 집계할 수 없고, 작업이 와도 태그로 skill을 매칭할 수 없다——모델에만 의존해야 한다
// 记住每个 skill 的描述。这是与开源同类对比（docs/漏洞挖掘能力对比.md）里
// Anthropic-Cybersecurity-Skills(818개 skill 모두 프레임워크 태그 포함)에서 배운 메커니즘입니다.
//
// ## 태그 형식(SKILL.md frontmatter)
//
//	---
//	name: vuln-hunting
//	description: ...
//	tags:
//	  cwe: [CWE-269, CWE-862]        # MITRE CWE 번호
//	  attack: [T1190]                 # MITRE ATT&CK 기술 번호
//	  class: [authz, idor, race]      # 사용자 정의 카테고리(소문자 하이픈)
//	---
//
// norma의 skill.LoadDir는 tags 필드를 인식하지 못합니다——하지만 yaml.Unmarshal은 기본적으로 알 수 없는 필드를 무시합니다
// 필드이므로 태그가 추가된 SKILL.md는 norma에 완전히 투명하다(db의
// TestShippedSkillsLoadWithNormaLoader가 이 점을 보장한다).
// POJUN이 태그를 직접 파싱함: 이 파일의 ParseSkillTags.
//
// ## 세 가지 태그의 각 용도
//
//   - cwe: 취약점 인텔리전스와 연동 — CVE/GHSA 항목에 CWE 번호가 있으며, 번호로 방법론을 매칭한다.
//     (GHSA의 cwes 필드는 이미 vulnintel/ghsa.go에서 파싱됩니다.)
//   - attack: 킬 체인 단계와 정렬——T1190(공개된 애플리케이션 악용) 같은 번호
//     도구 전반에서 공통으로 쓰는 언어입니다.
//   - class: 플랫폼 내부 카테고리—'권한 초과/열거 가능/경쟁 상태' 같은 플랫폼 자체 개념에 따라
//     조직하며, CWE보다 vuln-hunting 7차원에 더 가까운 언어입니다.

// SkillTags는 skill의 표준화 태그입니다.
type SkillTags struct {
	// CWE는 MITRE CWE 번호 목록이다(대문자 정규화: CWE-269).
	CWE []string `json:"cwe,omitempty"`
	// Attack은 MITRE ATT&CK 기술 번호 목록입니다(대문자 정규화: T1190).
	Attack []string `json:"attack,omitempty"`
	// Class는 플랫폼 내부 카테고리 목록입니다(소문자 정규화: authz / idor / race).
	Class []string `json:"class,omitempty"`
}

// Empty 보고서에 태그가 하나도 없는지.
func (t SkillTags) Empty() bool {
	return len(t.CWE) == 0 && len(t.Attack) == 0 && len(t.Class) == 0
}

// MatchesCWE는 해당 skill이 주어진 CWE 번호를 포함하는지 보고한다(대소문자 구분 없음).
func (t SkillTags) MatchesCWE(cwe string) bool {
	want := strings.ToUpper(strings.TrimSpace(cwe))
	if want == "" {
		return false
	}
	for _, c := range t.CWE {
		if strings.EqualFold(c, want) {
			return true
		}
	}
	return false
}

// skillTagFrontmatter는 tags 관련 필드만 선언합니다; yaml.Unmarshal은 나머지 필드를 무시합니다,
// frontmatter의 다른 키(name/description/allowed-tools…)는 여기서 건드리지 않습니다.
type skillTagFrontmatter struct {
	Tags struct {
		CWE    []string `yaml:"cwe"`
		Attack []string `yaml:"attack"`
		Class  []string `yaml:"class"`
	} `yaml:"tags"`
}

// ParseSkillTags는 SKILL.md에서 태그를 파싱합니다.
//
// 태그 없음 / frontmatter 손상 → 빈 SkillTags 반환(오류 아님):
// 태그는 선택적 메타데이터이며, 태그가 없는 skill도 여전히 유효합니다(제3자 업로드 skill에는 흔히 없습니다).
func ParseSkillTags(path string) SkillTags {
	var out SkillTags
	data, err := os.ReadFile(path)
	if err != nil {
		return out
	}
	head, ok := frontmatterHead(string(data))
	if !ok {
		return out
	}
	var fm skillTagFrontmatter
	if err := yaml.Unmarshal([]byte(head), &fm); err != nil {
		return out // frontmatter가 유효한 YAML이 아님 → 태그 없음
	}
	out.CWE = normalizeUpper(fm.Tags.CWE)
	out.Attack = normalizeUpper(fm.Tags.Attack)
	out.Class = normalizeLower(fm.Tags.Class)
	return out
}

// LoadSkillTags는 전체 skills 디렉터리 아래 모든 skill의 태그를 파싱합니다.
//
// dirName → tags 반환(agent_skill_visibility의 바인딩 키와 동일 — 디렉터리 이름 기준,
// frontmatter의 name이 아닙니다). 디렉터리 읽기 실패 시 빈 map을 반환합니다: 태그 장식은 그래서는 안 됩니다
// skill 목록 전체가 실패했습니다.
func LoadSkillTags(dir string) map[string]SkillTags {
	out := map[string]SkillTags{}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return out
	}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		p := filepath.Join(dir, e.Name(), "SKILL.md")
		if _, err := os.Stat(p); err != nil {
			continue
		}
		if tags := ParseSkillTags(p); !tags.Empty() {
			out[e.Name()] = tags
		}
	}
	return out
}

// BuildCweSkillIndex 는 CWE 번호 → skill 디렉터리 이름의 역색인을 구축합니다.
//
// 용도: server 시작 시 agent에 취약점 정보 도구(agent.SetCweSkillIndex)를 주입,
// search_vulns / get_vuln이 CWE가 있는 항목과 일치하면 해당 방법론 skill을 안내——
// 「CVE 발견 → 해당 방법론 skill 자동 제안」 연동(역량 비교 M1)의 마지막 고리.
// 디렉터리 읽기 실패 시 빈 map을 반환합니다: 연동 누락은 단지 안내가 없을 뿐이므로 시작 실패로 이어지면 안 됩니다.
func BuildCweSkillIndex(dir string) map[string][]string {
	out := map[string][]string{}
	for name, t := range LoadSkillTags(dir) {
		for _, c := range t.CWE {
			out[c] = append(out[c], name)
		}
	}
	return out
}

// frontmatterHead는 SKILL.md 시작 부분의 YAML frontmatter(--- 와 --- 사이)를 추출합니다.
//
// norma skill.parse의 경계 판정과 일치합니다("\n---" 찾기). 양쪽이 동일 파일에 대해
// 이해가 흔들리지 않습니다.
func frontmatterHead(s string) (string, bool) {
	if !strings.HasPrefix(s, "---") {
		return "", false
	}
	rest := strings.TrimLeft(strings.TrimPrefix(s, "---"), "\r\n")
	i := strings.Index(rest, "\n---")
	if i < 0 {
		return "", false
	}
	return rest[:i], true
}

// normalizeUpper는 대문자로 정규화하고 공백을 제거한다(CWE-269 / T1190은 모두 대문자 관례이다).
func normalizeUpper(in []string) []string {
	return normalizeTags(in, strings.ToUpper)
}

// normalizeLower는 소문자로 정규화하고 공백을 제거합니다(class는 소문자 하이픈 표기를 사용).
func normalizeLower(in []string) []string {
	return normalizeTags(in, strings.ToLower)
}

func normalizeTags(in []string, conv func(string) string) []string {
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(conv(s))
		if s != "" {
			out = append(out, s)
		}
	}
	return out
}
