package db

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// 내장 skill은 norma의 loader가 올바르게 로드할 수 있어야 합니다.
//
// 왜 이것을 테스트하는가: skill의 frontmatter는 YAML이라 형식이 잘못되면(설명에 줄바꿈이 있거나,
// 콜론에 따옴표가 없으면) **조용히** 파싱에 실패합니다 — norma가 name/description을 얻지 못하므로,
// 이 skill은 표시되지 않고 모델도 영원히 볼 수 없습니다. 이런 문제는 페이지에서 전혀 보이지 않습니다
// (페이지의 skill 목록은 DB 측의 가시성 바인딩이며, 파일 파싱과는 별개입니다).
//
// 그래서 여기서는 norma의 실제 LoadDir로 저장소의 skills/ 디렉터리를 로드하고 하나씩 단언합니다
// name/description을 모두 확보했다.
func TestShippedSkillsLoadWithNormaLoader(t *testing.T) {
	skillDir := shippedSkillDir(t)
	reg, err := skill.LoadDir(skillDir)
	if err != nil {
		t.Fatalf("加载 skill 目录失败: %v", err)
	}
	all := reg.List()
	if len(all) == 0 {
		t.Fatal("一个 skill 都没加载到")
	}
	for _, s := range all {
		if strings.TrimSpace(s.Name) == "" {
			t.Errorf("skill 缺少 name（frontmatter 解析失败）")
		}
		if strings.TrimSpace(s.Description) == "" {
			t.Errorf("skill %q 缺少 description——模型靠它判断要不要调用", s.Name)
		}
	}
}

// vuln-hunting은 반드시 로드될 수 있어야 하며 설명에 「언제 사용하는지」를 분명히 밝혀야 합니다—
// 설명은 모델이 '이 skill을 열지 말지' 결정하는 유일한 근거입니다.
func TestVulnHuntingSkillIsLoadable(t *testing.T) {
	skillDir := shippedSkillDir(t)
	reg, err := skill.LoadDir(skillDir)
	if err != nil {
		t.Fatalf("加载 skill 目录失败: %v", err)
	}
	var found *skill.Skill
	for _, s := range reg.List() {
		if s.Name == "vuln-hunting" {
			cp := s
			found = &cp
			break
		}
	}
	if found == nil {
		t.Fatal("vuln-hunting skill 未被加载——frontmatter 解析失败或目录名不对")
	}
	// 설명에는 반드시 「언제 쓰는지」의 트리거 단서가 포함되어야 하며, 그렇지 않으면 모델은 그것을 쓸 생각을 하지 못한다.
	for _, want := range []string{"탐색", "취약점"} {
		if !strings.Contains(found.Description, want) {
			t.Errorf("vuln-hunting 的描述缺少 %q: %s", want, found.Description)
		}
	}
}

// vuln-hunting의 reference.md는 반드시 skill 디렉터리에 있어야 합니다 — SKILL.md에서 이를 참조합니다,
// 없으면 agent가 필요할 때 펼쳐도 내용을 찾을 수 없습니다.
func TestVulnHuntingHasReferenceFile(t *testing.T) {
	skillDir := shippedSkillDir(t)
	p := filepath.Join(skillDir, "vuln-hunting", "reference.md")
	if _, err := os.Stat(p); err != nil {
		t.Errorf("vuln-hunting/reference.md 缺失: %v", err)
	}
}

// vuln-hunting은 반드시 planner와 worker에 바인딩되어야 합니다——
// planner가 「알려지지 않은 취약점 발굴」 의도를 배정할지 결정하며, worker가 실행할 때는 방법론이 필요합니다.
func TestVulnHuntingVisibilityBound(t *testing.T) {
	agents, ok := builtinSkillVisibility["vuln-hunting"]
	if !ok {
		t.Fatal("vuln-hunting 没有可见性绑定——谁都用不到它")
	}
	has := func(k string) bool {
		for _, a := range agents {
			if a == k {
				return true
			}
		}
		return false
	}
	if !has("planner") {
		t.Error("vuln-hunting 未绑给 planner——它没法据此派挖掘类意图")
	}
	if !has("worker") {
		t.Error("vuln-hunting 未绑给 worker——它执行挖掘意图时看不到方法论")
	}
}

// shippedSkillDir은 저장소의 skills/ 디렉터리를 찾습니다.
//
// 테스트는 db 패키지에서 실행되고 skills/는 저장소 루트에 있으므로, 상대 경로로 위로 올라가 찾습니다.
func shippedSkillDir(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 5; i++ {
		cand := filepath.Join(dir, "skills")
		if st, err := os.Stat(cand); err == nil && st.IsDir() {
			return cand
		}
		dir = filepath.Dir(dir)
	}
	t.Fatal("找不到仓库的 skills/ 目录")
	return ""
}

// 새로 추가된 내장 skill은 업그레이드 시 자동으로 바인딩되어야 하며, 사용자가 페이지에서 수동으로 켜게 해서는 안 된다.
//
// seedBuiltinSkillVisibility에는 flag 게이트가 없어 매번 시작 시 실행되며, ON CONFLICT에 의존합니다
// DO NOTHING은 두 가지 경우를 구분합니다:
//   - 새 skill(충돌 행 없음) → 바인딩 삽입, 업그레이드 즉시 적용;
//   - 기존 skill(충돌 행 있음) → 사용자의 토글 상태 유지, 사용자의 「끔」을 되살리지 않음.
//
// 이 테스트는 「새 skill이 builtinSkillVisibility 테이블에 들어간다」는 전제를 고정한다—
// 누락되면 새 skill은 영원히 아무도 쓰지 않는다는 뜻이다.
func TestNewBuiltinSkillsAreBoundByDefault(t *testing.T) {
	// 각 skill은 최소 하나의 agent에 바인딩되어야 하며, 그렇지 않으면 어떤 agent의 도구에도 나타나지 않는다.
	for name, agents := range builtinSkillVisibility {
		if len(agents) == 0 {
			t.Errorf("内置 skill %q 没有绑定任何 agent", name)
		}
	}
	// vuln-hunting은 내장 테이블에 있어야 합니다(파일에만 존재해서는 안 됨).
	if _, ok := builtinSkillVisibility["vuln-hunting"]; !ok {
		t.Error("vuln-hunting 不在 builtinSkillVisibility 里——升级后不会自动绑定，没人用得了")
	}
	// 역방향: 표의 skill 이름에는 모두 대응하는 디렉터리가 있어야 합니다(그렇지 않으면 바인딩해도 로드할 파일이 없음).
	skillDir := shippedSkillDir(t)
	for name := range builtinSkillVisibility {
		p := filepath.Join(skillDir, name, "SKILL.md")
		if _, err := os.Stat(p); err != nil {
			t.Errorf("内置 skill %q 有绑定但没有文件: %v", name, err)
		}
	}
}

// 게이트 테스트(v0.4.56): 저장소에 배포된 모든 skill에는 기본 가시성 바인딩이 있어야 합니다,
// 그렇지 않으면 「존재하지만 아무도 볼 수 없음」—이는 정확히 사용자가 2026-11-05에 피드백한 문제입니다:
// redteam-ops / playwright-cli 등을 작성했지만 어떤 agent에도 바인딩된 적 없음.
//
// 예외는 반드시 여기에 명시하고 사유를 적어야 한다; 새 skill 추가 시 바인딩을 잊으면 바로 빨간불이 된다.
func TestEveryShippedSkillIsBoundOrExplicitlyOptOut(t *testing.T) {
	optOut := map[string]string{
		"scopesentry": "依赖外部 ScopeSentry MCP 配置，按需开启",
	}
	dirs, err := os.ReadDir(filepath.Join("..", "skills"))
	if err != nil {
		t.Skip("找不到 skills 目录")
	}
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		name := d.Name()
		if _, ok := optOut[name]; ok {
			continue
		}
		if len(builtinSkillVisibility[name]) == 0 {
			t.Errorf("skill %q 没有默认可见性绑定（也没在 optOut 里说明原因）——写了没人看得到", name)
		}
	}
	// 역방향: 바인딩 테이블의 key에는 반드시 해당 skill 디렉터리가 실제로 존재해야 합니다(이름 변경 후 예전 key가 dangling 되는 것 방지).
	for name := range builtinSkillVisibility {
		if _, err := os.Stat(filepath.Join("..", "skills", name, "SKILL.md")); err != nil {
			t.Errorf("可见性绑定的 skill %q 不存在于 skills/ 目录", name)
		}
	}
}

// src-hunting은 SRC 시나리오의 지식베이스 진입점입니다: references/와 rules/는 패키지와 함께 완전히 배포되어야 합니다,
// 그렇지 않으면 SKILL.md의 인덱스가 전부 죽은 링크가 된다(모델이 파일 열기에 실패하면 방법론을 쓸 수 없다).
func TestSrcHuntingSkillShipsKnowledgeBase(t *testing.T) {
	base := filepath.Join("..", "skills", "src-hunting")
	entries, err := os.ReadDir(filepath.Join(base, "references"))
	if err != nil {
		t.Fatalf("src-hunting references 目录缺失: %v", err)
	}
	md := 0
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".md") {
			md++
			if info, err := e.Info(); err != nil || info.Size() < 100 {
				t.Errorf("references/%s 为空或过小", e.Name())
			}
		}
	}
	if md < 40 {
		t.Fatalf("知识库文件数 %d，少于预期 40+（分发不完整）", md)
	}
	rules, err := os.ReadDir(filepath.Join(base, "rules"))
	if err != nil {
		t.Fatalf("src-hunting rules 目录缺失: %v", err)
	}
	if len(rules) < 10 {
		t.Fatalf("规则文件数 %d，少于预期 10+", len(rules))
	}
	// 진입점 필독 파일
	for _, f := range []string{"breakthrough-shortlist.md", "recon-methodology.md"} {
		if _, err := os.Stat(filepath.Join(base, "references", f)); err != nil {
			t.Errorf("缺少入口文件 references/%s", f)
		}
	}
}
