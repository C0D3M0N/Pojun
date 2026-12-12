package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// rea 스킬 라인(issue #119) 게이트 테스트: 세 스킬 라인은 morluto/rea(MIT) 방법론 번역에서 유래,
// norma에서 로드될 수 있어야 하고, 기본 가시성 바인딩이 있어야 하며, 출처 표기를 유지하고, 패키지에 빠짐없이 포함되어야 합니다
// 중국어 참고 자료와 업스트림 원문 미러, 그리고 버전 기록(pin)이 완전해야 합니다—어느 하나라도 끊기면 스킬
// 즉 「존재하지만 사용 불가 / 사용했지만 출처 불명」.

var reaSkills = map[string]struct {
	descKeywords []string // description의 트리거 단서(모델이 이를 보고 열지 여부를 결정)
}{
	"rea-binary-reversing": {
		descKeywords: []string{"바이너리", "ELF", "리버싱"},
	},
	"rea-app-behavior-analysis": {
		descKeywords: []string{"런타임", "Hook", "계측"},
	},
	"rea-vuln-verification": {
		descKeywords: []string{"검증", "재계산", "PoC"},
	},
}

// 세 개의 rea skill은 norma의 LoadDir에서 정상적으로 로드될 수 있어야 합니다.
// 또한 description에 트리거 단서를 충분히 담아야 합니다(형식 오류 = 조용히 사라짐, skill_visibility_test.go의 교훈 참고).
func TestReaSkillsLoadWithNormaLoader(t *testing.T) {
	reg, err := skill.LoadDir(shippedSkillDir(t))
	if err != nil {
		t.Fatalf("加载 skill 目录失败: %v", err)
	}
	byName := map[string]*skill.Skill{}
	for _, s := range reg.List() {
		cp := s
		byName[s.Name] = &cp
	}
	for name, want := range reaSkills {
		s, ok := byName[name]
		if !ok {
			t.Errorf("rea skill %q 未被加载——frontmatter 解析失败或目录名不对", name)
			continue
		}
		if strings.TrimSpace(s.Description) == "" {
			t.Errorf("rea skill %q 缺少 description", name)
			continue
		}
		for _, kw := range want.descKeywords {
			if !strings.Contains(s.Description, kw) {
				t.Errorf("rea skill %q 的 description 缺少触发线索 %q: %s", name, kw, s.Description)
			}
		}
	}
}

// 가시성 바인딩(issue #119 요구 사항: 실행 계열은 worker/pentest에 바인딩, 방향 계열은 별도로 planner에 바인딩):
// 바이너리 리버싱과 리버싱 후 검증은 실행면 기법이고, App 동작 분석은 인터페이스/행동 단서를 산출하며,
// planner는 이를 토대로 '이 방향에 투입'할지 판단할 수 있어야 합니다.
func TestReaSkillsVisibilityBound(t *testing.T) {
	want := map[string][]string{
		"rea-binary-reversing":      {"pentest", "worker"},
		"rea-app-behavior-analysis": {"planner", "pentest", "worker"},
		"rea-vuln-verification":     {"pentest", "worker"},
	}
	for name, agents := range want {
		got, ok := builtinSkillVisibility[name]
		if !ok {
			t.Errorf("%s 没有可见性绑定——谁都用不到它", name)
			continue
		}
		if len(got) != len(agents) {
			t.Errorf("%s 绑定 %v，期望 %v", name, got, agents)
			continue
		}
		has := map[string]bool{}
		for _, a := range got {
			has[a] = true
		}
		for _, a := range agents {
			if !has[a] {
				t.Errorf("%s 缺绑定 %s（实际 %v）", name, a, got)
			}
		}
	}
}

// 라이선스 준수(품질 게이트): rea는 MIT이므로 Pojun skill로 번역할 때 출처 표기를 반드시 유지해야 한다.
func TestReaSkillsKeepUpstreamAttribution(t *testing.T) {
	skillDir := shippedSkillDir(t)
	for name := range reaSkills {
		raw, err := os.ReadFile(filepath.Join(skillDir, name, "SKILL.md"))
		if err != nil {
			t.Fatalf("读 %s/SKILL.md 失败: %v", name, err)
		}
		for _, want := range []string{"morluto/rea", "MIT"} {
			if !strings.Contains(string(raw), want) {
				t.Errorf("%s/SKILL.md 缺少出处标注 %q（许可合规要求）", name, want)
			}
		}
	}
}

// 세 가지 스킬 라인은 패키지에 모두 포함되어야 합니다: 중국어 참조 파일(수동 번역) + 업스트림 원문 미러(스크립트 동기화),
// 또한 이미지 파일 헤더에는 스크립트가 생성한 출처 헤더 주석이 있다.
func TestReaSkillsShipReferencesAndUpstreamMirrors(t *testing.T) {
	skillDir := shippedSkillDir(t)
	zhRefs := map[string]string{
		"rea-binary-reversing":      "references/native-and-artifacts.zh.md",
		"rea-app-behavior-analysis": "references/runtime-observation.zh.md",
		"rea-vuln-verification":     "references/evidence-workflows.zh.md",
	}
	for name, rel := range zhRefs {
		p := filepath.Join(skillDir, name, rel)
		if st, err := os.Stat(p); err != nil || st.Size() < 500 {
			t.Errorf("%s 缺少中文参考件 %s（%v）", name, rel, err)
		}
	}
	mirrors := []string{
		"rea-binary-reversing/references/upstream/native-and-artifacts.md",
		"rea-app-behavior-analysis/references/upstream/runtime-observation.md",
		"rea-app-behavior-analysis/references/upstream/android-applications.md",
		"rea-app-behavior-analysis/references/upstream/javascript-applications.md",
		"rea-vuln-verification/references/upstream/evidence-workflows.md",
	}
	for _, rel := range mirrors {
		p := filepath.Join(skillDir, rel)
		raw, err := os.ReadFile(p)
		if err != nil {
			t.Errorf("缺少上游镜像 %s: %v", rel, err)
			continue
		}
		head := string(raw[:min(len(raw), 800)])
		if !strings.Contains(head, "sync-rea-skills.sh") || !strings.Contains(head, "morluto/rea") {
			t.Errorf("上游镜像 %s 缺少脚本生成头注（出处/生成标识）", rel)
		}
	}
}

// 버전 기록 파일은 반드시 존재하고, 파싱 가능하며, pin이 업스트림 이미지 수와 일치해야 합니다 — 스크립트화된 업데이트의 '버전 pin' 적용 지점.
func TestReaVersionFilePinnedAndComplete(t *testing.T) {
	p := filepath.Join(shippedSkillDir(t), "rea-version.json")
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("缺少 skills/rea-version.json: %v", err)
	}
	var v struct {
		Source  string `json:"source"`
		License string `json:"license"`
		Pin     string `json:"pin"`
		Files   []struct {
			Local    string `json:"local"`
			Upstream string `json:"upstream"`
			BlobSHA1 string `json:"blob_sha1"`
		} `json:"files"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("rea-version.json 解析失败: %v", err)
	}
	if v.Source != "https://github.com/morluto/rea" {
		t.Errorf("source 不对: %s", v.Source)
	}
	if v.License != "MIT" {
		t.Errorf("license 不对: %s", v.License)
	}
	if len(v.Pin) < 7 {
		t.Errorf("pin 过短或缺失: %q", v.Pin)
	}
	if len(v.Files) != 5 {
		t.Fatalf("files 数量 %d，期望 5（上游镜像映射表与脚本不一致）", len(v.Files))
	}
	skillDir := shippedSkillDir(t)
	// 버전 파일의 local은 저장소 루트 기준 상대 경로(skills/...)이고, skillDir은 저장소 루트의 skills/입니다,
	// 그래서 저장소 루트로 돌아가 다시 조합해야 한다.
	repoRoot := filepath.Dir(skillDir)
	for _, f := range v.Files {
		if f.BlobSHA1 == "" || len(f.BlobSHA1) < 40 {
			t.Errorf("文件 %s 缺 blob_sha1: %q", f.Local, f.BlobSHA1)
		}
		if _, err := os.Stat(filepath.Join(repoRoot, filepath.FromSlash(f.Local))); err != nil {
			t.Errorf("版本记录里的镜像文件缺失 %s: %v", f.Local, err)
		}
	}
}
