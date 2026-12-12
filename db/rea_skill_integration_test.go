package db

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Autumn-27/norma/skill"
)

// rea 技能线（issue #119）守门测试：三条技能线来自 morluto/rea（MIT）方法论翻译，
// 必须能被 norma 加载、有默认可见性绑定、保留出处标注、随包带齐
// 中文参考件与上游原文镜像，且版本记录（pin）完整——任何一条断了，技能
// 就「存在但用不了 / 用了但说不清出处」。

var reaSkills = map[string]struct {
	descKeywords []string // description 里的触发线索（模型靠它决定要不要点开）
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

// 三个 rea skill 必须能被 norma 的 LoadDir 正常加载，
// 且 description 带足触发线索（格式错 = 静默消失，见 skill_visibility_test.go 的教训）。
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

// 可见性绑定（issue #119 要求：执行类绑 worker/pentest，方向类另绑 planner）：
// 二进制逆向与逆向后验证是执行面手法；App 行为分析产出接口/行为线索，
// planner 要能据此判断「往这个方向投入」。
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

// 许可合规（质量门槛）：rea 为 MIT，翻译成 Pojun skill 必须保留出处标注。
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

// 三条技能线必须随包带齐：中文参考件（手写翻译）+ 上游原文镜像（脚本同步），
// 且镜像文件头部有脚本生成的出处头注。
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

// 版本记录文件必须存在、可解析、pin 与上游镜像数量匹配——脚本化更新的「版本 pin」落点。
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
	// 版本文件里的 local 是相对仓库根的路径（skills/...），skillDir 是仓库根的 skills/，
	// 所以要回到仓库根再拼。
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
