package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// 任务级共享脚本目录（v0.7.0）：tasks/<id>/shared/scripts。
// 每个意图的 runDir 是 tasks/<id>/i<intent>，默认下一个意图看不到上一个写的脚本；
// PoC/登录脚本因此无法复用。这里把脚本放到任务级 shared，跨意图可读可执行。
func (t *ToolSet) sharedDir() string {
	if t.runDir == "" {
		return ""
	}
	root := filepath.Dir(t.runDir)
	if filepath.Base(root) == "tasks" {
		// planner/mainagent 注入的是任务目录 tasks/<id>（没有 i<intent> 层）；
		// 直接取 Dir 会落到全局 tasks/，导致看不到 worker 的作业、跨任务互串。
		root = t.runDir
	}
	if filepath.Base(root) == "shared" {
		root = filepath.Dir(root)
	}
	dir := filepath.Join(root, "shared")
	if err := os.MkdirAll(filepath.Join(dir, "scripts"), 0o755); err != nil {
		return ""
	}
	return dir
}

func sanitizeScriptName(name string) string {
	name = strings.TrimSpace(name)
	name = strings.TrimPrefix(name, "/")
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9',
			r == '-', r == '_', r == '.':
			return r
		}
		return -1
	}, name)
	if clean == "" || clean == "." || clean == ".." || len(clean) > 120 {
		return ""
	}
	return clean
}

// saveScript 把一段脚本/PoC 写进任务级 shared/scripts，供后续意图复用。
func (t *ToolSet) saveScript() actool.CoreTool {
	return writeTool("save_script",
		"스크립트/PoC를 작업 레벨 공유 디렉터리(tasks/<id>/shared/scripts)에 작성하면, 후속 의도에서 run_script로 바로 재사용할 수 있습니다."+
			"적합: 로그인 스크립트, 서명/암호화 복원, 일괄 탐지, PoC 활용, 데이터 파싱. 스크립트 원문은 디스크에 저장되고 경로를 반환합니다.",
		obj(map[string]any{
			"name":    str("파일 이름(영문/숫자-_.; 확장자가 없으면 lang에 따라 .sh/.py 자동 추가)"),
			"content": str("스크립트 본문(≤256KB). 플레이스홀더 포함 가능; 자격 증명을 스크립트에 하드코딩하지 마세요"),
			"lang":    str("bash|python, 기본값 bash"),
		}, "name", "content"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name    string `json:"name"`
				Content string `json:"content"`
				Lang    string `json:"lang"`
			}
			_ = json.Unmarshal(in, &a)
			name := sanitizeScriptName(a.Name)
			if name == "" {
				return actool.Errorf("name이 유효하지 않습니다: 영문/숫자/-/_/.만 허용되며 경로 구분자를 포함할 수 없습니다"), nil
			}
			if strings.TrimSpace(a.Content) == "" {
				return actool.Errorf("content는 비어 있을 수 없습니다"), nil
			}
			if len(a.Content) > 256<<10 {
				return actool.Errorf("스크립트가 256KB를 초과합니다. 분할하거나 작업 디렉터리에서 데이터 파일을 읽도록 변경하세요."), nil
			}
			lang := strings.ToLower(strings.TrimSpace(a.Lang))
			if lang == "" {
				lang = "bash"
			}
			ext := strings.ToLower(filepath.Ext(name))
			switch {
			case lang == "python" || lang == "py":
				if ext == "" {
					name += ".py"
				}
				if !strings.HasPrefix(a.Content, "#!") {
					a.Content = "#!/usr/bin/env python3\n" + a.Content
				}
			default:
				if ext == "" {
					name += ".sh"
				}
				if !strings.HasPrefix(a.Content, "#!") {
					a.Content = "#!/usr/bin/env bash\nset -uo pipefail\n" + a.Content
				}
			}
			dir := t.sharedDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			path := filepath.Join(dir, "scripts", name)
			if err := os.WriteFile(path, []byte(a.Content), 0o755); err != nil {
				return actool.Errorf("스크립트 작성 실패: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"path": path,
				"name": name,
				"note": "스크립트가 작업 공유 디렉터리에 저장되었으며, 이후 어떤 의도에서든 run_script로 실행할 수 있습니다. 보고서에서 참조할 때는 상대 경로를 사용하세요.",
			})
		})
}

// runScript 生成一条执行共享脚本的命令（交给 Bash，保留 guard/流量/审计）。
func (t *ToolSet) runScript() actool.CoreTool {
	return readTool("run_script",
		"실행 작업 공유 스크립트 생성 명령(명령만 생성하고 실행은 Bash에 위임). 스크립트는 반드시 먼저 tasks/<id>/shared/scripts 아래에 있어야 합니다"+
			"(save_script로 작성). 매개변수와 타임아웃을 지원하며, 바로 실행 가능한 명령을 반환합니다.",
		obj(map[string]any{
			"path":    str("스크립트 경로(save_script가 반환한 path, 또는 shared/scripts 기준 파일명)"),
			"args":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "매개변수 목록(선택 사항)"},
			"timeout": intp("타임아웃 초, 기본 120, 최대 1800"),
		}, "path"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Path    string   `json:"path"`
				Args    []string `json:"args"`
				Timeout int      `json:"timeout"`
			}
			_ = json.Unmarshal(in, &a)
			dir := t.sharedDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			p := strings.TrimSpace(a.Path)
			if p == "" {
				return actool.Errorf("path 필수"), nil
			}
			if !filepath.IsAbs(p) {
				p = filepath.Join(dir, "scripts", sanitizeScriptName(p))
			}
			abs, err := filepath.Abs(p)
			if err != nil {
				return actool.Errorf("경로 파싱 실패"), nil
			}
			scriptsRoot, _ := filepath.Abs(filepath.Join(dir, "scripts"))
			rel, err := filepath.Rel(scriptsRoot, abs)
			if err != nil || strings.HasPrefix(rel, "..") {
				return actool.Errorf("shared/scripts 아래의 스크립트만 실행할 수 있습니다"), nil
			}
			if info, err := os.Stat(abs); err != nil || !info.Mode().IsRegular() {
				return actool.Errorf("스크립트가 존재하지 않습니다: " + abs), nil
			}
			timeout := a.Timeout
			if timeout <= 0 {
				timeout = 120
			}
			if timeout > 1800 {
				timeout = 1800
			}
			q := func(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }
			parts := []string{"timeout", fmt.Sprint(timeout), "bash", q(abs)}
			for _, arg := range a.Args {
				parts = append(parts, q(arg))
			}
			return jsonResult(map[string]any{
				"run_with_bash": strings.Join(parts, " "),
				"timeout_sec":   timeout,
				"note":          "Bash로 실행하세요. 출력이 너무 크면 먼저 shared 디렉터리로 리다이렉트한 후 grep하세요.",
			})
		})
}
