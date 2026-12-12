package agent

import (
	"testing"

	actool "github.com/Autumn-27/norma/tool"
)

// local_exec가 꺼진 agent는 모든 로컬 실행/파일 쓰기 도구를 버리고 읽기 전용 검사와 플랫폼 도구만 남겨야 합니다—
// 그렇지 않으면 'spawn_task로 작업 할당'은 한낱 프롬프트일 뿐이고, 모델은 여전히 Bash를 쥐고 있어 실제 테스트에서 바로 직접 행동하게 된다.
func TestDropLocalExecTools(t *testing.T) {
	base := actool.DefaultTools()
	// 플랫폼/오케스트레이션 도구에는 SDK 행이 없으므로 원문 그대로 보존해야 합니다.
	spawn := actool.Build(actool.Spec{Name: "spawn_task", Description: "d"})
	// shell_*는 대화형 PTY 세션 계열입니다: Bash와 같은 일을 하는 또 다른 진입점이므로 역시 제거해야 합니다.
	shellOpen := actool.Build(actool.Spec{Name: "shell_open", Description: "d"})
	base = append(base, spawn, shellOpen)

	kept := DropLocalExecTools(base)
	have := map[string]bool{}
	for _, tl := range kept {
		have[tl.Name()] = true
	}
	for _, banned := range []string{"Bash", "Write", "Edit", "MultiEdit", "NotebookEdit", "shell_open"} {
		if have[banned] {
			t.Errorf("%s 应被摘掉（本地执行已关闭）", banned)
		}
	}
	for _, want := range []string{"Read", "LS", "Glob", "Grep", "spawn_task"} {
		if !have[want] {
			t.Errorf("%s 应保留（只读检查 / 平台工具）", want)
		}
	}
}
