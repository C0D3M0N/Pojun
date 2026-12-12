package agent

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// read_output（v0.4.92 验证层冲刺）：按行窗口回读「SDK 超长输出落盘文件」。
//
// 背景：工具输出超长时 norma 把全量落盘到 runDir/cmd-output/ 并在回显头部给绝对
// 路径指针——此前模型只能用 Bash cat/sed 回读（整段往返、易读错路径）。本工具：
// 路径限定在 cmd-output 目录内（basename 校验防越界）、按行窗口取用、自带总行数
// 元数据，省 token 且不丢信息（「可回读的省略」哲学的收口件）。
func (t *ToolSet) readOutput() actool.CoreTool {
	return readTool(
		"read_output",
		"「도구의 과도하게 긴 출력 저장 파일」을 행 창 단위로 다시 읽습니다(도구 에코 헤더에 표시된 cmd-output/ 아래 경로)."+
			"대용량 파일은 먼저 총 줄 수와 앞부분 요약을 확인한 뒤 offset/lines로 페이지를 넘겨 핵심 구간을 찾으세요. Bash cat보다 token을 아낍니다."+
			"파일명은 cmd-output/ 아래의 파일명만 지정하면 됩니다(디렉터리 자동 제한, 경로 이탈 방지).",
		obj(map[string]any{
			"file":   str("저장 파일명(예: output-1730000000-1.txt; 응답 헤더에서 제공된 전체 경로도 허용)"),
			"offset": intp("시작 행 번호(1 기반), 기본 1"),
			"lines":  intp("반환 행 수, 기본 100, 최대 500"),
		}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				File   string `json:"file"`
				Offset int    `json:"offset"`
				Lines  int    `json:"lines"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf(fmt.Sprintf("매개변수 파싱 실패: %v", err)), nil
			}
			if strings.TrimSpace(a.File) == "" {
				return actool.Errorf("file은 필수입니다(에코 헤더가 가리키는 저장 파일 경로 또는 파일명)"), nil
			}
			// 路径夹逼：只允许 basename，落到本 run 的 cmd-output 目录内。
			name := filepath.Base(strings.TrimSpace(a.File))
			if t.runDir == "" {
				return actool.Errorf("현재 run에 작업 디렉터리가 없습니다(read_output은 ToolOutputDir가 구성된 agent에서만 사용 가능)"), nil
			}
			path := filepath.Join(cmdOutDir(t.runDir), name)
			f, err := os.Open(path)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("파일이 존재하지 않거나 읽을 수 없습니다(%s): %v. 참고: 이번 run의 cmd-output 저장 파일만 다시 읽습니다", name, err)), nil
			}
			defer f.Close()

			offset := a.Offset
			if offset < 1 {
				offset = 1
			}
			limit := a.Lines
			if limit <= 0 {
				limit = 100
			}
			if limit > 500 {
				limit = 500
			}
			var (
				all   []string
				bytes int64
			)
			sc := bufio.NewScanner(f)
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024) // 单行上限 4MB（对齐单文件限额）
			for sc.Scan() {
				all = append(all, sc.Text())
				bytes += int64(len(sc.Bytes())) + 1
			}
			if err := sc.Err(); err != nil {
				return actool.Errorf(fmt.Sprintf("읽기 실패: %v", err)), nil
			}
			total := len(all)
			if offset > total {
				return actool.Text(fmt.Sprintf("offset %d이(가) 총 줄 수 %d을(를) 초과합니다(파일 %d바이트). offset=%d로 끝부분을 읽으세요.", offset, total, bytes, max(total-limit+1, 1))), nil
			}
			end := min(offset+limit-1, total)
			var b strings.Builder
			fmt.Fprintf(&b, "파일 %s: 총 %d행, %d바이트; %d–%d행을 표시합니다.\n", name, total, bytes, offset, end)
			for i := offset; i <= end; i++ {
				fmt.Fprintf(&b, "%d: %s\n", i, all[i-1])
			}
			if end < total {
				fmt.Fprintf(&b, "(%d개 행 더 있음; offset=%d로 다음 페이지)", total-end, end+1)
			}
			return actool.Text(b.String()), nil
		})
}
