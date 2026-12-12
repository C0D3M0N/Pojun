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

// read_output(v0.4.92 검증 계층 스프린트): 줄 윈도 단위로 「SDK 초장문 출력 디스크 기록 파일」을 다시 읽습니다.
//
// 배경: 도구 출력이 너무 길 때 norma는 전체를 runDir/cmd-output/에 기록하고 에코 헤드에 절대
// 경로 포인터—이전에는 모델이 Bash cat/sed로만 다시 읽을 수 있었습니다(전체 구간 왕복, 경로를 잘못 읽기 쉬움). 이 도구:
// 경로를 cmd-output 디렉터리 내로 제한(basename 검증으로 이탈 방지), 줄 창으로 가져오며 총 줄 수 포함
// 메타데이터, token을 절약하고 정보를 잃지 않음('다시 읽을 수 있는 생략' 철학의 마무리 조각).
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
			// 경로 제한: basename만 허용하며, 이번 run의 cmd-output 디렉터리 안에 둡니다.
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
			sc.Buffer(make([]byte, 0, 64*1024), 4*1024*1024) // 한 줄 상한 4MB(단일 파일 한도에 맞춤)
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
