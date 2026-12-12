package intercept

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

const reviewTextLimit = 4000

const BackgroundUserMessage = "user_message"

// ReviewBackground is explicitly bound from the current human message. Generated
// Worker summaries are not accepted. Background cannot override review policy.
type ReviewBackground struct {
	Source    string `json:"source"`
	Text      string `json:"text"`
	Truncated bool   `json:"truncated,omitempty"`
}

// ReviewInput contains only the current call and explicitly selected background.
// Execution history and call correlation belong to the separate audit record.
type ReviewInput struct {
	Version    int               `json:"version"`
	WorkingDir string            `json:"working_directory,omitempty"`
	Background *ReviewBackground `json:"background,omitempty"`
	Tool       string            `json:"tool_name"`
	Arguments  json.RawMessage   `json:"arguments"`
	// Scripts는 issue #21.2의 로컬 스크립트 본문 스냅샷입니다: 명령줄에는 `python3 exp.py`만 씁니다
	// 때 정규식과 Judge는 파일명만 볼 수 있습니다. 여기서 참조된 정적 스크립트 파일을 읽어냅니다
	// 첨부하여(개수/총량 제한, 일반 파일 읽기 전용) '먼저 디스크에 저장 후 실행'하는 페이로드가
	// 검토 계층에서 보임. 동적 경로(변수/와일드카드 포함)는 UnresolvedScripts로 들어가고, Judge에 의해
	// 「내용 비가시」의 보수적 기준으로 처리합니다.
	Scripts           []ReviewScript `json:"scripts,omitempty"`
	UnresolvedScripts []string       `json:"unresolved_scripts,omitempty"`
}

// ReviewScript는 현재 호출에서 참조하는 로컬 스크립트 파일의 본문 스냅샷이다.
type ReviewScript struct {
	Path      string `json:"path"`
	Body      string `json:"body"`
	Truncated bool   `json:"truncated,omitempty"`
}

// 스크립트 스냅샷 한도: 검토 입력이 초대형 스크립트로 터지면 안 됨(Judge의 컨텍스트와 규칙 매칭 모두 이를 거침).
const (
	reviewScriptMaxFiles   = 4
	reviewScriptMaxPerFile = 32 << 10 // 단일 파일 32KB
	reviewScriptMaxTotal   = 128 << 10
)

// reviewInterpreters는 「인터프리터 이름 바로 뒤의 첫 번째 비옵션 인수 ≈ 스크립트 경로」인 인터프리터 목록입니다.
var reviewInterpreters = map[string]bool{
	"python": true, "python3": true, "bash": true, "sh": true,
	"node": true, "php": true, "perl": true, "ruby": true,
}

// reviewScriptExts는 인터프리터 접두사 없이도 스크립트 참조로 간주되는 확장자입니다(./x.sh, scripts/foo.py).
var reviewScriptExts = map[string]bool{
	".py": true, ".sh": true, ".js": true, ".mjs": true, ".cjs": true,
	".php": true, ".pl": true, ".rb": true, ".ps1": true,
}

type reviewContextKey struct{}
type reviewEnvironment struct {
	workingDir string
	background ReviewBackground
}

// WithReviewContext explicitly binds the permitted background for one run. Never
// fall back to the raw turn transcript: it may contain the full scheduler prompt.
// This is application wiring, not a model-callable tool.
func WithReviewContext(ctx context.Context, workingDir string, background ReviewBackground) context.Context {
	return context.WithValue(ctx, reviewContextKey{}, reviewEnvironment{workingDir, background})
}

// WithReviewWorkingDirectory preserves only explicitly selected background.
// Chat runs can be human-initiated or scheduled, so the Agent must not infer
// message provenance from the text it receives.
func WithReviewWorkingDirectory(ctx context.Context, workingDir string) context.Context {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	env.workingDir = workingDir
	return context.WithValue(ctx, reviewContextKey{}, env)
}

// ReviewWorkingDirectory returns the working directory bound to this run, or
// "" when none is bound.
//
// 용도: 도구가 스크립트/중간 산출물을 '이번 run의 작업 디렉터리'에 써야 합니다(플랫폼 규약 요구
// 중간 산출물은 /tmp에 남지 않습니다), 하지만 도구 자체는 run의 디렉터리를 얻을 수 없습니다—그것은 자신의 context에만
// 호출 파라미터를 볼 수 있습니다. 이 리더는 그 디렉터리의 유일한 출구입니다.
func ReviewWorkingDirectory(ctx context.Context) string {
	env, _ := ctx.Value(reviewContextKey{}).(reviewEnvironment)
	return env.workingDir
}

func BuildReviewInput(ctx context.Context, tool string, arguments json.RawMessage) (ReviewInput, error) {
	if !json.Valid(arguments) {
		return ReviewInput{}, fmt.Errorf("도구 매개변수가 유효한 JSON이 아닙니다")
	}
	in := ReviewInput{Version: 5, Tool: tool, Arguments: append(json.RawMessage(nil), arguments...)}
	if env, ok := ctx.Value(reviewContextKey{}).(reviewEnvironment); ok {
		in.WorkingDir = env.workingDir
		background := env.background
		if background.Source == BackgroundUserMessage && strings.TrimSpace(background.Text) != "" {
			var cut bool
			background.Text, cut = bounded(background.Text, reviewTextLimit)
			background.Truncated = background.Truncated || cut
			in.Background = &background
		}
	}
	in.attachScripts()
	return in, nil
}

// attachScripts는 도구 매개변수의 shell 명령에서 참조된 로컬 스크립트 파일을 추출하고 본문을 읽습니다
// 스냅샷(issue #21.2). 정적 추출만 수행: 인터프리터 뒤의 첫 번째 비옵션 인수, 그리고 모든
// 스크립트 확장자를 가진 token. 변수/와일드카드가 포함된 경로는 UnresolvedScripts에 기록하고 값을 추측하지 않습니다.
func (in *ReviewInput) attachScripts() {
	var total int
	seen := map[string]bool{}
	full := false
	for _, cmd := range reviewCommandCandidates(in.Arguments) {
		for _, p := range scriptPathsInCommand(cmd) {
			if full || seen[p] {
				continue
			}
			seen[p] = true
			if len(in.Scripts) >= reviewScriptMaxFiles {
				full = true
				continue
			}
			if isDynamicScriptPath(p) {
				in.UnresolvedScripts = append(in.UnresolvedScripts, p)
				continue
			}
			path := p
			if !filepath.IsAbs(path) && in.WorkingDir != "" {
				path = filepath.Join(in.WorkingDir, path)
			}
			// 일반 파일만 읽습니다: 장치/명명된 파이프(/dev/zero, fifo)는 PreToolUse를
			// 멈춤——읽기 전에 먼저 stat해야 함(agent/tools_diff.go의 같은 교훈).
			st, err := os.Stat(path)
			if err != nil || !st.Mode().IsRegular() {
				in.UnresolvedScripts = append(in.UnresolvedScripts, p)
				continue
			}
			sz := st.Size()
			if sz > reviewScriptMaxPerFile || total+int(sz) > reviewScriptMaxTotal {
				in.UnresolvedScripts = append(in.UnresolvedScripts, p+"（스냅샷 한도 초과）")
				continue
			}
			body, err := os.ReadFile(path)
			if err != nil {
				in.UnresolvedScripts = append(in.UnresolvedScripts, p)
				continue
			}
			total += len(body)
			b := string(body)
			truncated := false
			if len(b) > reviewScriptMaxPerFile {
				b = b[:reviewScriptMaxPerFile]
				truncated = true
			}
			in.Scripts = append(in.Scripts, ReviewScript{Path: p, Body: b, Truncated: truncated})
		}
	}
}

// reviewCommandCandidates는 도구 매개변수 JSON에서 shell 명령 필드를 추출합니다: Bash/shell_open
// 의 command, shell_send의 text, job_start의 command. 필드가 없으면 빈 값을 반환합니다.
func reviewCommandCandidates(arguments json.RawMessage) []string {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(arguments, &obj); err != nil {
		return nil
	}
	var out []string
	for _, key := range []string{"command", "text"} {
		if raw, ok := obj[key]; ok {
			var s string
			if json.Unmarshal(raw, &s) == nil && strings.TrimSpace(s) != "" {
				out = append(out, s)
			}
		}
	}
	return out
}

// scriptPathsInCommand는 명령줄에서 참조된 스크립트 경로 token을 추출합니다. ; | && || 및 개행을 기준으로 세그먼트를 나눕니다
// 이후 token별로 확인: 인터프리터 이름 뒤의 첫 번째 비옵션 인수 또는 스크립트 확장자가 있는 모든 token.
func scriptPathsInCommand(cmd string) []string {
	var out []string
	segments := strings.FieldsFunc(cmd, func(r rune) bool {
		return r == ';' || r == '|' || r == '\n' || r == '&'
	})
	for _, seg := range segments {
		toks := strings.Fields(seg)
		expect := false
		for _, tok := range toks {
			base := tok
			if i := strings.LastIndexAny(base, "/\\"); i >= 0 {
				base = base[i+1:]
			}
			switch {
			case expect && !strings.HasPrefix(tok, "-"):
				out = append(out, strings.Trim(tok, `"'`))
				expect = false
			case reviewInterpreters[base]:
				expect = true
			case reviewScriptExts[strings.ToLower(filepath.Ext(base))]:
				out = append(out, strings.Trim(tok, `"'`))
			}
		}
	}
	return out
}

// isDynamicScriptPath는 경로에 정적으로 해석할 수 없는 부분(변수, 명령 치환, 와일드카드,
// 중괄호 확장). 이런 경로는 값을 추측하지 않고 Judge에 넘겨 「내용 보이지 않음」으로 보수적 처리.
func isDynamicScriptPath(p string) bool {
	return strings.ContainsAny(p, "$`*?{")
}
