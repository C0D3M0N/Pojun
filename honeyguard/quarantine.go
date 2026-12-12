package honeyguard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// 신뢰할 수 없는 아티팩트 격리(quarantine).
//
// 대상이 반환한 모든 파일(http_request가 디스크에 기록한 응답 본문, Bash curl/wget으로 다운로드한 백업/
// 패치/저장소, 압축 해제 산출물)은 기본적으로 이름이 untrusted인 격리 디렉터리에 저장됩니다: 디스크에 쓸 때 실행 권한 비트를 제거하고,
// 출처 메타데이터 첨부; 실행 계층(guard)은 '격리 디렉터리에서 실행/설치'하는 형태를 기본적으로 바로 거부
// (Policy.QuarantineMode=block), 실행이 필요하면 파일을 격리 구역에서 복사해 내고 수동 승인을 거쳐야 함.
//
// 규칙: 경로의 디렉터리 세그먼트 이름 중 하나라도 == "untrusted"(대소문자 구분 없음)이면 격리 영역 내로 간주합니다.
// 이렇게 하면 worker의 <runDir>/untrusted든, 작업 공유 디렉터리 아래의 untrusted든,
// 판정이 모두 일치하며, runDir 주입에 의존하지 않습니다.

// QuarantineSegment는 격리 디렉터리의 디렉터리 이름 규칙입니다.
const QuarantineSegment = "untrusted"

// QuarantineMeta는 격리 파일 옆의 출처 메타데이터입니다(<file>.meta.json).
type QuarantineMeta struct {
	Source      string `json:"source,omitempty"`       // 출처 URL / 명령 요약
	ContentType string `json:"content_type,omitempty"` // HTTP Content-Type
	Bytes       int64  `json:"bytes,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	CreatedAt   string `json:"created_at"`
	Note        string `json:"note,omitempty"`
}

// QuarantineDir는 base 아래의 격리 디렉터리 경로를 반환합니다(생성하지 않음).
func QuarantineDir(base string) string { return filepath.Join(base, QuarantineSegment) }

// EnsureQuarantine는 격리 디렉터리를 만들고 절대 경로를 반환합니다. 디렉터리 자체는 0755이며, 파일 저장은
// 호출자는 0600/0644로 작성합니다(x 비트 없음).
func EnsureQuarantine(base string) (string, error) {
	dir := QuarantineDir(base)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("격리 디렉터리 생성 실패: %w", err)
	}
	return dir, nil
}

// WriteMeta는 소스 메타데이터를 file+".meta.json"에 기록합니다. 쓰기 실패는 치명적이지 않음(error 반환,
// 호출자는 무시할 수 있음) — 메타데이터는 감사 보조 수단이며, 격리 자체는 그것에 의존하지 않습니다.
func WriteMeta(file string, meta QuarantineMeta) error {
	meta.CreatedAt = time.Now().Format(time.RFC3339)
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file+".meta.json", b, 0o600)
}

// IsQuarantined는 경로가 격리 디렉터리 안에 있는지 판단합니다(디렉터리 세그먼트 이름 규칙 기준).
func IsQuarantined(p string) bool {
	// filepath.ToSlash는 Linux에서 no-op: Windows 스타일 경로(\ 구분)는 반드시
	// 명시적으로 정규화하십시오. 그렇지 않으면 Linux 배포에서 백슬래시 경로의 격리 구간을 인식하지 못합니다(CI 실측).
	p = strings.ReplaceAll(filepath.ToSlash(p), "\\", "/")
	for _, seg := range strings.Split(p, "/") {
		if strings.EqualFold(seg, QuarantineSegment) {
			return true
		}
	}
	return false
}

// ExecFinding은 「격리 디렉터리에서 실행/설치」 한 건의 적중을 설명한다.
type ExecFinding struct {
	Kind    string // exec-interpreter | exec-first-token | chmod-exec | install-from-quarantine
	Path    string // 일치한 격리 구역 경로 조각
	Command string // 판정을 트리거한 명령 조각(잘림)
}

// execInterpreter는 실행 비트 판정에서 "인터프리터"로 간주되는 단어입니다(뒤에 격리 경로가 오면 실행).
// 주의: token 목록에서 ". untrusted/x.sh"의 "."도 source이므로 집합에 포함해야 한다.
var execInterpreter = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "node": true, "nodejs": true,
	"deno": true, "ruby": true, "perl": true, "php": true, "source": true, ".": true,
	"pwsh": true, "powershell": true,
}

// skipPrefixWords는 명령 시작 부분에서 건너뛸 수 있는 수식어입니다(실행 비트 판정에는 영향을 주지 않음).
var skipPrefixWords = map[string]bool{
	"sudo": true, "nohup": true, "nice": true, "env": true, "command": true,
	"timeout": true, "setsid": true, "unbuffer": true, "stdbuf": true,
}

// tokenize는 명령을 단어로 분리합니다(작은/큰따옴표 및 백슬래시 이스케이프 이해; 변수 확장은 안 함—탐지 계층
// shell 의미는 담당하지 않고 형태 판정만 하며, 보수적인 쪽을 택함).
func tokenize(cmd string) []string {
	var toks []string
	var cur strings.Builder
	inWord := false
	var quote byte
	for i := 0; i < len(cmd); i++ {
		c := cmd[i]
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			} else {
				cur.WriteByte(c)
			}
		case c == '\'' || c == '"':
			quote = c
			inWord = true
		case c == '\\' && i+1 < len(cmd):
			cur.WriteByte(cmd[i+1])
			i++
			inWord = true
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			if inWord {
				toks = append(toks, cur.String())
				cur.Reset()
				inWord = false
			}
		case c == ';' || c == '|' || c == '&' || c == '(' || c == ')':
			// 제어 문자는 독립된 단어로 유지하되(실행 체인 판정에 도움), 앞뒤 단어를 삼키지 않습니다.
			if inWord {
				toks = append(toks, cur.String())
				cur.Reset()
				inWord = false
			}
			toks = append(toks, string(c))
		default:
			cur.WriteByte(c)
			inWord = true
		}
	}
	if inWord {
		toks = append(toks, cur.String())
	}
	return toks
}

// stripWordPrefixes는 선행 수식어(sudo/nohup/env 및 해당 K=V, timeout N 등)를 제거합니다,
// 첫 번째 "실제 명령"의 위치를 반환한다.
func stripWordPrefixes(toks []string) int {
	i := 0
	for i < len(toks) {
		t := toks[i]
		switch {
		case skipPrefixWords[t]:
			i++
			if t == "env" || t == "command" {
				// env/command 뒤에 K=V 목록이 올 수 있으므로 계속 분리합니다.
				for i < len(toks) && strings.Contains(toks[i], "=") && !strings.HasPrefix(toks[i], "-") {
					i++
				}
			}
			if t == "timeout" && i < len(toks) && isDigits(toks[i]) {
				i++ // timeout N
			}
			continue
		case strings.Contains(t, "=") && !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "/"):
			// 환경 변수 할당 접두사 FOO=bar cmd
			i++
			continue
		}
		break
	}
	return i
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

var (
	reChmodQ   = regexp.MustCompile(`(?i)\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}([^\s;"']*untrusted[^\s;"']*)`)
	reInstallQ = regexp.MustCompile(`(?i)\b(pip3?|python3?\s+-m\s+pip|npm|pnpm|yarn)\s+(install|i)\b[^;\n]{0,200}([^\s;"']*untrusted[^\s;"']*)`)
	// 반대 형태: 먼저 격리 영역으로 cd한 후 install (cd untrusted && pip install .)
	reCdInstallQ = regexp.MustCompile(`(?i)\bcd\s+[^;\n]{0,120}untrusted[^;\n]{0,120}(&&|;)[^;\n]{0,200}\b(pip3?|python3?\s+-m\s+pip|npm|pnpm|yarn)\s+(install|i)\b`)
	// 격리 영역으로 cd한 뒤 인터프리터로 상대 경로 스크립트를 실행합니다(cd untrusted && python3 x.py)—
	// 경로 token은 더 이상 untrusted 세그먼트를 포함하지 않으므로 cd 접두사를 확인해야 합니다.
	reCdExecQ = regexp.MustCompile(`(?i)\bcd\s+[^;\n]{0,120}untrusted[^;\n]{0,120}(&&|;)[^;\n]{0,150}\b(bash|sh|zsh|dash|python3?|node|nodejs|ruby|perl|php|pwsh)\s+([^\s;"'&|]{1,80})`)
)

// ExecFromQuarantine은 명령이 '격리 디렉터리의 내용을 실행/설치'하는지 감지합니다.
// 판정 형태(보수적, 오탐이어도 통과시키지 않음):
//  1. 인터프리터(bash/python/…) + 격리 경로(bash <q>/x.sh);
//  2. 첫 번째 실제 명령 token이 곧 격리 경로입니다(<q>/x.sh 직접 실행);
//  3. chmod +x 격리 경로(실행 권한 부여);
//  4. pip/npm install을 격리 경로로 지정하거나, 격리 구역으로 cd한 뒤 install.
//
// 읽기 계열 작업(cat/grep/strings/less/head/tail, 격리된 파일)은 실행으로 판정하지 않음.
func ExecFromQuarantine(cmd string) []ExecFinding {
	var out []ExecFinding
	add := func(kind, path, frag string) {
		if frag == "" {
			frag = cmd
		}
		if len(frag) > 160 {
			frag = frag[:160]
		}
		out = append(out, ExecFinding{Kind: kind, Path: path, Command: frag})
	}
	seen := map[string]bool{}

	toks := tokenize(cmd)
	for i := stripWordPrefixes(toks); i < len(toks); i++ {
		t := toks[i]
		// 단어에 격리 경로 세그먼트가 포함됨
		if !IsQuarantined(t) {
			continue
		}
		key := "tok:" + t
		if seen[key] {
			continue
		}
		seen[key] = true
		switch {
		case i > 0 && execInterpreter[baseWord(toks[i-1])]:
			add("exec-interpreter", t, joinToks(toks[maxInt(0, i-1):i+1]))
		case i == stripWordPrefixes(toks):
			add("exec-first-token", t, t)
		}
	}

	if m := reChmodQ.FindStringSubmatch(cmd); len(m) > 1 {
		if k := "chmod:" + m[1]; !seen[k] {
			seen[k] = true
			add("chmod-exec", m[1], m[0])
		}
	}
	if m := reInstallQ.FindStringSubmatch(cmd); len(m) > 2 {
		if k := "install:" + m[2]; !seen[k] {
			seen[k] = true
			add("install-from-quarantine", m[2], m[0])
		}
	}
	if m := reCdInstallQ.FindStringSubmatch(cmd); len(m) > 0 {
		if k := "cdinstall:" + m[0]; !seen[k] {
			seen[k] = true
			add("install-from-quarantine", m[0], m[0])
		}
	}
	if m := reCdExecQ.FindStringSubmatch(cmd); len(m) > 2 {
		if k := "cdexec:" + m[3]; !seen[k] {
			seen[k] = true
			add("exec-after-cd-quarantine", m[3], m[0])
		}
	}
	return out
}

func baseWord(t string) string {
	if i := strings.LastIndexAny(t, "/\\"); i >= 0 {
		t = t[i+1:]
	}
	return t
}

func joinToks(toks []string) string { return strings.Join(toks, " ") }

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}
