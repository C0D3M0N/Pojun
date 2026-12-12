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

// 不可信工件隔离（quarantine）。
//
// 目标递回的一切文件（http_request 落盘的响应体、Bash curl/wget 下载的备份/
// 补丁/仓库、解包产物）默认落入名为 untrusted 的隔离目录：落盘时清可执行位、
// 附来源元数据；执行层（guard）对「从隔离目录执行/安装」的形态默认直接拒绝
// （Policy.QuarantineMode=block），需要执行时把文件复制出隔离区并走人工审批。
//
// 约定：路径中任一目录段名 == "untrusted"（不区分大小写）即视为隔离区内。
// 这样无论是 worker 的 <runDir>/untrusted、还是任务共享目录下的 untrusted，
// 判定都一致，不依赖 runDir 注入。

// QuarantineSegment 是隔离目录的目录名约定。
const QuarantineSegment = "untrusted"

// QuarantineMeta 是隔离文件旁的来源元数据（<file>.meta.json）。
type QuarantineMeta struct {
	Source      string `json:"source,omitempty"`       // 来源 URL / 命令摘要
	ContentType string `json:"content_type,omitempty"` // HTTP Content-Type
	Bytes       int64  `json:"bytes,omitempty"`
	SHA256      string `json:"sha256,omitempty"`
	CreatedAt   string `json:"created_at"`
	Note        string `json:"note,omitempty"`
}

// QuarantineDir 返回 base 下的隔离目录路径（不创建）。
func QuarantineDir(base string) string { return filepath.Join(base, QuarantineSegment) }

// EnsureQuarantine 创建隔离目录并返回其绝对路径。目录本身 0755，文件落盘由
// 调用方以 0600/0644 写入（无 x 位）。
func EnsureQuarantine(base string) (string, error) {
	dir := QuarantineDir(base)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("격리 디렉터리 생성 실패: %w", err)
	}
	return dir, nil
}

// WriteMeta 把来源元数据写到 file+".meta.json"。写失败不致命（返回 error，
// 调用方可忽略）——元数据是审计辅助，隔离本身不依赖它。
func WriteMeta(file string, meta QuarantineMeta) error {
	meta.CreatedAt = time.Now().Format(time.RFC3339)
	b, err := json.MarshalIndent(meta, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(file+".meta.json", b, 0o600)
}

// IsQuarantined 判断路径是否位于隔离目录内（按目录段名约定）。
func IsQuarantined(p string) bool {
	// filepath.ToSlash 在 Linux 上是 no-op：Windows 风格路径（\ 分隔）必须
	// 显式归一，否则 Linux 部署下反斜杠路径识别不出隔离段（CI 实测）。
	p = strings.ReplaceAll(filepath.ToSlash(p), "\\", "/")
	for _, seg := range strings.Split(p, "/") {
		if strings.EqualFold(seg, QuarantineSegment) {
			return true
		}
	}
	return false
}

// ExecFinding 描述一次「从隔离目录执行/安装」的命中。
type ExecFinding struct {
	Kind    string // exec-interpreter | exec-first-token | chmod-exec | install-from-quarantine
	Path    string // 命中的隔离区路径片段
	Command string // 触发判定的命令片段（截断）
}

// execInterpreter 是执行位判定里视为"解释器"的词（后跟隔离路径 = 执行）。
// 注意：token 列表里 ". untrusted/x.sh" 的 "." 也是 source，需要入集。
var execInterpreter = map[string]bool{
	"bash": true, "sh": true, "zsh": true, "dash": true, "ash": true, "ksh": true,
	"python": true, "python2": true, "python3": true, "node": true, "nodejs": true,
	"deno": true, "ruby": true, "perl": true, "php": true, "source": true, ".": true,
	"pwsh": true, "powershell": true,
}

// skipPrefixWords 是命令开头可跳过的修饰词（不影响执行位判定）。
var skipPrefixWords = map[string]bool{
	"sudo": true, "nohup": true, "nice": true, "env": true, "command": true,
	"timeout": true, "setsid": true, "unbuffer": true, "stdbuf": true,
}

// tokenize 把命令拆成词（理解单/双引号与反斜杠转义；不做变量展开——检测层
// 不负责 shell 语义，只做形态判定，宁可保守）。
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
			// 控制符作为独立词保留（帮助判定执行链），但不吞掉前后词。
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

// stripWordPrefixes 去掉开头的修饰词（sudo/nohup/env 及其 K=V、timeout N 等），
// 返回第一个"真命令"的位置。
func stripWordPrefixes(toks []string) int {
	i := 0
	for i < len(toks) {
		t := toks[i]
		switch {
		case skipPrefixWords[t]:
			i++
			if t == "env" || t == "command" {
				// env/command 后面可能跟 K=V 列表，继续剥
				for i < len(toks) && strings.Contains(toks[i], "=") && !strings.HasPrefix(toks[i], "-") {
					i++
				}
			}
			if t == "timeout" && i < len(toks) && isDigits(toks[i]) {
				i++ // timeout N
			}
			continue
		case strings.Contains(t, "=") && !strings.HasPrefix(t, "-") && !strings.HasPrefix(t, "/"):
			// 环境变量赋值前缀 FOO=bar cmd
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
	// 反向形态：先 cd 进隔离区再 install（cd untrusted && pip install .）
	reCdInstallQ = regexp.MustCompile(`(?i)\bcd\s+[^;\n]{0,120}untrusted[^;\n]{0,120}(&&|;)[^;\n]{0,200}\b(pip3?|python3?\s+-m\s+pip|npm|pnpm|yarn)\s+(install|i)\b`)
	// cd 进隔离区后用解释器执行相对路径脚本（cd untrusted && python3 x.py）——
	// 路径 token 不再带 untrusted 段，必须看 cd 前缀。
	reCdExecQ = regexp.MustCompile(`(?i)\bcd\s+[^;\n]{0,120}untrusted[^;\n]{0,120}(&&|;)[^;\n]{0,150}\b(bash|sh|zsh|dash|python3?|node|nodejs|ruby|perl|php|pwsh)\s+([^\s;"'&|]{1,80})`)
)

// ExecFromQuarantine 检测命令是否「执行/安装隔离目录里的内容」。
// 判定形态（保守，宁可误报不放行）：
//  1. 解释器（bash/python/…）+ 隔离路径（bash <q>/x.sh）；
//  2. 首个真命令 token 就是隔离路径（<q>/x.sh 直接执行）；
//  3. chmod +x 隔离路径（赋执行权）；
//  4. pip/npm install 指向隔离路径，或 cd 进隔离区后 install。
//
// 读取类操作（cat/grep/strings/less/head/tail 隔离文件）不判定为执行。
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
		// 词里带隔离路径段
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
