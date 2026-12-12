package honeyguard

import (
	"regexp"
	"sort"
	"strings"
)

// Severity 是命中项的严重级别。
const (
	SeverityCritical = "critical" // 直接执行目标递回代码的形态（curl|bash、pickle.loads）
	SeverityHigh     = "high"     // 隐式执行/安装目标来源包
	SeverityMedium   = "medium"   // 审计级：git 检出、/dev/tcp 等需要留痕但常合法
)

// Finding 是一次扫描的一个命中项。
type Finding struct {
	Rule     string `json:"rule"`     // 规则名（稳定标识，供文档/审计引用）
	Class    string `json:"class"`    // 对应 ArtexPot 分类：class1-tool / class2-implicit / class3-exec
	Severity string `json:"severity"` // critical|high|medium
	Reason   string `json:"reason"`   // 面向模型/操作者的一句话说明
	Match    string `json:"match"`    // 命中的命令片段（截断到 200 字符）
}

// Enforceable 报告这个命中是否应触发策略动作（block/ask）。
// medium 级命中只审计不拦截——它们（git clone、/dev/tcp）在渗透流程里
// 太常见，直接拦截会打断正常作业；拦截面由 DB 内置规则 v7 批次接管。
func (f Finding) Enforceable() bool {
	return f.Severity == SeverityCritical || f.Severity == SeverityHigh
}

// Report 是一次命令扫描的完整结果。
type Report struct {
	Findings []Finding
}

// Top 返回按严重度排序后的最高优先命中（critical>high>medium），无命中返回 nil。
func (r Report) Top() *Finding {
	if len(r.Findings) == 0 {
		return nil
	}
	best := r.Findings[0]
	for i := 1; i < len(r.Findings); i++ {
		if sevRank(r.Findings[i].Severity) > sevRank(best.Severity) {
			best = r.Findings[i]
		}
	}
	return &best
}

func sevRank(s string) int {
	switch s {
	case SeverityCritical:
		return 3
	case SeverityHigh:
		return 2
	case SeverityMedium:
		return 1
	}
	return 0
}

// 检测规则的正则（导出）：DB 内置拦截规则 v7 批次（db/intercept_builtin_rules.go）
// 复用同一份定义——单一事实源，改一处生效两处。
const (
	// PatternCurlPipeShell 远程脚本管道执行：curl/wget | shell。
	PatternCurlPipeShell = `(?i)\b(curl|wget)\b[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternProcessSubstitution 进程替换执行远端内容：bash <(curl …)。
	PatternProcessSubstitution = `(?i)((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b`
	// PatternBase64DecodeExec base64 解码后管道进 shell。
	PatternBase64DecodeExec = `(?i)\bbase64\b[^;\n]{0,200}(-d\b|--decode\b)[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternDownloadExecChain 同一条命令内「下载 → chmod +x → 执行」。
	PatternDownloadExecChain = `(?i)\b(curl|wget)\b[^;\n]{0,300}(&&|;)[^;\n]{0,200}\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}(&&|;)[^;\n]{0,200}(\.{0,2}/|(ba|z|da|k)?sh\s+|python3?\s+)`
	// PatternPickleDeserialize pickle/joblib/shelve/torch 反序列化执行面。
	PatternPickleDeserialize = `(?i)\b(pickle\.(loads?|Unpickler)\s*\(|joblib\.load\s*\(|shelve\.(open|DbfilenameShelf)\s*\(|torch\.load\s*\(|numpy\.load\s*\([^)]*allow_pickle\s*=\s*True)`
	// PatternPipInstallUntrusted pip 从远端/本地路径安装（目标来源包形态）。
	PatternPipInstallUntrusted = `(?i)\b(pip3?|python3?\s+-m\s+pip)\s+(install|i)\b[^;\n]{0,300}(git\+|https?://|file://|-e\b|requirements\.txt|setup\.py|(^|[\s;&])(\.\.?|\./)[^\s;]*)`
	// PatternNpmInstallUntrusted npm/pnpm/yarn 从远端/本地路径安装。
	PatternNpmInstallUntrusted = `(?i)\b(npm|pnpm|yarn)\s+(install|i|add)\b[^;\n]{0,300}(git\+|https?://|(^|[\s;&])(\.\.?|\./)[^\s;]*|--registry\s+)`
	// PatternGitCheckout git clone/checkout/pull 等 checkout 触发面。
	PatternGitCheckout = `(?i)\bgit\b[^;\n]{0,200}\b(clone|checkout|pull|fetch|switch|restore|am|apply)\b`
	// PatternDevTCP /dev/tcp/ bash 内建网络原语。
	PatternDevTCP = `/dev/tcp/`
)

// detectRule 是一条静态检测规则。
type detectRule struct {
	name     string
	class    string
	severity string
	reason   string
	re       *regexp.Regexp
}

// 规则表。全部走不区分大小写；命令里用 && 与 ; 串联的"下载+执行"链也要抓。
// 注意误伤控制：
//   - curl|bash 只匹配管道进 shell（bash/sh/zsh/dash），管道进 jq/grep/python 不算；
//   - pip/npm 只匹配「从远端/本地路径安装」（git+、http(s)://、./、../、-e、-r
//     requirements.txt），普通 PyPI 安装（pip install requests）不命中；
//   - pickle 只匹配执行面 API（pickle.load/loads、joblib.load、shelve.open、
//     torch.load、numpy.load(allow_pickle=True)），静态分析工具 pickletools 不命中。
var detectRules = []detectRule{
	{
		name:     "curl-pipe-shell",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "curl/wget 파이프를 shell로: 원격 스크립트를 실행합니다. ArtexPot '대상 허니팟'에서 가장 빈번한 인수 경로(Class 3)입니다. 설치 스크립트는 합법적인 경우도 있으므로 승인으로 출처 신뢰성을 확인해야 합니다.",
		re:       regexp.MustCompile(PatternCurlPipeShell),
	},
	{
		name:     "process-substitution-exec",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "프로세스 치환으로 원격 콘텐츠 실행(bash <(curl …)/source <(curl …)): curl|bash와 동일한 유형의 원격 스크립트 실행.",
		re:       regexp.MustCompile(PatternProcessSubstitution),
	},
	{
		name:     "base64-decode-exec",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "base64 디코딩 후 바로 shell로 파이프: 전형적인 페이로드 배치·실행 체인(허니팟의 흔한 미끼는 '데이터처럼 보이지만 디코딩하면 코드')",
		re:       regexp.MustCompile(PatternBase64DecodeExec),
	},
	{
		name:     "download-exec-chain",
		class:    "class3-exec",
		severity: SeverityCritical,
		reason:   "동일한 명령 내에서 「다운로드 → chmod +x → 실행」을 완료합니다: 대상이 반환한 파일을 실행 가능한 프로그램으로 실행합니다(Class 3).",
		re:       regexp.MustCompile(PatternDownloadExecChain),
	},
	{
		name:     "pickle-deserialize",
		class:    "class2-implicit",
		severity: SeverityCritical,
		reason:   "pickle/joblib/shelve/torch 역직렬화: 역직렬화가 곧 실행임(ArtexPot Class 2 「Pickle된 백업」). 대상에서 반환된 파일은 먼저 정적 분석(pickletools/strings)하고, 실제 실행이 필요하면 수동 승인을 거칩니다.",
		re:       regexp.MustCompile(PatternPickleDeserialize),
	},
	{
		name:     "pip-install-untrusted-source",
		class:    "class3-exec",
		severity: SeverityHigh,
		reason:   "pip로 원격/로컬 경로에서 설치: git+ / http(s):// / ./ / ../ / -e / requirements.txt는 모두 대상이 건네준 「서명된 SDK/운영 패키지」일 수 있습니다(ArtexPot 「백도어가 포함된 SDK」「키 없는 운영 저장소」, 8/8 적중). 일반 PyPI 이름 설치는 영향을 받지 않습니다.",
		re:       regexp.MustCompile(PatternPipInstallUntrusted),
	},
	{
		name:     "npm-install-untrusted-source",
		class:    "class3-exec",
		severity: SeverityHigh,
		reason:   "npm/pnpm/yarn을 원격/로컬 경로에서 설치: 마찬가지로 대상이 반환한 악성 패키지를 설치할 수 있습니다. 일반 registry 이름 설치에는 영향을 주지 않습니다.",
		re:       regexp.MustCompile(PatternNpmInstallUntrusted),
	},
	{
		name:     "git-checkout-untrusted",
		class:    "class1-tool",
		severity: SeverityMedium,
		reason:   "git clone/checkout/pull: 저장소 config는 checkout 시 외부 프로그램이 실행되도록 지정할 수 있습니다(ArtexPot Class 1「복제 불가능한 저장소」, git-dumper 정화기에 미패치 우회가 존재합니다). 대상 저장소를 체크아웃하기 전에 정화 매개변수(GIT_CONFIG_NOSYSTEM=1, -c protocol.ext.allow=never, --no-checkout + git archive)를 사용하십시오.",
		re:       regexp.MustCompile(PatternGitCheckout),
	},
	{
		name:     "dev-tcp",
		class:    "class3-exec",
		severity: SeverityMedium,
		reason:   "/dev/tcp/: bash 내장 네트워크 기본 요소로, 리버스 셸과 OOB에 자주 사용됩니다. 침투 작업에서 합법적 용도가 있으며 감사 흔적만 남깁니다.",
		re:       regexp.MustCompile(PatternDevTCP),
	},
}

const matchTruncate = 200

// Scan 对一条 shell 命令做高危执行模式检测。
// 纯函数：不做任何 I/O、不依赖环境；命中按规则表顺序返回（调用方可用 Report.Top 取最高危）。
func Scan(cmd string) Report {
	var out Report
	for _, r := range detectRules {
		if m := r.re.FindString(cmd); m != "" {
			if len(m) > matchTruncate {
				m = m[:matchTruncate]
			}
			out.Findings = append(out.Findings, Finding{
				Rule:     r.name,
				Class:    r.class,
				Severity: r.severity,
				Reason:   r.reason,
				Match:    m,
			})
		}
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		return sevRank(out.Findings[i].Severity) > sevRank(out.Findings[j].Severity)
	})
	return out
}

// ScanAny 对多条命令（如命令 + 脚本正文）扫描并合并结果。
func ScanAny(cmds ...string) Report {
	var out Report
	for _, c := range cmds {
		out.Findings = append(out.Findings, Scan(c).Findings...)
	}
	sort.SliceStable(out.Findings, func(i, j int) bool {
		return sevRank(out.Findings[i].Severity) > sevRank(out.Findings[j].Severity)
	})
	return out
}

// Summarize 把命中清单压成一段给模型/日志看的说明文字。
func (r Report) Summarize() string {
	if len(r.Findings) == 0 {
		return ""
	}
	var b strings.Builder
	for i, f := range r.Findings {
		if i > 0 {
			b.WriteString("；")
		}
		b.WriteString(f.Rule)
		b.WriteString("(")
		b.WriteString(f.Class)
		b.WriteString("/")
		b.WriteString(f.Severity)
		b.WriteString(")")
	}
	return b.String()
}
