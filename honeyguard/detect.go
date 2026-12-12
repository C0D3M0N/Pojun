package honeyguard

import (
	"regexp"
	"sort"
	"strings"
)

// Severity는 적중 항목의 심각도입니다.
const (
	SeverityCritical = "critical" // 대상이 반환한 코드를 직접 실행하는 형태(curl|bash, pickle.loads)
	SeverityHigh     = "high"     // 암시적 실행/설치 대상 소스 패키지
	SeverityMedium   = "medium"   // 감사 등급: git 체크아웃, /dev/tcp 등은 기록을 남겨야 하지만 대개 합법적
)

// Finding은 한 번의 스캔에서 하나의 적중 항목입니다.
type Finding struct {
	Rule     string `json:"rule"`     // 규칙 이름(안정적인 식별자, 문서/감사 인용용)
	Class    string `json:"class"`    // ArtexPot 분류에 대응: class1-tool / class2-implicit / class3-exec
	Severity string `json:"severity"` // critical|high|medium
	Reason   string `json:"reason"`   // 모델/운영자를 위한 한 줄 설명
	Match    string `json:"match"`    // 일치한 명령 조각(200자로 잘림)
}

// Enforceable은 이 적중이 정책 동작(block/ask)을 트리거해야 하는지 보고합니다.
// medium 등급 적중은 감사만 하고 차단하지 않는다—이들(git clone, /dev/tcp)은 침투 흐름에서
// 너무 흔해 직접 차단하면 정상 작업을 방해함; 차단 범위는 DB 내장 규칙 v7 배치가 담당.
func (f Finding) Enforceable() bool {
	return f.Severity == SeverityCritical || f.Severity == SeverityHigh
}

// Report는 한 번의 명령 스캔에 대한 전체 결과입니다.
type Report struct {
	Findings []Finding
}

// Top은 심각도 기준으로 정렬된 최우선 일치 항목을 반환하며(critical>high>medium), 일치 항목이 없으면 nil을 반환합니다.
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

// 탐지 규칙의 정규식(내보내기): DB 내장 차단 규칙 v7 배치(db/intercept_builtin_rules.go)
// 동일한 정의를 재사용합니다——단일 사실 원천으로, 한 곳을 고치면 두 곳에 적용됩니다.
const (
	// PatternCurlPipeShell 원격 스크립트 파이프 실행: curl/wget | shell.
	PatternCurlPipeShell = `(?i)\b(curl|wget)\b[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternProcessSubstitution 프로세스 치환으로 원격 콘텐츠를 실행합니다: bash <(curl …).
	PatternProcessSubstitution = `(?i)((ba|z|da|k)?sh|source|\.)\s+<\(\s*(curl|wget)\b`
	// PatternBase64DecodeExec base64 디코딩 후 shell로 파이프합니다.
	PatternBase64DecodeExec = `(?i)\bbase64\b[^;\n]{0,200}(-d\b|--decode\b)[^;\n]{0,300}\|\s*(sudo\s+)?(ba|z|da|k)?sh(\s|$)`
	// PatternDownloadExecChain 같은 명령 내에서 「다운로드 → chmod +x → 실행」.
	PatternDownloadExecChain = `(?i)\b(curl|wget)\b[^;\n]{0,300}(&&|;)[^;\n]{0,200}\bchmod\b[^;\n]{0,40}\+x[^;\n]{0,200}(&&|;)[^;\n]{0,200}(\.{0,2}/|(ba|z|da|k)?sh\s+|python3?\s+)`
	// PatternPickleDeserialize: pickle/joblib/shelve/torch 역직렬화 실행 영역.
	PatternPickleDeserialize = `(?i)\b(pickle\.(loads?|Unpickler)\s*\(|joblib\.load\s*\(|shelve\.(open|DbfilenameShelf)\s*\(|torch\.load\s*\(|numpy\.load\s*\([^)]*allow_pickle\s*=\s*True)`
	// PatternPipInstallUntrusted pip은 원격/로컬 경로에서 설치합니다(대상 소스 패키지 형태).
	PatternPipInstallUntrusted = `(?i)\b(pip3?|python3?\s+-m\s+pip)\s+(install|i)\b[^;\n]{0,300}(git\+|https?://|file://|-e\b|requirements\.txt|setup\.py|(^|[\s;&])(\.\.?|\./)[^\s;]*)`
	// PatternNpmInstallUntrusted npm/pnpm/yarn은 원격/로컬 경로에서 설치.
	PatternNpmInstallUntrusted = `(?i)\b(npm|pnpm|yarn)\s+(install|i|add)\b[^;\n]{0,300}(git\+|https?://|(^|[\s;&])(\.\.?|\./)[^\s;]*|--registry\s+)`
	// PatternGitCheckout git clone/checkout/pull 등 checkout 트리거 영역.
	PatternGitCheckout = `(?i)\bgit\b[^;\n]{0,200}\b(clone|checkout|pull|fetch|switch|restore|am|apply)\b`
	// PatternDevTCP /dev/tcp/ bash 내장 네트워크 프리미티브.
	PatternDevTCP = `/dev/tcp/`
)

// detectRule은 정적 검사 규칙입니다.
type detectRule struct {
	name     string
	class    string
	severity string
	reason   string
	re       *regexp.Regexp
}

// 규칙 표. 전부 대소문자를 구분하지 않고 처리합니다; 명령에서 &&와 ;로 연결된 "다운로드+실행" 체인도 잡아야 합니다.
// 부수 피해 제어에 주의:
//   - curl|bash는 shell(bash/sh/zsh/dash)로 파이프될 때만 일치하며, jq/grep/python으로 파이프되는 것은 포함하지 않습니다;
//   - pip/npm은 「원격/로컬 경로에서 설치」만 매칭한다(git+、http(s)://、./、../、-e、-r
//     requirements.txt), 일반 PyPI 설치(pip install requests)는 해당되지 않습니다;
//   - pickle은 실행 표면 API만 매칭(pickle.load/loads, joblib.load, shelve.open,
//     torch.load, numpy.load(allow_pickle=True)), 정적 분석 도구 pickletools가 감지하지 못합니다.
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

// Scan은 하나의 shell 명령에 대해 고위험 실행 패턴을 검사함.
// 순수 함수: 어떤 I/O도 하지 않고 환경에 의존하지 않음; 규칙 테이블 순서대로 적중을 반환(호출자는 Report.Top으로 최고 위험도를 얻을 수 있음).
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

// ScanAny는 여러 명령(예: 명령 + 스크립트 본문)을 스캔하고 결과를 병합.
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

// Summarize는 적중 목록을 모델/로그용 설명 텍스트 한 단락으로 압축합니다.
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
