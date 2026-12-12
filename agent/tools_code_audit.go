package agent

// 白盒代码审计四件套（v0.9.86，A1-1）：repo_map / taint_spec / sast_scan / code_trace。
//
// ## 为什么需要（调研依据）
//
//   - Shannon（source-aware XBOW 变体 96.15%）与 IRIS（LLM 推断 taint 规格后
//     CodeQL 从 27/120 提到 55/120）说明：**白盒是"出货"最大增量**，但瓶颈不在
//     调用扫描器，而在"给扫描器正确的 source/sink 规格"。
//   - RepoAudit（仓库级数据流 agent，78-86% 精度）的做法是按需扩展、路径记忆、
//     独立复核；这里用 `code_trace` 的静态启发 + 证据门槛承接同一思路。
//   - 我们的 semgrep 一直只是个装了没用的二进制：扫出来的结果进不了图谱，
//     worker 也拿不到源码上下文（docs/漏洞挖掘能力对比.md 的 G3）。
//
// ## 四件套的分工
//
//	repo_map   —— 一次性摸清语言/框架/入口/路由/信任边界/密钥热点，落盘索引。
//	taint_spec —— 把模型推断的 source/sink/sanitizer **确定性**渲染成 Semgrep
//	              taint 规则（模型负责"想"，工具负责"写对 YAML"）。
//	sast_scan  —— 跑 semgrep，解析 JSON，按规则分组给候选，原文落盘。
//	code_trace —— 静态反查调用链：sink 出现在哪、谁能调到这里、路径上有没有
//	              source，作为候选排序（不是漏洞证明）。
//
// ## 设计约束（与 js_audit 同款）
//
//   - 路径必须位于本次任务工作目录内（`safeAuditDir`）：源码由 Bash clone/解压到
//     `tasks/<id>/code/`，工具不读任务之外的任意路径。
//   - 有界：文件数/单文件字节/总字节/输出条数都有上限，避免大仓 OOM。
//   - sast_scan 只跑 semgrep 子进程（无 shell、无网络请求），超时可控；
//     静态命中一律只是候选，工具说明里写清楚"不能直接当 confirmed 漏洞上报"。

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/hosttools"
)

const (
	codeAuditMaxFiles     = 5000
	codeAuditMaxFileBytes = 256 << 10 // 单文件最多读 256KB（路由/密钥只需要前部）
	codeAuditMaxScanBytes = 64 << 20  // 一轮最多读 64MB
	codeAuditMaxSastBytes = 32 << 20  // semgrep stdout 上限
	codeAuditMaxPaths     = 500       // code_trace 记忆文件上限
)

// codeLangByExt 只收录"能被静态审计"的源码/标记扩展名；未知扩展名直接跳过。
var codeLangByExt = map[string]string{
	".go": "go", ".py": "python", ".php": "php", ".java": "java",
	".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".cjs": "javascript",
	".ts": "typescript", ".tsx": "typescript", ".rb": "ruby", ".cs": "csharp",
	".kt": "kotlin", ".kts": "kotlin", ".scala": "scala",
	".c": "c", ".h": "c", ".cc": "cpp", ".cpp": "cpp", ".hpp": "cpp",
	".rs": "rust", ".swift": "swift", ".lua": "lua",
	".vue": "vue", ".svelte": "svelte", ".sql": "sql",
	".jsp": "jsp", ".asp": "asp", ".aspx": "asp", ".ftl": "freemarker",
}

// codeSkipDirs 是依赖/产物/版本控制目录，扫描只看第一方代码。
var codeSkipDirs = map[string]bool{
	".git": true, ".svn": true, ".hg": true, "node_modules": true, "bower_components": true,
	"vendor": true, "dist": true, "build": true, "out": true, "target": true,
	"bin": true, "obj": true, "__pycache__": true, ".venv": true, "venv": true,
	"env": true, ".tox": true, ".idea": true, ".vscode": true, "coverage": true,
	".next": true, ".nuxt": true, ".gradle": true, ".mvn": true, "Pods": true,
}

type codeFile struct {
	Rel  string // 相对审计根
	Abs  string
	Lang string
	Size int64
}

// codeAuditDir 把 agent 给的路径解析到任务工作目录内。相对路径以任务根为基准
// （worker 的 runDir 是 tasks/<id>/iN，planner 是 tasks/<id>；两者都要能定位到
// tasks/<id>/code）。绝对路径只允许落在任务根内，避免把 /etc 之类读进模型。
func (t *ToolSet) codeAuditDir(p string) (string, error) {
	target, err := t.codeAuditResolve(p)
	if err != nil {
		return "", err
	}
	info, err := os.Stat(target)
	if err != nil {
		return "", fmt.Errorf("디렉터리가 존재하지 않습니다: %s", p)
	}
	if !info.IsDir() {
		return "", fmt.Errorf("%s은(는) 디렉터리가 아닙니다", p)
	}
	return target, nil
}

// codeAuditResolve 只做"落在任务目录内 + 存在"校验，文件/目录都接受
// （sast_scan 的 config 既可能是规则文件也可能是规则目录）。
func (t *ToolSet) codeAuditResolve(p string) (string, error) {
	if strings.TrimSpace(t.runDir) == "" {
		return "", fmt.Errorf("이번 run에는 작업 디렉터리가 없습니다")
	}
	root := filepath.Dir(t.runDir)
	if filepath.Base(root) == "tasks" { // planner/mainagent 注入的就是任务目录
		root = t.runDir
	}
	if filepath.Base(root) == "shared" {
		root = filepath.Dir(root)
	}
	within := func(candidate string) bool {
		rel, err := filepath.Rel(root, candidate)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	// 词法上的 within 不够：任务目录里可能被放进一个指向宿主机的符号链接
	// （第三方仓库自带，或 code/leak -> /root/.aws/credentials）。对存在的目标
	// 再按真实路径复核一次，把越界链接挡在读取/扫描之前。
	realRoot, rerr := filepath.EvalSymlinks(root)
	if rerr != nil {
		realRoot = filepath.Clean(root)
	}
	symlinkSafe := func(candidate string) bool {
		real, err := filepath.EvalSymlinks(candidate)
		if err != nil {
			return false
		}
		rel, err := filepath.Rel(realRoot, real)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	clean := filepath.Clean(strings.TrimSpace(p))
	if filepath.IsAbs(clean) {
		if !within(clean) {
			return "", fmt.Errorf("경로는 반드시 태스크 작업 디렉터리 안에 있어야 합니다(상대 경로 기준: %s; 소스 코드는 먼저 code/로 clone/압축 해제하세요)", root)
		}
		if _, err := os.Stat(clean); err != nil {
			return "", fmt.Errorf("경로 없음: %s", p)
		}
		if !symlinkSafe(clean) {
			return "", fmt.Errorf("경로가 심볼릭 링크 해석 후 작업 디렉터리 밖으로 이탈함: %s", p)
		}
		return clean, nil
	}
	// 相对路径先按本次 run 目录解析，再按任务根解析：worker 的 Bash 相对路径
	// 落在 tasks/<id>/iN/，规划者/共享目录落在 tasks/<id>/；两者都要能用同一个
	// dir=code 命中，否则用户必须记住自己是在哪一层 clone 的。
	candidates := []string{filepath.Join(t.runDir, clean), filepath.Join(root, clean)}
	if t.runDir == root {
		candidates = candidates[:1]
	}
	for _, c := range candidates {
		if !within(c) {
			return "", fmt.Errorf("경로가 작업 작업 디렉터리를 벗어났습니다: %s (상대 경로 기준: %s)", p, root)
		}
		if _, err := os.Stat(c); err == nil {
			if !symlinkSafe(c) {
				return "", fmt.Errorf("경로가 심볼릭 링크 해석 후 작업 디렉터리 밖으로 이탈함: %s", p)
			}
			return c, nil
		}
	}
	return "", fmt.Errorf("경로가 존재하지 않음: %s(%s 시도함; 소스는 먼저 code/에 clone/압축 해제하세요)", p, strings.Join(candidates, " 및 "))
}

// walkCodeRepo 有界遍历源码目录；truncated=true 表示命中文件数上限。
func walkCodeRepo(root string, maxFiles int) (files []codeFile, totalBytes int64, truncated bool, err error) {
	if maxFiles <= 0 {
		maxFiles = codeAuditMaxFiles
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // 单个不可读目录不影响整体
		}
		if d.IsDir() {
			if path != root && codeSkipDirs[d.Name()] {
				return fs.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 || !d.Type().IsRegular() {
			return nil
		}
		lang, ok := codeLangByExt[strings.ToLower(filepath.Ext(d.Name()))]
		if !ok {
			// 清单/配置文件没有可审计扩展名，但框架指纹与密钥热点完全依赖它们
			// （package.json / pom.xml / .env / application.yml …），必须收进来。
			base := filepath.Base(d.Name())
			switch {
			case len(codeManifestFrameworks[base]) > 0, codeSecretNameRe.MatchString(base):
				lang = "config"
			default:
				return nil
			}
		}
		info, statErr := d.Info()
		if statErr != nil {
			return nil
		}
		if len(files) >= maxFiles {
			truncated = true
			return fs.SkipAll
		}
		rel, relErr := filepath.Rel(root, path)
		if relErr != nil {
			return nil
		}
		files = append(files, codeFile{Rel: filepath.ToSlash(rel), Abs: path, Lang: lang, Size: info.Size()})
		totalBytes += info.Size()
		if totalBytes >= codeAuditMaxScanBytes {
			truncated = true
			return fs.SkipAll
		}
		return nil
	})
	return files, totalBytes, truncated, err
}

func readCodeText(abs string, max int64) string {
	if max <= 0 {
		max = codeAuditMaxFileBytes
	}
	f, err := os.Open(abs)
	if err != nil {
		return ""
	}
	defer f.Close()
	b, _ := io.ReadAll(io.LimitReader(f, max))
	return string(b)
}

// ---- 框架 / 路由 / 入口识别 ----

type codeFrameworkRule struct {
	marker    string
	framework string
}

// codeManifestFrameworks 按清单文件内容里的依赖串识别框架（小写比较）。
var codeManifestFrameworks = map[string][]codeFrameworkRule{
	"package.json": {
		{"\"express\"", "Express"}, {"\"koa\"", "Koa"}, {"\"next\"", "Next.js"},
		{"\"nuxt\"", "Nuxt"}, {"\"@nestjs/core\"", "NestJS"}, {"\"fastify\"", "Fastify"},
		{"\"react\"", "React"}, {"\"vue\"", "Vue"}, {"\"axios\"", "Axios"},
		{"\"jsonwebtoken\"", "JWT"}, {"\"sequelize\"", "Sequelize"}, {"\"prisma\"", "Prisma"},
	},
	"requirements.txt": {
		{"django", "Django"}, {"flask", "Flask"}, {"fastapi", "FastAPI"},
		{"sqlalchemy", "SQLAlchemy"}, {"celery", "Celery"}, {"jinja2", "Jinja2"},
		{"pyyaml", "PyYAML"}, {"requests", "Requests"},
	},
	"pyproject.toml": {
		{"django", "Django"}, {"flask", "Flask"}, {"fastapi", "FastAPI"},
		{"sqlalchemy", "SQLAlchemy"},
	},
	"go.mod": {
		{"gin-gonic/gin", "Gin"}, {"labstack/echo", "Echo"}, {"beego", "Beego"},
		{"gorilla/mux", "gorilla/mux"}, {"gorm.io", "GORM"}, {"go-redis", "go-redis"},
	},
	"composer.json": {
		{"laravel/framework", "Laravel"}, {"symfony/", "Symfony"}, {"topthink/framework", "ThinkPHP"},
		{"guzzlehttp", "Guzzle"}, {"doctrine/", "Doctrine"},
	},
	"pom.xml": {
		{"spring-boot", "Spring Boot"}, {"springframework", "Spring"}, {"shiro", "Shiro"},
		{"fastjson", "Fastjson"}, {"log4j", "Log4j"}, {"struts", "Struts2"},
		{"mybatis", "MyBatis"}, {"dubbo", "Dubbo"},
	},
	"build.gradle": {
		{"spring-boot", "Spring Boot"}, {"springframework", "Spring"}, {"mybatis", "MyBatis"},
	},
	"Gemfile": {
		{"rails", "Rails"}, {"sinatra", "Sinatra"}, {"devise", "Devise"},
	},
}

type codeRouteRule struct {
	lang string
	re   *regexp.Regexp
}

var codeRouteRules = []codeRouteRule{
	{"java", regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']`)},
	{"java", regexp.MustCompile(`@Path\s*\(\s*["']([^"']+)["']`)},
	{"kotlin", regexp.MustCompile(`@(?:Get|Post|Put|Delete|Patch|Request)Mapping\s*\(\s*(?:value\s*=\s*)?["']([^"']+)["']`)},
	{"python", regexp.MustCompile(`@\w+\.(?:route|get|post|put|delete|patch)\s*\(\s*["']([^"']+)["']`)},
	{"php", regexp.MustCompile(`(?:Route::(?:get|post|put|delete|patch|any)|->(?:get|post|put|delete|patch))\s*\(\s*["']([^"']+)["']`)},
	{"javascript", regexp.MustCompile("\\b(?:app|router|server|fastify)\\.(?:get|post|put|delete|patch|all|use)\\s*\\(\\s*[\"'`]([^\"'`]+)")},
	{"typescript", regexp.MustCompile("\\b(?:app|router|server|fastify)\\.(?:get|post|put|delete|patch|all|use)\\s*\\(\\s*[\"'`]([^\"'`]+)")},
	{"go", regexp.MustCompile(`\.(?:GET|POST|PUT|DELETE|PATCH|HandleFunc|Handle)\s*\(\s*["']([^"']+)["']`)},
	{"ruby", regexp.MustCompile(`\b(?:get|post|put|delete|patch)\s+["']([^"']+)["']`)},
	{"csharp", regexp.MustCompile(`\[(?:HttpGet|HttpPost|HttpPut|HttpDelete|Route)\s*\(\s*["']([^"']+)["']`)},
}

var codeEntryNames = map[string]bool{
	"main.go": true, "main.py": true, "app.py": true, "manage.py": true, "wsgi.py": true,
	"asgi.py": true, "index.js": true, "server.js": true, "app.js": true, "index.ts": true,
	"server.ts": true, "application.java": true, "program.cs": true, "index.php": true,
	"config.ru": true, "main.rs": true, "app.rb": true,
}

var codeTrustBoundaryRe = regexp.MustCompile(`(?i)(controller|handler|servlet|router|routes|api_?view|endpoint|resource)`)
var codeControllerMarkerRe = regexp.MustCompile(`@RestController|@Controller\b|HttpServlet|app\.route\(|router\.(?:get|post)|@Path\s*\(`)
var codeSecretNameRe = regexp.MustCompile(`(?i)^(\.env(\..*)?|config\.(php|json|yml|yaml|js|ts)|settings\.py|local_settings\.py|application(-[\w]+)?\.(yml|yaml|properties)|appsettings\.json|wp-config\.php|database\.yml|\.npmrc|\.pypirc|id_rsa|id_dsa)$`)
var codeSecretValueRe = regexp.MustCompile(`(?i)(password|passwd|secret|api[_-]?key|access[_-]?key|private[_-]?key|token)\s*[:=]\s*["'][^"']{6,}["']`)

func codeDetectFrameworks(root string, files []codeFile) (frameworks, manifests []string) {
	seen := map[string]bool{}
	for _, f := range files {
		base := filepath.Base(f.Abs)
		rules, ok := codeManifestFrameworks[base]
		if !ok {
			continue
		}
		manifests = append(manifests, f.Rel)
		body := strings.ToLower(readCodeText(f.Abs, 512<<10))
		for _, r := range rules {
			if strings.Contains(body, strings.ToLower(r.marker)) && !seen[r.framework] {
				seen[r.framework] = true
				frameworks = append(frameworks, r.framework)
			}
		}
	}
	sort.Strings(frameworks)
	sort.Strings(manifests)
	return frameworks, manifests
}

// codeRouteHit 是一条静态路由候选。
type codeRouteHit struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Path   string `json:"path"`
	Source string `json:"source"` // java-annotation / flask-route / express-router …
}

func codeScanRoutes(files []codeFile, limit int) []codeRouteHit {
	var out []codeRouteHit
	for _, f := range files {
		if f.Lang == "config" { // 配置/密钥文件不参与路由扫描（也不需要读正文）
			continue
		}
		body := readCodeText(f.Abs, codeAuditMaxFileBytes)
		if body == "" {
			continue
		}
		for i, line := range strings.Split(body, "\n") {
			for _, rule := range codeRouteRules {
				if rule.lang != f.Lang {
					continue
				}
				m := rule.re.FindStringSubmatch(line)
				if len(m) < 2 || !strings.HasPrefix(m[1], "/") {
					continue
				}
				out = append(out, codeRouteHit{File: f.Rel, Line: i + 1, Path: clipText(m[1], 120), Source: f.Lang + "-route"})
				if limit > 0 && len(out) >= limit {
					return out
				}
			}
		}
	}
	return out
}

func codeEntrypoints(files []codeFile, limit int) []string {
	var out []string
	for _, f := range files {
		base := strings.ToLower(filepath.Base(f.Abs))
		if codeEntryNames[base] || ((strings.Contains(f.Rel, "/cmd/") || strings.HasPrefix(f.Rel, "cmd/")) && strings.HasSuffix(f.Rel, "/main.go")) {
			out = append(out, f.Rel)
			if limit > 0 && len(out) >= limit {
				return out
			}
		}
	}
	return out
}

func codeTrustBoundaries(files []codeFile, limit int) []string {
	var out []string
	for _, f := range files {
		if !codeTrustBoundaryRe.MatchString(f.Rel) {
			continue
		}
		body := readCodeText(f.Abs, 32<<10)
		if body == "" || !codeControllerMarkerRe.MatchString(body) {
			continue
		}
		out = append(out, f.Rel)
		if limit > 0 && len(out) >= limit {
			return out
		}
	}
	return out
}

type codeSecretHotspot struct {
	File string `json:"file"`
	Hits int    `json:"hits"`
}

func codeSecretHotspots(files []codeFile, limit int) []codeSecretHotspot {
	var out []codeSecretHotspot
	for _, f := range files {
		base := filepath.Base(f.Abs)
		hits := 0
		if codeSecretNameRe.MatchString(base) {
			hits = 1
		}
		if hits == 0 {
			body := readCodeText(f.Abs, 64<<10)
			hits = len(codeSecretValueRe.FindAllString(body, 5))
		}
		if hits > 0 {
			out = append(out, codeSecretHotspot{File: f.Rel, Hits: hits})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Hits != out[j].Hits {
			return out[i].Hits > out[j].Hits
		}
		return out[i].File < out[j].File
	})
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}

// ---- repo_map ----

func (t *ToolSet) repoMap() actool.CoreTool {
	return readTool("repo_map",
		"(화이트박스 감사·1단계) 소스 저장소 지도: 언어 분포, 의존성 목록, 프레임워크 지문, 진입 파일, 라우트 후보,"+
			"신뢰 경계(controller/handler)와 비밀 키 핫스팟, 결과는 code/repo_map.json에 저장하여 taint_spec/sast_scan에서 재사용하도록 합니다.\n"+
			"전제: 소스 코드는 태스크 작업 디렉터리 안에 있어야 합니다 — 먼저 Bash `git clone <repo> code`를 실행하거나 code/에 압축을 푼 다음 dir=code를 전달하십시오.\n"+
			"대상 저장소를 체크아웃하기 전에 먼저 소독한다(허니팟 역공격): `GIT_CONFIG_NOSYSTEM=1 git -c protocol.ext.allow=never -c core.hooksPath=/dev/null -c core.fsmonitor=false clone --no-checkout <repo> code` 후 `git -C code archive HEAD | tar -x -C code`; 저장소 .git/config는 checkout 시 임의 명령을 실행할 수 있다.\n"+
			"읽기 전용, 범위 제한(기본 파일 5000개 / 64MB). 이는 **지도**일 뿐 결론이 아닙니다: 라우트/진입점은 우선순위 지정에만 사용됩니다.",
		obj(map[string]any{
			"dir":       str("소스 디렉터리(작업 디렉터리 기준, 예: code)"),
			"max_files": intp("최대 스캔 파일 수(기본 5000, 최대 20000)"),
		}, "dir"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir      string `json:"dir"`
				MaxFiles int    `json:"max_files"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			root, err := t.codeAuditDir(a.Dir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			maxFiles := a.MaxFiles
			if maxFiles <= 0 {
				maxFiles = codeAuditMaxFiles
			}
			if maxFiles > 20000 {
				maxFiles = 20000
			}
			files, totalBytes, truncated, err := walkCodeRepo(root, maxFiles)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("소스 코드 순회 실패: %v", err)), nil
			}
			langCount := map[string]int{}
			langBytes := map[string]int64{}
			for _, f := range files {
				langCount[f.Lang]++
				langBytes[f.Lang] += f.Size
			}
			type langStat struct {
				Lang  string `json:"lang"`
				Files int    `json:"files"`
				Bytes int64  `json:"bytes"`
			}
			langs := make([]langStat, 0, len(langCount))
			for k, v := range langCount {
				langs = append(langs, langStat{Lang: k, Files: v, Bytes: langBytes[k]})
			}
			sort.Slice(langs, func(i, j int) bool {
				if langs[i].Files != langs[j].Files {
					return langs[i].Files > langs[j].Files
				}
				return langs[i].Lang < langs[j].Lang
			})
			frameworks, manifests := codeDetectFrameworks(root, files)
			report := map[string]any{
				"root":         a.Dir,
				"files":        len(files),
				"bytes":        totalBytes,
				"truncated":    truncated,
				"languages":    langs,
				"frameworks":   frameworks,
				"manifests":    manifests,
				"entrypoints":  codeEntrypoints(files, 50),
				"routes":       codeScanRoutes(files, 200),
				"boundaries":   codeTrustBoundaries(files, 100),
				"secret_spots": codeSecretHotspots(files, 50),
			}
			indexPath := ""
			if t.runDir != "" {
				if dir := ensureCodeDir(t.runDir); dir != "" {
					indexPath = filepath.Join(dir, "repo_map.json")
					if b, mErr := json.MarshalIndent(report, "", "  "); mErr == nil {
						_ = os.WriteFile(indexPath, b, 0o644)
					}
				}
			}
			report["index_file"] = indexPath
			report["next"] = "프레임워크/라우팅 기준으로 고가치 진입점을 선택하고, taint_spec로 source→sink 규칙을 생성한 뒤 sast_scan(file://규칙)으로 스캔;" +
				"정적 매치는 후보일 뿐이며, code_trace 또는 동적 재현 후에만 report_finding에 confirmed를 기록할 수 있습니다."
			return jsonResult(report)
		})
}

func ensureCodeDir(runDir string) string {
	if runDir == "" {
		return ""
	}
	dir := filepath.Join(runDir, "code")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	return dir
}

// ---- taint_spec ----

type codeTaintPreset struct {
	Language   string
	Sources    []string
	Sinks      []string
	Sanitizers []string
}

// codeTaintPresets 是各语言最常见的"输入→危险操作"起点。它们只是**种子**：
// 模型应按 repo_map 的框架/路由补充更精确的 source（如 Spring 的 @RequestParam）。
var codeTaintPresets = map[string]codeTaintPreset{
	"java-cmd": {
		Language: "java",
		Sources:  []string{`$REQ.getParameter(...)`, `$REQ.getHeader(...)`, `$REQ.getQueryString()`},
		Sinks:    []string{`Runtime.getRuntime().exec(...)`, `new ProcessBuilder(...)`},
	},
	"java-sqli": {
		Language: "java",
		Sources:  []string{`$REQ.getParameter(...)`, `$REQ.getHeader(...)`},
		Sinks:    []string{`$STMT.executeQuery(...)`, `$STMT.executeUpdate(...)`, `$STMT.execute(...)`},
	},
	"java-ssrf": {
		Language: "java",
		Sources:  []string{`$REQ.getParameter(...)`},
		Sinks:    []string{`new URL(...)`, `$CONN.connect()`},
	},
	"python-cmd": {
		Language: "python",
		Sources:  []string{`request.args.get(...)`, `request.form.get(...)`, `request.headers.get(...)`, `request.get_json()`},
		Sinks:    []string{`os.system(...)`, `subprocess.$F(...)`, `eval(...)`, `exec(...)`},
	},
	"python-sqli": {
		Language: "python",
		Sources:  []string{`request.args.get(...)`, `request.form.get(...)`},
		Sinks:    []string{`$CUR.execute($SQL)`, `$CUR.executemany(...)`},
	},
	"php-cmd": {
		Language: "php",
		Sources:  []string{`$_GET[$X]`, `$_POST[$X]`, `$_REQUEST[$X]`, `$_COOKIE[$X]`},
		Sinks:    []string{`system(...)`, `exec(...)`, `shell_exec(...)`, `passthru(...)`, `popen(...)`},
	},
	"php-sqli": {
		Language: "php",
		Sources:  []string{`$_GET[$X]`, `$_POST[$X]`},
		Sinks:    []string{`mysqli_query(...)`, `$PDO->query(...)`, `mysql_query(...)`},
	},
	"node-cmd": {
		Language: "javascript",
		Sources:  []string{`req.query.$X`, `req.body.$X`, `req.params.$X`},
		Sinks:    []string{`$CP.exec(...)`, `$CP.execSync(...)`, `$CP.spawn(...)`},
	},
	"go-cmd": {
		Language: "go",
		Sources:  []string{`$R.URL.Query().Get(...)`, `$R.FormValue(...)`},
		Sinks:    []string{`exec.Command(...)`, `exec.CommandContext(...)`},
	},
}

// renderTaintRule 把规格渲染成 Semgrep taint 模式规则。单引号 YAML 标量里
// 只需把 `'` 双写；换行会破坏 YAML 结构，直接拒绝（规则模式本来也不该跨行）。
func renderTaintRule(ruleID, language, message, severity string, sources, sinks, sanitizers []string) (string, error) {
	if !regexp.MustCompile(`^[A-Za-z0-9._-]{3,120}$`).MatchString(ruleID) {
		return "", fmt.Errorf("rule_id는 영문자/숫자/._-만 포함할 수 있으며, 길이는 3-120이어야 합니다")
	}
	switch language {
	case "java", "python", "php", "javascript", "typescript", "go", "ruby", "csharp", "kotlin", "scala":
	default:
		return "", fmt.Errorf("지원하지 않는 언어 %q(사용 가능: java/python/php/javascript/typescript/go/ruby/csharp/kotlin/scala)", language)
	}
	if len(sinks) == 0 {
		return "", fmt.Errorf("sinks는 최소 1개가 있어야 합니다(위험 작업 패턴)")
	}
	if len(sources) == 0 {
		return "", fmt.Errorf("sources는 최소 1개 항목이 있어야 합니다(사용자 입력 모드). 모르면 먼저 preset을 사용하고, 프레임워크에 따라 보충하십시오")
	}
	switch strings.ToUpper(severity) {
	case "ERROR", "WARNING", "INFO":
	default:
		return "", fmt.Errorf("severity는 ERROR/WARNING/INFO만 가능")
	}
	quote := func(s string) (string, error) {
		s = strings.TrimSpace(s)
		if s == "" {
			return "", fmt.Errorf("모드는 비어 있을 수 없습니다")
		}
		if strings.ContainsAny(s, "\r\n") {
			return "", fmt.Errorf("모드에는 줄바꿈을 포함할 수 없습니다: %q", clipText(s, 40))
		}
		return "'" + strings.ReplaceAll(s, "'", "''") + "'", nil
	}
	var b strings.Builder
	b.WriteString("rules:\n  - id: " + ruleID + "\n")
	b.WriteString("    mode: taint\n")
	b.WriteString("    languages: [" + language + "]\n")
	b.WriteString("    severity: " + strings.ToUpper(severity) + "\n")
	b.WriteString("    message: " + yamlQuote(message) + "\n")
	b.WriteString("    pattern-sources:\n")
	for _, s := range sources {
		q, err := quote(s)
		if err != nil {
			return "", fmt.Errorf("source: %w", err)
		}
		b.WriteString("      - pattern: " + q + "\n")
	}
	b.WriteString("    pattern-sinks:\n")
	for _, s := range sinks {
		q, err := quote(s)
		if err != nil {
			return "", fmt.Errorf("sink: %w", err)
		}
		b.WriteString("      - pattern: " + q + "\n")
	}
	if len(sanitizers) > 0 {
		b.WriteString("    pattern-sanitizers:\n")
		for _, s := range sanitizers {
			q, err := quote(s)
			if err != nil {
				return "", fmt.Errorf("sanitizer: %w", err)
			}
			b.WriteString("      - pattern: " + q + "\n")
		}
	}
	return b.String(), nil
}

// yamlQuote 用双引号 YAML 标量安全地承载 message（转义 \ " 与控制字符）。
func yamlQuote(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		s = "의심되는 오염 데이터가 위험한 작업으로 전달됨"
	}
	repl := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + repl.Replace(s) + `"`
}

func (t *ToolSet) taintSpec() actool.CoreTool {
	return writeTool("taint_spec",
		"(화이트박스 감사·2단계) 모델이 추론한 source→sink 사양을 **결정적으로** Semgrep taint 규칙으로 렌더링하고,"+
			"code/rules/<id>.yaml 에 저장하고 경로를 반환하여 sast_scan(config=해당 경로)에 넘기세요.\n"+
			"사용법: 먼저 repo_map으로 프레임워크를 확인한 뒤, 프레임워크에 맞게 source를 작성하세요(예: Spring @RequestParam, Flask request.args),"+
			"전체 규칙을 모두 작성할 필요는 없다. preset은 java/python/php/node/go의 명령 주입/SQLi/SSRF 시작점을 제공하며, 사용자 정의 필드는 프리셋을 덮어쓴다.\n"+
			"규칙 품질이 재현율을 결정한다: 작성 후 먼저 sast_scan에서 한 번 실행하고, 히트가 비어 있으면 source/sanitizer를 보완한 뒤 다시 시도한다.",
		obj(map[string]any{
			"language":   str("언어: java/python/php/javascript/typescript/go/ruby/csharp/kotlin/scala"),
			"preset":     str("선택 가능한 프리셋: java-cmd/java-sqli/java-ssrf/python-cmd/python-sqli/php-cmd/php-sqli/node-cmd/go-cmd"),
			"sources":    map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "사용자 입력 모드(Semgrep pattern)"},
			"sinks":      map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "위험 작업 모드(Semgrep pattern)"},
			"sanitizers": map[string]any{"type": "array", "items": map[string]any{"type": "string"}, "description": "선택적 정화 함수(적중 후에는 더 이상 오염으로 간주하지 않음)"},
			"rule_id":    str("규칙 ID(문자/숫자/._-, 기본적으로 언어+시간으로 생성)"),
			"message":    str("적중 시 모델/리포트에 보여 주는 설명"),
			"severity":   str("ERROR/WARNING/INFO (기본값 ERROR)"),
		}, "language"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Language   string   `json:"language"`
				Preset     string   `json:"preset"`
				Sources    []string `json:"sources"`
				Sinks      []string `json:"sinks"`
				Sanitizers []string `json:"sanitizers"`
				RuleID     string   `json:"rule_id"`
				Message    string   `json:"message"`
				Severity   string   `json:"severity"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			lang := strings.ToLower(strings.TrimSpace(a.Language))
			var preset codeTaintPreset
			if p := strings.ToLower(strings.TrimSpace(a.Preset)); p != "" {
				var ok bool
				preset, ok = codeTaintPresets[p]
				if !ok {
					return actool.Errorf(fmt.Sprintf("알 수 없는 preset %q", a.Preset)), nil
				}
				if lang == "" {
					lang = preset.Language
				} else if lang != preset.Language {
					return actool.Errorf(fmt.Sprintf("preset %q의 언어는 %s이며 language=%s와 일치하지 않음; preset을 바꾸거나 language를 제거하세요", a.Preset, preset.Language, lang)), nil
				}
			}
			if lang == "" {
				return actool.Errorf("language는 필수입니다(preset 제공 가능)"), nil
			}
			sources := a.Sources
			if len(sources) == 0 {
				sources = preset.Sources
			}
			sinks := a.Sinks
			if len(sinks) == 0 {
				sinks = preset.Sinks
			}
			sanitizers := a.Sanitizers
			if len(sanitizers) == 0 {
				sanitizers = preset.Sanitizers
			}
			ruleID := strings.TrimSpace(a.RuleID)
			if ruleID == "" {
				ruleID = fmt.Sprintf("pojun-%s-%d", lang, time.Now().Unix())
			}
			severity := strings.ToUpper(strings.TrimSpace(a.Severity))
			if severity == "" {
				severity = "ERROR"
			}
			yamlText, err := renderTaintRule(ruleID, lang, a.Message, severity, sources, sinks, sanitizers)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("규칙 생성 실패: %v", err)), nil
			}
			dir := ensureCodeDir(t.runDir)
			if dir == "" {
				return actool.Errorf("이번 run에는 쓰기 가능한 작업 디렉터리가 없습니다"), nil
			}
			ruleDir := filepath.Join(dir, "rules")
			if err := os.MkdirAll(ruleDir, 0o755); err != nil {
				return actool.Errorf(fmt.Sprintf("규칙 디렉터리 생성 실패: %v", err)), nil
			}
			path := filepath.Join(ruleDir, ruleID+".yaml")
			if err := os.WriteFile(path, []byte(yamlText), 0o644); err != nil {
				return actool.Errorf(fmt.Sprintf("규칙 쓰기 실패: %v", err)), nil
			}
			return jsonResult(map[string]any{
				"rule_id":     ruleID,
				"language":    lang,
				"config_path": path,
				"rule_yaml":   yamlText,
				"next":        "sast_scan(dir=..., config=" + path + "). 적중이 0이면 먼저 source가 너무 좁다고 의심하고, sanitizer를 보충한 뒤 다시 시도하세요.",
			})
		})
}

// ---- sast_scan ----

type capBuffer struct {
	buf       bytes.Buffer
	max       int
	truncated bool
}

func (c *capBuffer) Write(p []byte) (int, error) {
	// io.Writer 契约：返回“已接受的字节数”。即使只保留了前缀，也必须报告原始
	// 长度，否则 os/exec 的 io.Copy 会判 ErrShortWrite 并关闭管道，semgrep 收到
	// EPIPE 提前退出（表现为“规则包/网络问题”，实际是输出超过上限）。
	n := len(p)
	remain := c.max - c.buf.Len()
	if remain <= 0 {
		c.truncated = true
		return n, nil
	}
	if len(p) > remain {
		c.truncated = true
		p = p[:remain]
	}
	c.buf.Write(p)
	return n, nil
}

func findSemgrep() (string, error) {
	if tool, ok := hosttools.Lookup("semgrep"); ok && tool.AvailableInPath() {
		if p, err := exec.LookPath(tool.Bin); err == nil {
			return p, nil
		}
	}
	if p, err := exec.LookPath("semgrep"); err == nil {
		return p, nil
	}
	return "", fmt.Errorf("semgrep을 찾을 수 없습니다: 먼저 설치하세요(pipx install semgrep / pojun-hostd의 호스트 도구 설치)," +
		"또는 code_trace를 사용한 순수 정적 호출 체인 분석")
}

type semgrepFinding struct {
	CheckID  string `json:"check_id"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Severity string `json:"severity"`
	Message  string `json:"message"`
	Code     string `json:"code"`
}

// semgrepSeverityRank 把 Semgrep 的三档映射成可比较的序。
var semgrepSeverityRank = map[string]int{"INFO": 1, "WARNING": 2, "ERROR": 3}

// parseSemgrepOutput 解析 `semgrep --json` 输出：按 (规则,文件,行) 去重、
// 按严重度/路径排序、把绝对路径改成相对 root 的路径。纯函数，便于单测
// （不依赖本机是否装了 semgrep）。
func parseSemgrepOutput(raw []byte, root, minSeverity string) ([]semgrepFinding, map[string]int, []string, error) {
	var parsed struct {
		Results []struct {
			CheckID string `json:"check_id"`
			Path    string `json:"path"`
			Start   struct {
				Line int `json:"line"`
			} `json:"start"`
			Extra struct {
				Message  string `json:"message"`
				Severity string `json:"severity"`
				Lines    string `json:"lines"`
			} `json:"extra"`
		} `json:"results"`
		Errors []struct {
			Message string `json:"message"`
			Type    string `json:"type"`
		} `json:"errors"`
	}
	if err := json.Unmarshal(raw, &parsed); err != nil {
		return nil, nil, nil, err
	}
	minRank := semgrepSeverityRank[strings.ToUpper(strings.TrimSpace(minSeverity))]
	var findings []semgrepFinding
	byRule := map[string]int{}
	dedup := map[string]bool{}
	for _, r := range parsed.Results {
		sev := strings.ToUpper(r.Extra.Severity)
		if minRank > 0 && semgrepSeverityRank[sev] < minRank {
			continue
		}
		rel := r.Path
		if root != "" {
			if rr, relErr := filepath.Rel(root, r.Path); relErr == nil {
				rel = rr
			}
		}
		rel = filepath.ToSlash(rel)
		key := fmt.Sprintf("%s|%s|%d", r.CheckID, rel, r.Start.Line)
		if dedup[key] {
			continue
		}
		dedup[key] = true
		byRule[r.CheckID]++
		findings = append(findings, semgrepFinding{
			CheckID: r.CheckID, Path: rel, Line: r.Start.Line,
			Severity: sev, Message: clipText(strings.TrimSpace(r.Extra.Message), 300),
			Code: clipText(strings.TrimSpace(r.Extra.Lines), 300),
		})
	}
	sort.Slice(findings, func(i, j int) bool {
		if semgrepSeverityRank[findings[i].Severity] != semgrepSeverityRank[findings[j].Severity] {
			return semgrepSeverityRank[findings[i].Severity] > semgrepSeverityRank[findings[j].Severity]
		}
		if findings[i].Path != findings[j].Path {
			return findings[i].Path < findings[j].Path
		}
		return findings[i].Line < findings[j].Line
	})
	var ruleErrors []string
	for i, e := range parsed.Errors {
		if i >= 3 {
			break
		}
		ruleErrors = append(ruleErrors, clipText(e.Type+": "+e.Message, 200))
	}
	return findings, byRule, ruleErrors, nil
}

func (t *ToolSet) sastScan() actool.CoreTool {
	return writeTool("sast_scan",
		"(화이트박스 감사·3단계) 작업 디렉터리 내 소스 코드에 Semgrep을 실행하고, JSON을 파싱해 규칙별로 그룹화한 후보를 반환합니다."+
			"config는 taint_spec이 생성한 규칙 파일 경로, 작업 내 규칙 디렉터리 또는 Semgrep 규칙 팩(p/default, p/java 등, 최초에는 규칙 저장소에 접근할 수 있어야 함)일 수 있습니다."+
			"**정적 매칭은 후보일 뿐**: code_trace 또는 동적 재현으로 확인해야 report_finding에 confirmed를 기록할 수 있습니다;"+
			"증거에는 규칙 ID, 파일:행, 원본 매칭 조각을 포함해야 합니다. 전체 과정에서 shell 없음, 대상 요청 없음, 타임아웃 설정 가능.",
		obj(map[string]any{
			"dir":          str("소스 디렉터리(태스크 작업 디렉터리 기준)"),
			"config":       str("규칙 출처: 작업 내 경로(taint_spec의 config_path) 또는 p/<pack>; rules와 택일"),
			"rules":        str("규칙 YAML 원문(선택 사항; 제공되면 code/rules/inline-*.yaml에 기록되고 config보다 우선함)"),
			"severity":     str("최소 레벨 필터: ERROR/WARNING/INFO(기본적으로 필터링하지 않음)"),
			"max_findings": intp("최대 반환 개수(기본 100, 상한 200)"),
			"timeout_sec":  intp("스캔 타임아웃 초(기본 600, 최대 1800)"),
		}, "dir"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir         string `json:"dir"`
				Config      string `json:"config"`
				Rules       string `json:"rules"`
				Severity    string `json:"severity"`
				MaxFindings int    `json:"max_findings"`
				TimeoutSec  int    `json:"timeout_sec"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			root, err := t.codeAuditDir(a.Dir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			cfg := strings.TrimSpace(a.Config)
			if strings.TrimSpace(a.Rules) != "" {
				dir := ensureCodeDir(t.runDir)
				if dir == "" {
					return actool.Errorf("이번 run에는 쓰기 가능한 작업 디렉터리가 없습니다"), nil
				}
				ruleDir := filepath.Join(dir, "rules")
				if err := os.MkdirAll(ruleDir, 0o755); err != nil {
					return actool.Errorf(fmt.Sprintf("규칙 디렉터리 생성 실패: %v", err)), nil
				}
				path := filepath.Join(ruleDir, fmt.Sprintf("inline-%d.yaml", time.Now().UnixNano()))
				if err := os.WriteFile(path, []byte(a.Rules), 0o644); err != nil {
					return actool.Errorf(fmt.Sprintf("규칙 쓰기 실패: %v", err)), nil
				}
				cfg = path
			}
			if cfg != "" {
				if p, err := t.codeAuditResolve(cfg); err == nil {
					cfg = p
				} else if !regexp.MustCompile(`^p/[a-z0-9-]+$`).MatchString(cfg) {
					return actool.Errorf(fmt.Sprintf("config는 작업 내 규칙 경로 또는 p/<pack>이어야 합니다: %v", err)), nil
				}
			}
			if cfg == "" {
				cfg = "p/default"
			}
			bin, err := findSemgrep()
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			timeout := a.TimeoutSec
			if timeout <= 0 {
				timeout = 600
			}
			if timeout > 1800 {
				timeout = 1800
			}
			maxFindings := a.MaxFindings
			if maxFindings <= 0 {
				maxFindings = 100
			}
			if maxFindings > 200 {
				maxFindings = 200
			}
			// 跟随调用方 context（harness 取消/任务停止时要能立刻停），再加自身超时。
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			defer cancel()
			args := []string{
				"--json", "--metrics=off", "--disable-version-check",
				"--timeout", "300", "--max-target-bytes", "2000000", "--jobs", "1",
				"--config", cfg, root,
			}
			cmd := exec.CommandContext(runCtx, bin, args...)
			cmd.SysProcAttr = jobSysProcAttr() // 自成进程组：超时能杀掉 semgrep-core 子进程
			stdout := &capBuffer{max: codeAuditMaxSastBytes}
			stderr := &capBuffer{max: 64 << 10}
			cmd.Stdout, cmd.Stderr = stdout, stderr
			runErr := cmd.Run()
			timedOut := runCtx.Err() == context.DeadlineExceeded
			if timedOut {
				// CommandContext 只杀主进程，semgrep 派生的 core 会残留继续吃 CPU；
				// 按进程组补一刀。
				if cmd.Process != nil {
					_ = jobKillGroup(cmd.Process.Pid)
				}
				return actool.Errorf(fmt.Sprintf("semgrep 시간 초과(%ds). dir을 줄이거나(먼저 모듈 하나 스캔) 규칙 범위를 축소한 후 재시도", timeout)), nil
			}
			if stdout.truncated {
				return actool.Errorf(fmt.Sprintf("semgrep 출력이 %dMB 상한을 초과하여 JSON이 불완전합니다. dir을 줄이거나(먼저 한 모듈만 스캔) rules/taint로 범위를 제한한 후 다시 시도하세요", codeAuditMaxSastBytes>>20)), nil
			}
			allFindings, byRule, ruleErrors, pErr := parseSemgrepOutput(stdout.buf.Bytes(), root, a.Severity)
			if pErr != nil {
				detail := strings.TrimSpace(stderr.buf.String())
				if detail == "" {
					detail = clipText(strings.TrimSpace(stdout.buf.String()), 500)
				}
				msg := fmt.Sprintf("semgrep이 파싱 가능한 JSON을 반환하지 않았습니다(exit=%v): %s", runErr, detail)
				if cfg == "p/default" {
					msg += "; 규칙 패키지는 Semgrep 규칙 저장소에 접근해야 하며, 오프라인 환경에서는 먼저 taint_spec으로 로컬 규칙을 생성하세요"
				}
				return actool.Errorf(msg), nil
			}
			total := len(allFindings)
			findings := allFindings
			if len(findings) > maxFindings {
				findings = findings[:maxFindings]
			}
			reportPath := ""
			if dir := ensureCodeDir(t.runDir); dir != "" {
				reportPath = filepath.Join(dir, fmt.Sprintf("sast-%d.json", time.Now().Unix()))
				raw := map[string]any{
					"dir": a.Dir, "config": cfg, "exit": fmt.Sprint(runErr),
					"total": total, "returned": len(findings), "by_rule": byRule,
					"findings": allFindings, "errors": ruleErrors,
				}
				if b, mErr := json.MarshalIndent(raw, "", "  "); mErr == nil {
					_ = os.WriteFile(reportPath, b, 0o644)
				}
			}
			return jsonResult(map[string]any{
				"config":       cfg,
				"total":        total,
				"returned":     len(findings),
				"by_rule":      byRule,
				"findings":     findings,
				"rule_errors":  ruleErrors,
				"stderr":       clipText(strings.TrimSpace(stderr.buf.String()), 400),
				"report_file":  reportPath,
				"semgrep_exit": fmt.Sprint(runErr),
				"note": "정적 적중=후보. 각 항목을 code_trace로 호출 체인을 추적하고, 동적 면에서 재현 가능한 것만 report_finding;" +
					"보고서에 규칙 ID + 파일:행 + 원본 조각을 포함합니다. 규칙 노이즈가 높을 때는 sinks에 제한(예: 특정 라이브러리 호출)을 추가하거나 sanitizer를 보충합니다.",
			})
		})
}

// ---- patch_variants ----

// patchLine 是 diff 里的一行（行号是该行在原文件中的位置；新增行没有原行号）。
type patchLine struct {
	File string
	Line int
	Text string
}

type patchParseResult struct {
	Files   []string
	Removed []patchLine
	Added   []patchLine
}

var patchHunkRE = regexp.MustCompile(`^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@`)

// parseUnifiedDiff 解析 unified diff（git diff / git show 输出）。只关心
// 文件路径与删除/新增行；二进制/重命名段跳过。解析失败返回 error 由工具转成提示。
func parseUnifiedDiff(diff string) (patchParseResult, error) {
	var out patchParseResult
	lines := strings.Split(strings.ReplaceAll(diff, "\r\n", "\n"), "\n")
	curFile := ""
	oldLine, newLine := 0, 0
	seen := map[string]bool{}
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		// 只有紧邻的 "--- a/x" + "+++ b/x" 才是文件头。删除的行本身可能以
		// "-- " 开头（SQL 注释），旧实现按前缀匹配会把 "--- comment" 当成文件头，
		// 既丢掉这条删除行，又把后续行挂到错误文件上。
		if strings.HasPrefix(raw, "--- ") && i+1 < len(lines) && strings.HasPrefix(lines[i+1], "+++ ") {
			name := strings.TrimSpace(strings.TrimPrefix(lines[i+1], "+++ "))
			if j := strings.IndexByte(name, '\t'); j >= 0 {
				name = name[:j]
			}
			name = strings.TrimPrefix(name, "b/")
			curFile = ""
			if name != "/dev/null" {
				curFile = filepath.ToSlash(name)
				if curFile != "" && !seen[curFile] {
					seen[curFile] = true
					out.Files = append(out.Files, curFile)
				}
			}
			i++ // 跳过 +++ 行
			continue
		}
		if m := patchHunkRE.FindStringSubmatch(raw); m != nil {
			oldLine, _ = strconv.Atoi(m[1])
			newLine, _ = strconv.Atoi(m[3])
			continue
		}
		if curFile == "" {
			continue
		}
		switch {
		case strings.HasPrefix(raw, "-"):
			out.Removed = append(out.Removed, patchLine{File: curFile, Line: oldLine, Text: strings.TrimPrefix(raw, "-")})
			oldLine++
		case strings.HasPrefix(raw, "+"):
			out.Added = append(out.Added, patchLine{File: curFile, Line: newLine, Text: strings.TrimPrefix(raw, "+")})
			newLine++
		case strings.HasPrefix(raw, " ") || raw == "":
			oldLine++
			newLine++
		}
	}

	if len(out.Files) == 0 {
		return out, fmt.Errorf("파일 세그먼트를 파싱하지 못했습니다: unified diff(git diff / git show 출력, ---/+++/@@ 포함)가 필요합니다")
	}
	return out, nil
}

var patchIdentRE = regexp.MustCompile(`\b([A-Za-z_][A-Za-z0-9_]*)\s*\(`)

// patchLineSignature 归一一行代码用于"复制粘贴"比对（去首尾空白、压缩空白）。
func patchLineSignature(line string) string {
	t := strings.TrimSpace(line)
	if len(t) < 10 || strings.HasPrefix(t, "//") || strings.HasPrefix(t, "#") ||
		strings.HasPrefix(t, "*") || strings.HasPrefix(t, "/*") || strings.Trim(t, "{}();,") == "" {
		return ""
	}
	return strings.Join(strings.Fields(t), " ")
}

func (t *ToolSet) patchVariants() actool.CoreTool {
	return readTool("patch_variants",
		"(화이트박스 감사·변형 분석) unified diff(git diff/git show 출력 또는 작업 내 diff 파일 경로)를 제공하세요,"+
			"삭제된 취약한 코드에서 출발해 변형을 찾으세요: 같은 저장소에서 복사-붙여넣기된 동일 코드 줄(copy_paste), 그리고 같은 함수가 다른 곳에서 호출되는 지점(same_call).\n"+
			"용도: 패치가 한 곳만 수정했을 때, 동일한 작성 방식이 다른 곳에 남아 있는지 확인합니다(Big Sleep의 patch→변형 아이디어).\n"+
			"텍스트 수준 휴리스틱: same_call은 같은 함수가 다른 곳에서도 호출됨을 나타낼 뿐이며, 오염 여부는 호출자를 확인해야 합니다; 후보는 반드시 code_trace 또는 동적 검증이어야 합니다.",
		obj(map[string]any{
			"dir":            str("소스 디렉터리(작업 디렉터리 기준, 예: code)"),
			"diff":           str("unified diff 원문이며, 작업 내 파일 경로(예: code/fix.patch)가 주어지면 해당 파일을 읽으세요."),
			"max_candidates": intp("카테고리당 최대 반환 개수(기본 30, 최대 100)"),
		}, "dir", "diff"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir           string `json:"dir"`
				Diff          string `json:"diff"`
				MaxCandidates int    `json:"max_candidates"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			root, err := t.codeAuditDir(a.Dir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			diff := strings.TrimSpace(a.Diff)
			if diff == "" {
				return actool.Errorf("diff는 비워 둘 수 없습니다"), nil
			}
			// 允许把 diff 存成任务内文件（长 diff 粘贴不方便）。
			if !strings.Contains(diff, "diff --git") && !strings.Contains(diff, "--- ") && !strings.Contains(diff, "@@") {
				if p, pErr := t.codeAuditResolve(diff); pErr == nil {
					if body := readCodeText(p, 4<<20); body != "" {
						diff = body
					}
				}
			}
			parsed, err := parseUnifiedDiff(diff)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			maxCands := a.MaxCandidates
			if maxCands <= 0 {
				maxCands = 30
			}
			if maxCands > 100 {
				maxCands = 100
			}
			files, _, _, err := walkCodeRepo(root, codeAuditMaxFiles)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("소스 코드 순회 실패: %v", err)), nil
			}
			// copy_paste：删除行的归一签名 → 其他文件中出现同样签名。
			sigToPattern := map[string]string{}
			for _, pl := range parsed.Removed {
				if sig := patchLineSignature(pl.Text); sig != "" {
					sigToPattern[sig] = strings.TrimSpace(pl.Text)
				}
			}
			type variantHit struct {
				File     string `json:"file"`
				Line     int    `json:"line"`
				Snippet  string `json:"snippet"`
				Pattern  string `json:"pattern,omitempty"`
				Relation string `json:"relation"` // copy_paste|same_call
			}
			changed := map[string]bool{}
			for _, f := range parsed.Files {
				changed[f] = true
			}
			var copyPaste, sameCall []variantHit
			// same_call：删除行里调用的函数名。
			idents := map[string]bool{}
			for _, pl := range parsed.Removed {
				for _, m := range patchIdentRE.FindAllStringSubmatch(pl.Text, 5) {
					name := m[1]
					switch name {
					case "if", "for", "while", "switch", "catch", "return", "new", "else", "do", "try", "function", "def", "func":
						continue
					}
					if len(name) >= 4 {
						idents[name] = true
					}
				}
			}
			for _, f := range files {
				lines := strings.Split(readCodeText(f.Abs, codeAuditMaxFileBytes), "\n")
				for i, line := range lines {
					if len(copyPaste) < maxCands && !changed[f.Rel] {
						if sig := patchLineSignature(line); sig != "" {
							if pat, ok := sigToPattern[sig]; ok {
								copyPaste = append(copyPaste, variantHit{
									File: f.Rel, Line: i + 1, Snippet: clipText(strings.TrimSpace(line), 200),
									Pattern: pat, Relation: "copy_paste",
								})
							}
						}
					}
					if len(sameCall) < maxCands && !changed[f.Rel] {
						for _, m := range patchIdentRE.FindAllStringSubmatch(line, 5) {
							name := m[1]
							if !idents[name] {
								continue
							}
							sameCall = append(sameCall, variantHit{
								File: f.Rel, Line: i + 1, Snippet: clipText(strings.TrimSpace(line), 200),
								Pattern: name + "(", Relation: "same_call",
							})
							break
						}
					}
				}
			}
			// 同一行已被 copy_paste 命中时不再重复报 same_call（前者证据更强）。
			if len(copyPaste) > 0 && len(sameCall) > 0 {
				hit := map[string]bool{}
				for _, h := range copyPaste {
					hit[h.File+":"+strconv.Itoa(h.Line)] = true
				}
				kept := sameCall[:0]
				for _, h := range sameCall {
					if !hit[h.File+":"+strconv.Itoa(h.Line)] {
						kept = append(kept, h)
					}
				}
				sameCall = kept
			}
			reportPath := ""
			if dir := ensureCodeDir(t.runDir); dir != "" {
				reportPath = filepath.Join(dir, "patch_variants.json")
				if b, mErr := json.MarshalIndent(map[string]any{
					"changed_files": parsed.Files,
					"removed":       parsed.Removed,
					"added":         parsed.Added,
					"copy_paste":    copyPaste,
					"same_call":     sameCall,
				}, "", "  "); mErr == nil {
					_ = os.WriteFile(reportPath, b, 0o644)
				}
			}
			return jsonResult(map[string]any{
				"changed_files": parsed.Files,
				"removed_lines": len(parsed.Removed),
				"added_lines":   len(parsed.Added),
				"copy_paste":    copyPaste,
				"same_call":     sameCall,
				"report_file":   reportPath,
				"note": "copy_paste=다른 파일에 수정 전과 완전히 동일한 코드 줄이 존재함(동일하게 제어 가능한지 우선 확인);" +
					"same_call=동일 함수가 다른 곳에서도 호출됨(호출자 인자가 외부 입력에서 오는지 확인 필요)." +
					"두 유형 모두 후보일 뿐입니다: code_trace로 데이터 흐름을 확인하고, 동적으로 재현할 수 있을 때만 report_finding하세요.",
			})
		})
}

// ---- code_trace ----

var codeFuncDefRules = map[string][]*regexp.Regexp{
	"go":         {regexp.MustCompile(`^func\s+(?:\([^)]*\)\s*)?([A-Za-z_]\w*)\s*\(`)},
	"python":     {regexp.MustCompile(`^\s*(?:async\s+)?def\s+([A-Za-z_]\w*)\s*\(`)},
	"php":        {regexp.MustCompile(`\bfunction\s+([A-Za-z_]\w*)\s*\(`)},
	"ruby":       {regexp.MustCompile(`^\s*def\s+([A-Za-z_]\w*[?!]?)`)},
	"javascript": {regexp.MustCompile(`(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\())`)},
	"typescript": {regexp.MustCompile(`(?:function\s+([A-Za-z_$][\w$]*)|(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:function|\())`)},
	"java":       {regexp.MustCompile(`\b(?:public|private|protected|static|final|synchronized|native|abstract|override|suspend|\s)+[\w<>\[\],.?\s]+\s+([A-Za-z_]\w*)\s*\(`)},
	"kotlin":     {regexp.MustCompile(`\bfun\s+(?:<[^>]+>\s*)?(?:[\w.]+\.)?([A-Za-z_]\w*)\s*\(`)},
	"csharp":     {regexp.MustCompile(`\b(?:public|private|protected|internal|static|async|override|virtual|sealed|\s)+[\w<>\[\],.?\s]+\s+([A-Za-z_]\w*)\s*\(`)},
	"scala":      {regexp.MustCompile(`\bdef\s+([A-Za-z_]\w*)\s*[\[(]`)},
	"c":          {regexp.MustCompile(`^[\w\*\s]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$`)},
	"cpp":        {regexp.MustCompile(`^[\w\*\s:<>]+\s+([A-Za-z_]\w*)\s*\([^;]*\)\s*\{?\s*$`)},
	"rust":       {regexp.MustCompile(`\bfn\s+([A-Za-z_]\w*)\s*\(`)},
}

// enclosingCodeFunc 由命中行向上找最近的函数定义（最多 300 行），拿不到就返回空。
func enclosingCodeFunc(lines []string, idx int, lang string) (string, int) {
	rules := codeFuncDefRules[lang]
	if len(rules) == 0 {
		return "", 0
	}
	start := idx - 300
	if start < 0 {
		start = 0
	}
	for i := idx; i >= start; i-- {
		for _, re := range rules {
			m := re.FindStringSubmatch(lines[i])
			if len(m) < 2 {
				continue
			}
			name := m[1]
			if name == "" && len(m) > 2 {
				name = m[2]
			}
			if name == "" || isCodeKeyword(name) {
				continue
			}
			return name, i + 1
		}
	}
	return "", 0
}

func isCodeKeyword(s string) bool {
	switch s {
	case "if", "for", "while", "switch", "catch", "return", "new", "else", "do", "try", "function":
		return true
	}
	return false
}

// compileLooseRegex 先按正则编译；写错时退化为字面量匹配（模型常把 `Runtime.getRuntime().exec` 直接当正则）。
func compileLooseRegex(p string) *regexp.Regexp {
	if re, err := regexp.Compile(p); err == nil {
		return re
	}
	return regexp.MustCompile(regexp.QuoteMeta(p))
}

type codeTraceNode struct {
	File string `json:"file"`
	Line int    `json:"line"`
	Func string `json:"func,omitempty"`
}

type codeTracePath struct {
	Sink       string          `json:"sink"`
	Source     string          `json:"source,omitempty"`
	Depth      int             `json:"depth"`
	Confidence string          `json:"confidence"`
	SourceSeen bool            `json:"source_seen"`
	Nodes      []codeTraceNode `json:"nodes"`
}

func (t *ToolSet) codeTrace() actool.CoreTool {
	return readTool("code_trace",
		"(화이트박스 감사·4단계) 정적 호출 체인 역추적: 주어진 sink 패턴(함수/표현식)과 선택적 source 패턴,"+
			"sink가 어떤 함수들에 나타나는지, 누가 해당 함수들을 호출할 수 있는지(최대 5단계), 경로상에 source가 나타났는지 찾으세요."+
			"신뢰도 순으로 정렬된 후보 경로를 출력하고, code/code_trace.json에 누적한다.\n"+
			"이는 **휴리스틱**입니다: 텍스트 호출 관계만 보며 타입/동적 디스패치는 분석하지 않습니다. 결론은 정렬과 증거 보강에만 사용할 수 있으며,"+
			"단독으로 취약점 증명이 될 수 없습니다. source는 파일 기준으로만 매칭되며, 동일한 데이터 흐름을 보장하지 않습니다.",
		obj(map[string]any{
			"dir":       str("소스 디렉터리(태스크 작업 디렉터리 기준)"),
			"sink":      str("위험 작업 패턴(정규식, 잘못 작성하면 리터럴로 매칭됨), 예: Runtime.getRuntime\\(\\).exec 또는 exec.Command"),
			"source":    str("선택 사항: 경로에 source가 존재하는지 판단하는 데 사용되는 사용자 입력 패턴(정규식)"),
			"max_depth": intp("상위 호출을 몇 단계까지 추적할지 (1-5, 기본값 3)"),
			"max_nodes": intp("최대 방문 함수 노드 수(기본 200, 최대 500)"),
		}, "dir", "sink"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Dir      string `json:"dir"`
				Sink     string `json:"sink"`
				Source   string `json:"source"`
				MaxDepth int    `json:"max_depth"`
				MaxNodes int    `json:"max_nodes"`
			}
			if uErr := json.Unmarshal(in, &a); uErr != nil {
				return actool.Errorf(fmt.Sprintf("파라미터가 유효한 JSON이 아닙니다: %v", uErr)), nil
			}
			root, err := t.codeAuditDir(a.Dir)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("%v", err)), nil
			}
			if strings.TrimSpace(a.Sink) == "" {
				return actool.Errorf("sink는 비어 있을 수 없습니다"), nil
			}
			depth := a.MaxDepth
			if depth <= 0 {
				depth = 3
			}
			if depth > 5 {
				depth = 5
			}
			maxNodes := a.MaxNodes
			if maxNodes <= 0 {
				maxNodes = 200
			}
			if maxNodes > 500 {
				maxNodes = 500
			}
			files, _, _, err := walkCodeRepo(root, codeAuditMaxFiles)
			if err != nil {
				return actool.Errorf(fmt.Sprintf("소스 코드 순회 실패: %v", err)), nil
			}
			// 两遍读、不驻留全文：5000 文件 × 256KB 全存内存会到 GB 级。
			// 第一遍拿 source 文件集；第二遍逐文件找 sink 命中；第三遍按合并后的
			// 调用正则找调用点。单文件读取有界，重读的代价远小于内存风险。
			sourceRe := (*regexp.Regexp)(nil)
			if strings.TrimSpace(a.Source) != "" {
				sourceRe = compileLooseRegex(a.Source)
			}
			sourceFiles := map[string]bool{}
			if sourceRe != nil {
				for _, f := range files {
					if sourceRe.MatchString(readCodeText(f.Abs, codeAuditMaxFileBytes)) {
						sourceFiles[f.Rel] = true
					}
				}
			}
			sinkRe := compileLooseRegex(a.Sink)
			// 1) 定位 sink 命中与所在函数。
			var sites []codeTraceNode
			for _, f := range files {
				lines := strings.Split(readCodeText(f.Abs, codeAuditMaxFileBytes), "\n")
				for i, line := range lines {
					if sinkRe.MatchString(line) {
						fn, _ := enclosingCodeFunc(lines, i, f.Lang)
						sites = append(sites, codeTraceNode{File: f.Rel, Line: i + 1, Func: fn})
					}
				}
			}
			// 2) 建"谁调用了谁"的反向索引。函数名先合并成一条 alternation 正则，
			// 每行只匹配一次（逐名字匹配是 files×lines×names 的三重循环）。
			names := map[string]bool{}
			for _, s := range sites {
				if s.Func != "" {
					names[s.Func] = true
				}
			}
			if len(names) == 0 {
				return jsonResult(map[string]any{
					"sink": a.Sink, "hits": len(sites), "paths": []any{},
					"note": "sink가 적중한 위치가 인식 가능한 함수 내에 없습니다(스크립트/최상위 코드). 위로 호출 체인을 추적할 수 없습니다;" +
						"일치한 라인의 컨텍스트를 바로 확인하거나, 호출 지점이 포함된 다른 함수명을 sink로 바꿀 수 있습니다.",
				})
			}
			nameList := make([]string, 0, len(names))
			for n := range names {
				nameList = append(nameList, regexp.QuoteMeta(n))
			}
			sort.Strings(nameList)
			callRe := regexp.MustCompile(`\b(` + strings.Join(nameList, "|") + `)\s*\(`)
			funcCallers := map[string][]codeTraceNode{} // 函数名 → 调用点
			for _, f := range files {
				lines := strings.Split(readCodeText(f.Abs, codeAuditMaxFileBytes), "\n")
				for i, line := range lines {
					m := callRe.FindStringSubmatch(line)
					if len(m) < 2 {
						continue
					}
					n := m[1]
					fn, _ := enclosingCodeFunc(lines, i, f.Lang)
					if fn == n { // 定义行本身，不算调用
						continue
					}
					funcCallers[n] = append(funcCallers[n], codeTraceNode{File: f.Rel, Line: i + 1, Func: fn})
				}
			}
			// 3) 从每个 sink 站点向上 BFS。
			type state struct {
				nodes []codeTraceNode
				front codeTraceNode
			}
			var paths []codeTracePath
			visited := 0
			for _, site := range sites {
				if site.Func == "" {
					continue
				}
				queue := []state{{nodes: []codeTraceNode{site}, front: site}}
				seen := map[string]bool{site.Func + "@" + site.File: true}
				for d := 0; d < depth && len(queue) > 0; d++ {
					var next []state
					for _, st := range queue {
						callers := funcCallers[st.front.Func]
						if len(callers) == 0 {
							// 没有调用者：路径到这里就是顶层入口，作为一条完整路径。
							paths = append(paths, makeTracePath(a.Sink, a.Source, st.nodes, sourceFiles))
							continue
						}
						for _, c := range callers {
							key := c.Func + "@" + c.File
							if seen[key] {
								continue
							}
							seen[key] = true
							if visited >= maxNodes {
								break
							}
							visited++
							child := state{nodes: append(append([]codeTraceNode{}, st.nodes...), c), front: c}
							next = append(next, child)
							paths = append(paths, makeTracePath(a.Sink, a.Source, child.nodes, sourceFiles))
						}
					}
					queue = next
				}
			}
			sort.Slice(paths, func(i, j int) bool {
				ri, rj := traceRank(paths[i].Confidence), traceRank(paths[j].Confidence)
				if ri != rj {
					return ri > rj
				}
				return paths[i].Depth > paths[j].Depth
			})
			if len(paths) > 40 {
				paths = paths[:40]
			}
			memFile := ""
			if dir := ensureCodeDir(t.runDir); dir != "" {
				memFile = filepath.Join(dir, "code_trace.json")
				appendTraceMemory(memFile, a.Sink, a.Source, paths)
			}
			dist := map[string]int{}
			for _, p := range paths {
				dist[p.Confidence]++
			}
			return jsonResult(map[string]any{
				"sink":       a.Sink,
				"source":     a.Source,
				"hits":       len(sites),
				"paths":      paths,
				"confidence": dist,
				"trace_file": memFile,
				"note": "경로는 텍스트 호출 관계(휴리스틱)에서 비롯됨: confidence=high는 sink와 source가 동일 파일에 있음을 의미," +
					"medium은 경로상에서 source가 발견되었음을, low는 source를 찾지 못했음을 의미합니다. 먼저 동적 면에서 재현하세요(http_request/Bash)." +
					"또는 인증 조건을 보완한 뒤 report_finding 여부를 결정.",
			})
		})
}

func traceRank(c string) int {
	switch c {
	case "high":
		return 3
	case "medium":
		return 2
	default:
		return 1
	}
}

func makeTracePath(sink, source string, nodes []codeTraceNode, sourceFiles map[string]bool) codeTracePath {
	seen := false
	for _, n := range nodes {
		if sourceFiles[n.File] {
			seen = true
			break
		}
	}
	conf := "low"
	if seen {
		conf = "medium"
		// sink 与 source 在同一文件 → 数据流最可能闭环，给 high。
		if len(nodes) > 0 && sourceFiles[nodes[0].File] {
			conf = "high"
		}
	}
	return codeTracePath{
		Sink: sink, Source: source, Depth: len(nodes) - 1,
		Confidence: conf, SourceSeen: seen, Nodes: nodes,
	}
}

// appendTraceMemory 把本轮路径并入 code/code_trace.json（去重、上限 500 条）。
// 记忆的作用：多次 code_trace 之间不重复探索同一条链，也便于报告引用。
func appendTraceMemory(path, sink, source string, paths []codeTracePath) {
	type memory struct {
		Sink  string          `json:"sink"`
		Paths []codeTracePath `json:"paths"`
	}
	existing := map[string]memory{}
	if raw, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(raw, &existing)
	}
	entry := existing[sink]
	entry.Sink = sink
	seen := map[string]bool{}
	for _, p := range entry.Paths {
		seen[traceKey(p)] = true
	}
	for _, p := range paths {
		k := traceKey(p)
		if seen[k] {
			continue
		}
		seen[k] = true
		entry.Paths = append(entry.Paths, p)
		if len(entry.Paths) >= codeAuditMaxPaths {
			break
		}
	}
	existing[sink] = entry
	if b, err := json.MarshalIndent(existing, "", "  "); err == nil && len(b) < 4<<20 {
		_ = os.WriteFile(path, b, 0o644)
	}
}

func traceKey(p codeTracePath) string {
	var b strings.Builder
	for _, n := range p.Nodes {
		fmt.Fprintf(&b, "%s:%d>", n.File, n.Line)
	}
	return b.String()
}
