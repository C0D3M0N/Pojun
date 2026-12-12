package agent

// 화이트박스 코드 감사 4종 세트(v0.9.86, A1-1): repo_map / taint_spec / sast_scan / code_trace.
//
// ## 왜 필요한가(조사 근거)
//
//   - Shannon(source-aware XBOW 변형 96.15%)과 IRIS(LLM이 taint 사양을 추론한 뒤
//     CodeQL이 27/120에서 55/120으로 올라간 것)은 다음을 보여줍니다: **화이트박스가 "출시"의 최대 증분**이지만 병목은
//     스캐너를 호출하는 데 있는 것이 아니라 '스캐너에 올바른 source/sink 사양을 제공하는 것'에 있음.
//   - RepoAudit(저장소 수준 데이터 흐름 agent, 78-86% 정밀도)의 방식은 필요 시 확장, 경로 기억,
//     독립 재검토; 여기서는 `code_trace`의 정적 휴리스틱 + 증거 기준으로 같은 사고를 이어받는다.
//   - 우리의 semgrep은 계속 설치만 하고 쓸모없는 바이너리였습니다: 스캔 결과가 그래프에 들어가지 못하고,
//     worker 또한 소스 코드 컨텍스트를 확보할 수 없다（docs/취약점 발굴 능력 비교.md 의 G3）。
//
// ## 네 가지 세트의 역할 분담
//
//	repo_map   —— 언어/프레임워크/진입점/라우트/신뢰 경계/키 핫스팟을 한 번에 파악하고 인덱스를 디스크에 기록합니다.
//	taint_spec —— 모델이 추론한 source/sink/sanitizer를 Semgrep으로 **결정적으로** 렌더링
//	              taint 규칙(모델은 “생각”을, 도구는 “YAML을 올바르게 쓰기”를 담당한다).
//	sast_scan —— semgrep을 실행하고, JSON을 파싱하며, 규칙별로 후보를 그룹화하고, 원문을 디스크에 기록합니다.
//	code_trace —— 정적 역추적 호출 체인: sink가 어디에 나타나는지, 누가 여기로 호출할 수 있는지, 경로상에 존재하는지 여부
//	              source, 후보 정렬용(취약점 증명은 아님).
//
// ## 설계 제약(js_audit과 동일)
//
//   - 경로는 이번 작업의 작업 디렉터리 내에 있어야 함(`safeAuditDir`): 소스는 Bash로 clone/압축 해제되어
//     `tasks/<id>/code/`, 도구는 작업 외 임의 경로를 읽지 않음.
//   - 상한 적용: 파일 수/파일당 바이트/총 바이트/출력 항목 수 모두 상한이 있어 대형 저장소 OOM을 방지합니다.
//   - sast_scan은 semgrep 하위 프로세스만 실행하며(shell 없음, 네트워크 요청 없음), 타임아웃을 제어할 수 있습니다;
//     정적 적중은 모두 후보일 뿐이므로, 도구 설명에 "confirmed 취약점으로 직접 보고할 수 없다"고 명확히 적는다.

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
	codeAuditMaxFileBytes = 256 << 10 // 단일 파일당 최대 256KB 읽기(라우트/키는 앞부분만 필요)
	codeAuditMaxScanBytes = 64 << 20  // 한 라운드에 최대 64MB 읽기
	codeAuditMaxSastBytes = 32 << 20  // semgrep stdout 상한
	codeAuditMaxPaths     = 500       // code_trace 기억 파일 상한
)

// codeLangByExt에는 "정적 감사 가능"한 소스/마크업 확장자만 포함합니다; 알 수 없는 확장자는 바로 건너뜁니다.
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

// codeSkipDirs는 의존성/산출물/버전 관리 디렉터리이며, 스캔은 퍼스트 파티 코드만 봅니다.
var codeSkipDirs = map[string]bool{
	".git": true, ".svn": true, ".hg": true, "node_modules": true, "bower_components": true,
	"vendor": true, "dist": true, "build": true, "out": true, "target": true,
	"bin": true, "obj": true, "__pycache__": true, ".venv": true, "venv": true,
	"env": true, ".tox": true, ".idea": true, ".vscode": true, "coverage": true,
	".next": true, ".nuxt": true, ".gradle": true, ".mvn": true, "Pods": true,
}

type codeFile struct {
	Rel  string // 상대 감사 루트
	Abs  string
	Lang string
	Size int64
}

// codeAuditDir는 agent가 제공한 경로를 태스크 작업 디렉터리 안으로 해석합니다. 상대 경로는 태스크 루트를 기준으로 합니다.
// (worker의 runDir는 tasks/<id>/iN, planner는 tasks/<id>; 둘 다 해당 위치를 찾을 수 있어야
// tasks/<id>/code). 절대 경로는 작업 루트 내에만 허용하며, /etc 같은 것을 모델에 읽어 들이지 않도록 합니다.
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

// codeAuditResolve는 "작업 디렉터리 내에 있음 + 존재함" 검증만 수행하며, 파일/디렉터리 모두 허용합니다
// (sast_scan의 config는 규칙 파일일 수도 있고 규칙 디렉터리일 수도 있음).
func (t *ToolSet) codeAuditResolve(p string) (string, error) {
	if strings.TrimSpace(t.runDir) == "" {
		return "", fmt.Errorf("이번 run에는 작업 디렉터리가 없습니다")
	}
	root := filepath.Dir(t.runDir)
	if filepath.Base(root) == "tasks" { // planner/mainagent가 주입하는 것이 바로 작업 디렉터리
		root = t.runDir
	}
	if filepath.Base(root) == "shared" {
		root = filepath.Dir(root)
	}
	within := func(candidate string) bool {
		rel, err := filepath.Rel(root, candidate)
		return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(os.PathSeparator))
	}
	// 어휘적 within만으로는 부족합니다: 작업 디렉터리에 호스트를 가리키는 심볼릭 링크가 들어갈 수 있습니다.
	// (서드파티 저장소에 내장되어 있거나 code/leak -> /root/.aws/credentials). 존재하는 대상에 대해
	// 실제 경로로 한 번 더 재확인해, 범위를 벗어난 링크를 읽기/스캔 전에 차단합니다.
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
	// 상대 경로는 먼저 이번 run 디렉터리 기준으로 해석하고, 그다음 작업 루트 기준으로 해석합니다: worker의 Bash 상대 경로
	// tasks/<id>/iN/에 배치되고, 플래너/공유 디렉터리는 tasks/<id>/에 배치됩니다; 둘 다 같은
	// dir=code가 일치해야 하며, 그렇지 않으면 사용자는 자신이 어느 계층에서 clone했는지 기억해야 합니다.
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

// walkCodeRepo는 소스 디렉터리를 제한적으로 순회하며, truncated=true는 파일 수 상한에 도달했음을 의미합니다.
func walkCodeRepo(root string, maxFiles int) (files []codeFile, totalBytes int64, truncated bool, err error) {
	if maxFiles <= 0 {
		maxFiles = codeAuditMaxFiles
	}
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil // 읽을 수 없는 디렉터리 하나는 전체에 영향을 주지 않음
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
			// 매니페스트/설정 파일에는 감사 가능한 확장자가 없지만, 프레임워크 지문과 키 핫스팟은 전적으로 이들에 의존합니다
			// (package.json / pom.xml / .env / application.yml …)을 반드시 포함해야 합니다.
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

// ---- 프레임워크 / 라우팅 / 진입점 식별 ----

type codeFrameworkRule struct {
	marker    string
	framework string
}

// codeManifestFrameworks는 매니페스트 파일 내용의 의존성 문자열로 프레임워크를 식별합니다(소문자 비교).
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

// codeRouteHit은 정적 라우트 후보 하나입니다.
type codeRouteHit struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Path   string `json:"path"`
	Source string `json:"source"` // java-annotation / flask-route / express-router …
}

func codeScanRoutes(files []codeFile, limit int) []codeRouteHit {
	var out []codeRouteHit
	for _, f := range files {
		if f.Lang == "config" { // 설정/키 파일은 라우팅 스캔에 참여하지 않습니다(본문도 읽을 필요 없음)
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

// codeTaintPresets는 각 언어에서 가장 흔한 ‘입력→위험 작업’ 시작점이다. 이것들은 단지 **시드**이다:
// 모델은 repo_map의 프레임워크/라우트에 따라 더 정확한 source를 보완해야 합니다(예: Spring의 @RequestParam).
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

// renderTaintRule은 명세를 Semgrep taint 패턴 규칙으로 렌더링합니다. 작은따옴표 YAML 스칼라 안에서
// `'`만 두 번 쓰면 됩니다. 줄바꿈은 YAML 구조를 깨뜨리므로 바로 거부합니다(규칙 모드는 원래 여러 줄이면 안 됩니다).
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

// yamlQuote는 큰따옴표 YAML 스칼라로 message를 안전하게 담는다(백슬래시와 큰따옴표, 제어 문자 이스케이프).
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
	// io.Writer 계약: “받아들인 바이트 수”를 반환합니다. 접두사만 보존했더라도 원본을 보고해야 합니다
	// 길이, 그렇지 않으면 os/exec의 io.Copy가 ErrShortWrite로 판정하고 파이프를 닫아 semgrep이 받는
	// EPIPE 조기 종료('규칙 패키지/네트워크 문제'로 나타나지만 실제로는 출력이 상한을 초과함).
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

// semgrepSeverityRank는 Semgrep의 세 단계를 비교 가능한 순서로 매핑합니다.
var semgrepSeverityRank = map[string]int{"INFO": 1, "WARNING": 2, "ERROR": 3}

// parseSemgrepOutput은 `semgrep --json` 출력을 파싱합니다: (규칙, 파일, 행) 기준으로 중복 제거,
// 심각도/경로로 정렬하고, 절대 경로를 root 기준 상대 경로로 바꿉니다. 순수 함수라 단위 테스트에 적합합니다.
// (로컬에 semgrep이 설치되어 있는지에 의존하지 않음).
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
			// 호출자 context를 따르고(harness 취소/작업 중지 시 즉시 중지 가능해야 함), 자체 타임아웃도 추가합니다.
			runCtx, cancel := context.WithTimeout(ctx, time.Duration(timeout)*time.Second)
			defer cancel()
			args := []string{
				"--json", "--metrics=off", "--disable-version-check",
				"--timeout", "300", "--max-target-bytes", "2000000", "--jobs", "1",
				"--config", cfg, root,
			}
			cmd := exec.CommandContext(runCtx, bin, args...)
			cmd.SysProcAttr = jobSysProcAttr() // 자체 프로세스 그룹 구성: 타임아웃 시 semgrep-core 자식 프로세스를 종료할 수 있음
			stdout := &capBuffer{max: codeAuditMaxSastBytes}
			stderr := &capBuffer{max: 64 << 10}
			cmd.Stdout, cmd.Stderr = stdout, stderr
			runErr := cmd.Run()
			timedOut := runCtx.Err() == context.DeadlineExceeded
			if timedOut {
				// CommandContext는 주 프로세스만 종료하고, semgrep이 파생한 core는 남아 계속 CPU를 잡아먹음;
				// 프로세스 그룹 단위로 한 번 더 정리합니다.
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

// patchLine은 diff의 한 행(행 번호는 해당 행이 원본 파일에서의 위치; 추가된 행에는 원래 행 번호가 없음).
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

// parseUnifiedDiff는 unified diff(git diff / git show 출력)를 파싱합니다. 관심 대상은 오직
// 파일 경로와 삭제/추가된 줄, 바이너리/이름 변경 구간은 건너뜁니다. 파싱 실패 시 error를 반환하고 도구가 안내로 변환합니다.
func parseUnifiedDiff(diff string) (patchParseResult, error) {
	var out patchParseResult
	lines := strings.Split(strings.ReplaceAll(diff, "\r\n", "\n"), "\n")
	curFile := ""
	oldLine, newLine := 0, 0
	seen := map[string]bool{}
	for i := 0; i < len(lines); i++ {
		raw := lines[i]
		// 바로 인접한 "--- a/x" + "+++ b/x"만 파일 헤더입니다. 삭제된 줄 자체는 ...로 시작할 수 있습니다.
		// "-- "로 시작(SQL 주석)하며, 이전 구현은 접두사 매칭으로 "--- comment"를 파일 헤더로 처리합니다,
		// 이 삭제 행을 잃어버릴 뿐만 아니라 이후 행을 잘못된 파일에 연결합니다.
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
			i++ // +++ 행 건너뛰기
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

// patchLineSignature는 한 줄의 코드를 "복사 붙여넣기" 비교용으로 정규화합니다(앞뒤 공백 제거, 공백 압축).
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
			// diff를 작업 내부 파일로 저장하도록 허용합니다(긴 diff는 붙여넣기가 불편함).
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
			// copy_paste: 삭제된 줄의 정규화된 서명 → 다른 파일에서 동일한 서명이 나타남.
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
			// same_call: 삭제된 줄에서 호출되는 함수 이름.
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
			// 같은 줄이 이미 copy_paste에 적중된 경우 same_call을 다시 보고하지 않는다(전자의 증거가 더 강함).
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

// enclosingCodeFunc는 일치한 줄에서 위로 가장 가까운 함수 정의를 찾으며(최대 300줄), 찾지 못하면 빈 값을 반환합니다.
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

// compileLooseRegex는 먼저 정규식으로 컴파일; 작성 오류 시 리터럴 매칭으로 퇴화(모델은 종종 `Runtime.getRuntime().exec`를 바로 정규식으로 사용).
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
			// 두 번 읽고 전체 텍스트를 상주시키지 않습니다: 5000개 파일 × 256KB를 모두 메모리에 두면 GB급이 됩니다.
			// 첫 번째 패스에서 source 파일 집합을 가져오고; 두 번째 패스에서 파일별로 sink 적중을 찾으며; 세 번째 패스에서는 병합된
			// 정규식으로 호출 지점을 찾습니다. 단일 파일 읽기는 제한되어 있고, 다시 읽는 비용은 메모리 위험보다 훨씬 작습니다.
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
			// 1) sink 히트 지점과 그것이 위치한 함수를 찾습니다.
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
			// 2) "누가 누구를 호출했는지"에 대한 역색인을 만든다. 함수명은 먼저 하나의 alternation 정규식으로 합친다,
			// 각 행에서 한 번만 일치합니다(이름별 일치는 files×lines×names의 삼중 루프).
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
			funcCallers := map[string][]codeTraceNode{} // 함수명 → 호출 지점
			for _, f := range files {
				lines := strings.Split(readCodeText(f.Abs, codeAuditMaxFileBytes), "\n")
				for i, line := range lines {
					m := callRe.FindStringSubmatch(line)
					if len(m) < 2 {
						continue
					}
					n := m[1]
					fn, _ := enclosingCodeFunc(lines, i, f.Lang)
					if fn == n { // 정의 줄 자체이며 호출로 간주하지 않습니다
						continue
					}
					funcCallers[n] = append(funcCallers[n], codeTraceNode{File: f.Rel, Line: i + 1, Func: fn})
				}
			}
			// 3) 각 sink 지점에서 위쪽으로 BFS를 수행합니다.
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
							// 호출자 없음: 경로가 여기 도달하면 최상위 진입점이며 하나의 완전한 경로로 취급한다.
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
		// sink와 source가 같은 파일 → 데이터 흐름이 가장 닫힌 고리를 이룰 가능성이 높으므로 high를 부여.
		if len(nodes) > 0 && sourceFiles[nodes[0].File] {
			conf = "high"
		}
	}
	return codeTracePath{
		Sink: sink, Source: source, Depth: len(nodes) - 1,
		Confidence: conf, SourceSeen: seen, Nodes: nodes,
	}
}

// appendTraceMemory는 이번 라운드 경로를 code/code_trace.json에 병합합니다(중복 제거, 최대 500개).
// 기억의 역할: 여러 code_trace 사이에서 같은 체인을 반복 탐색하지 않고, 보고서 인용에도 용이함.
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
