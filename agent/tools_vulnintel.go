package agent

// 漏洞情报工具（vulnintel）：worker/planner/mainagent 在识别出目标组件后，
// 用 search_vulns 查公开已知漏洞（CISA KEV 优先排序），get_vuln 取单条详情
// （完整描述 + CPE criteria 版本区间 + 参考链接）决定利用路径。
// 情报库全库共享且对 agent 只读，因此走包级注入（同 ToolResolve 钩子的模式），
// server 启动时 Set 一次；nil = 工具可用但提示未启用（与 asset 工具的 guard 一致）。

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os/exec"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	actool "github.com/Autumn-27/norma/tool"

	"github.com/chu0119/pojun/resource"
	"github.com/chu0119/pojun/selfupdate"
	"github.com/chu0119/pojun/vulnintel"
)

// vulnintelStore is process-wide (set once at server startup); safe for
// concurrent ToolSets because the store is read-only from the agent's side.
var vulnintelStore *vulnintel.Store

// SetVulnIntelStore wires the shared intel store; nil disables the tools.
func SetVulnIntelStore(s *vulnintel.Store) { vulnintelStore = s }

// nucleiTemplatesDir is the local nuclei-templates checkout (empty = scan tool
// unavailable). Set alongside the store at startup.
var nucleiTemplatesDir string

// SetNucleiTemplatesDir wires the template tree path; empty disables scan tool.
func SetNucleiTemplatesDir(dir string) { nucleiTemplatesDir = dir }

// cweSkillIndex 把 CWE 编号映射到按 tags.cwe 打标的方法论 skill（目录名）。
// server 启动时从 skills 目录的 SKILL.md frontmatter 构建（server.BuildCweSkillIndex）；
// 未注入（nil/空）时工具输出里不出现 related_skills 字段——联动是纯增量。
// 这是能力对比 M1 的最后一环：「查到 CVE → 自动提示对应方法论 skill」。
var cweSkillIndex atomic.Value // map[string][]string

// SetCweSkillIndex wires the CWE→skills mapping.
func SetCweSkillIndex(idx map[string][]string) { cweSkillIndex.Store(idx) }

// relatedSkillsFor 返回覆盖任一给定 CWE 的去重 skill 名单。
func relatedSkillsFor(cwes []string) []string {
	raw, _ := cweSkillIndex.Load().(map[string][]string)
	if len(raw) == 0 || len(cwes) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, c := range cwes {
		for _, s := range raw[strings.ToUpper(strings.TrimSpace(c))] {
			if !seen[s] {
				seen[s] = true
				out = append(out, s)
			}
		}
	}
	return out
}

// vulnDetailWithSkills 在 VulnDetail 之上附带 skill 联动字段
// （内嵌扁平序列化，无联动时字段缺失、形状与原来完全一致）。
type vulnDetailWithSkills struct {
	*vulnintel.VulnDetail
	RelatedSkills []string `json:"related_skills,omitempty"`
	SkillNote     string   `json:"skill_note,omitempty"`
}

// searchVulns exposes product-keyed CVE retrieval. Version matching against
// NVD criteria is intentionally returned as raw material (criteria text + a
// coarse "version seen" flag) — the LLM judges applicability, structured CPE
// range math is a later batch.
func (t *ToolSet) searchVulns() actool.CoreTool {
	return readTool(
		"search_vulns",
		"컴포넌트 이름으로 【공개된 알려진 취약점】 DB를 검색합니다(NVD + GitHub Advisory Database + CISA KEV 야생 악용 목록)."+
			"대상 컴포넌트(Web 미들웨어/프레임워크/서비스/펌웨어 등)를 식별한 후 먼저 여기를 확인하세요: KEV 표시=이미 실제 공격에 악용됨, 우선 고려;"+
			"결과의 cvss_score와 severity는 우선순위 지정에 사용되고, epss는 30일 내 악용될 확률(0–1, 높을수록 공략할 가치가 큼)입니다."+
			"기본 정렬: KEV > EPSS > 버전 구간 일치 > CVSS.\n"+
			"version 파라미터를 제공하면 버전 판별이 가능함:\n"+
			"  - version_in_range=true → 대상 버전이**영향받는 범위 내에 있음**（공격 대상에 해당）\n"+
			"  - version_in_range=false → 대상 버전이 영향을 받는 구간에 **없음**(보통 공격할 필요 없음)\n"+
			"  - 해당 필드 누락 → 구조화된 구간이 없으므로 버전 영향 여부는 직접 판단해야 합니다(get_vuln으로 cpe_criteria의 버전 구간 문법 확인)\n"+
			"**version_in_range=false가 안전을 의미하지는 않습니다** — 일부 라이브러리의 버전 범위 자체가 잘못 입력되었거나 누락되어 있습니다,"+
			"확실하지 않을 때는 get_vuln을 사용해 원본 구간과 참고 링크를 확인하세요.\n"+
			"source 필드는 이 항목이 nvd에서 왔는지 ghsa에서 왔는지 나타냅니다: GHSA의 버전 범위는 필수입니다(신뢰도가 더 높음),"+
			"NVD는 새로 공개된 CVE에 종종 비워 둡니다.\n"+
			"반환 건수가 제한적이므로 검색 결과가 많으면 limit를 높이거나 vendor를 추가해 범위를 좁히세요.",
		obj(map[string]any{
			"product": str("컴포넌트명, 예: httpd / nginx / thinkphp / tomcat / weblogic; % 와일드카드 지원"),
			"vendor":  str("벤더명 필터(선택 사항), 예: apache / oracle, 동일 이름 구성 요소 구분용"),
			"version": str("대상 버전 번호(선택 사항, 예: 2.4.49): CPE 버전 세그먼트에 일치한 결과는 version_seen_in_criteria로 표시됩니다"),
			// limit 是整数参数。之前误写成 obj(...)（嵌套对象），校验器于是要求
			// 模型传 `limit: {}` —— 实测 41 次调用全部报
			// "invalid tool input: limit: expected object"，这个工具等于废了一半。
			"limit": intp("반환 개수 상한(기본 20, 최대 50)"),
		}, "product"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("search_vulns 비활성화됨: 취약점 정보 라이브러리가 초기화되지 않음"), nil
			}
			var a struct {
				Product string `json:"product"`
				Vendor  string `json:"vendor"`
				Version string `json:"version"`
				Limit   int    `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.Product) == "" {
				return actool.Errorf("product는 비워 둘 수 없습니다"), nil
			}
			hits, err := vulnintelStore.SearchVulns(context.Background(), a.Vendor, a.Product, a.Version, a.Limit)
			if err != nil {
				return actool.Errorf("취약점 검색 실패: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "해당 컴포넌트 이름은 인텔리전스 라이브러리에서 조회되지 않습니다(CPE 명명과 철자가 다를 수 있으니 httpd/IIS 같은 일반 약어로 시도하거나, 해당 컴포넌트에 최근 알려진 취약점이 없을 수 있습니다)",
				})
			}
			kev := 0
			for _, h := range hits {
				if h.KEV {
					kev++
				}
			}
			res := map[string]any{
				"count":           len(hits),
				"kev_count":       kev,
				"vulnerabilities": hits,
				"note":            "kev=true 는 CISA 가 실제 공격에서의 악용을 확인했음을 의미하며 가치가 가장 높습니다. 다음 단계로 get_vuln 을 사용해 단일 항목 상세(영향 버전 범위/참조 링크)를 확인하세요",
			}
			// CWE→skill 联动：命中条目带 CWE 时提示对应方法论 skill。
			var allCWEs []string
			for _, h := range hits {
				allCWEs = append(allCWEs, h.Cwes...)
			}
			if skills := relatedSkillsFor(allCWEs); len(skills) > 0 {
				res["related_skills"] = skills
			}
			return jsonResult(res)
		},
	)
}

// getVuln exposes the full record for one CVE.
func (t *ToolSet) getVuln() actool.CoreTool {
	return readTool(
		"get_vuln",
		"알려진 취약점 한 건의 전체 상세 정보 가져오기: 영어 원문 설명, CVSS 점수 및 벡터, KEV 여부,"+
			"cpe_criteria(NVD의 영향 범위 원문, cpe:2.3:a:공급업체:구성요소:버전:... 문자열,"+
			"함께 사용하는 versionEndExcluding / versionStartIncluding 등 범위 필드로 영향 범위를 표현합니다),"+
			"references(익스플로잇/공지/패치 링크). 대상 버전이 해당되는지, 기존 익스플로잇을 어디서 찾을지 판단하는 데 사용합니다.",
		obj(map[string]any{
			"cve_id": str("CVE 번호, 예: CVE-2021-41773"),
		}, "cve_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("get_vuln이 활성화되지 않음: 취약점 정보 라이브러리가 초기화되지 않았습니다"), nil
			}
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id는 비어 있을 수 없습니다"), nil
			}
			d, err := vulnintelStore.GetVuln(context.Background(), a.CVEID)
			if err != nil {
				return actool.Errorf("취약점 조회 실패: " + err.Error()), nil
			}
			if d == nil {
				return actool.Errorf(a.CVEID + " 정보 라이브러리에 없음(라이브러리는 공개 동기화된 데이터 소스만 수집)"), nil
			}
			if skills := relatedSkillsFor(d.Cwes); len(skills) > 0 {
				return jsonResult(vulnDetailWithSkills{
					VulnDetail:    d,
					RelatedSkills: skills,
					SkillNote:     "이 방법론 skill에는 해당 취약점의 CWE 번호가 태그되어 있습니다——심층 검증 전에 Skill 도구로 해당 차원(권한 우회/인젝션/경쟁 조건 등의 검증 단계와 증거 요구사항)을 로드할 수 있습니다",
				})
			}
			return jsonResult(d)
		},
	)
}

// searchRecentCritical exposes "what critical CVEs came out recently".
//
// 与 search_vulns 的分工：
//   - search_vulns 按**组件**查（已知「这是 nginx」，问 nginx 有哪些漏洞）；
//   - 本工具按**时间**查（问「最近 7 天出了哪些高危」），不需要事先知道
//     组件名或 CVE 号。
//
// 为什么需要它（2026-10-22 调研）：worker 扫到一个资产后，资产指纹往往是
// 「PHP/8.1.2」这种形式，它知道该查 PHP，但**不知道刚出了什么**——而高危
// 漏洞的价值窗口就是刚披露的那几天。有了这条工具，扫到组件就能直接问
// 「最近 PHP 出了什么高危」。
//
// version_undetermined=true 表示 NVD 还没填受影响版本区间——这**不代表目标
// 版本不受影响**，反而值得优先看（刚披露的高危通常还没补版本区间）。
func (t *ToolSet) searchRecentCritical() actool.CoreTool {
	return readTool(
		"search_recent_critical",
		"【최근 공개된 고위험 취약점】을 조회하세요(CVSS≥9.0 또는 CISA KEV에서 실제 공격에 악용 중)."+
			"사용법: 특정 컴포넌트/자산을 스캔한 후(지문이 PHP/8.1.2, Apache httpd 2.4.49 같은 형태),"+
			"이것으로 \"최근 이 방향에서 어떤 고위험 취약점이 나왔지?\"라고 물어보세요 — CVE 번호를 미리 알 필요가 없습니다."+
			"결과의 products 필드는 영향을 받는 제품(vendor/product)이므로, 이를 당신의 목표와 함께 사용하세요"+
			"지문 비교; version_undetermined=true는 NVD가 아직 영향을 받는 버전 범위를 채우지 않았음을 의미합니다,"+
			"【해당 버전이 영향을 받지 않는다는 의미는 아님】— 이런 갓 공개된 취약점은 보통 아직 버전 정보가 보완되지 않으므로 우선 확인할 가치가 있음"+
			"벤더 advisory 확인(get_vuln으로 refs의 GHSA/보안 공지 확인) 후 영향받는 버전 확인,"+
			"그런 다음 scan_with_nuclei 또는 수동 구성으로 검증하십시오.",
		obj(map[string]any{
			"days":  intp("조회 일수(기본 7, 최대 90). 방금 공개된 취약점은 작은 값(3~14)이면 충분합니다"),
			"limit": intp("반환 개수 상한(기본 20, 최대 100)"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("search_recent_critical이 활성화되지 않음: 취약점 인텔리전스 라이브러리가 초기화되지 않았습니다"), nil
			}
			var a struct {
				Days  int `json:"days"`
				Limit int `json:"limit"`
			}
			_ = json.Unmarshal(in, &a)
			if a.Days < 0 {
				return actool.Errorf("days는 음수일 수 없습니다"), nil
			}
			if a.Days > 90 {
				a.Days = 90
			}
			hits, err := vulnintelStore.SearchRecentCritical(context.Background(), a.Days, a.Limit)
			if err != nil {
				return actool.Errorf("최근 고위험 취약점 조회 실패: " + err.Error()), nil
			}
			if len(hits) == 0 {
				return jsonResult(map[string]any{
					"count": 0,
					"note":  "최근 구간 내 인텔리전스 DB에 새로운 고위험 취약점이 없습니다(패스트 채널은 CVSS≥9.0 또는 KEV 기준으로 수록; DB는 공개 동기화된 데이터 소스만 수록)",
				})
			}
			undet := 0
			for _, h := range hits {
				if h.VersionUndetermined {
					undet++
				}
			}
			return jsonResult(map[string]any{
				"count":                len(hits),
				"version_undetermined": undet,
				"vulnerabilities":      hits,
				"note":                 "version_undetermined=true인 항목은 NVD에 영향을 받는 버전 범위가 입력되지 않았음을 의미합니다—영향을 받지 않는다는 뜻은 아니므로, 우선 벤더 advisory를 확인하세요",
			})
		},
	)
}

// getPoc exposes aggregated PoC/EXP entries for one CVE.
func (t *ToolSet) getPoc() actool.CoreTool {
	return readTool(
		"get_poc",
		"단일 알려진 취약점의 【기성 PoC/익스플로잇】 집계: GitHub에서 해당 CVE를 참조하는 공개 저장소,"+
			"별 수 기준 정렬. 먼저 search_vulns로 취약점 존재를 확인하고, get_poc에서 바로 쓸 수 있는 익스플로잇을 찾으세요; 반환되는 것은"+
			"저장소 주소와 설명만 제공하며 대신 실행하지 않습니다——Bash로 저장소 내용을 clone/분석하고, 설명에 따라 익스플로잇을 구성하세요."+
			"히트가 없다는 것은 공개 저장소에 바로 쓸 코드가 없다는 의미일 뿐, 취약점을 악용할 수 없다는 의미는 아닙니다.",
		obj(map[string]any{
			"cve_id": str("CVE 번호, 예: CVE-2021-41773"),
		}, "cve_id"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if vulnintelStore == nil {
				return actool.Errorf("get_poc가 활성화되지 않음: 취약점 정보 라이브러리가 초기화되지 않았습니다"), nil
			}
			var a struct {
				CVEID string `json:"cve_id"`
			}
			_ = json.Unmarshal(in, &a)
			if strings.TrimSpace(a.CVEID) == "" {
				return actool.Errorf("cve_id는 비어 있을 수 없습니다"), nil
			}
			hits, err := vulnintelStore.GetPoCs(context.Background(), a.CVEID)
			if err != nil {
				return actool.Errorf("PoC 조회 실패: " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"count": len(hits),
				"pocs":  hits,
			})
		},
	)
}

// nucleiSeverityRE 限定 severity 参数形态，避免把任意文本拼进命令行。
var nucleiSeverityRE = regexp.MustCompile(`^(?i)(critical|high|medium|low|info)(,(critical|high|medium|low|info))*$`)

// shellJoinArgs 把 argv 逐项单引号包裹，拼成可交给 shell 的命令行。
// 不能直接 strings.Join：target 里的 & ; $() 反引号会被 shell 解释
// （实测 https://t/api?id=1&x=2 会把 & 当后台符号，扫描只跑一半）。
func shellJoinArgs(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		out = append(out, quoteShell(a))
	}
	return strings.Join(out, " ")
}

// nucleiScanArgs 把工具入参与当前出口代理映射成 vulnintel.ScanArgs。
// 出口只在这一处接线：egressProxy 由 SetEgressProxy 注入（worker/planner/mainagent
// 三处装配），与 Bash 的 HTTP(S)_PROXY 同源。单独成函数是为了无 nuclei、无 PG 也能断言。
func (t *ToolSet) nucleiScanArgs(target, cveID, severity string) vulnintel.ScanArgs {
	return vulnintel.ScanArgs{
		Target:       target,
		CVEID:        cveID,
		Severity:     severity,
		TimeoutTotal: 10 * time.Minute,
		Proxy:        t.egressProxy,
		// 资源自适应（默认关闭）：容量小按计划降速；未启用时为 0，不添加
		// -rate-limit，命令与升级前一致。150 是 nuclei 的常见默认量级。
		RateLimit: resource.NucleiRateLimit(150),
	}
}

// nucleiBashCommand 把 ScanArgs 变成可直接交给 Bash 的命令串：逐参数单引号包裹，
// 有 GNU timeout 且非 Windows 时再包一层总超时。抽出来的原因：回调前面有二进制与
// 入参校验，单测够不到 -proxy 的注入与引号，此前只能靠人工核验。
func nucleiBashCommand(templatesDir string, a vulnintel.ScanArgs) (string, error) {
	cmd, cancel, err := vulnintel.BuildNucleiCmd(context.Background(), templatesDir, a)
	if err != nil {
		return "", err
	}
	defer cancel()
	run := shellJoinArgs(cmd.Args)
	// 总超时：有 GNU timeout 时包一层（Linux 生产默认有），否则依赖 Bash 工具自身超时。
	// 秒数由 TimeoutTotal 推导，与 BuildNucleiCmd 共用 EffectiveTimeout 的 0→10m /
	// >30m→30m 钳制，避免两处规则漂移；BuildNucleiCmd 的 context 超时从不执行，
	// 真正上限在这里。
	if tp, terr := exec.LookPath("timeout"); terr == nil && runtime.GOOS != "windows" {
		secs := int(vulnintel.EffectiveTimeout(a.TimeoutTotal) / time.Second)
		run = quoteShell(tp) + " " + strconv.Itoa(secs) + " " + run
	}
	return run, nil
}

// nucleiEgressNote 在配置了出口代理时前置一句排查提示：-silent 下出口不通可能只剩空
// stdout，而 note 又把空输出解释为“无命中”，不提示会把出口故障读成目标无漏洞。
func nucleiEgressNote(proxy string) string {
	if strings.TrimSpace(proxy) == "" {
		return ""
	}
	return "명령에 이미 -proxy가 포함되어 있습니다(플랫폼 출구 프록시로 주입). 오랫동안 출력이 없으면 먼저 Bash 종료 코드/오류를 확인하고 proxy_status로 출구를 점검한 뒤 무매칭으로 판정하세요."
}

// scanWithNuclei assembles a nuclei command for the worker's Bash tool. The
// tool deliberately does NOT execute nuclei itself: Bash runs it through the
// recording proxy + approval gates like every other command, keeping audit
// semantics uniform. What this tool adds is template selection (CVE-keyed)
// and a correct, version-pinned command line.
func (t *ToolSet) scanWithNuclei() actool.CoreTool {
	return readTool(
		"scan_with_nuclei",
		"Bash로 실행할 【nuclei 템플릿 스캔】 명령을 조립합니다(이 도구는 명령만 조립하고 실행하지 않습니다)."+
			"대상 도달 가능성을 확인하고 search_vulns에서 해당 CVE를 찾은 뒤 일괄 템플릿 검증을 수행하기에 적합합니다."+
			"give cve_id가 주어지면 해당 CVE에 맞는 템플릿만 실행(권장, 빠르고 집중); 없으면 전체 템플릿 트리 실행"+
			"(느림, 신중히 사용, severity로 범위를 좁히는 것을 권장). 템플릿 라이브러리는 인텔리전스 동기화와 함께 자동 업데이트됩니다."+
			"명령 출력은 JSONL 결과이며 한 줄에 하나의 발견; 출력 없음=템플릿 일치 없음.",
		obj(map[string]any{
			"target":   str("대상 URL 스캔, 예: https://example.com"),
			"cve_id":   str("CVE 번호(선택 사항, 권장): 해당 CVE와 일치하는 템플릿만 실행합니다. 예: CVE-2021-41773"),
			"severity": str("심각도 필터(선택): critical,high,medium,low를 쉼표로 조합"),
		}, "target"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			if nucleiTemplatesDir == "" {
				return actool.Errorf("scan_with_nuclei 비활성화됨: 템플릿 라이브러리 경로가 구성되지 않음"), nil
			}
			if !vulnintel.NucleiInstalled() {
				return actool.Errorf("nuclei가 설치되어 있지 않습니다(현재 실행 환경에 해당 바이너리 없음; Docker 이미지에는 내장됨)"), nil
			}
			var a struct {
				Target   string `json:"target"`
				CVEID    string `json:"cve_id"`
				Severity string `json:"severity"`
			}
			_ = json.Unmarshal(in, &a)
			// target/severity 来自模型（可能被目标响应二次注入）：先做语义校验，
			// 拼 shell 命令时再逐参数单引号包裹，避免 &/;/$() 改变命令含义。
			u, uerr := url.Parse(strings.TrimSpace(a.Target))
			if uerr != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return actool.Errorf("target은 http(s) URL이어야 합니다"), nil
			}
			if a.Severity != "" && !nucleiSeverityRE.MatchString(strings.TrimSpace(a.Severity)) {
				return actool.Errorf("severity는 critical/high/medium/low/info의 쉼표 조합만 허용합니다"), nil
			}
			args := t.nucleiScanArgs(a.Target, a.CVEID, a.Severity)
			run, err := nucleiBashCommand(nucleiTemplatesDir, args)
			if err != nil {
				return actool.Errorf("스캔 명령어 구성 실패: " + err.Error()), nil
			}
			note := "Bash 도구로 위 명령을 실행합니다(기본 10분 타임아웃, 초과 시 출력이 잘림);" +
				"출력은 JSONL이며 각 줄이 템플릿 적중 하나입니다. 빈 출력=적중 없음. 실제 취약점 발견 후 report_finding을 통해 정상 보고하세요."
			if args.RateLimit > 0 {
				note = fmt.Sprintf("리소스 자동 적응이 현재 머신 용량에 맞춰 %d req/s로 제한했습니다(설정 페이지에서 조정/끄기 가능).", args.RateLimit) + note
			}
			if pre := nucleiEgressNote(t.egressProxy); pre != "" {
				note = pre + " " + note
			}
			return jsonResult(map[string]any{
				"run_with_bash": run,
				"note":          note,
			})
		},
	)
}

// netContext 输出当前运行环境的网络上下文(网卡/路由/用户配置的回连信息),
// 供 reverse shell / bind shell / MSF 的 LHOST/LPORT 决策。
// 刻意不 exec ip 命令(镜像里 iproute2 不保证有),用 Go 原生枚举。
//
// 说明按部署形态分两套：二进制部署时本机网卡就是可用地址，内网渗透直接用；
// 容器部署时本机 IP 是容器内网地址，目标大概率连不进来，必须用宿主/公网可达地址。
func (t *ToolSet) netContext() actool.CoreTool {
	inDocker := selfupdate.InDocker()
	desc := "로컬 네트워크 컨텍스트 가져오기: 모든 네트워크 인터페이스 IP 및 플랫폼에 구성된 【콜백 도달 가능 주소】."
	if inDocker {
		desc += "현재 컨테이너에서 실행 중입니다: 로컬 IP는 컨테이너 내부 주소라 대상이 연결해 들어오기 어려울 가능성이 높습니다—reverse shell을 실행하거나 / " +
			"MSF handler 전에 【반드시】 이 도구를 먼저 확인하고, 설정된 호스트/공인 접근 가능 주소를 LHOST로 사용하며, 포트는 매핑된 포트 범위를 사용한다."
	} else {
		desc += "현재 바이너리(호스트) 배포입니다: interfaces는 이 머신의 실제 네트워크 카드이며, 내부망 침투에는 이 머신의 해당 서브넷 IP를 그대로 LHOST로 사용하면 됩니다," +
			"bind/reverse shell 모두 추가 포트 매핑 설정이 필요하지 않습니다."
	}
	return readTool(
		"net_context",
		desc,
		obj(map[string]any{}),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			type iface struct {
				Name string   `json:"name"`
				IPs  []string `json:"ips"`
			}
			var ifaces []iface
			addrs, err := net.Interfaces()
			if err == nil {
				for _, a := range addrs {
					if a.Flags&net.FlagUp == 0 {
						continue
					}
					addrs2, err := a.Addrs()
					if err != nil || len(addrs2) == 0 {
						continue
					}
					it := iface{Name: a.Name, IPs: []string{}}
					for _, ad := range addrs2 {
						it.IPs = append(it.IPs, ad.String())
					}
					ifaces = append(ifaces, it)
				}
			}
			var hint, portMap string
			if vulnintelStore != nil {
				hint = vulnintelStore.EgressHint(ctx)
				portMap = vulnintelStore.EgressPortMap(ctx)
			}
			note := ""
			if inDocker {
				note = "interfaces는 [컨테이너 내부 관점]이며, 외부에서는 접근 불가능할 가능성이 높습니다. reverse shell의 LHOST에는 호스트/외부 접근 가능 주소를 사용해야 합니다." +
					"(egress_hint가 있는 경우) 리스닝 포트는 port_map에 선언된 매핑 범위 내에 있어야 합니다." +
					"둘 다 비어 있으면 플랫폼이 구성되지 않은 것입니다: add_hint로 수동 제공을 요청하고, 컨테이너 IP로 맹목적으로 재연결하지 마세요."
			} else {
				note = "이것은 호스트 바이너리 배포입니다: interfaces는 로컬 머신의 실제 네트워크 인터페이스이고, 내부 네트워크 침투 시 로컬 머신에서 해당 네트워크 대역의 IP를 LHOST로 직접 사용할 수 있습니다," +
					"포트는 임의로 바인딩해도 되고 매핑은 필요 없습니다. 대상이 공인 인터넷 또는 다른 서브넷에 있을 때는 대상에 도달 가능한 주소 중 하나를 고르면 됩니다." +
					"egress_hint / port_map이 비어 있어도 로컬 직접 연결에는 영향 없음; 어떤 주소가 대상에 도달 가능한지 확실하지 않으면 add_hint로 물어보세요."
			}
			return jsonResult(map[string]any{
				"interfaces":      ifaces,
				"egress_hint":     hint,
				"egress_port_map": portMap,
				"deploy_mode":     map[bool]string{true: "docker", false: "host"}[inDocker],
				"note":            note,
			})
		},
	)
}
