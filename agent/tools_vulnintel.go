package agent

// 취약점 인텔리전스 도구(vulnintel): worker/planner/mainagent는 대상 컴포넌트를 식별한 후,
// search_vulns로 공개 알려진 취약점을 조회하고(CISA KEV 우선 정렬), get_vuln으로 단일 상세를 가져온다
// (전체 설명 + CPE criteria 버전 범위 + 참조 링크)가 익스플로잇 경로를 결정합니다.
// 인텔리전스 저장소는 전체 저장소에서 공유되고 agent에 대해 읽기 전용이므로 패키지 수준 주입을 사용합니다(ToolResolve 훅과 같은 패턴),
// server 시작 시 한 번 Set하며; nil = 도구는 사용 가능하지만 알림이 활성화되지 않음(asset 도구의 guard와 동일).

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

// cweSkillIndex는 CWE 번호를 tags.cwe로 태깅된 방법론 skill(디렉터리 이름)에 매핑합니다.
// server가 시작할 때 skills 디렉터리의 SKILL.md frontmatter에서 빌드합니다(server.BuildCweSkillIndex);
// 주입되지 않은(nil/빈) 경우 도구 출력에 related_skills 필드가 나타나지 않습니다——연동은 순수 증분입니다.
// 이는 역량 비교 M1의 마지막 고리입니다: 'CVE를 조회하면 → 해당 방법론 skill을 자동으로 안내'.
var cweSkillIndex atomic.Value // map[string][]string

// SetCweSkillIndex wires the CWE→skills mapping.
func SetCweSkillIndex(idx map[string][]string) { cweSkillIndex.Store(idx) }

// relatedSkillsFor는 주어진 CWE 중 하나라도 커버하는 중복 제거된 skill 목록을 반환합니다.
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

// vulnDetailWithSkills는 VulnDetail 위에 skill 연동 필드를 덧붙입니다
// (내장 플랫 직렬화, 연동 없을 때 필드 누락, 형태는 원래와 완전히 동일).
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
			// limit는 정수 매개변수입니다. 이전에 실수로 obj(...)(중첩 객체)로 작성해서 검증기가 요구하게 되었습니다
			// 모델이 `limit: {}`를 전달 — 실측 41회 호출 모두 오류를 보고
			// "invalid tool input: limit: expected object", 이 도구는 반쯤 망가진 셈.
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
			// CWE→skill 연동: 일치 항목에 CWE가 있으면 해당 방법론 skill을 안내.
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
// search_vulns와의 역할 분담:
//   - search_vulns는 **컴포넌트**별로 조회('이것은 nginx'임을 아는 상태에서 nginx에 어떤 취약점이 있는지 질문);
//   - 이 도구는 **시간** 기준으로 조회하므로(「최근 7일 동안 어떤 고위험 이슈가 있었나」 질문), 미리 알 필요가 없습니다
//     컴포넌트 이름 또는 CVE 번호.
//
// 왜 필요한가(2026-10-22 조사): worker가 자산 하나를 스캔한 뒤, 자산 지문은 흔히
// 'PHP/8.1.2' 같은 형식이면 PHP를 조회해야 함은 알지만 **방금 무엇이 나왔는지는 모릅니다**—그리고 고위험
// 취약점의 가치 창은 공개된 직후 며칠입니다. 이 도구가 있으면 컴포넌트를 스캔하자마자 바로 물어볼 수 있습니다
// 「최근 PHP에 어떤 고위험 취약점이 생겼나」.
//
// version_undetermined=true는 NVD가 아직 영향을 받는 버전 범위를 채우지 않았음을 의미합니다——이는 **대상이라는 뜻은 아닙니다
// 버전은 영향을 받지 않습니다**, 오히려 우선적으로 볼 가치가 있습니다(방금 공개된 고위험은 보통 아직 버전 범위가 보완되지 않았습니다).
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

// nucleiSeverityRE는 severity 매개변수 형태를 제한하여 임의 텍스트가 명령줄에 결합되지 않도록 합니다.
var nucleiSeverityRE = regexp.MustCompile(`^(?i)(critical|high|medium|low|info)(,(critical|high|medium|low|info))*$`)

// shellJoinArgs는 argv의 각 항목을 작은따옴표로 감싸 shell에 넘길 수 있는 명령줄로 조립합니다.
// strings.Join을 바로 쓸 수 없음: target 안의 & ; $() 백틱은 shell이 해석하기 때문
// (실측 https://t/api?id=1&x=2 은 &를 백그라운드 기호로 취급해 스캔이 절반만 실행됩니다).
func shellJoinArgs(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		out = append(out, quoteShell(a))
	}
	return strings.Join(out, " ")
}

// nucleiScanArgs는 도구 입력 인자와 현재 이그레스 프록시를 vulnintel.ScanArgs로 매핑한다.
// 출구는 이 한 곳에서만 배선됨: egressProxy는 SetEgressProxy로 주입됨(worker/planner/mainagent
// 세 곳의 조립), Bash의 HTTP(S)_PROXY와 같은 출처입니다. 별도 함수로 만든 것은 nuclei 없이, PG 없이도 단언할 수 있게 하기 위함입니다.
func (t *ToolSet) nucleiScanArgs(target, cveID, severity string) vulnintel.ScanArgs {
	return vulnintel.ScanArgs{
		Target:       target,
		CVEID:        cveID,
		Severity:     severity,
		TimeoutTotal: 10 * time.Minute,
		Proxy:        t.egressProxy,
		// 리소스 자동 적응(기본 비활성): 용량이 작으면 계획대로 속도 저하; 미활성화 시 0, 추가하지 않음
		// -rate-limit, 명령은 업그레이드 전과 동일합니다. 150은 nuclei의 일반적인 기본 수준입니다.
		RateLimit: resource.NucleiRateLimit(150),
	}
}

// nucleiBashCommand는 ScanArgs를 Bash에 바로 전달할 수 있는 명령 문자열로 변환합니다: 각 인자를 작은따옴표로 감쌉니다,
// GNU timeout이 있고 Windows가 아닐 때 총 타임아웃을 한 겹 더 감쌉니다. 분리한 이유: 콜백 앞에 바이너리와
// 입력 인자 검증: 단위 테스트로는 -proxy의 주입과 따옴표를 커버하지 못해, 이전에는 수동 확인에만 의존했습니다.
func nucleiBashCommand(templatesDir string, a vulnintel.ScanArgs) (string, error) {
	cmd, cancel, err := vulnintel.BuildNucleiCmd(context.Background(), templatesDir, a)
	if err != nil {
		return "", err
	}
	defer cancel()
	run := shellJoinArgs(cmd.Args)
	// 총 타임아웃: GNU timeout이 있으면 한 겹 감쌈(Linux 프로덕션 기본 있음), 없으면 Bash 도구 자체 타임아웃에 의존.
	// 초 수는 TimeoutTotal에서 도출되며, BuildNucleiCmd와 EffectiveTimeout의 0→10m /
	// >30m→30m 클램프, 두 곳의 규칙 드리프트 방지; BuildNucleiCmd의 context 타임아웃은 절대 실행되지 않음,
	// 실제 상한은 여기에 있습니다.
	if tp, terr := exec.LookPath("timeout"); terr == nil && runtime.GOOS != "windows" {
		secs := int(vulnintel.EffectiveTimeout(a.TimeoutTotal) / time.Second)
		run = quoteShell(tp) + " " + strconv.Itoa(secs) + " " + run
	}
	return run, nil
}

// nucleiEgressNote는 이그레스 프록시가 구성된 경우 문제 해결 힌트 한 줄을 앞에 붙입니다: -silent에서는 이그레스가 막히면 빈 값만 남을 수 있습니다
// stdout, 그리고 note가 빈 출력을 '일치 없음'으로 해석하므로, 경고하지 않으면 출구 장애를 대상에 취약점이 없는 것으로 읽게 됩니다.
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
			// target/severity는 모델에서 옵니다(대상 응답에 의해 2차 주입될 수 있음): 먼저 의미 검증을 수행하고,
			// shell 명령을 조립할 때 각 인수를 작은따옴표로 하나씩 감싸 &/;/$()가 명령 의미를 바꾸지 않게 합니다.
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

// netContext는 현재 실행 환경의 네트워크 컨텍스트(네트워크 인터페이스/라우팅/사용자 구성의 콜백 정보)를 출력,
// reverse shell / bind shell / MSF의 LHOST/LPORT 결정에 사용됩니다.
// 의도적으로 ip 명령을 exec하지 않고(이미지에 iproute2가 있다고 보장되지 않음), Go 네이티브 열거를 사용한다.
//
// 설명: 배포 형태에 따라 두 세트로 나뉩니다. 바이너리 배포 시 로컬 NIC가 곧 사용 가능한 주소이므로 내부망 침투에 바로 사용합니다;
// 컨테이너 배포 시 로컬 IP는 컨테이너 내부 네트워크 주소이므로 대상이 연결해 들어올 가능성이 낮습니다. 호스트/공인 접근 가능 주소를 사용해야 합니다.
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
