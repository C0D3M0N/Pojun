package agent

import (
	"regexp"
	"strings"
	"testing"
)

// OPSEC P0-3 게이트키핑(docs/OPSEC흔적거버넌스조사-2026-11-19.md):
// sqlmap/ffuf/gobuster/nuclei의 기본 UA는 모두 OWASP CRS 913(scanners-user-agents.data)에 들어갑니다,
// PL1 베이스라인에서 즉시 차단됩니다. 하드 테일의 명령 템플릿은 반드시 플랫폼 통합 UA + 타이밍 수렴 파라미터를 명시적으로 포함해야 합니다——
// 여기서 「템플릿에 원시 도구 호출 없음」을 회귀 단언으로 고정해, 이후 문구 수정 시 조용한 회귀를 방지합니다.

func TestScannerGuidanceInjectsPlatformUA(t *testing.T) {
	if !strings.Contains(scannerFirstGuidance, DefaultTargetUserAgent) {
		t.Fatal("scannerFirstGuidance 必须内嵌平台统一 UA（与 http_request 默认同源）")
	}
	if !strings.Contains(toolOpsecGuidance, DefaultTargetUserAgent) {
		t.Fatal("toolOpsecGuidance 必须内嵌平台统一 UA")
	}
}

// TestScannerGuidanceNoBareToolCalls: 각 sqlmap 명령은 반드시 --user-agent와
// 기본은 단일 스레드; ffuf/gobuster/nuclei는 반드시 UA 오버라이드를 사용해야 합니다.
func TestScannerGuidanceNoBareToolCalls(t *testing.T) {
	// guidance에서 모든 sqlmap 명령 구간(백틱 안의 명령)을 추출합니다.
	cmds := backtickedCommands(scannerFirstGuidance)
	var sqlmaps []string
	for _, c := range cmds {
		if strings.HasPrefix(strings.TrimSpace(c), "sqlmap ") {
			sqlmaps = append(sqlmaps, c)
		}
	}
	if len(sqlmaps) == 0 {
		t.Fatal("scannerFirstGuidance 应包含 sqlmap 命令模板")
	}
	for _, c := range sqlmaps {
		if !strings.Contains(c, `--user-agent="`) {
			t.Fatalf("sqlmap 模板缺 --user-agent（CRS 913 会按默认 UA 拦截）: %s", c)
		}
		if !strings.Contains(c, "--threads=1") {
			t.Fatalf("sqlmap 模板缺单线程默认（--threads=1）: %s", c)
		}
		// 내부 버전 실측(v0.10.16): --delay=1은 blind SQLi를 시간 단위로 끌어갑니다,
		// 템플릿은 필수로 강제하지 말 것; 속도 향상/저속 스캔의 절충은 반드시 글로 설명해야 한다.
		if strings.Contains(c, "--delay=") {
			t.Fatalf("sqlmap 命令模板不得硬性注入 --delay（blind 注入取数被成倍拖长）: %s", c)
		}
	}
	for _, tool := range []string{"ffuf", "nuclei"} {
		var found bool
		for _, c := range cmds {
			if strings.HasPrefix(strings.TrimSpace(c), tool+" ") {
				found = true
				if !strings.Contains(c, "User-Agent") {
					t.Fatalf("%s 模板缺 UA 覆盖: %s", tool, c)
				}
			}
		}
		if !found {
			t.Fatalf("scannerFirstGuidance 应包含 %s 命令模板", tool)
		}
	}
	var gobuster string
	for _, c := range cmds {
		if strings.HasPrefix(strings.TrimSpace(c), "gobuster ") {
			gobuster = c
		}
	}
	if gobuster == "" {
		t.Fatal("scannerFirstGuidance 应包含 gobuster 命令模板")
	}
	if !strings.Contains(gobuster, `-a "`) {
		t.Fatalf("gobuster 模板缺 -a UA 覆盖: %s", gobuster)
	}
	if !strings.Contains(gobuster, "--randomized") {
		t.Fatalf("gobuster 模板缺字典乱序（--randomized，防固定序列行为指纹）: %s", gobuster)
	}
}

// TestToolOpsecGuidanceCoversCRS913Family: dalfox/nmap의 UA 주입 기준은 반드시 꼬리에 있어야 합니다,
// 또한 '명시적으로 하지 않음' 세 가지 레드라인(요청별 랜덤 UA / tamper 체인 / -D 미끼)은 선언을 유지해야 합니다.
func TestToolOpsecGuidanceCoversCRS913Family(t *testing.T) {
	for _, want := range []string{"dalfox", "nmap", "--script-args http.useragent"} {
		if !strings.Contains(toolOpsecGuidance, want) {
			t.Fatalf("toolOpsecGuidance 缺 %s 口径", want)
		}
	}
	for _, want := range []string{"每请求随机 UA", "tamper", "-D"} {
		if !strings.Contains(toolOpsecGuidance, want) {
			t.Fatalf("toolOpsecGuidance 缺「明确不做」声明 %q", want)
		}
	}
	// 우선순위 선언: 스킬 references의 예시 템플릿이 이 꼬리말과 충돌하면 이 꼬리말을 기준으로 합니다.
	if !strings.Contains(skillRoutingGuidance+toolOpsecGuidance, "优先级高于技能内模板") {
		t.Fatal("缺「优先级高于技能内模板」声明（技能示例多为裸调用，会被 CRS 913 拦）")
	}
}

// OPSEC P0-4 게이트: 페이로드 계층 위생.

// TestSSRFTemplateBansPublicOastDomains: SSRF 스켈레톤은 플랫폼이 리스너로 다시 연결하도록 유도해야 하며,
// 그리고 공용 콜백 도메인(webhook.site/interact.sh는 공개 지문)을 명시적으로 금지한다.
func TestSSRFTemplateBansPublicOastDomains(t *testing.T) {
	tpl := pocTemplates["ssrf"]
	if !strings.Contains(tpl, "listener_start") {
		t.Fatal("ssrf 模板必须引导用平台回连监听器（listener_start）")
	}
	for _, banned := range []string{"webhook.site", "interact.sh", "oast."} {
		if !strings.Contains(tpl, banned) {
			t.Fatalf("ssrf 模板必须点名禁用公共回连域名 %q", banned)
		}
	}
}

// TestDefaultScriptNameNotCorrelatable: 기본 파일명에는 타임스탬프가 없음——작업 간 타임스탬프
// 패턴은 외부에서 연관될 수 있음(OPSEC P0-4); 무작위 세그먼트 + 클래스 접두사.
func TestDefaultScriptNameNotCorrelatable(t *testing.T) {
	pattern := regexp.MustCompile(`^[a-z]+-[0-9a-f]{6}\.py$`)
	seen := map[string]bool{}
	for i := 0; i < 8; i++ {
		name := defaultScriptName("sqli")
		if !pattern.MatchString(name) {
			t.Fatalf("默认文件名 %q 不符合 <class>-<6位随机段>.py 口径", name)
		}
		seen[name] = true
	}
	if len(seen) < 6 {
		t.Fatalf("随机段熵不足，8 次只出现 %d 个不同名字", len(seen))
	}
}

// TestPocCommonHasOutputHygiene: 출력 위생과 중립적 명명 규율은 스크립트 본문을 따라야 합니다
// (모델이 스켈레톤을 수정할 때 볼 수 있음).
func TestPocCommonHasOutputHygiene(t *testing.T) {
	for _, want := range []string{"<sandbox>", "输出卫生", "中性命名"} {
		if !strings.Contains(pocCommon, want) {
			t.Fatalf("pocCommon 缺输出卫生口径 %q", want)
		}
	}
}

// backtickedCommands는 텍스트에서 백틱으로 감싼 명령 세그먼트를 추출합니다(ops_tails 템플릿의 명령은 모두 백틱 안에 작성됩니다).
func backtickedCommands(s string) []string {
	var out []string
	for {
		i := strings.Index(s, "`")
		if i < 0 {
			return out
		}
		s = s[i+1:]
		j := strings.Index(s, "`")
		if j < 0 {
			return out
		}
		out = append(out, s[:j])
		s = s[j+1:]
	}
}

// ── 스캔 산출물 수정(#129 / 내부 버전 v0.10.16 교훈 전파) 게이트 ──

// TestForegroundTimeoutDiscipline: Bash 포그라운드 120초 × 30k 사전은 반드시 잘립니다—
// 하드 테일은 타임아웃 사실, job_start 백그라운드 실행 방식, 「작은 사전 우선」을 반드시 설명해야 합니다.
func TestForegroundTimeoutDiscipline(t *testing.T) {
	for _, want := range []string{"120 秒", "job_start", "小字典", "轮询到进程终态"} {
		if !strings.Contains(scannerFirstGuidance, want) {
			t.Fatalf("scannerFirstGuidance 缺前台超时纪律关键词 %q", want)
		}
	}
	// '타임아웃 잘림 ≠ 미검출'이 worker와 planner 양쪽 모두에 나타나야 합니다.
	if !strings.Contains(scannerFirstGuidance, "超时截断") {
		t.Fatal("worker 侧缺「超时截断不算结论」口径")
	}
	for _, want := range []string{"先核对", "退出码", "复核意图"} {
		if !strings.Contains(coverageMatrixPlannerGuidance, want) {
			t.Fatalf("planner 侧缺「无命中核对」纪律关键词 %q", want)
		}
	}
}

// TestFindingMustReportInIntent: 확인된 취약점은 반드시 이 인텐트에서 보고되어야 함(그렇지 않으면 방향이 완료로 판정되고,
// fact에만 존재하는 취약점이 유실됨——내부 버전 실측 교훈).
func TestFindingMustReportInIntent(t *testing.T) {
	if !strings.Contains(scannerFirstGuidance, "report_finding 成单") {
		t.Fatal("worker 缺「已确认漏洞必须本意图 report_finding 成单」纪律")
	}
}

// TestCoverageMatrixCapsBreadth: 커버리지 매트릭스 수렴 범위 — 동일 라운드 ≤2개 보완 카테고리, 깊이 우선.
func TestCoverageMatrixCapsBreadth(t *testing.T) {
	if !strings.Contains(coverageMatrixPlannerGuidance, "最多 2 条") {
		t.Fatal("planner 缺「同轮矩阵补类最多 2 条」上限")
	}
	if !strings.Contains(coverageMatrixPlannerGuidance, "纵深") {
		t.Fatal("planner 缺纵深优先口径")
	}
	// 과도한 조기 중단 방지: WAF/단일 실패/벡터 미변경 ≠ 전제 무효.
	for _, want := range []string{"WAF", "本质不同的"} {
		if !strings.Contains(coverageMatrixPlannerGuidance, want) {
			t.Fatalf("planner 缺「前提核对不过度早停」关键词 %q", want)
		}
	}
}
