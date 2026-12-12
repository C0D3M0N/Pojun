package agent

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chu0119/pojun/agent/validators"
)

// brandTokens는 **target-facing 산출물**에 나타나면 안 되는 플랫폼/기능 식별자입니다.
//
// 이 가드가 필요한 이유: 이 문자열들은 로그도 내부 주석도 아닙니다—대상에게 보내질
// HTTP 요청(SSRF 파라미터 값, multipart boundary, 업로드 본문), 대상 업무 DB에 기록하는 테스트
// 객체 이름이나 agent가 가진 스크립트로 남아 모델이 후속 명령에 그대로 옮겨 적게 된다. 고객 측 블루팀은 이것을
// 공격자의 시그니처로, 본 제품을 가리키는 가짜 IoC를 생성합니다.
//
// 범위는 의도적으로 target-facing 및 모델에 보이는 산출물로 제한하며, **저장소 전체를 스캔하지 않음**: 로그, 오류 문구,
// CLI 이름, 보고서 내보내기, GitHub/GHSA 등 제3자에게 보내는 UA는 포함되지 않음—그런 것들은 도달하지 못하거나
// 대상이거나, 스스로 신원을 밝히는 것이 오히려 정상이고 유익합니다. 잘못 보고하는 lint는 결국 반드시 꺼지게 됩니다.
var brandTokens = []string{"pojun", "破军", "spa-api-recon"}

func assertNoBrand(t *testing.T, what, body string) {
	t.Helper()
	low := strings.ToLower(body)
	for _, tok := range brandTokens {
		if strings.Contains(low, strings.ToLower(tok)) {
			t.Fatalf("%s 含平台/能力标识 %q —— 它会随请求或脚本到达目标侧", what, tok)
		}
	}
}

// PoC 스캐폴드의 템플릿 본문은 대상에 보내는 요청에 그대로 들어갑니다:
// SSRF의 파라미터 값, 업로드 요청의 multipart boundary, 대상 디스크에 기록되는 파일 본문.
func TestPocScaffoldHasNoBrand(t *testing.T) {
	assertNoBrand(t, "pocCommon", pocCommon)
	if len(pocTemplates) == 0 {
		t.Fatal("pocTemplates 为空，这条守卫失去意义")
	}
	for class, body := range pocTemplates {
		assertNoBrand(t, "pocTemplates["+class+"]", body)
	}
}

// 디스크에 기록된 스크립트 본문이 agent의 작업 디렉터리에 나타나며, 반환값은 경로와 명령을 그대로 모델에 전달합니다.
func TestGeneratedScriptsHaveNoBrand(t *testing.T) {
	assertNoBrand(t, "httpProbeScript", httpProbeScript)
	assertNoBrand(t, "jsAuditScript", jsAuditScript)
	assertNoBrand(t, "contractScriptSource", contractScriptSource)
	assertNoBrand(t, "diffScriptSource", diffScriptSource)
}

// 스크립트 파일명도 도구 반환값에 그대로 표시됩니다.
func TestGeneratedScriptNamesHaveNoBrand(t *testing.T) {
	names := []string{probeScriptName, jsAuditScriptName, contractScriptName, diffScriptName}
	for _, name := range names {
		assertNoBrand(t, "script name "+name, name)
	}
}

// 코드에 내장되어 매 라운드 agent 시스템 프롬프트에 추가되는 단락.
//
// 이것들은 대상에 전송되는 바이트는 아니지만, 모델의 글쓰기 소재입니다: 문단에 반복 등장하는 브랜드 단어,
// 모델이 자연스럽게 페이로드에 재사용합니다. 공급을 줄이는 것이 사후 차단보다 안정적입니다.
func TestInjectedPromptFragmentsHaveNoBrand(t *testing.T) {
	frags := map[string]string{
		"engagementFraming":             engagementFraming,
		"impactVerificationGuidance":    impactVerificationGuidance,
		"impactOrchestrationGuidance":   impactOrchestrationGuidance,
		"srcReportAnnex":                srcReportAnnex,
		"srcTaskBookGuidance":           srcTaskBookGuidance,
		"goalsVerificationTail":         goalsVerificationTail,
		"scannerFirstGuidance":          scannerFirstGuidance,
		"skillRoutingGuidance":          skillRoutingGuidance,
		"coverageMatrixPlannerGuidance": coverageMatrixPlannerGuidance,
		"scopeVerifyPlannerGuidance":    scopeVerifyPlannerGuidance,
		"execFaceWorkerGuidance":        execFaceWorkerGuidance,
		"execFacePlannerGuidance":       execFacePlannerGuidance,
	}
	for name, body := range frags {
		if strings.TrimSpace(body) == "" {
			t.Fatalf("%s 为空，守卫失去意义", name)
		}
		assertNoBrand(t, name, body)
	}
}

// 스킬 스크립트는 스킬과 함께 agent의 작업 디렉터리로 배포되며, 모델이 이를 직접 실행합니다;
// 내부의 UA 등 리터럴이 대상 측 액세스 로그에 나타납니다.
func TestSkillScriptsHaveNoBrand(t *testing.T) {
	files, err := filepath.Glob("../skills/*/scripts/*.py")
	if err != nil {
		t.Fatalf("glob: %v", err)
	}
	if len(files) == 0 {
		t.Skip("没有技能脚本，跳过")
	}
	for _, f := range files {
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatalf("读取 %s: %v", f, err)
		}
		assertNoBrand(t, f, string(b))
	}
}

// 도구 설명은 모델의 글쓰기 소재(system prompt 구성 요소)입니다——설명에 포함된 브랜드 단어는
// 모델이 페이로드에 그대로 재사용함. worker의 전체 등록 도구 Description 어서션을 열거.
func TestToolDescriptionsHaveNoBrand(t *testing.T) {
	ts := &ToolSet{}
	for _, tool := range ts.WorkerTools() {
		assertNoBrand(t, "tool desc "+tool.Name(), tool.Description())
	}
}

// 스킬 방법론 markdown(SKILL.md와 references/*.md)은 모델이 읽을 수 있는 자료입니다—
// 스킬 스크립트와 동등한 유출 표면입니다.
func TestSkillMarkdownHaveNoBrand(t *testing.T) {
	patterns := []string{
		"../skills/*/SKILL.md",
		"../skills/*/references/*.md",
	}
	total := 0
	for _, pattern := range patterns {
		files, err := filepath.Glob(pattern)
		if err != nil {
			t.Fatalf("glob %s: %v", pattern, err)
		}
		for _, f := range files {
			total++
			b, err := os.ReadFile(f)
			if err != nil {
				t.Fatalf("读取 %s: %v", f, err)
			}
			assertNoBrand(t, f, string(b))
		}
	}
	if total < 40 {
		t.Fatalf("技能 md 覆盖数异常（%d），glob 失效？", total)
	}
}

// validators 프로브 페이로드는 파라미터 값으로 대상에 직접 전송된다(URL 파라미터 값/프로브 페이지 내용)——
// 플랫폼 식별자를 포함해서는 안 됩니다.
func TestValidatorsProbesHaveNoBrand(t *testing.T) {
	res := validators.RunRCE(context.Background(), http.DefaultClient, "http://t.invalid/a?q=1", "q", validators.NewToken())
	for _, p := range res.Probes {
		assertNoBrand(t, "rce probe "+p.Name, p.Injected)
	}
	res = validators.RunXSS(context.Background(), http.DefaultClient, "http://t.invalid/a?q=1", "q", validators.NewToken())
	for _, p := range res.Probes {
		assertNoBrand(t, "xss probe "+p.Name, p.Injected)
	}
	res = validators.RunSSRF(context.Background(), http.DefaultClient, "http://t.invalid/a?q=1", "q", validators.NewToken(), validators.SSRFOOB{})
	for _, p := range res.Probes {
		assertNoBrand(t, "ssrf probe "+p.Name, p.Injected)
	}
}
