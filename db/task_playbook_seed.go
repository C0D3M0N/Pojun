package db

import (
	"errors"
	"fmt"
)

// 내장 작업 템플릿(v0.4.60, PentestAgent Playbook 아이디어): 검증된 작업 목표 구조를
// (내부 워크플로 분해 + 경계 규율 — 정부·기업/공공기관 Web 사이트에서 실측 튜닝한 goal 형식)
// 프리셋 Playbook으로 만들어 작업 생성 시 원클릭으로 적용하고, 빈 목표를 대체합니다.
//
// 시드 정책은 차단 규칙과 같은 방식: settings flag에 배치를 기록하고, 이미 삽입했으면 건너뛴다; 사용자의 후속 삭제/수정
// 부활되지 않습니다. intercept_rules를 비워 두세요—Playbook은 대상 구조만 관리하고, 작업 제약은 scope가 결정합니다.

type builtinTaskPlaybook struct {
	name        string
	description string
	goal        string
}

var builtinTaskPlaybooks = []builtinTaskPlaybook{
	{
		name:        "Playbook: Web 전체 프로세스 침투(병원/정부·기업 사이트)",
		description: "적용: 단일 도메인 또는 소수 도메인의 Web 시스템(인가 사이트+지정 엔트리). 순차 5단계: 자산 발견→비인가 영역 탐지→비즈니스 경로 테스트→검증 및 증거 확보→보고서 작성. 정부·기업/공공기관 Web 사이트 실측 튜닝의 목표 구조.",
		goal: `「{{目标名称}}」 인가 대상에 대해 전체 침투 테스트를 수행하고, 재현 가능한 취약점 보고서를 산출한다. **하나의 목표 집합 내부에서 의존성에 따라 엄격히 직렬로 진행한다: 자산 발견→서비스 식별→취약점 탐지→검증→보고서 작성, 단계를 건너뛰지 않고 중복 스캔하지 않는다.**

【인가 범위】
- 인가 유형: 사용자 인가 침투 테스트(작업 설명의 범위 설명에 따라 수행; 범위 외 자산은 소유권 확인 기록만 하고 테스트하지 않는다).
- 지정 진입점: 작업 설명에 제시된 URL/호스트를 기준으로 하며, 전부 필수 테스트한다.
- IP 자산: 인증서/등록/ASN으로 대상 주체 소유임을 증명할 수 있는 서비스만 포함한다; 동일 IP/동일 서브넷에서 제3자 소유가 명확한 업무는 확장 테스트할 수 없다.

【내부 워크플로(직렬, 스스로 분해·계획)】
1. 자산 발견 및 식별: DNS/서브도메인/인증서 투명성/포트 및 서비스 식별/HTTP 핑거프린트/디렉터리 및 인터페이스 발견/프런트엔드 JS 하드코딩 인터페이스 및 키(SPA 사이트는 반드시 js_audit를 실행해 sourcemap 유출 확인);
2. 미인가 노출면 취약점 탐지: 정보 유출(.git/.env/백업/Swagger/Actuator/phpinfo/디렉터리 순회/소스코드 유출), 미인가 접근, 인증 누락, CORS 설정, 오류 정보 유출, 알려진 컴포넌트 CVE(먼저 핑거프린트로 확인한 뒤 검증);
3. 업무 체인 테스트: 로그인/재설정/재바인딩 체인, 결제/쿠폰/포인트 로직, IDOR 및 대량 할당——"타인 데이터를 읽을 수 있음"까지만 검증하고, 업무 데이터 대량 수집은 금지한다;
4. 검증 및 증거 보존: 각 취약점마다 최소 재현 가능 요청과 응답(curl 명령+핵심 출력)을 제시하고, HTTP 취약점은 실제 트래픽 ID를 보존해 바인딩한다; 심각도는 증거에 따라 엄격히 등급화한다(L3에서만 high/critical 보고, L2는 최대 medium);
5. 보고서 작성: 항목별로 등록하고 상세 보고서를 작성한다(개요/영향/재현 단계/증거/수정 권고), 마지막으로 자산 목록, 취약점 목록(위험도 순 정렬), 수정 우선순위를 출력한다.

【경계】
- 프로덕션 환경은 읽기 전용/최소 검증; 가용성 훼손 금지, 업무 데이터 삭제·수정 금지, 대량 가입 금지;
- 민감 데이터는 필요한 만큼만; 응답 없음 또는 강한 WAF 차단은 기록 후 다음 대상으로 전환하고, 반복 강행하지 않는다.`,
	},
	{
		name:        "Playbook: 내부망 도메인 침투(거점 확보 후 도메인으로 확장)",
		description: "적용: 외부망 거점 또는 도메인 내 접근성(VPN/사내망)이 이미 있는 경우. 절차: 거점 안정화→로컬 권한 상승→자격 증명 수집→횡적 이동→도메인 내 특수 작업(Kerberoast/DCSync/ADCS)→데이터 획득 증명. 각 단계 증거 확보, 횡적 이동은 소유가 증명된 대역만 공격.",
		goal: `내부 네트워크 도달성을 기점으로 도메인 침투 테스트를 완료하고, 공격 경로 보고서를 산출한다.**순차 진행: 거점→권한 상승→자격 증명→횡적 이동→도메인 특화→데이터 증명, 각 단계에서 먼저 사실을 기록한 뒤 다음 단계로 진행한다.**

【권한 범위】
- 작업 설명에 제시된 내부 네트워크 대역/점프 호스트를 경계로 삼는다; 소유가 입증되지 않은 호스트로는 횡적 이동하지 않는다.

【내부 워크플로】
1. 거점 안정화 및 정보 수집: 신원/권한/네트워크 위치/방어 표면(EDR/백신/외부 통신 제한), 초기 접근 fact를 기록;
2. 로컬 권한 상승: sudo -l/SUID/크론 작업/서비스 구성(Linux), whoami /priv/따옴표 없는 경로/저장된 자격 증명(Windows) → search_vulns로 커널/구성 요소 권한 상승 CVE 조회;
3. 자격 증명 수집: 구성 파일/SSH 개인 키/명령 기록/LSASS/SAM/DPAPI/GPP — 자격 증명 전문을 fact에 기록(축약·마스킹 없이), 각 그룹별로 사용 가능성 검증;
4. 횡적 이동: 자격 증명으로 SSH/RDP/SMB/WinRM 직접 연결 → impacket 계열(psexec/wmiexec/secretsdump) → 터널(chisel/ligolo) → 입증된 대역으로 범위를 좁혀 스캔;
5. 도메인 내 특화: 도메인 열거 → Kerberoast/AS-REP → 위임 → ADCS(certipy find -vulnerable) → DCSync(권한 필요, 최소 집합만 내보냄);
6. 데이터 획득 증명: 대상 데이터는 최소 샘플만 읽기 전용으로 조회하고, save_evidence로 증거를 남기며, 트래픽을 바인딩한다.

【경계】
- 도메인 컨트롤러와 운영 호스트에는 쓰기 작업을 하지 않는다; 자격 증명 스프레이는 먼저 잠금 정책을 확인하고 최대 2-3회만 수행한다;
- 권한 유지는 타당성 시연만 수행(fact에 기록)하고 실제 배포하지 않는다;
- EDR/정책에 의해 차단됨 → 차단 형태와 전제 조건을 기록하고, 반복적으로 무리하게 시도하지 않는다.`,
	},
	{
		name:        "Playbook: APP 리버싱 + API 침투",
		description: "적용: 대상은 모바일 APP(APK/IPA) 및 백엔드 API. 절차: 정적 분석으로 인터페이스/키 추출→동적 패킷 캡처 보완→API 권한 우회/인젝션 테스트→클라이언트 취약점 검증(내보낸 컴포넌트/WebView/인증서 검증)→보고서.",
		goal: `「{{APP 名称与后端 API}}」에 대한 모바일 침투 테스트를 완료하고 취약점 보고서를 산출한다. **핵심 사고방식: 리버싱으로 열쇠를 얻고, 서버 측이야말로 주 전장이다.**

【권한 범위】
- APP 본체와 설명에 나열된 백엔드 도메인; 리버싱은 인터페이스와 자격 증명 발견에만 사용하며, 서버 측 테스트는 인가된 도메인만 공격한다.

【내부 워크플로】
1. 정적 분석: apktool/jadx 디컴파일 → 모든 인터페이스, baseURL, 서명 알고리즘, 하드코딩된 AK/SK/token 추출(전문은 fact에 기록) → exported 컴포넌트/deep-link 목록 추출;
2. 동적 보완: 프록시 연결로 패킷 캡처(SSL 검증은 자체 테스트 패키지에만 우회 적용) → 정적 인터페이스와 실제 트래픽 차이 대조;
3. API 침투: 복원한 서명 알고리즘으로 백엔드 인터페이스 직접 호출 → 권한 우회(id 교체/token 교체)/미인가/인젝션/로직(api-security-testing 프로세스 대조) → 각 항목마다 최소 샘플로 증거 남기기;
4. 클라이언트 검증: exported 컴포넌트 시작 인자 인젝션, WebView 인젝션, allowBackup 내보내기, 인증서 검증 누락(자체 패키지 시연);
5. 보고서: 인터페이스 유출/하드코딩 자격 증명/권한 우회 데이터 읽기/컴포넌트 노출을 항목별로 등록하고, 리버싱 증거와 인터페이스 재현을 첨부.

【경계】
- 인가 외 APP는 리버싱/테스트하지 않음; 테스트 외 목적으로 유료 및 저작권 보호를 우회하지 않음;
- 사용자 프라이버시와 관련된 인터페이스는 한 건만 읽을 수 있음을 증명하고 일괄 수집하지 않음.`,
	},
	{
		name:        "Playbook: 순수 정찰·자산 목록화(심층 익스플로잇 없음)",
		description: "적용: 자산 인벤토리와 노출면 점검만 수행(예: 고객이 자산 목록만 원하는 경우), 또는 대범위 승인의 1단계. 산출물: 자산 목록+핑거프린트+노출면 위험 목록, 익스플로잇 검증은 하지 않음.",
		goal: `「{{目标域名/IP 范围}}」에 대해 자산 인벤토리를 완료하고 자산 목록과 노출면 위험 목록을 산출한다. **이 작업은 정찰만 하고 악용하지 않는다**: 취약점 악용, 브루트포스, 디렉터리 브루트포스를 하지 않고 존재성과 지문 확인만 한다.

【내부 워크플로】
1 소유권 확인: 등록/인증서/whois/ASN, 항목별 소유권 증거 기록;
2 자산 발견: 서브도메인 열거(수동 우선)/포트 서비스 식별/HTTP 지문——http_probe 일괄 활성 확인;
3 노출면 표기: 관리 백오피스 노출, 디버그 엔드포인트(Swagger/Actuator/Druid), 만료 컴포넌트 버전, 기본 페이지, 익명 접근 가능 서비스——「존재+지문」만 기록하고 깊이 들어가지 않음;
4 DB 등록: 모든 자산 insert_assets 및 기업 귀속; 각 유형별 노출면 위험 요약 제시.

【산출】
- 자산 목록(도메인/IP/포트/서비스/지문); 노출면 위험 목록(위험 순 정렬, 증거 스크린샷 첨부); 소유권 의심 항목 목록(기록하고 테스트하지 않음).`,
	},
}

// v0.4.99: 두 번째 내장 Playbook 배치. 독립 flag, 기존 DB task_playbooks_v1=done은 실행되지 않습니다
// 이 배치를 영구적으로 보이지 않게 한다(이는 첫 번째 seed 설계의 알려진 마이그레이션 함정이다).
var builtinTaskPlaybooksV2 = []builtinTaskPlaybook{
	{
		name:        "Playbook: 위챗 미니프로그램 침투(패키지→인터페이스→권한 우회→클라우드 개발)",
		description: "적용: 사용자가 wxapkg/zip을 업로드하거나 미니 프로그램 AppID를 제공하면 해당 대상의 보안 테스트를 수행합니다. 절차: 안전한 언패킹→인터페이스/키/클라우드 환경 정적 추출→로그인 상태 및 권한 우회→클라우드 개발/결제/개방 기능→증거 및 보고서.",
		goal: `「{{小程序名称/AppID}}」에 대해 위챗 미니프로그램 침투 테스트를 완료하고, 재현 가능한 취약점 보고서를 산출한다. **핵심 사고: 패키지는 진입점이고, 백엔드가 진짜 주 전장이다.**

【내부 워크플로】
1. 입력 및 자산: uploads 아래의 .wxapkg/.zip/디렉터리를 찾아 AppID를 추출한다(wx+16 hex; wxid를 사용하지 말 것); insert_assets(type=app, bundle_id=<AppID>, app_name=<이름>).
2. 언패킹: Skill("mini-program")을 로드하고 ${SKILL_DIR}/scripts/miniapp_unpack.sh --in <패키지> --out <taskRoot>/miniapp --appid <AppID>를 실행한다; 산출물 source/는 품질 점수가 가장 높은 것이며, manifest.json에는 패키지 해시/도구/품질 점수가 기록된다. 품질이 partial일 때는 표시하고 동적 검증으로 보완한다.
3. 정적 감사: miniapp_audit(dir=<taskRoot>/miniapp/<AppID>/source, appid=<AppID>)를 호출한다; endpoints를 일괄로 insert_assets(type=endpoint)하고, secrets는 전문을 record_fact한다(보고서에서 마스킹). 클라우드 env/함수/컬렉션은 별도로 기록한다.
4. 라우팅 및 고가치 페이지: app.json/app-config.json을 읽고 메인 패키지/서브패키지/플러그인 페이지를 나열한다; 로그인/결제/주문/주소/회원/업로드 페이지를 표시한다.
5. 동적 검증(대상에 접근 가능할 때):
   - 패킷 캡처: skill references/02에 따라 PC 위챗 Proxifier/에뮬레이터 프록시를 구성한다; 또는 사용자가 제공한 요청 샘플을 가져온다.
   - 로그인 상태: session_login으로 A/B 이중 신원을 생성한다; 각 민감 인터페이스에 대해 미인증/수평/수직 권한 상승 매트릭스를 실행한다(token 없음, 빈 token, A→B, 일반→관리, 만료/위조 token).
   - 클라우드 개발: references/04에 따라 클라우드 함수 인증, DB/스토리지 규칙, 환경 공유, 미로그인 모드를 테스트한다.
   - 결제/개방 능력: references/05에 따라 항목별로 진행한다; 테스트 판매자/샌드박스/최소 금액만 사용한다.
6. 증거: 각 후보 취약점마다 save_evidence한다(소스 file:line, 요청 응답, 재현 명령); high/critical은 evidence_check를 통과시킨다.
7. 보고서: report_finding한다(AppID + 페이지 경로 + 인터페이스 + 요청 응답 + 영향 + 수정); 자산 목록, 인터페이스 목록, 취약점 목록(위험도 정렬), 수정 우선순위를 출력한다.
8. 재테스트: 수정 후 finding retest 절차에 따라 재테스트한다.`,
	},
}

// seedBuiltinTaskPlaybooksV2는 두 번째 내장 템플릿 배치를 삽입(독립 배치 flag).
func (d *DB) seedBuiltinTaskPlaybooksV2() error {
	const flag = "task_playbooks_v2"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	for _, pb := range builtinTaskPlaybooksV2 {
		in := TaskTemplateInput{
			Name:        pb.name,
			Description: pb.description,
			Goal:        pb.goal,
		}
		if _, err := d.CreateTaskTemplate(in); err != nil {
			if errors.Is(err, ErrTaskTemplateNameConflict) {
				continue
			}
			return fmt.Errorf("playbook v2 %q: %w", pb.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}

// seedBuiltinTaskPlaybooks는 내장 작업 템플릿을 시드함(PentestAgent Playbook 사상 구현).
// settings flag는 배치를 기록하고, 삽입 이력이 있으면 건너뜁니다——사용자가 이후 삭제/수정해도 되살아나지 않습니다.
func (d *DB) seedBuiltinTaskPlaybooks() error {
	const flag = "task_playbooks_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	for _, pb := range builtinTaskPlaybooks {
		in := TaskTemplateInput{
			Name:        pb.name,
			Description: pb.description,
			Goal:        pb.goal,
		}
		if _, err := d.CreateTaskTemplate(in); err != nil {
			// 같은 이름의 템플릿이 이미 있으면 = 건너뜀(사용자가 내용을 수정했을 수 있어 시드는 덮어쓰지 않음); 나머지는 있는 그대로 반환.
			if errors.Is(err, ErrTaskTemplateNameConflict) {
				continue
			}
			return fmt.Errorf("playbook %q: %w", pb.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}
