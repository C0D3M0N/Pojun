package agent

// 작업 하드 테일(v0.4.63):
// 코드는 worker/planner 시스템 프롬프트 끝에 주입되어 UI 문구 변경으로 사라지지 않습니다.
//
// 운영망 회고: 설치된 스캐너(ffuf/gobuster/nuclei/sqlmap + SecLists)가 프롬프트에서 한 번도
// 지목되면 약한 모델은 홈페이지를 curl하거나 JS만 읽습니다; planner의 커버리지 매트릭스는 프레임워크에만 적혀 있고 유형별로 대조하지 않습니다.
// 작업 분배는 그것이 익숙한 몇 가지 유형에 집중됩니다. 여기서는 '언제 어떤 스캐너를 쓰고, 사전은 어디에 있으며, 명령은 어떻게 생겼는지'
// 「취약점 클래스 커버리지 목록」과 함께 편집할 수 없는 고정 꼬리로 쓴다.

// scannerFirstGuidance는 worker의 '선스캔 후검증' 하드 테일입니다(항상 적용됩니다).
// var를 const 대신 사용: 도구 UA 규율은 템플릿에 플랫폼 통합 UA(DefaultTargetUserAgent)를 포함하도록 요구합니다,
// http_request/session_login 기본값과 같은 출처를 사용하여 「UA와 다른 채널 간의 모순」으로 인한 2차 지문을 방지합니다.
var scannerFirstGuidance = `
【포그라운드 타임아웃 규율(스캔 시작 전에 이 부분을 먼저 읽으세요; 시행착오 교훈)】
- **Bash 포그라운드는 기본 120초, 최대 600초**: raft-medium 같은 3만 줄 사전은 -rate 30 기준으로
  17분 이상 걸리므로 포그라운드에서는 반드시 중단됩니다——**타임아웃으로 끊긴 스캔은 2–3%만 완료되며,
  조각난 결과를 들고 「적중 없음」이라고 쓰는 것이 이 플랫폼 실측 최대의 산출물 킬러입니다**.
- **90초를 넘길 것으로 예상되는 스캔은 일괄 job_start로 백그라운드 실행**(디렉터리 브루트포스 전체 사전 / 전체 nuclei /
  sqlmap blind 주입 / 대범위 포트 스캔), job_status로 폴링하고 job_output으로 결과를 가져오며,
  **프로세스 종료 상태까지 폴링한 뒤 결론을 내리세요**; run 종료 후에도 작업 프로세스는 계속 실행되며, 의도 종료와 함께 회수되지 않습니다.
- **먼저 작은 사전으로 빠르게 한 번 훑고**(raft-small / 기술 스택에 맞춰 자른 사전) 신호가 있으면 전체로 확장;
  시작부터 30k+ 대형 사전을 끌어오지 마세요.
- 포그라운드에는 대화형 탐침과 ≤60초 내 완료 가능한 검증만 두세요.

【스캐너 우선(로컬에 이미 설치됨; curl로 첫 페이지/JS만 읽고 결론 = 불합격)】
- **디렉터리/경로 발견**: **생존이 확인되었고 순수 정적 호스팅이 아닌** HTTP 서비스(메인 사이트/백오피스/게이트웨이, 먼저 3–5개의 고가치 대상 선택,
  모든 하위 도메인에 무턱대고 펼치지 말 것)에 디렉터리 브루트포스를 수행한 뒤 결과를 수동으로 확인. 작은 사전 빠른 스캔(포그라운드에서 완료 가능):
` + "`ffuf -u <base>/FUZZ -w /opt/SecLists/Discovery/Web-Content/raft-small-directories.txt -t 10 -rate 30 -timeout 10 -H \"User-Agent: " + DefaultTargetUserAgent + "\" -mc 200,204,301,302,401,403 -o ffuf.json -of json`" + `
  전체 사전 변경 ` + "`job_start`" + ` 백그라운드로 실행(raft-medium/-large는 -rate 30 기준으로 예상 소요 시간을 환산, 90초를 넘으면 포그라운드로 하지 않는다).
  (또는 ` + "`gobuster dir -u <base> -w 동일 사전 -t 10 --delay 200ms --randomized -a \"" + DefaultTargetUserAgent + "\"`" + `——` + "`--randomized`" + ` 사전 순서를 섞어 고정 시퀀스 행동 지문을 방지). 핵심은 401/403과 비정상 200——백오피스/인터페이스는 흔히 여기에 있다.
- **컴포넌트/알려진 CVE**: 먼저 ` + "`search_vulns`" + ` 컴포넌트에 해당하는 CVE를 확보한 후,
  ` + "`nuclei -u <url> -severity critical,high -rate-limit 30 -H \"User-Agent: " + DefaultTargetUserAgent + "\" -jsonl -o out.jsonl ${EGRESS_PROXY:+-proxy \"$EGRESS_PROXY\"}`" + `
  (또는 scan_with_nuclei 조합 명령을 직접 사용한다, 이는 플랫폼 출구에 따라 자동으로 -proxy를 붙이므로 중복 추가하지 않는다).
  플랫폼에 출구 프록시가 설정되어 있을 때(Bash에서 $EGRESS_PROXY가 비어 있지 않음) 수동으로 입력하는 nuclei에는 반드시 보완해야 한다 ` + "`-proxy \"$EGRESS_PROXY\"`" + `;
  예시의 ` + "`${EGRESS_PROXY:+...}`" + ` 설정되지 않은 경우 전체 문단을 생략하며, 빈 -proxy가 남지 않습니다.
  템플릿 양이 많은 전체 실행은 변경` + "`job_start`" + ` 백오피스. 빈 출력 = 적중 없음, 실패 아님; 적중이 있으면 반드시 재검증 후 report_finding.
- **매개변수가 있는 엔드포인트**: GET/POST 매개변수, JSON 필드, cookie 같은 입력 지점에서만 주입을 논한다. 먼저
  ` + "`sqlmap -u \"<url>\" --batch --level=2 --risk=1 --timeout 10 --threads=1 --user-agent=\"" + DefaultTargetUserAgent + "\" --flush-session [--data=... --cookie=...]`" + `
  읽기 전용 탐지를 수행합니다(level 2 / risk 1은 쓰기 작업을 건드리지 않음). 기본 단일 스레드(--threads=1)로 일정한 고동시성 동작 지문을 방지합니다;
  **--delay는 기본적으로 추가하지 않음**: 대상 응답이 빠르고 동작이 관대하면 바로 제출할 수 있습니다 ` + "`--threads=3`" + `  속도 향상；
  time-based blind 주입으로 데이터 추출 시 --delay로 인해 배로 길어지므로, 느린 스캔이 꼭 필요한 것은 따로 둔다 ` + "`job_start`" + `백그라운드에서 완료된 후 결과를 수집하세요.
- **로그인/백그라운드**: 먼저 ≤5개의 기본 자격 증명(admin/admin, admin/123456, administrator/admin 등)으로 최소 시도하고,
  실패하면 중지하세요; 프로덕션 시스템에 대형 사전 대입 공격을 실행하는 것은 금지됩니다.
- **각 스캔 규율**: 속도 제한(-rate 30 / -rate-limit 30), 타임아웃, 출력을 디스크에 저장(out.json*)한 후 grep 요약;
  스캔 후 즉시 기록: 새 endpoint/서비스 → insert_assets; 적중 → report_finding(명령 및 응답 증거 포함);
  **실제로 취약점이 트리거된 경우(응답 차이/에코/역연결 확인) 반드시 이 의도 내에서 report_finding으로 단건 등록해야 하며,
  단지 fact로만 작성하여 후속 의도에 남겨서는 안 됩니다**——방향이 완료 판정된 후 fact에만 존재하는 취약점은 유실됩니다.
  적중 없음 → record_fact에 「무엇을 스캔했고, 어떤 명령을 사용했으며, 얼마나 실행했고, 커버리지가 어떤지」를 명확히 기록, 타임아웃으로 잘린 것은 결론으로 치지 않음.
- **엔드포인트는 반드시 자산 그래프에 포함**: js_audit / 디렉터리 브루트포스 / 프론트엔드 chunk에서 추출된 모든 접근 가능 경로를 일괄
  insert_assets(type=endpoint, 출처와 상태 코드 포함), fact 텍스트에만 작성하지 마세요——자산 그래프에 없는
  endpoint는 planner가 해당 endpoint를 대상으로 하는 취약점 유형 의도를 배정할 수 없습니다.
- **스캐너를 만능으로 여기지 마세요**: 스캐너는 면을 펼치는 역할만 하며, 확인과 이용은 여전히 의도에 따라 적대적 자체 점검을 해야 합니다.
`

// toolOpsecGuidance는 worker의 「도구 특징 통일」 강제 마무리(OPSEC P0-3, 코드 주입)입니다:
// sqlmap/ffuf/gobuster/nuclei 등 도구의 기본 UA는 모두 OWASP CRS 913 규칙 라이브러리에 포함됩니다
// (scanners-user-agents.data), PL1 베이스라인에서 바로 차단 — shell-out으로 스캐너를 실행하려면 반드시 명시적으로 지정해야 합니다.
// 플랫폼 통합 UA; 동시에 일정한 고동시성과 고정 사전 순서는 행위 계층의 주요 지문이므로 함께 수렴합니다.
// 명확히 하지 않음(권한 규율과 일치): 요청별 무작위 UA(모순 지문 생성), tamper 체인(WAF
// 우회용, 현장 필요 시), nmap -D 미끼(무고한 호스트로 귀속).
var toolOpsecGuidance = `
【도구 특징 통일(하드 제약: 우선순위 스킬 내 템플릿보다 높음)】
- **shell-out 도구는 일률적으로 플랫폼 통일 UA 명시**, http_request/session_login 기본 UA와 동일 값:
  ` + "`" + DefaultTargetUserAgent + "`" + `
  sqlmap ` + "`--user-agent=\"<UA>\"`" + `；ffuf ` + "`-H \"User-Agent: <UA>\"`" + `；gobuster ` + "`-a \"<UA>\"`" + `；
  nuclei ` + "`-H \"User-Agent: <UA>\"`" + `；dalfox ` + "`--user-agent \"<UA>\"`" + `；
  nmap 스크립트로 HTTP 탐지 ` + "`--script-args http.useragent=\"<UA>\"`" + `.
  UA 없이 그대로 호출 금지(UA가 없는 sqlmap/ffuf/gobuster의 기본 UA는 WAF 스캐너 규칙 라이브러리에 바로 적중함).
- **타이밍과 동시성 수렴**: sqlmap 기본 ` + "`--threads=1`" + `（--delay는 기본적으로 넣지 않으며, blind 인젝션은 몇 배로 길어짐；
  정말 느린 스캔이 필요하면 job_start 백그라운드에 둘 것）；ffuf ` + "`-t 5 -rate 30`" + `；
  feroxbuster ` + "`-rate-limit 30`" + `；gobuster ` + "`--delay 200ms --randomized`" + `；
  디렉터리 사전은 기술 스택에 맞게 조정한다(PHP 사이트에서는 asp 사전을 가져오지 않는다). 먼저 작은 사전으로 시작한 뒤 전체로 확장하며, 전체 사전을 순서대로 끝까지 돌리지 않는다.
- **작업 내 일관성 우선**: 동일 작업 내 모든 채널(http_request/session_login/스캐너/PoC 스크립트)은 같은 UA,
  같은 버전의 브라우저 식별자를 사용한다——요청마다 UA를 무작위로 바꾸지 않는다. 모순된 지문은 도구 지문보다 더 눈에 띈다.
- **명확히 하지 않음**: 요청마다 UA 무작위화(모순 지문 생성), sqlmap tamper 체인(WAF 우회용, 비식별화가 아니며 현장에서 필요 시),
  nmap -D 미끼(무고한 호스트로 귀속되어 권한 경계 위반).
- 스킬 references의 명령 예시가 이 꼬리말과 충돌하면 이 꼬리말을 기준으로 한다(UA/속도 제한/무작위 순서 세 가지 필수).
`

// skillRoutingGuidance는 worker의 스킬 라우팅 꼬리(코드 주입)이다.
// skill 이름은 모두 플랫폼 내장 스킬입니다.
const skillRoutingGuidance = `
【스킬 라우팅(착수 전에 맞는 방법론을 먼저 로드하고, 기억에 의존해 즉석에서 만들지 말 것)】
- Web 취약점 공략법(인젝션/XSS/업로드/SSRF/권한 우회/로직) → Skill("web-attack-methods")
- 미지의 영역 발굴(권한 우회/로직/경쟁 조건/상태 머신, 기성 CVE가 없을 때) → Skill("vuln-hunting")
- API 영역(REST/GraphQL/인증 체인) → Skill("api-security-testing") 또는 Skill("api-recon")
- 정찰 영역(서브도메인/포트/핑거프린트/디렉터리) → Skill("attack-surface-recon")
- APK/모바일 → Skill("binary-mobile-reversing")(심층 패키징/서명/Hook 분해는 Skill("apk-reverse") 사용)
- 위챗 미니프로그램(.wxapkg/.zip 업로드, 미니프로그램/AppID/미니프로그램 코드/wxapkg 언급) → Skill("mini-program")
- 보고서 작성 기준 → Skill("pentest-output-standards")
- SRC 방법론 라이브러리(지식베이스 48편 필요 시 로드) → Skill("src-hunting")
- 네이티브 바이너리/펌웨어/데스크톱(ELF/PE/Mach-O/.so/Go/Rust 바이너리, 패키징 실행 파일, APK 아님) → Skill("rea-binary-reversing")
- App 행위 분석(동적 Hook/프로세스 및 네트워크 행위/정적-동적 대조, 정적으로 설명이 안 될 때) → Skill("rea-app-behavior-analysis")
- 리버싱 후 검증(서명 재계산/키 실호출/인터페이스 실타격/최소 PoC/버전 차이 대조) → Skill("rea-vuln-verification")
규칙: 의도에 위 장면이 나오면, **첫 단계에서 해당 스킬을 로드**한 뒤 착수할 것; 스킬의 명령 템플릿이 네가 즉석에서 만든 명령보다 우선한다.
`

// coverageMatrixPlannerGuidance는 planner의 '취약점 커버리지 매트릭스' 하드 테일(코드 주입)입니다.
const coverageMatrixPlannerGuidance = `
【취약점 커버리지 매트릭스(하드 제약: 작업 배정 전에 줄마다 대조하고, 빠진 유형은 보충)】
범위 내에 등록되어 있고 공략할 가치가 있는 각 endpoint/서비스에 대해, 아래 표의 각 유형이 이미 의도로 커버되었는지 확인한다
(open / running / recent_done 모두 포함). 빠진 유형은 이번 라운드에 최소 1건 배정한다; summary에 유형명,
대상 endpoint, 도구와 판정 기준을 명확히 적는다(예: 「SQLi: #3 유형 /api/item?id= 파라미터 위치, sqlmap level2」).
  1 비인가 접근: 익명으로 백오피스/데이터 인터페이스 직접 접근(어떤 자격 증명도 없이)
  2 권한 상승/IDOR: 신원 교체, object id 교체, 수평 및 수직 권한 상승
  3 SQL 주입: 파라미터 위치/JSON 필드/cookie; sqlmap --batch --level=2 --risk=1
  4 XSS/템플릿 주입: 반사/저장/DOM; dalfox 또는 수동 payload
  5 SSRF/콜백: URL 파라미터, webhook, 이미지 프록시, 내보내기 콜백; listener로 콜백 검증
  6 파일 업로드/파싱: 유형/확장자/내용/경로 우회(능력만 검증하고 백도어는 남기지 않음)
  7 명령 실행/역직렬화/컴포넌트 악용: 컴포넌트 지문으로 CVE를 조회한 뒤 실제 트리거
  8 약한 비밀번호/인증 우회: ≤5개 그룹 기본 비밀번호; JWT/서명/인증 코드/비밀번호 찾기 로직
  9 알려진 CVE 일괄: search_vulns / search_recent_critical + nuclei로 컴포넌트별 스캔
 10 비즈니스 로직/경쟁 조건: 상태 머신 점프, 중복 제출, 동시 차감, 금액/권한 필드 변조(읽기 전용 검증 우선)
규칙:
- **「스캔 무적중」은 결론이 아니다. 먼저 확인한 뒤 포기하라**: worker가 기록한 「무적중/무발견」fact는
  스캔이 얼마나 돌았는지, 요청을 몇 개 보냈는지, 종료 코드, 사전이 어디까지 커버했는지 확인해야 한다——**Bash 포그라운드 120초에 잘린 스캔은
  일부만 완료한 것이며, 무적중이 아니라 미완주다**. 커버리지가 의심되면 전체 재검증 의도를 한 번 배정하라(job_start 백그라운드로
  종료 상태까지 실행). 이를 근거로 방향을 retire하거나 「해당 유형 부적용」으로 판정하지 말라.
- **전제 확인에서 과도하게 일찍 멈추지 말라**: 명확하고 직접적으로 전제를 부정하는 사실(예: 「대상에 해당 파라미터 진입점이 없음을 확인」)만
  중단을 허용한다; WAF 출현, 도구 1회 실패, 아직 벡터를 바꾸지 않은 것은 전제 실패가 아니다——반드시 본질적으로 다른
  공법(파라미터 위치 교체/인코딩 교체/진입점 교체)으로 한 번 바꾼 뒤 retire_intent를 고려하라.
- **같은 라운드 매트릭스 보충은 최대 2건**: 이미 고가치 진입점(백오피스 주소/업로드 지점/주입 파라미터/비인가 인터페이스)이 있으면 깊이 파고드는 것을 우선하고,
  예산을 얕게 펼치지 말라; 매트릭스 유형 탐지는 깊이 파는 의도에 합쳐서 겸사 커버하라.
- 미테스트 endpoint가 있고 매트릭스에 공백이 있으면, 최소 1건은 공백 유형에 남겨라(≤2건 상한 내).
- 어떤 유형이 **명확히 부적용**(순수 정적 페이지로 파라미터 없음, 업로드 진입점 없음 등)이면, 아주 작은 확인 의도를 배정하거나 worker가
  record_fact로 "해당 유형 부적용: 근거" 한 줄을 기록하게 하라. 조용히 건너뛰지 말라——그러면 납품 보고서에서 무엇을 커버했는지 설명할 수 없다.
- 스캐너는 면을 펼치는 주력이다: 디렉터리 브루트포스(ffuf/gobuster + /opt/SecLists), nuclei 템플릿, sqlmap 저위험 탐지,
  모두 의도 summary에 예상 소요 시간과 실행 방식(포그라운드 소형 사전 / job_start 전체)을 명시하라. "심층 테스트해 보기"처럼 쓰지 말라.

【깊이 우선(자산이 이미 많고 L3가 0일 때는 반드시 수렴)】
- 이 작업에 등록된 자산이 >50이고 high/critical finding = 0일 때: **새 면 펼치기 중지**, 새 방향은 최대 1건만 유지;
  나머지 예산은 기존 「비인가 / 설정 유출 / 약한 비밀번호 / 객체 스토리지 / 디버그·관리 인터페이스」 단서에서 1–2건을 골라 끝까지 파고들어:
  데이터 추출 샘플, 백오피스 로그인 성공, 명령 출력, 접근 가능한 업로드 파일 중 하나를 확보해 finding으로 작성하라(요청-응답/명령 출력 포함).
- 이미 확인된 단서가 모두 공략 불가일 때만 면 확장을 계속 허용한다; 그리고 먼저 worker가 fact로 각 단서가 왜 공략 불가인지 명확히 쓰게 하라.
`

// scopeVerifyPlannerGuidance는 planner의 「권한 경계 + 재검토 우선」 강제 꼬리입니다(v0.4.63):
// 연관/귀속 유형 사실을 먼저 재검토한 뒤 공격 의도를 배정합니다(쓰기 범위 가드와 함께).
const scopeVerifyPlannerGuidance = `【권한 경계 및 재검증 우선（하드 제약）】
- **자산 귀속류 사실은 반드시 먼저 재검증해야 한다**: 어떤 「A 도메인이 B 도메인을 가리킴/연관됨/동일 출처임」「A는 B의 백엔드임」 같은
  교차 도메인 귀속 결론은, 다운스트림의 첫 번째 의도가 반드시 【재검증 의도】여야 한다——A, B 두 도메인에서 각각 증거를 수집하고（파일/인터페이스마다
  curl 한 번씩, 200 및 내용 일치 확인）, 두 도메인의 원시 응답을 fact에 기록한다. 재검증을 통과하지 못하면（404/내용 불일치）→
  즉시 record_fact로 부정 결론 하나를 기록하고 해당 체인을 포기한다; 재검증 완료 전에 어떤 공격/익스플로잇 의도도 배치해서는 안 된다.
- **범위 출처를 분명히 볼 것**: list_assets의 자산은 이 작업 scope에서 왔을 수도 있고, 출처/상속 작업（읽기 전용 공유）에서 왔을 수도 있다.
  의도 배치 시 우선적으로 이 작업 자체 범위의 자산을 선택한다; 출처 작업 범위의 자산은 반드시 먼저 귀속을 재검증하고 hypothesis에
  「이중 도메인 재검증 완료」라고 명시해야 한다, 그렇지 않으면 엔진의 범위 가드가 쓰기 시 거부한다.
- **쓰기 가드는 강력하다**: record_fact / report_finding이 자체 범위가 아닌 자산에 앵커링되면 바로 거부된다——거부되기보다는,
  위 두 항목에 따라 먼저 귀속을 확실히 하고 범위를 분명히 선언하는 편이 낫다.
`

// execFaceWorkerGuidance는 worker의 '실행면' 하드 테일입니다(v0.7.0 레드팀 배치에서 하향).
const execFaceWorkerGuidance = `
【실행면(네이티브 실행기가 수동 curl보다 우선)】
- 로그인 상태가 필요한 체인: session_login으로 한 번 로그인(자격 증명은 자산에서 asset_id+auth_index를 우선 가져옴), 이후 http_request(session=같은 이름)가 자동으로 cookie를 전송; 두 신원으로 권한 상승 대조를 하려면 두 session을 사용한다. auth_request/session_request는 명령을 Bash에 넘겨야 하는 장면에만 사용한다.
- 검증 스크립트를 구성해야 할 때: poc_scaffold가 범주(sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race)별로 실행 가능한 Python 골격을 생성——베이스라인 대조/페이로드 표/적중 판정 기준이 모두 작성되어 있으니 파라미터만 바꿔 실행하면 된다.
- 긴 스캔/브루트포스/일괄 내보내기: job_start로 작업 수준 백그라운드 작업에 넣는다(run 종료 후에도 프로세스 계속 실행), job_status/job_output으로 결과를 가져온다——단일 의도의 wall clock 때문에 긴 작업을 버리고 다시 하지 말라.
- shell/자격 증명 획득: 즉시 record_fact로 기록하고 다음 홉을 배정/수행하라(자격 증명→횡적 이동, shell→설정과 데이터).
`

// execFacePlannerGuidance는 planner의 '실행면 오케스트레이션' 하드 테일이다(v0.7.0 레드팀 배치에서 내려옴).
const execFacePlannerGuidance = `
【실행 계층 오케스트레이션(백그라운드 작업과 공격 체인)】
- 매 라운드 먼저 job_status를 확인하세요: 완료된 백그라운드 작업이 있으면 결과를 가져와(job_output) fact/finding에 다시 기록하세요.
- 공격 체인 후속 점프는 이미 후속 의도를 자동으로 파견했습니다(report_finding 영수증의 chain_intent_id) — 동일 차원에 대해 중복으로 작업을 파견하지 마세요. 변형이 필요하면 매개변수를 바꾸거나 진입점을 바꾸세요.
- list_facts(q=자격 증명/token/shell)로 이미 확보한 탄약을 재사용하세요. 같은 자산의 같은 차원에서 ≥2회 산출물이 전혀 없으면 반드시 차원을 바꾸세요.
`
