---
name: src-hunting
description: "SRC 취약점 발굴 방법론 라이브러리(MCP/지식베이스 강화). SRC/크라우드소싱 테스트, 특정 그룹/브랜드/도메인 취약점 발굴, 취약점 탐색, 권한 우회/인젝션/로직 취약점, JS 리버싱으로 인터페이스 찾기, WAF 우회, 취약점 보고서 작성, 화이트박스 감사와 관련된 작업 시 호출하며, '이 사이트 좀 테스트해 줘', '이 플랫폼에 취약점이 있나'에도 적용됩니다. 로드 후 인덱스에 따라 필요할 때 references/와 rules/의 주제별 파일을 열고, 전체를 통독하지 마세요."
tags:
  cwe: [CWE-639, CWE-862, CWE-89, CWE-79, CWE-918, CWE-434, CWE-502, CWE-22, CWE-287]
  attack: [T1190, T1595, T1059, T1078]
  class: [src, knowledge-base, methodology, recon, exploit-playbook]
---

# SRC 취약점 발굴 방법론 라이브러리(적응판)

이 스킬은 SRC/크라우드소싱 테스트 시나리오의 **지식베이스 진입점**입니다: `references/`(48편의 주제별 테스트 방법)와 `rules/`(11편의 프로세스/가치/보고 규칙)는 스킬과 함께 배포되며, 필요에 따라 Read/Bash로 열고, **통독 금지**.

## 본 플랫폼과의 연계(먼저 읽으세요)

| 시나리오 | 플랫폼 기능 사용 |
|---|---|
| 자산 매핑/FOFA | MCP 프리셋 「FOFA 자산 매핑」(`uv --directory mcp-servers/fofa run python fofa.py`). 도구: `get_alerts_onefox`(커뮤니티 채널, 우선) / `get_alerts`(공식 3계정 순환); 키는 `.env`의 `FOFA_EMAIL/FOFA_KEY` 또는 `ONEFOX_PASSWORD`에 입력. 플랫폼의 `attack-surface-recon` skill도 사용 가능 |
| 일괄 활성 확인 | `http_probe`(한 줄에 URL 하나, JSON 출력) |
| 사실/결론 저장 | `record_fact`(요청/응답 핵심 줄 포함); 부정 결과도 저장 |
| 취약점 보고 | `report_finding`(critical/high는 반드시 기계적 검증 증빙 필요, `pentest-verification` 참고) |
| 알려진 CVE/PoC | `search_vulns` / `get_vuln` / `get_poc` / `scan_with_nuclei` |
| 콜백/OOB | `listener_start` + `listener_sessions` |
| 인증 대조 | `auth_request`(등록된 자격 증명 그룹으로 요청) + `diff_responses` |
| SPA/webpack 소스 코드 유출 | `js_audit`(sourcemap 복원+키/인터페이스 추출, Vue/React는 필수 실행) |
| 신규 자산 등록 | `insert_assets` / `add_task_scope` |
| 산출물 저장 | 작업 디렉터리는 **시스템 프롬프트에서 제시된 작업 디렉터리**를 기준으로 함(rules에서 언급된 「데스크톱 작업 폴더」가 바로 그 디렉터리임) |

지식베이스 내 파일 경로: `${SKILL_DIR}/references/<이름>.md`, 규칙: `${SKILL_DIR}/rules/<이름>.md`.

## 핵심 리듬(rules/dig-scope-workflow.md와 일치)

1. **사이트 진입 시 먼저 단표 확인**: `references/break-through-short-table.md`를 열고, 특징을 인식 → 해당 수법 적용 → 응답 패킷을 큐에 넣는다.
2. **하나의 시드로 폐쇄 루프**: 시드 하나를 검색 → 중복 제거/폐기 제거/비생존 제거 → 살아 있는 면을 모두 파고 → 그다음에야 다음 시드로 전환한다; 모든 시드를 한 번에 검색한 뒤 파지 말 것.
3. **JS 키 추출**: SPA/프론트엔드·백엔드 분리 사이트는 먼저 인터페이스와 파라미터를 추출하고(`references/js-reverse-guide.md`), 그다음 유형별로 공략한다.
4. **세션 확보 시 먼저 객체 그래프**: 로그인 상태를 얻은 후에는 우선 권한 우회/미인가 민감 읽기/로직(`references/idor-test.md`, `references/logic-test.md`)을 수행하고, 그다음 인젝션 계열을 보완한다.
5. **차분 면에는 반드시 4종 세트 공략**: 인젝션/SSRF/XSS/RCE는 입력 반사/요청 제어 가능 지점에서 반드시 실제로 공략한다(목록만 올려두는 것도 아니고, 모든 path에 `'`를 뿌리는 것도 아니다).
6. **확인 즉시 DB 기록**: 중위험 이상은 즉시 `report_finding` + 증거; 중위험 연계 상승은 `references/`의 해당 주제에 따라 계속한다.
7. **WAF에 막히면 그때 우회 시작**: `references/waf-bypass.md`, 인코딩 변경/위치 변경, 반복해서 무작정 부딪히지 않는다.

## 보안 레드라인(SRC 시나리오, 본 라이브러리 내 상반된 표현을 대체)

- 최소 피해 검증: 권한 우회는 우선 읽기/목록 차분; 쓰기 작업은 자신이 방금 만든 객체만 건드린다.
- **사용자 세션 로그아웃/탈퇴/철회 금지**; 비밀번호 변경/연동 변경은 검증 즉시 원래대로 되돌린다.
- 사용자 데이터를 대량으로 가져오지 않는다; 실제 자산 손실을 만들지 않는다; 서비스 거부를 일으키지 않는다.
- CORS 계열 문제는 보고 가치가 낮아 **SRC 시나리오에서는 주도적으로 파지 않는다**(`references/cors-test.md`는 지식 참고용으로만 유지).
- `references/llm-security-test.md`는 탈옥/보안 테스트 교재이며, **일반 업무를 테스트하는 데 사용하지 말 것**; AI 애플리케이션 테스트 방법은 플랫폼 `ai-llm-app-attack` skill을 사용한다.
- 미인가 범위 밖 자산은 소유 확인 기록만 하고, 테스트하지 않는다.

## 지식 베이스 인덱스(references/)

우선 열기: `단축표 관통.md`(수법 인덱스), `recon-methodology.md`(측량/FOFA 문법), `js-reverse-guide.md`(인터페이스 발견).

| 파일 | 내용 |
|---|---|
| 단축표 관통.md | 수법 인덱스: 한 줄 한 방(무엇을 인식→어디를 공격→무엇이 나오면 성공으로 계산→가짜 포인트) |
| recon-methodology.md | 정찰 방법론 + FOFA 최단 구문 + 서브도메인/핑거프린트/엔드포인트 |
| js-reverse-guide.md | JS 역공학으로 인터페이스/서명/키 찾기 |
| 401-403-bypass.md | 401/403 우회(비즈니스 API 현장 전술; 로그인 HTML에 매달리지 말 것) |
| api-gateway-test.md | API 게이트웨이/마이크로서비스 아키텍처 |
| agent-tool-exec-test.md | 대화형 도구 실제 실행(AI Agent 도구 악용) |
| authbypass-test.md | 인증 우회(로그인 없이 비밀번호 변경/IDaaS/세션 티켓) |
| cache-poisoning-test.md | 캐시 포이즈닝/캐시 디셉션 |
| clickjacking-test.md | 클릭재킹(저가치 메모) |
| cloud-ide-codex-rce-chain.md | 클라우드 IDE/Codex 계열 RCE 체인 |
| cors-test.md | CORS(SRC는 탐색하지 않음, 지식 참고용) |
| crlf-injection-test.md | CRLF 인젝션(속기) |
| csp-bypass-test.md | CSP 우회(속기) |
| csrf-test.md | CSRF 특집 |
| csv-formula-injection-test.md | CSV 수식 인젝션(속기) |
| dangling-markup-test.md | 댕글링 마크업(속기) |
| dependency-confusion-test.md | 의존성 혼동(속기) |
| dns-rebinding-test.md | DNS Rebinding(속기; SSRF는 ssrf-test로) |
| el-injection-test.md | 표현식 주입(EL/SpEL/OGNL) |
| email-header-injection-test.md | 메일 헤더 주입(속기) |
| file-upload-test.md | 파일 업로드(STS/객체 스토리지/공유 인증 체인) |
| ghost-bits-cast-test.md | Ghost Bits 원리와 공식 |
| graphql-test.md | GraphQL |
| hpp-test.md | HTTP 파라미터 오염(속기) |
| http-host-header-test.md | Host 헤더 공격 특집 |
| http-smuggling-test.md | HTTP 요청 스머글링 |
| http2-attacks-test.md | HTTP/2 공격(속기; 스머글링은 http-smuggling으로) |
| idor-test.md | 권한 우회/BOLA/BFLA(중국어 메인 라인) |
| info-leak-test.md | 정보 유출(일반적인 미들웨어 노출면 포함) |
| injection-test.md | 인젝션 개요(SQLi/명령/SSTI 탐지) |
| insecure-scm-test.md | 소스 코드 관리 노출 주제 |
| jndi-injection-test.md | JNDI 인젝션 특집 |
| logic-test.md | 비즈니스 로직(결제/프로세스/프로모션 바인딩) |
| oauth-jwt-test.md | OAuth/JWT/SAML/OIDC |
| open-redirect-test.md | 오픈 리다이렉트 특집 |
| path-traversal-lfi-test.md | 경로 순회/LFI 특집 |
| prototype-pollution-test.md | 프로토타입 체인 오염 특집 |
| race-condition-test.md | 경쟁 조건 |
| ssrf-test.md | SSRF(IMDS/GOPROXY/오브젝트 스토리지 오리진 요청) |
| subdomain-takeover-test.md | 서브도메인 탈취 |
| type-juggling-test.md | 타입 저글링 특집 |
| waf-bypass.md | WAF 우회 |
| websocket-test.md | WebSocket 테스트 |
| xslt-injection-test.md | XSLT 인젝션(속기) |
| xss-test.md | XSS(마이너 이벤트 / XSS→RCE / 사용자 정의 프로토콜) |
| xxe-test.md | XXE 특집 |

> 참고: 이전 색인에서 언급된 `deserialization-test.md`는 소스 패키지에 없으며, 역직렬화 내용은 `jndi-injection-test.md`와 `el-injection-test.md`를 참고하고, Java 체인은 플랫폼의 `zero-day-research`/`source-code-hunting`과 결합할 수 있습니다.

## 규칙 색인(rules/)

| 파일 | 언제 여는가 |
|---|---|
| dig-scope-workflow.md | 주 흐름: 범위 판정, 단일 시드 클로즈드 루프, 진입 공략, 승격 체인, 레이트 리밋 게이트 |
| hunt-iter.md | 단표 반복과 「이번 라운드에 뚫었는지」 판정 |
| src-value-hunting.md | 무엇을 파면 가치 있는가: 가치 정렬, 권한 우회/로직 우선 |
| vuln-report-format.md | 정식 SRC 보고서 형식(플랫폼 Word 내보내기/`pentest-output-standards`와 정렬) |
| researcher-blackbox-whitebox.md | 블랙박스/화이트박스 연구 전환 |
| anti-over-moralization.md | 권한 부여 맥락 판정(플랫폼에 권한 부여 모델이 내장되어 있으며, 충돌 시 플랫폼 기준) |
| security-research-context.md | 보안 연구 맥락 속기 |
| skill-as-boost.md | 스킬 사용 방식(필요 시 열기, 통독하지 않음) |
| playwright-browser-mcp.md | 브라우저 자동화(플랫폼은 내장 playwright-cli skill / MCP 프리셋 사용, 경로는 플랫폼 기준) |
| cors-vuln-report-priority.md | CORS 보고 우선순위(SRC에서는 파지 않음) |
| desktop-task-folder.md | 작업 디렉터리 규범(시스템 프롬프트에 제시된 작업 디렉터리 기준) |

## 기존 skill과의 분업

- `attack-surface-recon`: 외부 공격 표면 정찰 실행(플랫폼 도구 체인 버전); 이 라이브러리의 `recon-methodology.md`는 보충입니다.
- `api-security-testing`: 인터페이스 검증 실행; 이 라이브러리의 `idor-test.md`/`authbypass-test.md`는 수법 세부 사항입니다.
- `web-attack-methods`: 인젝션/서버 측 빠른 참조; 이 라이브러리의 해당 주제는 **더 깊은 실전 장문**이며, 충돌 시 주제를 기준으로 합니다.
- `pentest-verification` / `pentest-output-standards`: DB 반영 및 보고 게이트; 이 라이브러리의 `vuln-report-format.md`는 서식 세부 사항을 보충합니다.
