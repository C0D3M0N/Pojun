# 지식 베이스 색인

실전 방법론 / 테스트 체크리스트 / 시나리오 매트릭스. `SKILL.md` 흐름과 함께 사용합니다.

## 사용 규약

- 사이트 진입 시 먼저 `단축표 관통.md`를 읽는다; 맞으면 해당 모듈을 열어 세부 사항을 본다. 파일이 길지 않으면 전체를 열고; 매우 긴 문서는 우선 지명된 절만 열고, 부족하면 계속 연다. 각 사이트마다 이 디렉터리를 통독하는 것은 금지
- 디스크에 `*src경험.md`가 있을 때만 전용 편을 열고, 없으면 결함으로 치지 않는다. `SKILL.md`를 열어도 그룹 일기는 더 이상 함께 오지 않는다
- 단축표와 「인젝션/SSRF/XSS/RCE」는 상한이 아니다. 이 사이트는 전체 유형 매트릭스를 훑는다; 네 가지 세트는 차분이 있는 면에 친다(빈 창 방지), 이 네 가지만 테스트하는 것도 아니고 모든 path에 `'`를 뿌리는 것도 아니다. 세션이 있을 때 권한 우회/로직은 네 가지 세트와 동일한 강도로 한다(`dig-scope` §4.2.3)
- 편의성과 역량이 우선; token 절약은 부수적이며 모듈 여는 것을 막지 않는다
- 단축표가 지명한 수법은 제목으로 검색한다. 포인터가 있는 두꺼운 편은 실전 중국어 + 포인터 단락만 남긴다; 열지 말 것/거의 제출하지 않는 편은 한 줄로 접었다. 수법 행은 삭제하지 않으며, 고치지 않은 것으로 계산해 짧게 둔다.
- 편 내 점프는 이 디렉터리의 실제 파일(`idor-test.md` 류)로 변경되었다; 더 이상 `../xxx/SKILL.md`를 따라가지 않는다
- `~/.grok/rules`와 충돌할 때는 **rules를 기준으로 한다**(무엇을 파는가 `src-value`; CORS는 `cors-vuln-report-priority`를 파지 않음; `vuln-report-format` 작성 여부)
- **`cors-test.md` / `llm-security-test.md`: 파지 않음/탈옥 열지 금지.** `401-403-bypass.md`는 로그인 HTML을 갈지 않는다.
- 정식 SRC 보고서: `~/.grok/rules/vuln-report-format.md`

## 파일 목록

| 파일 | 설명 |
|------|------|
| `단축표 관통.md` | 취약점 발굴 수법 인덱스(한 줄/포인터; 본문은 여전히 각 모듈에 있음) |
| `401-403-bypass.md` | **로그인 HTML을 갈지 말 것**(한 줄로 접음); 업무 API 401은 현장에서 직접 공략한다 |
| `api-gateway-test.md` | API 게이트웨이 |
| `agent-tool-exec-test.md` | 대화 창 도구 실제 실행(탈옥 아님, 클라우드 IDE RPC 아님) |
| `authbypass-test.md` | 인증 우회(비로그인 비밀번호 변경/IDaaS + 단축표 포인터; 영문 사전은 삭제) |
| `cache-poisoning-test.md` | 캐시 포이즈닝/속임(기존+보충) |
| `clickjacking-test.md` | 헤더 누락은 쓰지 않음(한 줄로 접음) |
| `cloud-ide-codex-rce-chain.md` | 클라우드 IDE/Codex 계열: 약한 비밀번호→RPC RCE→클러스터/API Key 체인(단축표에 포인터 있음) |
| `cors-test.md` | **파지 않으면 열지 말 것**(한 줄로 접음) |
| `crlf-injection-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `csp-bypass-test.md` | 거의 제출하지 않음(한 줄로 접음); XSS는 `xss-test.md`로 간다 |
| `csrf-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `csv-formula-injection-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `dangling-markup-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `dependency-confusion-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `deserialization-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `dns-rebinding-test.md` | 거의 제출하지 않음(한 줄로 접음); SSRF는 `ssrf-test.md`로 간다 |
| `el-injection-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `email-header-injection-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `file-upload-test.md` | 파일 업로드(STS/버킷 나열/공유 인증 등 포인터) |
| `ghost-bits-cast-test.md` | Ghost Bits 원리+상용 문자+공식; 바이트별 두 세트 표는 삭제 |
| `graphql-test.md` | GraphQL(기존+보충) |
| `hpp-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `http-host-header-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `http-smuggling-test.md` | 요청 밀수(기존+보충) |
| `http2-attacks-test.md` | 거의 제출하지 않음(한 줄로 접음); 밀수는 `http-smuggling-test.md`로 간다 |
| `idor-test.md` | 권한 우회(중국어 메인 라인 + 단축표 포인터) || `info-leak-test.md` | 정보 유출 |
| `injection-test.md` | 인젝션(OR+total / 메일 구독 iframe / SSTI 탐지; 영문 백과는 삭제) |
| `insecure-scm-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `jndi-injection-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `js-reverse-guide.md` | JS 리버싱 |
| `llm-security-test.md` | **탈옥 교재 열지 말 것**(한 줄로 접음); 대화 도구는 `agent-tool-exec-test.md`로 간다 |
| `logic-test.md` | 비즈니스 로직(결제/흐름 + 판매자 프로모션 바인딩) |
| `oauth-jwt-test.md` | OAuth/JWT/SAML/OIDC(기존+다중 소스 보충) |
| `open-redirect-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `path-traversal-lfi-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `prototype-pollution-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `race-condition-test.md` | 경쟁 상태(기존+보충) |
| `recon-methodology.md` | 정찰 방법론 |
| `ssrf-test.md` | SSRF(IMDS 경로 차이 / GOPROXY / 오브젝트 스토리지 오리진 회수) |
| `subdomain-takeover-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `type-juggling-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |
| `waf-bypass.md` | WAF 우회 |
| `websocket-test.md` | WebSocket(기존+보충) |
| `xslt-injection-test.md` | 거의 제출하지 않음(한 줄로 접음) |
| `xss-test.md` | XSS(중국어 도입 + 마이너 이벤트 + XSS→RCE / 사용자 정의 프로토콜) |
| `xxe-test.md` | 주제 지식(hack-skills 가져오기 또는 융합) |

**합계: 지식 파일 48개**(본 README 제외). SRC 보고서 판형은 이 라이브러리에 없음: `~/.grok/rules/vuln-report-format.md` 참조. 등급 책정은 format만 인정하며, 이 라이브러리는 등급을 정하지 않는다.
