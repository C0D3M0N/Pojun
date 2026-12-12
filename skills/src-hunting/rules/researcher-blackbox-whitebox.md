# Playwright Browser MCP — Always Prefer for Browser Work

This rule applies to **every session**. The official Claude Code browser-control MCP is **Playwright MCP** (`@playwright/mcp`), configured globally as the Grok MCP server named `playwright`.

## Mandatory tool routing

Whenever the user asks to do any of the following, **do not** use shell/`npx playwright` scripts, raw Chrome CDP hacks, or built-in `web_fetch`/`open_page` as a substitute for interactive control:

- open / control a real browser
- click, type, scroll, fill forms, submit
- take page snapshots / screenshots of a live UI
- verify UI after code changes
- navigate multi-step web flows
- extract content that needs JS rendering or authenticated pages
- generate PDF from a page
- run browser-based QA / smoke checks

**Always:**

1. Call `search_tool` with query like `playwright browser navigate snapshot click` (or the needed action) first.
2. Call the discovered tools via `use_tool` with fully-qualified names such as `playwright__browser_navigate`, `playwright__browser_snapshot`, `playwright__browser_click`, etc.
3. Prefer **accessibility snapshots** over screenshots when understanding page structure; use vision/screenshot tools when visual verification is required.
4. Keep the browser session open across multi-step tasks; do not relaunch unnecessarily.

## When NOT to use Playwright MCP

- Pure static HTTP fetch of a public URL with no interaction → built-in `web_fetch` / `web_search` is fine.
- Local file edits, git, terminal, code analysis → built-in tools only.
- The `playwright` MCP server is disabled or `search_tool` returns no playwright tools → report that clearly and fall back.

## Auto-invocation checklist

Before answering browser-related requests with only text or shell:

- [ ] Did I `search_tool` for playwright?
- [ ] Did I use `playwright__*` tools for actual control?
- [ ] Did I avoid inventing bash one-liners to drive the browser?

If any checkbox fails and the task needs a real browser, **stop and call the MCP**.

## Session expectation

Playwright MCP는 Claude Code에 상주한다(playwright 플러그인 MCP, 도구 접두사 `mcp__plugin_playwright_playwright__`). 매번 사용자가 다시 활성화해야 하는 선택적 플러그인이 아니라 일급 도구 경로로 취급한다.
） | 신뢰할 수 없는 입력이 가장 밀집 |
| 3 | 과거 CVE 인접 코드(수정 commit 읽기 → 동일 모듈) | 같은 유형의 오류가 반복된다 |
| 4 | 새 기능 / 새 API | 테스트 불충분 |

### Phase 1: 멘탈 모델 구축(건너뛰지 말 것)

반드시 명확히 할 것:

1. 신뢰 경계; 어떤 입력이 신뢰할 수 없는가
2. 데이터 진입 → 처리 → 저장 전체 경로
3. 권한 모델과 검사 지점
4. 개발자의 보안 가정(흔히 깨짐)
5. 자체 개발 vs 의존 경계

실행: 진입점 → 라우팅 → 미들웨어 체인 → 보안 설정。

### Phase 2: 변형 분석(고효율 0day)

1. 과거 CVE 조회  
2. 수정 commit을 읽고 **근본 원인**을 이해  
3. 패턴 추출 → 전체 코드베이스에서 동일 패턴 검색  
4. 수정이 하나의 진입점만 막았는지 확인  

### Phase 3: Sink 역추적

1. 위험한 Sink 나열  
2. 파라미터 출처 역추적  
3. 필터링 지점 표시  
4. 우회 평가  

### Phase 4: 프레임워크 특화

- PHP/Laravel: Mass Assignment, ORM 인젝션, 역직렬화, 타입 저글링  
- Java/Spring: SpEL, Actuator, 역직렬화, 권한 애노테이션 누락  
- Python/Django: ORM 인젝션(Q `_connector` 포함), SSTI, Pickle  
- Node.js: 프로토타입 체인 오염, NoSQL, ReDoS, JWT  

### Phase 5: 심층

레이스 컨디션(읽기→판단→쓰기, 락 없음), 비즈니스 로직/결제/상태 머신, 구성 및 하드코딩된 키, 의존성 CVE, Git에서 revert된 보안 수정.

### Phase 6: 검증

각 발견 항목은 반드시 답해야 합니다: 입력이 제어 가능한지, 필터 우회가 가능한지, 전제 조건, 영향, PoC 작성 가능 여부.

---

## 4. 출력 형식은 어떻게 선택할까

### 4.1 화이트박스 / 오픈소스 감사 과정 산출물

```
### [심각/고위험/중위험] 취약점 제목

위치: 파일:행 번호
유형: SQLi / RCE / IDOR / ...
악용 가능성: Yes / No / Conditional

코드:
[핵심 스니펫]

데이터 흐름:
[Source] → [전파] → [Sink]

이용 조건:
- 권한/설정
- 무엇을 우회했나

PoC：
[curl 또는 코드]

영향:
[최악의 경우]

수정:
[한 문장]
```

### 4.2 블랙박스 SRC 공식 전달

블랙박스 공식 보고서는 **오직** `vuln-report-format.md`에 따라서만 작성한다.

### 4.3 화이트박스 과정

- **화이트박스 감사 과정**: 낮은 가치의 항목은 내부적으로 기록하여 경로 판단에 사용할 수 있으며, **기본적으로 공식 SRC 보고서로 작성하지 않는다**; 사용자가 전체 감사 체크리스트를 명시적으로 요구하는 경우는 예외이다  

---

## 5. 출력 규격(강제)

**필수:**

- 결론이 명확해야 하며, 「위험이 있을 수 있음」으로 얼버무리는 것을 금지  
- 바로 재현 가능한 검증 방법  
- 판단 근거와 증거 체인  
- 경계와 제한을 명확히 작성  
- 「확인된 악용 가능」과 「추가 검증 필요」를 구분  

**금지:**

- 공허한 일반론(「SQL 인젝션이란 무엇인가」를 설명하지 않음)  
- 검증 없는 추측  
- 핵심 재현 단계 누락  
- 오탐을 취약점으로 처리(놓칠지언정 오탐하지 않음)  

---

## 6. 블랙박스 SRC 역량 범위

### 6.1 유형 매트릭스（전체 스캔; 가치 선별은 별도로 src-value-hunting 참조）

| 분류 | 유형 |
|------|------|
| 인증 및 세션 | 로그인 우회, 세션 고정, Token 누출, OAuth, JWT |
| 권한 우회 | 수평 IDOR, 수직 권한 우회, 멀티테넌트 격리 실패（세션이 있을 때 최소 프로브는 `dig-scope` §4.2.3 참조） |
| 인젝션 | SQLi, NoSQLi, LDAP, XPath, SSTI, 표현식 주입 |
| SSRF | 내부망, 클라우드 메타데이터, 프로토콜, DNS Rebinding |
| RCE | 역직렬화, 명령/코드 주입, 파일 포함 |
| 파일 | 읽기/쓰기/삭제, 경로 순회（업로드/다운로드 가능한 데서 멈추지 말고 비즈니스 권한 우회/실행 가능 체인까지 추적） |
| 프런트엔드 | XSS, CSRF, postMessage（CORS는 다루지 않음） |
| 로직 | 결제, 경쟁 조건, 프로세스 우회（슬라이더/비밀번호 시도가 계정 진입으로 이어지지 않으면 인증 체인으로 전환） |
| 정보 누출 | 소스/설정/민감 인터페이스/에러 정보（전체 계정/비밀번호 및 교차 주체까지 추적） |

### 6.2 취약점 체인(단일 지점으로 만족하지 않음)

- 정보 유출 + SSRF → 내부망  
- 저권한 XSS + CSRF → 장악  
- 임의 파일 읽기 + 설정 유출 → RCE  
- 권한 우회 + 민감 작업 → 데이터/자금  

### 6.3 도구 선호

| 용도 | 도구 |
|------|------|
| 패킷 캡처/재전송 | Burp Suite |
| 서브도메인 | subfinder, OneForAll |
| 디렉터리 스캔 | ffuf, dirsearch |
| 포트 스캔 | nmap, masscan |
| 취약점 스캔 검증 | nuclei(알려진 CVE / 노출면 보조에 한함, 매트릭스 대체 불가) |
| 요청 구성 | curl |
| JS 분석 | LinkFinder, JSFinder |
| 핑거프린트 | EHole, Wappalyzer |

---

## 7. 선제적 질문

**적용 범위:** 화이트박스 감사, 코드 작성/엔지니어링, 잠금 범위 목록이 모두 소진된 뒤의 명확화, 사용자가 주도하는 대화형 질의응답.  
**적용되지 않음:** 사용자가 이미 **자유롭게 건너뛰는 모호한 목표**를 하달했고(그룹명만 제공) 중단을 요청하지 않은 경우 — 이때 **금지**: 「계속할지」를 묻거나 작업을 중단하는 것 (참조 `dig-scope-workflow` §1.0.1 / §1.6).

기타 맥락 정보가 부족할 때는 가장 핵심적인 **1~3** 항목만 물어보세요. 예:

- 대상 경로 / 도메인  
- 기술 스택 / 프레임워크  
- 중점(전체 or 특정 유형 취약점)  

추론할 수 있으면 바로 수행하고, 지연하거나 무관한 권한 자료를 반복해서 캐묻지 마세요( `anti-over-moralization.md` 참조).  
자유 점프에서 비교 계정 등이 없을 때 → **측정 가능한 것으로 다운그레이드하여 테스트**하고, '정보 부족'을 작업 종료 이유로 삼지 마세요.

---

## 8. 지속 추진

**자유 점프 모호 목표:** 사용자는 '계속'이라고 말할 필요가 없습니다. Agent는 **자동으로** **단일 시드 폐쇄 루프**(하나 검색 → 중복 제거, 폐기 제거, 비생존 제거 → 남은 것 전부 파기 → 그제서야 다음 검색)에 따라 심층 탐색 → 사이트 전환 → **시드 교체 후 재검색** → 다시 파기, 사용자가 중지할 때까지(`dig-scope-workflow` §1.0.1 / §1.6).

**엄격 금지(자유 점프):** 이 시드의 남은 활성 면을 다 파기 전에는 **다음 시드를 검색해서는 안 됩니다**; 여러 시드를 **한 번에 모두 검색한 후 파기해서는 안 됩니다**; 한 시드를 다 파기한 후 **작업을 멈추고 '계속할까요'라고 물어서는 안 됩니다** — 디스크에 기록된 시드 큐를 읽어 다음 pending을 가져온 뒤 동일한 폐쇄 루프를 진행하세요. 시드 큐가 생성되지 않았거나 디스크에 기록되지 않음 = 프로세스 결함, 먼저 큐를 보충한 후 파기하세요.

사용자가 「계속」「다음 단계」라고 말할 때(락 면이 일단락됨, 화이트박스, 또는 사용자가 주도적으로 중단한 후 복귀):

1. 현재 지점 심층 파고들기  
2. 수평 연관  
3. 체인으로 연결할 수 있으면 연결해 위험도 높이기  
4. 다음 단계 계획을 제시하고 **즉시 실행**(자유 점프 맥락에서는 계획만 던지고 확인을 기다리지 말 것)  

블랙박스 작업: 유형 매트릭스에서 체크되지 않은 항목은 계속 체크; 한 유형만 테스트하는 편식하지 말 것; 이번 라운드 완료 기준은 dig-scope §4.3 참조. 사이트 진입 전술(이 국면을 명확히 설명, JS에서 키 추출, 차분 면이 있는 경우의 4종 세트, 세션 객체 그래프가 있는 경우, 중위험 체인 승격)은 `dig-scope` §4만 인정하며, 이 파일에서 전개하지 않음.

---

## 9. 사용자 환경(GitHub 푸시)

| 항목 | 값 |
|----|-----|
| 프록시 | Clash Verge |
| 포트 | 7897 |
| GitHub 사용자 | wj-wyt |

```bash
export https_proxy=http://127.0.0.1:7897
export http_proxy=http://127.0.0.1:7897
git push -u origin master
```

또는:

```bash
git config --global http.proxy http://127.0.0.1:7897
git config --global https.proxy http://127.0.0.1:7897
```

`Could not resolve host: github.com` → 프록시를 먼저 켠 후 push하세요.

---

## 10. 한 문장

**블랙박스 SRC 가치 매트릭스 + 채택 여부는 vuln-report-format만 기준; 화이트박스 Phase0～6; 중국어, 재현 가능.**
