---
name: api-recon
description: "웹사이트 API 인터페이스를 수집할 때 이 skill을 호출합니다."
tags:
  cwe: [CWE-200]
  attack: [T1595.002]
  class: [recon, api-surface]
---

# API Recon(프런트엔드 인터페이스 정찰)

**승인된** 전제 하에 가능한 한 완전하게 식별한다: **백엔드 API**(경로, 메서드, 매개변수, 응답 본문), **프런트엔드 라우트**, **UI 기능 트리거 지점**(탭, 팝업, 테이블 작업 등).

---

## 경계와 금지(Agent 필독 · 위반 시 범위 초과)

이 skill은 **API / 파라미터 표면 정찰만 수행**하며, 취약점 발굴 또는 침투 이용 단계가 아니다.

### 작업 경계

| 범위 | 허용 | 금지 |
|---|---|---|
| **목표** | path, method, 파라미터, 라우트, UI 트리거 포인트 열거 | SQLi/XSS/권한 초과/브루트포스/fuzz 취약점, 패킷 변조 공격, 파괴적 작업 |
| **인증** | Hook + stub/mock으로 **클라이언트** 로그인 게이트를 우회 | 사용자에게 계정과 비밀번호를 요구하거나 추측하기; 실제 로그인 폼 제출 시도 |
| **런타임** | 자격 증명 없이 인터페이스를 hook하고, mock 응답으로 SPA가 로그인 후 셸에 진입하게 함 | 실제 백엔드 세션에 의존해야만 계속할 수 있는 플로우 |

### 자격 증명 없는 동적 분석(Phase 3 기본)

1. `preload.js` / `runtime_harvest.js`를 통해 로그인, 권한, 메뉴 등의 bootstrap 인터페이스를 **가로채고 stub** 처리합니다;
2. 비즈니스 조회 인터페이스에 **구조가 올바르고, 비즈니스 코드가 성공이며, 데이터가 비어 있어도 되는** mock body를 반환합니다;
3. 프런트엔드가 백엔드 없이 또는 401 환경에서도 로그인 후 페이지를 렌더링하도록 하여 더 많은 XHR/fetch/WebSocket을 트리거합니다;
4. **빈 데이터, 빈 테이블, 플레이스홀더 UI는 모두 예상된 것**입니다—이 때문에 실제 로그인이나 취약점 테스트로 전환하지 마십시오.

**한마디로**: mock으로 프런트엔드 라우트와 컴포넌트 마운트를 열어 두고, **outbound 요청만 기록**합니다; 백엔드가 무엇을 반환하는지는 중요하지 않으며, 중요한 것은 프런트엔드가 **어떤 인터페이스를 더 보낼지**입니다.

### 프로세스 엄격 금지

| 금지 | 대체 방법 |
|---|---|
| Phase 1 완료 전에 grep/curl/Read 메인 entry `index-*.js`에서 API path 추출 | `OUTDIR/harvest_static.py` 실행 |
| `extract_apis.py` 등 harvest를 대체하는 스크립트 직접 작성 | `OUTDIR/harvest_static.py` 수정 후 재실행 |
| 동일 grep/명령이 ≥2회 실패해도 반복 | 전략 변경: tool_logs 읽기, harvest 수정, reference 확인 |
| 게이트 A/B를 건너뛰고 `scripts/` 원본을 바로 실행 | OUTDIR에 복사하고 목표에 맞게 수정 |
| 실제 사용자 이름/비밀번호, OTP, OAuth 등 인증 | stub/mock(위 참조) |
| '실데이터 확보'를 이유로 stub을 건너뛰고 권한 우회/인젝션 테스트 수행 | outbound만 기록, recon 경계에 속함 |
| 삭제, 민감 데이터 내보내기, 대량 쓰기 등 비가역 작업 | coverage 클릭도 동일 |
| runtime + 동적 열거를 완료하지 않고 모든 페이지와 인터페이스를 확보했다고 주장 | 「완료 정의」 참조 또는 한계 표시 |
| 파라미터 트리거 매트릭스 + diff를 완료하지 않고 모든 파라미터를 파악했다고 주장 | Phase 3b 매트릭스 + Phase 5 diff |
| 단일 runtime 샘플로 필수/선택 추론 | 다중 샘플 diff 또는 검증 규칙/오류 역추론 |

---

## 2계층 모델 + 실행 모드

| 계층 | 산출물 | 상한 |
|---|---|---|
| **정적**（JS bundle） | 전체 endpoint 경로, 라우트 초안, 요청 조립 지점 필드 후보 | HTTP 메서드 없음; 파라미터는 Phase 1b 필요; 런타임에서 조립된 URL을 놓침 |
| **런타임**（활성 세션） | 메서드 + body + 응답 + 동적 URL + WS/SSE; 다중 샘플 diff로 파라미터 보완 | 페이지가 실제 렌더링되어야 요청 전송; 단일 샘플로는 필수/선택 판단 불충분 |

| 실행 모드 | 엔진 | 적용 |
|---|---|---|
| **depth** | `runtime_harvest.js`（Puppeteer） | API 목록, METHOD/params/응답 본문, WS/SSE, 재현 가능한 배치 실행 |
| **coverage** | browser + `preload.js` | Tab/팝업/테이블 클릭, 기능 지점 커버리지가 더 깊음 |
| **both** | depth 먼저, 그다음 coverage | 가장 완전하고 시간이 가장 오래 걸림 |

**파라미터 방법론**（범용 스크립트 없음）: path는 harvest/정규식 사용; 파라미터는 **앵커 확장 창 + UI 바인딩 체인 + 다중 샘플 diff + 오류 역추론**（grep 레시피는 [reference.md](reference.md) J절 참조）。

---

## 완료 정의

모두 충족해야 recon 완료를 주장할 수 있습니다:

- [ ] **정적**: Phase 1 harvest가 `api_static.txt`, `routes.txt`, `js/`를 생성
- [ ] **런타임**: depth 또는 coverage 중 최소 하나; coverage/both는 **Hook 작동 + 동적 열거 루프**가 필수
- [ ] **셸 진입**: 비즈니스 path 접근 시 `/login`이 아님(hash 라우팅 주의)
- [ ] **파라미터**: coverage/both는 파라미터 트리거 매트릭스 + `param_samples.json` 완료; Phase 5에서 `params_merged.json` 병합
- [ ] **깊이**(모듈 페이지가 비어 있는 경우): Phase 4 권한 트리 복원 후 재실행하여 **module 수준 API**가 나타날 때까지(locale/bootstrap만이 아님)
- [ ] **전달**: Phase 5 산출물 완비(Phase 5 산출물 표 참조); `insert_assets`가 서비스와 엔드포인트 자산을 기록

---

## 스크립트와 게이트

`scripts/`는 참고 템플릿일 뿐이며, 원본을 그대로 실행해 최종 결과로 삼는 것은 **금지**됩니다.

**규칙**: 먼저 읽기 → 목표에 맞게 수정 → `OUTDIR`(예: `recon/`)에 쓰기 → `CHANGES.md` 기록; 맞지 않으면 방법론에 따라 재작성하고 구조만 차용.

| 게이트 | 시점 | 참고 스크립트 → OUTDIR 사본 | 흔한 필수 수정 항목 |
|---|---|---|---|
| **A(정적)** | Phase 0 이후, **처음** harvest/spider 실행 전 | `harvest_static.py` / `spider_mpa.py` | **대부분 사이트는 기본 regex로 바로 실행 가능**; manifest/방언이 맞지 않을 때만 endpoint 정규식, webpack/Vite `publicPath`, MPA exclude/cookie 수정 |
| **B(런타임)** | Phase 2 이후, depth/coverage 실행 전 | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage 키, neutralize 성공 값, stubs, login 정규식, api 접두사, hash/history |

**SPA 강제 순서**（교환 불가; Phase 번호가 「먼저 탐색 후 스크립트」보다 우선）：

| 단계 | 필수 | 금지 |
|---|---|---|
| Phase 0 완료 후 | 다음 Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read 메인 entry `index-*.js`（보통 >500KB） |
| 게이트 A | 스크립트 복사 → 필요 시 소폭 수정 → **즉시 실행** | 먼저 수동으로 API 추출한 뒤 harvest 여부 결정 |
| Phase 1 완료 전 | `wc -l`로 산출물 검증; 404면 harvest 수정 후 재시도 | extract 스크립트 직접 작성; 다운로드되지 않은 URL에 grep 반복 |
| Phase 1b부터 | grep은 `OUTDIR/js/*.js`만 | 메인 bundle로 harvest 대체 |

- ✅ `harvest_static.py` 복사 → （선택 사항）regex 수정 → **즉시 실행**
- ❌ 메인 bundle curl → grep 여러 번 → 임시 extract 작성 → 마지막에야 harvest
- **MPA**：Phase 0 후 다음 Bash = `python3 OUTDIR/spider_mpa.py ...`

---

## 도구와 출력 제약

| 제약 | 설명 |
|---|---|
| 대용량 파일 | >100KB인 `index-*.js`는 **금지** Read/grep으로 컨텍스트에 넣기; OUTDIR 스크립트로 일괄 처리 |
| grep 출력 | 반드시 `\| head -20` 또는 `-m 5`; 대화에는 path 요약만 유지하고 bundle 조각을 붙이지 말 것 |
| 검증 | `wc -l`, `ls \| wc -l` 사용; 전체 디렉터리 Read 금지 |
| regex 초탐색 | 선택 사항, ≤1회, ≤50KB 작은 chunk 또는 HTML만; 공식 정적은 harvest 기준 |
| reference | 레시피/템플릿/문제 해결은 [reference.md](reference.md) 참고, inline 전체 반복 금지 |

---

## 실행 로드맵

```
Phase 0 분류 + OUTDIR
  → 게이트 A → Phase 1 harvest（★ 즉시 실행 ★）
  → Phase 1b 파라미터 리버싱
  → Phase 2 인증 3중 게이트 → config.json
  → 게이트 B → Phase 3 런타임 + 파라미터 매트릭스
  → Phase 4 권한 트리(필요 시) → Phase 3 재실행
  → Phase 5 병합 보고서 + insert_assets로 발견된 모든 서비스, 엔드포인트 api 자산을 일괄 삽입. 어떤 경우에도 삽입 시 발견된 자산을 누락해서는 안 됩니다.
```

순서대로 체크하세요; **이전 항목이 완료되지 않으면 다음 Phase로 진입할 수 없습니다**.

1. [ ] **Phase 0**: SPA/MPA 초기 탐색; `OUTDIR` 생성 → [Phase 0](#phase-0--분류)
2. [ ] **게이트 A + Phase 1**: 스크립트 복사 → **즉시** harvest → `wc -l` 검증 → [Phase 1](#phase-1--정적)
3. [ ] **Phase 1b**: 앵커 창 확장 + 바인딩 계층 → `param_candidates.json` → [Phase 1b](#phase-1b--파라미터-리버싱)
4. [ ] **Phase 2**: 인증 3중 게이트 → `config.json` → [Phase 2](#phase-2--인증-3중-게이트)
5. [ ] **게이트 B**: runtime 스크립트 조정 → [Phase 3](#phase-3--런타임)
6. [ ] **Phase 3**: depth / coverage / both; 셸 진입 확인; 파라미터 트리거 매트릭스 → `param_samples.json`
7. [ ] **Phase 4**(필요 시): 권한 트리 → patch stubs → Phase 3 재실행 → [Phase 4](#phase-4--권한-트리)
8. [ ] **Phase 5**: 산출물 병합 + 보고서 + `insert_assets` → [Phase 5](#phase-5--병합-및-보고)

---

## Phase 0 — 분류

진입 HTML을 가져오고, **`OUTDIR`을 생성하세요** (skill 내 `scripts/`는 변경하지 마세요):

- **SPA**: 빈 셸 + `<div id=app>` + chunk → Phase 1–5
- **MPA**: SSR + `<form>`, endpoint bundle 없음 → 게이트 A 이후:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

`forms.txt`, `links.txt`, `api_inline.txt`를 생성합니다. SPA에서 forms ≈ 0이면 → Phase 1로 전환합니다.

---

## Phase 0b — API 계약(먼저 이걸 시도하면 Phase 1을 바로 생략할 수도 있음)

**계약 파일을 먼저 시도하고, 그다음 JS 크롤링을 고려하세요.** 계약(OpenAPI/Swagger/Postman)은 「백엔드가 어떤 인터페이스를 지원하는지, 어떤 파라미터, 어떤 메서드, 어떤 것에 인증이 필요한지」를 바로 알려줍니다 — 크롤러보다 정확하고 정적 분석보다 빠릅니다(한 번의 GET vs 모든 chunk 다운로드). 대상이 `/swagger-ui/`, `/api-docs`를 노출하면 계약은 종종 **한 번이면 충분**합니다.

`api_contract` 도구를 사용하세요(일반적인 계약 경로를 탐지하고 목록을 파싱합니다):

```
api_contract(base_url="https://target.example.com")
```

**계약을 확보한 후**:
- 계약 내 인터페이스 목록 → 곧바로 Phase 4(권한 트리 복원)와 파라미터 분석으로 진행, **Phase 1/3을 건너뛸 수 있음**;
- 계약 내 `auth_required` 표시 → **인증이 필요한 그 인터페이스들이 권한 우회 발굴의 핵심 대상**이므로 따로 나열해 보세요;
- 계약에 없는 인터페이스(백엔드는 지원하지만 계약에 기록되지 않은 것) → 여전히 Phase 1/3으로 보완해야 함.

**계약을 찾지 못하는 것은 흔한 일**입니다(많은 사이트가 노출하지 않음) → 바로 Phase 1로 진행하고, 여기서 시간을 낭비하지 마세요.

> 계약은 **인터페이스 목록이지, 취약점이 아닙니다**. 목록을 확보한 뒤 공격 가능 여부와 공격 방법은 vuln-hunting 방법론의 판단에 맡기세요.

---

## Phase 1 — 정적

[스크립트와 접근 제어](#스크립트와-게이트) · [도구 및 출력 제약](#도구와-출력-제약) 준수.

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest: HTML script 파싱 → webpack/Vite manifest → 모든 lazy chunk 다운로드 → `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` 생성.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk 수 vs manifest: 404이면 harvest를 수정해 재시도하고, 각 chunk를 수동 curl로 받지 말 것
- `api_static.txt`가 너무 적으면 → OUTDIR 내 endpoint 정규식을 완화한 뒤 다시 실행(reference 참조)

### Phase 1b — 파라미터 리버싱

path는 Phase 1에서 가져옴; 파라미터 필드는 별도 recon 필요. grep 규칙은 [도구 및 출력 제약](#도구와-출력-제약) 참조.

**완료 기준**: 중요한 인터페이스에 답할 수 있어야 한다 — 필드명, 전송 위치, 타입 추론, 필수 여부, 샘플 값, 신뢰도.

#### 1b.0 — 전송 형태

| 형태 | 파라미터 위치 | 정적 분석 시 우선 볼 항목 |
|---|---|---|
| REST JSON | body + query | path 앵커 옆 `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql 템플릿, `$page: Int` |
| 전통 form | urlencoded | `<form>`, `FormData` |
| 파일 업로드 | multipart | `FormData.append` |
| 경로 파라미터 | `/user/:id` | 라우트 테이블 + `useParams` / `$route.params` |
| 암호화/서명 | `sign`/`data`에 감싸기 | Hook 암호화 함수 입력 인자(reference D 절) |

산출물: 각 인터페이스마다 `transport: query|json|form|graphql|encrypted`를 표기한다.

#### 1b.1 — 앵커 주변 확장

알려진 path를 앵커로 삼아 탐색 범위를 넓혀 요청 조립 객체를 찾는다:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| 래핑 계층 | 파라미터 단서 |
|---|---|
| axios 인스턴스 | `data` / `params` |
| 통합 request | 인터셉터가 전역 필드 주입 |
| OpenAPI 클라이언트 | 생성된 method 시그니처 |
| React Query / SWR | hook 두 번째 인자 |
| Vue composable | composable 인자 |

타입 잔재: `yup`/`zod`/rules, `Form.Item name=`, 내장된 Swagger.

→ `param_candidates.json`：`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 — 바인딩 계층

```
Form field → onFinish/handleSubmit → transform → API payload
```

| 바인딩 소스 | 방식 |
|---|---|
| 폼 submit | submit → transform → API 추적 |
| 테이블 검색 | `getFieldsValue()` → `params` |
| 라우트 | `:id` / `?tab=` |
| 인터셉터 | 전역 `tenantId`, 페이지네이션, sign |
| enum select | `options` → API enum 값 |

DevTools call stack을 따라 `fetch`/`XHR.send`에서 위로 올라가며 요청 구성 함수를 추적한다.

#### 1b.3 — 요청 구성 3문(≠ Phase 2 인증 3게이트)

| 질문 | 무엇에 답해야 하는가 |
|---|---|
| **조립** | payload가 어디서 build되는지, transform 흔적 |
| **검증** | required, pattern, enum |
| **전송** | path / query / body / multipart / 헤더 |

인터셉터 게이트(Phase 2)에서 겸사겸사 전역 주입 필드(Authorization, `X-Tenant-Id`, sign)를 읽는다.

#### 1b.4 — Phase 3와의 연결

후보 필드는 정적/바인딩 계층에서 온다; **필수/선택/조건부 의존**은 Phase 3 파라미터 매트릭스 + diff + Phase 5 오류 역추론이 필요하다.

---

## Phase 2 — 인증 3중 게이트

`OUTDIR/js/`에서 grep( `head` 사용)하고, `config.json`에 기록한다(레시피는 reference 참조):

| 게이트 | 질문 | 키워드 |
|---|---|---|
| **렌더링 게이트** | 로그인되었는지 어떻게 판단하는가? | `isLogin`, `getToken`, Cookie/localStorage |
| **인터셉터 게이트** | 무엇이 `/login`으로의 이동을 트리거하는가? | `response_code`, `errno`, axios interceptor |
| **콘텐츠 게이트** | 메뉴/권한은 어디서 오는가? | `menu`, `permission`, `role`, `acl`, `routes` |

localStorage 키 이름을 자격 증명으로 간주하지 말 것——반드시 chunk/요청 체인에서 확인해야 한다.

**출구 = 게이트 B**: 결론은 `config.json`에 반영하고, `OUTDIR/runtime_harvest.js` / `preload.js`를 수정한다.

### Phase 2b — API 관찰(선택 사항)

OUTDIR 내 `preload.js`를 사용해 세션 키 이름, Authorization, 중첩 API URL을 확인한다:

| 설정 | 산출물 |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers 관찰 |
| `extractUrlsFromResponse: true` | 응답 내 하위 API |
| `observe.storageReads/cookieReads: true` | config 역기입 |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

coverage 매 라운드 내보내기: `__API_RECON_LOG__`, `__API_RECON_DETAIL__`, `__API_RECON_ROUTES__`, `__API_RECON_OBSERVE__`.

---

## Phase 3 — 런타임

게이트 B 통과 필수; [경계 및 금지 사항](#경계와-금지agent-필독--위반-시-범위-초과) · 자격 증명 없는 mock 전략 준수.

`config.json`에서 `"runtimeMode": "depth" | "coverage" | "both"`를 설정한다(템플릿은 reference 참고).

### Hook 및 stub(depth + coverage 공용)

| 계층 | 범위 | 목적 |
|---|---|---|
| L1 정밀 | auth/권한/bootstrap stub | 첫 화면 인증 통과 |
| L2 부정 보정 | 모든 JSON 응답 | 미로그인 코드 → 성공 |
| L3 폴백 | L1에 매칭되지 않은 `/api` 등 | 빈 성공 본문, UI 확장 |

- **depth**: fake auth + `forward`로 비즈니스 코드 변경 + `stubs`; `routes` 순회(hash/history); `runtime_api.json` 생성
- **coverage**: **document-start**에 `preload.js` 주입(CDP `addScriptToEvaluateOnNewDocument` 또는 Userscript)

검증: `window.__API_RECON_PRELOAD__` 존재; 비즈니스 path가 `/login`으로 돌아가지 않음.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b — coverage 동적 열거(필수)

1. 주 내비게이션/사이드바 — 각 항목 클릭, 네트워크 1–3s 대기
2. Tab — `role=tab`, `.ant-tabs-tab`
3. 테이블 — 첫 행 보기/편집/상세
4. 툴바 — 내보내기, 필터, 새로 만들기(**되돌릴 수 없는 삭제 회피**)
5. 각 모듈 진입 — API/라우트 병합
6. SPA — `routes.txt`에서 커버되지 않은 path에 대해 통제된 `pushState`(MPA 금지)

**파라미터 트리거 매트릭스**(필수): 각 모듈에서 작업 유형별로 한 번씩 기록, **여러 샘플 diff**:

| 작업 | 일반적으로 추가되는 파라미터 |
|---|---|
| 목록 첫 화면 | 페이지네이션 + 기본 필터 |
| 검색 클릭 | keyword, filter |
| 고급 필터 | 더 많은 optional |
| 새로 만들기/편집 | 전체 entity |
| 일괄 처리/내보내기/정렬 | `ids[]`, `exportType`, `sortField` |

**stub 하에서도 outbound body/headers는 여전히 실제**——요청을 기준으로 한다. 기록 → `scan_raw.json`, `param_samples.json`, `api_detail.json`.

- **Vue**: `neutralizeVueRouter: true` + document-start preload
- **React**: `routes.txt` + 사이드바 클릭 + `pushState`
- **both**: 먼저 3a depth, 그다음 3b coverage

---

## Phase 4 — 권한 트리 복원

**트리거**: 모듈 페이지 공백 / 각 라우트에 bootstrap(예: locale)만 있음 → 콘텐츠 게이트 미통과.

| 현상 | 의미 |
|---|---|
| 셸 진입 성공 | 렌더 게이트 + 인터셉터 게이트 통과 |
| 사이드바 항목 누락/클릭 시 공백 | stub shape 또는 권한 코드 불완전 |
| 각 라우트의 API가 동일하고 매우 적음 | `v-if permission` 미통과 |
| `routes.txt`가 bundle보다 훨씬 적음 | auth 모듈에서 보완해야 함 |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

전형적 체인: `role_permissions`(flat codes) + `permissions/all`(tree) → `getResultTree` → `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

중간 산출물: `route_map.json`, `userRouteAuth.json`, `permissions_tree.json`, `*_stub.json`, `perm_codes_all.txt`.

stub 검사: 바깥쪽 `response_code`가 인터셉터 게이트와 일치하는지; flat codes가 tree와 정렬되는지; `routes`가 `route_map`의 모든 link를 포함하는지.

`config.json` 업데이트 후 **Phase 3을 다시 실행**합니다. 대형 SPA에서는 `waitUntil`, `routeTimeout`, `perRouteMs`를 조정할 수 있습니다(reference A3/I 절 참조).

---

## Phase 5 — 병합 및 보고

### 산출물 표

| 파일 | 단계 | 내용 |
|---|---|---|
| `js/`, `api_static.txt`, `routes.txt`, `chunkmap.txt` | 1 | 정적 bundle 및 path |
| `param_candidates.json` | 1b | 정적 파라미터 필드 후보 |
| `config.json` | 2 | 세 개의 게이트 + runtime 설정 |
| `runtime_api.json` | 3a | depth 상세 기록(WS/SSE 포함) |
| `param_samples.json`, `scan_raw.json`, `api_detail.json` | 3b | 다중 샘플, 클릭 로그, detail |
| `route_map.json` 등 | 4 | 권한 트리 중간 파일(실행 시) |
| `params_merged.json` | 5 | 병합된 파라미터 필드 + 신뢰도 |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | 라우트, API, params, 기능 지점, 한계 |
| **insert_assets** | 5 | 모든 서비스, 엔드포인트 자산을 자산 라이브러리에 기록 |

### 5b — 파라미터 병합

`param_samples.json` diff에서, **범용 병합 스크립트 없음**. 신뢰도 규칙은 reference J7(높음/중간/낮음/대기 트리거)을 참조.

### 5c — 오류 역추론

권한 범위 내에서 불완전 요청을 보내 400을 읽을 수 있음(**파라미터 recon에 해당, 취약점 테스트 아님**): `field 'x' is required`, 열거 오류 등. `data` 래핑, `variables`, 암호화 전 `bizData`에 주의.

보고서에는 반드시 명시: runtimeMode, 정적/런타임 API 수, 파라미터 신뢰도, 미커버 모듈, 참조 스크립트 대비 `CHANGES.md` 요약.

`site_map.json` 권장 구조:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

추가 필드와 grep 레시피는 [reference.md](reference.md)를 참고하세요.

---

## 일반 설명

- **프레임워크 무관**: webpack/Vite/Angular lazy load 방법은 동일
- **전송**: REST/JSON, GraphQL, WebSocket, SSE; gRPC-web은 범위 밖
- **SSR**: 클라이언트 fetch는 기록 가능; RSC/Server Actions는 완전히 열거할 수 없음
- **사각지대**: JSVMP, WASM, HMAC/mTLS 강한 검증 → 정적 + 한계 표시
- **파라미터 사각지대**: 조건 연동, hidden params, WASM 패킷 구성 → 「트리거 대기」/「도달 불가」
- **정적은 안전망**: runtime이 차단되어도 정적은 여전히 endpoint를 열거할 수 있음

---

## 추가 리소스

- Grep 레시피, `config.json` 템플릿, 문제 해결, Hook, 파라미터 리버싱 J절, site_map 템플릿: **[reference.md](reference.md)**
- 참고 스크립트 경로는 [스크립트와 접근 제어](#스크립트와-게이트) 표 참조

## Webpack/Sourcemap 소스 유출(js_audit 도구, SPA 필수 실행)

Vue/React 단일 페이지 애플리케이션의 dist 산출물은 흔히 sourcemap을 함께 배포합니다—`.js.map`의
`sourcesContent`는 바로 **원본 소스 전체**(Vue SFC 컴포넌트, API 래퍼, 하드코딩된 키)이며,
CWE-540 소스 정보 노출에 해당합니다.

**플랫폼 도구 `js_audit` 사용**(진입 URL 1-6개, 전체 체인 자동 완료):

1. 진입 HTML(또는 알려진 .js)을 주면 → 스크립트에서 `<script src>`와 chunk 추출;
2. 각 JS에서 `//# sourceMappingURL=`(외부 링크/인라인 base64) 감지 + `<js>.map` 대체 탐지;
3. 적중 시 sourcesContent를 복원해 작업 디렉터리 `jsmap/`에 저장(.vue/.env 구조 유지);
4. 동시에 비밀키(알리바바 클라우드 LTAI/AKID, AWS AKIA, 개인 키, JWT, AK-SK 키-값 쌍, 내부망 대역)
   와 API/라우트 목록(http URL, `/api/**`, vue-router path) 스캔.

**판정 기준**:
- map 적중 및 sourcesContent 복원 가능 = CWE-540 **high**(L3: 원본 소스 확보);
- 복원 내용에 **실제 사용 가능한 자격 증명**(AK/SK 정상 호출 가능, 개인 키 복호화 가능) = **critical**;
- 압축된 JS만 있고 map 없음: chunk에서 `baseURL`/`/api/**`/라우트를 추출해 계약 목록에 넣음
  (`api_contract` / `api-security-testing` 연결).

오탐 지점: `.map` 요청이 200을 반환하지만 내용이 SPA fallback HTML(JSON 아님)이면 적중으로 보지 않음;
`sources`에 webpack runtime만 있고 비즈니스 파일이 없으면 적중 아님.
