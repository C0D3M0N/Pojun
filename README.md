<div align="center">

<img src="screenshots/pojun-logo.png" width="96" alt="Pojun"/>

# 파군 Pojun

**AI 자율 침투 테스트 플랫폼 · 한 문장 목표에서 납품 가능한 취약점 보고서까지**

> 파군, 북두칠성의 일곱 번째 별, 정벌과 변국을 주관한다.<br/>
> 방어선의 틈을 찾아내고, 그 틈을 네게 증명해 보이겠다.

[![Release](https://img.shields.io/github/v/release/chu0119/Pojun?label=%E7%89%88%E6%9C%AC&color=red)](https://github.com/chu0119/Pojun/releases)
[![CI](https://github.com/chu0119/Pojun/actions/workflows/ci.yml/badge.svg)](https://github.com/chu0119/Pojun/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/license-AGPL--3.0-blue)](LICENSE)
![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)
![Platform](https://img.shields.io/badge/platform-Linux%20%7C%20macOS%20%7C%20Docker-lightgrey)
![Docker](https://img.shields.io/badge/Docker-ghcr.io-2496ED?logo=docker&logoColor=white)

**Go 단일체 백엔드** · **Next.js 내장 프론트엔드** · **PostgreSQL** · **다중 Agent 자율 진행** · **전 과정 증거 기록**

📦 [한 줄 명령으로 ](#빠른-시작) 설치 · 🧠 [단일 스킬 버전 pojun-skill](https://github.com/chu0119/pojun-skill) —— 이 플랫폼 방법론의 단일 skill 버전, 어떤 AI Agent든 설치 즉시 사용 가능

</div>

---

## 빠른 시작

> **PostgreSQL**에 의존합니다(설치 스크립트/Compose에서 자동 처리); 탐색하려면 UI에서 **LLM**을 설정해야 합니다.
> （Anthropic / OpenAI / 임의의 호환 게이트웨이, 다중 채널 폴링）。자세한 설치 방법, 시스템 선택,
> 공인망 배포 및 업그레이드 → [설치 상세](#설치-상세).

**Linux(Debian / Ubuntu / RHEL / Kali 등, root로 실행, 완전 자동 대화형 설치):**

```bash
curl -fsSL https://github.com/chu0119/Pojun/releases/latest/download/install.sh | sudo bash
```

**macOS 13+(Apple Silicon / Intel, 단일 명령, sudo 불필요):**

```bash
curl -fsSL https://github.com/chu0119/Pojun/releases/latest/download/install.sh | bash
```

자동 완료: Homebrew 확인(없으면 설치) → PostgreSQL 16 설치 및 서비스화 → 다운로드 및
darwin 패키지 검증 → config.json 생성 → launchd 사용자 레벨 서비스 등록(부팅 시 자동 시작 +
크래시 자동 재기동) → 상태 점검. 침투 도구와 LibreOffice 등 `brew install`는 필요 시 설치
(누락된 도구는 「호스트 환경」 페이지에 사실대로 표시됩니다), 자세한 내용은 [설치 상세](#설치-상세)를 참조하세요.

**Windows / 기존 Docker(툴체인이 모두 이미지 안에 있어 호스트 설치 불필요):**

```bash
git clone --depth 1 https://github.com/chu0119/Pojun.git pojun && cd pojun
cp .env.example .env    # Windows에서는 copy 사용; 최소한 POSTGRES_PASSWORD는 변경
# Windows(Docker Desktop, WSL2 백엔드):
docker compose -f docker-compose.yml -f docker-compose.windows.yml up -d
# macOS（Docker Desktop / OrbStack）：
docker compose -f docker-compose.yml -f docker-compose.macos.yml up -d
# Linux / 기타:
docker compose up -d
# → http://127.0.0.1:8787
```

> **원격 호스트(VPS / 클라우드 서버)**: 콘솔은 기본적으로 `127.0.0.1`에만 바인딩되므로, 설치 후 원격에서 바로 열면
> 「연결 거부」가 발생합니다. 먼저 터널 `ssh -L 8787:127.0.0.1:8787 <user>@<host>`을 만든 뒤
> `http://127.0.0.1:8787`에 접속하거나, 설치 시 명시적으로 `--listen=0.0.0.0:8787`을 지정하세요(경고가 뜨며,
> 방화벽을 직접 설정해야 합니다. 공인망은 HTTPS 리버스 프록시 우선, 「수신 주소와 노출 범위」 참고).

**설치 후(3분 만에 시작):**

1. 브라우저에서 `http://127.0.0.1:8787` 열기 → 관리자 비밀번호 초기화(8자 이상)
   (기본은 로컬만; 다른 머신에서 접근하려면 명시적으로 개방하거나 리버스 프록시 필요, 「수신 주소와 노출 범위」 참고)
2. 「LLM 구성」 페이지에서 모델 채널 구성(채널 2개 이상 + 폴링 활성화 = 실전 권장); Anthropic/OpenAI/
   DeepSeek 등 OpenAI 호환 엔드포인트는 base_url + key + model을 바로 입력(예: DeepSeek:
   `https://api.deepseek.com` + `deepseek-chat`/`deepseek-reasoner`)
3. 「호스트 환경」 페이지에서 필요에 따라 도구 설치(Docker 이미지에 일반 툴체인이 내장되어 있으며, 실제 사용 가능 항목은 페이지 점검 결과 기준)
4. 새 작업 생성, 한 문장 목표 입력

---

## 디렉터리

| | |
|---|---|
|**🚀 배포**|[빠른 시작](#빠른-시작) · [설치 상세](#설치-상세) · [설정 빠른 참조](#구성-빠른-참조)|
|**🧭 먼저 읽기**|[왜 파군인가](#왜-파군인가) · [60초 만에 이해하기](#60초로-이해하기) · [인터페이스 한눈에 보기](#인터페이스-개요)|
|**🧠 능력**|[핵심 역량 개요](#핵심-역량-개요) · [특화 역량 심층 탐구](#특화-기능-심층-탐구) · [역량 심층 탐구](#역량-심층-분석) · [시스템 아키텍처](#시스템-아키텍처)|
|**📱 특별 기획**|[위챗 미니프로그램](#13-위챗-미니프로그램-침투-패키지는-입구일-뿐-백엔드가-진짜-주전장이다) · [APK/모바일](#14-모바일과-바이너리-apk는-진입점-중-하나일-뿐) · [소스 코드/JS/계약](#15-소스-코드--프런트엔드--api-계약-보이지-않는-인터페이스를-찾아내기) · [수출 인프라](#17-출구-인프라-프록시-풀-clash-ssh-점프-호스트-c2)|
|**⚖️ 차이**|[핵심 설계 트레이드오프](#핵심-설계-트레이드오프와-불변-조건) · [유사 프로젝트와의 차이](#유사-프로젝트와의-차이) · [적용 및 비적용](#적용-및-비적용)|
|**🧰 자산**|[내장 자산 목록](#내장-자산-목록-스킬--mcp--도구) · [실전 규율](#실전-규율과-보안-경계)|
|**👥 참여**|[개발 및 기여](#개발-및-기여) · [문서 색인](#문서-색인) · [출처 고지](#출처-고지) · [라이선스 및 면책 고지](#라이선스-및-면책-고지)|

---

## 왜 파군인가

자율 침투 Agent는 흔히 '대형 모델이 스캐너를 연속 호출하게 하는 것'으로 오해되기 쉽다. 실제로 승인된 프로젝트를 수행해 본 사람이라면 알겠지만, 어려운 점은 스캔을 시작하는 데 있지 않고 다음 네 가지 질문에 있다:

1. **자신이 끝났는지 아는가?** 대부분의 Agent는 '모델이 완료했다고 말함'을 완료로 간주하고, 보고서에는
   '의심', '존재할 수 있음'만 가득해 고객이 인수 검수할 수 없다.
2. **증거를 내놓을 수 있는가?** 스캐너 적중, 버전 매칭, 모델 추론 모두 하나의 finding을 만들 수 있지만,
   기계적으로 재현 가능한 요청/응답, 명령 출력, 영향 증명을 내놓지 못한다.
3. **긴 작업에서 규율을 유지할 수 있는가?** 컨텍스트가 길어지면 목표를 잃고, 같은 함정을 반복하고, 범위를 잊는다;
   컨텍스트가 짧아지면 공격 체인을 이어가지 못한다.
4. **경계가 신뢰할 수 있는가?** '승인 범위만 테스트한다'고 말하지만 Bash, MCP, 브라우저, 프록시가 각자 움직여,
   플랫폼은 실제 출구와 실제 요청을 전혀 모른다.

파군의 설계 목표는 'AI가 도구를 몇 개 더 호출하게 하는 것'이 아니라, 규율 있는 침투 테스트 엔지니어의
업무 방식을 실행 가능한 메커니즘으로 분해하는 것이다: **목표는 검수 가능해야 하고, 발견은 증명 가능해야 하며, 공격 체인은 계속 이어질 수 있어야 하고,
범위는 코드로 구현되어야 하며, 긴 작업은 수습할 수 있어야 하고, 비용은 명확히 계산할 수 있어야 한다.**

### ‘AI + 스캐너’와의 근본적 차이

| |일반적인 방법|파군|
|---|---|---|
|작업 완료|모델 자체 평가 / 라운드가 소진되면 즉시 중지|목표 + 수용 기준 + `goal_met` 게이트；미달성 시 강제로 「미완료」 기록|
|취약점 확인|스캐너 출력을 데이터베이스에 직접 저장|증거 등급 + 기계적 검증 + 적대적 자체 점검; critical/high는 반드시 재현 가능해야 함|
|보고|finding 목록을 Markdown으로 합치기|Word 공문 수준 산출물: 목표 달성 현황, 트래픽 증거, 재측정 기록, 수정 로드맵|
|긴 작업|컨텍스트가 초과되면 잊어버린다|Index / Summary / Raw 세 계층 컨텍스트 + 압축 + 가치 워치독|
|범위 제어|프롬프트에 「선을 넘지 마」라고 쓰여 있다|작업 범위 + 쓰기 저장 가드 + Program Profile 네이티브 HTTP 하드 제약|
|출구|트래픽이 최종적으로 어디로 나가는지 모르겠다|각 작업을 빌드할 때 읽기 전용 이그레스 영수증을 기록합니다: 역할, 캡처, 프록시 풀, UA|
|품질 회귀|수동으로 다시 실행|20개의 내장 평가 시나리오 + 결정론적 finding 회귀 라이브러리|
|공격 표면|Web 스캔 위주|미니 프로그램 / APK / 소스 코드 / JS / LLM / 클라우드 / AD / 미들웨어 / 무선 / 스마트 컨트랙트|
|비용|단일 채널이 전류 제한에 도달할 정도로 과열되다|다채널 폴링 + 회로 차단 + 역할 라우팅 + 예산 게이트 + 도구 라우팅 학습|

> 파군은 「원클릭으로 모든 목표를 뚫는 것」을 추구하지 않는다. 그것이 추구하는 것은: **권한 범위 내에서, 입증할 수 있는 취약점
> 더 깊게 파고들고, 증명할 수 없는 결론은 격을 낮추며, 끝내지 못한 작업은 끝내지 못했다고 사실대로 표시한다.**

단일 머신 실측 베이스라인(실제 승인 프로젝트 데이터, Kali 배포): 12개 작업, 56,000+회 도구 호출,
**295개 확인 취약점**(심각 28 / 고위험 140), 2,752개 자산 노드, 전 과정 무인 운영.

### 다른 사람이 한 번에 복제하기 어려운 6가지

1. **위챗 미니프로그램 전체 체인**: 「언패킹 스크립트 하나 제공」이 아니라 wxapkg 안전 언패킹 + 품질 게이트 +
   `miniapp_audit` + A/B 권한 우회 + 클라우드 개발/결제/오픈 기능 + 증거/보고서.
2. **모바일/소스 코드/JS/계약**: APK 리버싱, sourcemap 복원, OpenAPI 계약 열거, 최종적으로 모두
   플랫폼 네이티브 HTTP와 증거 체인으로 돌아갈 수 있다.
3. **다중 공격 표면**: AI/LLM, 클라우드/K8s, Windows AD, MQTT/AMQP/Kafka 등 15개 프로토콜 라이브러리, 무선/하드웨어,
   스마트 컨트랙트까지, Web 스캔만 있는 것이 아니다.
4. **출구 인프라**: 프록시 풀 + Clash/mihomo + SSH 점프 호스트 + C2 3가지 형태 + 작업별 출구 영수증.
5. **조립 가능한 플랫폼**: 24 Skill / 10 MCP / 92 도구 / 5 Playbook / 사용자 정의 도구와 Agent,
   전부 UI 구성, 다음 조립 시 적용.
6. **품질 폐루프**: 목표 게이트 + 증거 등급화 + 결정론적 회귀 + 20개 평가 시나리오 + OTel/명령/로그 감사.

---

## 60초로 이해하기

|단계|파군이 무엇을 했어?|
|---|---|
|**입력**|한 문장 목표 + 권한 범위(도메인/IP/기업 주체); 선택적 SRC Program Profile(플랫폼, scope, excluded, RPS, 시간 창, 동시성, dry-run)|
|**특별면**|미니 프로그램（wxapkg）/ APK / 소스 코드 / JS / AI-LLM / 클라우드-K8s / AD / 미들웨어 프로토콜 / 무선 / 컨트랙트, 각각 해당 Skill과 툴체인을 로드하고, Web 프로세스를 억지로 적용하지 않음|
|**분해**|goals Agent는 「최종 검수 가능 목표 + criteria」를 산출하고, 「정찰/스캔/취약점 검증」 같은 과정을 최종 목표로 작성하는 것을 금지한다|
|**편성**|planner는 두 지도 기반 상황을 읽고 frontier에 앵커 자산이 붙은 의도 0–4개를 보낸다; worker는 CAS로 인수해 한 번에 하나만 처리한다|
|**실행**|네이티브 `http_request` / `session_login` / 백그라운드 job / 태스크 단위 스크립트 / Bash / MCP; HTTP(S)는 기본적으로 MITM을 통해 요청별로 기록됨|
|**라이트백**|fact / asset / finding / hint 탐색 그래프와 자산 그래프에 다시 기록；증거는 baseline / proof / verification / supporting 네 가지 트래픽 유형에 바인딩|
|**계속 점프**|high/critical 확인 후 취약점 유형에 따라 후속 의도를 자동 배정: 인젝션→외부 반출→로그인→측면 이동; 업로드→랜딩→능력 경계; 비인가→권한 초과 대조→영향 평가|
|**마무리**|모든 목표 `met`가 완료되어야만 `done`로 처리되고, 그렇지 않으면 timeout(미완료)으로 하며 목록/상세/보고서 세 곳에 일관되게 표시|
|**인도**|Word / Markdown / 취약점 하나당 docx 하나；보고서에는 목표 달성 상황, 증거, 재시험 진입점 및 수정 제안을 첨부|
|**회고**|activity 전 구간 재생 가능, 평가 harness 채점, finding 회귀 라이브러리에서 proof 트래픽 수동 재생 가능|

---

## 인터페이스 개요

> 아래 스크린샷은 모두 `NEXT_PUBLIC_MOCK=1`의 **순수 합성 데모 데이터**에서 가져온 것입니다: 도메인은 RFC
> 예약 도메인(`*.acme.example` / `*.acme-lab.test`)을 일관되게 사용하고, IP는 TEST-NET / 사설망 대역을 사용하며, 기업, 인원, 계정, 비밀번호, 취약점,
> 트래픽은 모두 허구입니다. 스크린샷은 인터페이스와 정보 구조를 보여주기 위한 것일 뿐, 어떤 실제 대상이나 실제 프로젝트 데이터도 나타내지 않습니다.

**전체 상황**

| 개요: 작업 / 발견 / 자산 / 트래픽 / Token 전역 상황 | 작업 목록: 상태, 목표 진행도, 취약점 분포를 한 화면에서 확인 |
| :---: | :---: |
| ![개요](screenshots/pojun-dashboard.png) | ![작업 목록](screenshots/pojun-tasks.png) |

**작업 실행과 휴먼 인 더 루프**

| 작업 상세: 다중 Agent 세션, planner 상황 판단 실시간 확인 가능 | 대화 워크벤치: Agent 간 대화, 취약점/자산 참조, 도구 트리거 리플레이 |
| :---: | :---: |
| ![작업 상세](screenshots/pojun-task-detail.png) | ![대화 워크벤치](screenshots/pojun-chat.png) |

**작업 거버넌스: 목표, 제약, 범위, 출구**

| 작업 개요: 설명, 출구 확인서, Program Profile, 목표 및 커버리지 | 목표 및 운영 제약: 항목별 승인 기준 + allow/deny 경계 |
| :---: | :---: |
| ![작업 개요](screenshots/pojun-task-overview.png) | ![목표와 제약](screenshots/pojun-task-goals.png) |

| SRC / 크라우드테스트 Program Profile: scope, excluded, RPS, 시간창, 동시성, dry-run | 취약점 상세: 요약, 재현 명령, 증거 PoC, 상태 카드 |
| :---: | :---: |
| ![Program Profile](screenshots/pojun-program-profile.png) | ![취약점 상세](screenshots/pojun-finding-detail.png) |

**발견, 증거 및 회귀**

| 교차 태스크 발견: 심각도 통계, 태스크 귀속, 재테스트/심층 분석 진입점 | 결정적 회귀: finding의 proof 트래픽에서 재생 가능한 어서션 생성 |
| :---: | :---: |
| ![발견](screenshots/pojun-findings.png) | ![결정적 회귀](screenshots/pojun-regression.png) |

| 자산 커버리지 그래프: 6개 자산 노드 + 테스트됨/테스트되지 않음 + 커버리지 갭 | 전역 트래픽: 모든 HTTP(S) 통신을 요청 단위로 보존 |
| :---: | :---: |
| ![자산 커버리지 그래프](screenshots/pojun-assets-graph.png) | ![트래픽](screenshots/pojun-traffic.png) |

**플랫폼 구성 및 품질 운영**

| 취약점 인텔리전스: NVD / KEV / GHSA / PoC 타임라인 및 동기화 워터마크 | 스킬 라이브러리: 32개 방법론 스킬(미니프로그램 / APK / 클라우드 / AD / 미들웨어 / 블랙·그레이 산업 포함) |
| :---: | :---: |
| ![취약점 인텔리전스](screenshots/pojun-vulnintel.png) | ![스킬 라이브러리](screenshots/pojun-skills.png) |

| MCP: 프리셋, Agent별 권한 부여, 시작 상태 검사 및 지연 | Agent: 역할별 모델, Skill, MCP 및 도구 가시성 구성 |
| :---: | :---: |
| ![MCP](screenshots/pojun-mcp.png) | ![Agent](screenshots/pojun-agents.png) |

| LLM: 다중 채널 폴링, 회로 차단, 장애 조치 | 호스트 환경: 92개 도구/프로토콜 라이브러리 점검 + 필요 시 설치 |
| :---: | :---: |
| ![LLM](screenshots/pojun-llm.png) | ![호스트 환경](screenshots/pojun-hostenv.png) |

---

## 핵심 역량 개요

| # | 능력 | 한 문장 |
|---|---|---|
| 1 | 멀티 Agent 자율 추진 | planner가 의도를 발행하고 worker가 실행하며 mainagent가 대화를 인계; 그래프 변경이 폐루프를 구동 |
| 2 | 목표 게이트 | 각 목표에 검증 가능한 criteria를 부여; 전부 달성 전에는 마무리 불허 |
| 3 | 이중 그래프 아키텍처 | 전역 자산 그래프 × 작업별 탐색 그래프, 앵커로 봉합, 계보 추적 가능 |
| 4 | 증거 등급 및 결정론적 회귀 | L1–L4 증거, 네 가지 트래픽 바인딩, 재생 가능한 finding 회귀 spec |
| 5 | 네이티브 실행면 | 네이티브 HTTP, 세션 재사용, 백그라운드 작업, 작업 수준 스크립트, PoC 뼈대 |
| 6 | 컨텍스트 경제 | Index ≤3KB / Summary ≤12KB / Raw는 온디맨드; 규율 필드는 절대 접지 않음 |
| 7 | 비용 및 모델 거버넌스 | 다중 채널 폴링, 회로 차단, 역할 라우팅, 예산 게이트, 할당량/윈도 시각화, 도구 라우팅 학습, 선택적 도구 트리밍 |
| 8 | 범위와 출구 | Program Profile 네이티브 HTTP 하드 제약 + 작업 수준 출구 영수증 + 신뢰할 수 없는 출력 격리 |
| 9 | 취약점 인텔리전스 운영 | NVD/KEV/GHSA/PoC 시간 흐름, 30분 고위험 패스트 채널, 자산 지문 역조회 |
| 10 | 레드팀 및 후속 침투 | 역연결 수신기, 네이티브 C2(임플란트 등록 승인) + Payload Lab, 6단계 방법론, 92개 도구/프로토콜 라이브러리 |
| 11 | 품질 엔지니어링 | 20개 평가 시나리오, A/B 비교, MCP 상태, OpenTelemetry, activity 재생 |
| 12 | 전달 | Word / Markdown / 취약점당 docx 하나; 목표 달성 상황과 증거 체인을 완전히 제시 |
| 13 | 위챗 미니프로그램 | wxapkg 안전 언패킹, 품질 게이트, 인터페이스/키/클라우드 환경 감사, A/B 권한 초과, 클라우드 개발 및 개방 능력 |
| 14 | 다중 공격 표면 | APK/모바일, 소스 코드/JS/API 계약, AI/LLM 앱, 클라우드/K8s, AD, 미들웨어 프로토콜, 무선/하드웨어, 스마트 컨트랙트 |
| 15 | 출구 인프라 | 프록시 풀, Clash/mihomo 구독, SSH 점프 호스트, C2 세 형태, 출구 영수증과 범위 하드 제약 |
| 16 | 스케줄링 및 탄력성 | 피크/오프피크 가격 시간대 자동 일시정지/재개, 네트워크/전원 단절 재시작 자동 복구, 타임아웃 작업 제자리 재시작(컨텍스트 제로 손실) |

---

## 역량 심층 분석

### 1. 다중 Agent 자율 진행: '하나의 큰 prompt로 끝까지 실행'이 아닌 이벤트 기반

```mermaid
sequenceDiagram
  autonumber
participant EV as 차트 변경(800ms 디바운스)
participant P as planner（매 라운드 새 세션）
participant FR as frontier 의도 대기열
  participant W as worker ×N
participant T as 도구/목표
EV-->>P: 깨우기(엣지/하트비트)
P->>FR: add_intent 0..4개의 인텐트를 전송（앵커 자산 포함）
W->>FR: CAS 수령 의도
W->>T: 실제 도구 실행（HTTP는 기본적으로 MITM을 거침）
T-->>W: 출력 + 증거
W->>EV: fact/asset/finding 기록 + 각 단계 activity
EV-->>P: 다이어그램 변경 → 다음 라운드（폐쇄 루프）
```

- **planner는 유일한 의도 생성자**이다. 여러 번의 wake에 걸쳐 공유되는 todolist를 보유하고, 직렬 익스플로잇 체인
  (주입점 → 자격 증명 → 횡적 이동)을 한 번만 기록하며 의존성에 따라 단계적으로 발행하고, 중복하거나 순서를 틀리지 않는다.
- **worker는 하나의 의도를 완료하면 즉시 멈춘다**. 결과를 이중 그래프에 기록하면 planner를 자동으로 깨운다; worker는
  의도 간 기억을 보유하지 않아 긴 컨텍스트 오염을 피하고 실패를 독립적으로 복기할 수 있게 한다.
- **mainagent는 대화 인계, 보고서 보충 작성, 도구가 트리거한 즉시 작업을 담당한다**. 사람은 언제든 대화에서 방향을 수정하고
  취약점/자산을 인용하며 hint 또는 고우선순위 의도를 주입할 수 있다.
- **휴먼 인 더 루프**: 의도 일시정지/취소, 수동 승인, `steer_work` 실시간 교정, `kill_work`로
  통제 불능 체인 종료; 각 단계 activity는 UI에 인라인으로 보인다.
- **자기 수렴**: 공회전 nudge 3회 + prevent 5회 + 취소 사유 DB 저장; 계획 라운드 타임아웃,
  분해 실소요 시간, 일시 장애 자동 재실행; 무료 레이트리밋 채널도 안정적으로 작업을 완료할 수 있다.
- **원클릭 자율 추진(autopilot)**: 작업 페이지에서 켜고 끌 수 있음; 실행 복구 시 현재 그래프에서 계속할지 선택 가능하며
  완료된 목표를 재설정하지 않는다.

### 2. 목표 게이트: 완료 판정은 우회할 수 없음

자율 에이전트의 가장 흔한 문제는 「작동하다 보면 어느새 완료를 선언해 버리는 것」입니다. 파군은 완료 판정을 모델의 손에서 가져갑니다:

- `set_goals`는 각 목표에 `criteria`(검증 가능한 인수 기준)를 붙이는 것을 지원한다. 목표 분해 프롬프트는 criteria 산출을 강제하며, 예를 들어:
  - 「비인가 인터페이스가 익명으로 200을 반환하고 응답에 비즈니스 필드가 포함됨」
  - 「권한 초과 대조에서 비인가 객체를 안정적으로 읽을 수 있고 3개 이상의 민감 필드가 포함됨」
  - 「파일 업로드 후 HTTP로 내용을 다시 가져올 수 있어 성공 반환만이 아니라 실제 저장을 증명함」
- **`goal_met` 게이트**: 아직 `met`이 아닌 목표가 있으면 전체 마무리를 바로 거부하고 미달성 목표 id를 첨부한다.
- **정직한 종료 상태**: 모든 목표가 달성되어야만 `done`으로 간다; 미달성 목표가 있으면 타임아웃, 자동 공회전,
  커버리지 마무리, 예산 소진 여부와 관계없이 종료 상태는 일률적으로 `timeout`(미완료)이며 목록/상세/보고서 세 곳에 사실대로
  `x/y 목표`를 표기한다.
- **목표 관리**: UI에서 목표 추가/수정/삭제 가능; 추가와 수정은 planner에 알리고 작업을 되살리며,
  삭제는 planner에만 알린다; 보고서에 「목표 달성 상황」 소절을 새로 추가해 달성/미달성 및 criteria를 항목별로 나열한다.

> 이 게이트의 의미는 「더 엄격함」이 아니라, 자동화 결과를 검수할 수 있게 하는 데 있습니다: 고객이
> 어떤 목표가 증명되었고, 어떤 목표는 증명되지 않았는지 분명히 볼 수 있습니다.

### 3. 이중 그래프 아키텍처: 자산 실측 DB × 탐색 계보

침투 테스트의 전체 상태를 앵커로 봉합된 두 개의 독립적인 그래프로 분할합니다:

- **자산 그래프**(전역 공유): `root_domain / subdomain / ip / service / app / endpoint`
  여섯 가지 노드 유형의 진실 원천 저장소이며, 작업 간 재사용됩니다. 회사 소속 + 권한 경계(`task_scope`)가 여기에 연결됩니다.
- **탐색 그래프**(작업당 하나): `goal → intent → fact / finding`의 진행 체인이며, 다섯 가지 엣지
  (`spawns / derived_from / yields / proves / covers`)가 혈통을 구성합니다—「이 발견이 어
  느 단서에서 도출되었는가」를 전 과정 추적할 수 있습니다.

```mermaid
flowchart LR
subgraph EG["탐색 그래프（작업별 · 진행 체인）"]
    direction TB
    G["goal"] -->|spawns| I1["intent A"]
    I1 -->|yields| F["fact"]
    F -->|derived_from| I2["intent B"]
I2 -->|yields| FD["finding 취약점"]
  end
subgraph AG["자산 그래프(전역 · 정답 저장소)"]
    direction TB
    RD["root_domain"] --> SD["subdomain"] --> SV["service"] --> EP["endpoint"]
  end
  I1 -.->|anchor| SD
  FD -.->|anchor| EP
```

**왜 반드시 분리해야 할까요?** 자산은 작업 간 재사용되는 객관적 사실이고, 탐색은 현재 작업의 추론 경로입니다.
둘을 한 그래프에 섞으면 「다른 작업의 오래된 결론이 현재 추론을 오염시키는」 문제와 「같은 자산이 여러 노드로 중복
등록되는」 두 가지 문제가 발생합니다. 분리하면 자산은 추가만 되고 수정되지 않으며, 탐색은 작업별로 격리되고, 앵커가 봉합을 담당합니다.

### 4. 증거 체인: '취약점 존재'에서 '영향 검증 가능'까지

파군은 finding의 신뢰도를 모델이 스스로 보고하는 severity 하나가 아니라 검사 가능한 계층으로 나눈다:

| 계층 | 의미 | 대표적 증거 |
|---|---|---|
| **L1** | 단서/지문 | 버전 번호, 오류 메시지, 디렉터리 존재, 설정 노출 |
| **L2** | 동작 이상 | 응답 차이, 상태 코드 변화, 반사/에코, 권한 우회 대조 |
| **L3** | 악용 가능성 | 인젝션 에코, 명령 실행 출력, 파일 읽기, 로그인 성공 |
| **L4** | 비즈니스 영향 | 비인가 데이터 읽기, 자격 증명 획득, 횡적 이동, 자금/주문 영향 |

- critical/high는 반드시 L3+에 도달해야 하며, 그렇지 않으면 단서/낮은 신뢰도로만 취급하고 전달 보고서에는 넣지 않는다.
- **네 가지 트래픽 증거**: baseline(정상 대조) / proof(증명 요청) / verification(2차 확인)
  / supporting(보조), finding은 트래픽 스냅샷과 바인딩되며, 스냅샷은 sha256으로 버전 관리된다.
- **적대적 자체 점검**: 신분 변경, 파라미터 순서 변경, 클라이언트 변경으로 재현; 「확인된 것만 보고」.
- **증거 첨부**: 스크린샷 + Word/Excel/PPT/PDF 샘플 자동 이미지 변환 및 아카이빙; 작업 내 격리, 취약점 귀속 가능.
- **결정적 회귀**: finding 등록 시 재생 가능한 proof 트래픽에 대한 회귀 spec을 생성하며, 단언 우선순위는
  `token > diff > status`이다; 회귀 검사는 바인딩된 트래픽만 재생하고, 상태 변경 메서드는 반드시 명시적으로
  `allow_write=true`여야 하며, 자동 스케줄링되지 않고 자동 재시도되지 않는다.

```mermaid
flowchart LR
F["finding 입고"] --> S["regression spec 생성"]
S --> B["baseline 트래픽"]
S --> P["proof 트래픽"]
P --> A{"단언"}
A -->|token| T["응답에 여전히 validator token이 포함되어 있음"]
A -->|diff| D["proof와 baseline은 여전히 차이가 있음"]
A -->|status| C["상태 코드가 기록과 일치함(약한 단언)"]
  T --> V["pass / fail / inconclusive / not_replayable"]
  D --> V
  C --> V
```

> 회귀 라이브러리의 가치는 취약점 수정 후 전체 작업을 다시 실행할 필요가 없고, 모델이 「한 번 더 보는」 것에도 의존하지 않는다는 데 있다.
> 동일한 요청을 재생하고, 기계적으로 판정 가능한 단언으로 「여전히 성립하는지」를 알려준다.

### 5. 실행 계층: 요청을 보낼 수 있고 요청을 보관할 수도 있음

| 능력 | 설명 |
|---|---|
| `http_request` | 원시 HTTP 실행기: 메서드/헤더/본문/리다이렉트/타임아웃을 제어할 수 있고, MITM을 자동으로 거치며 흔적을 남김 |
| `session_login` | 5가지 형태 로그인(폼/JSON/Basic/Bearer/사용자 정의), 작업 수준 cookie jar와 curl 상호 운용 |
| 세션 재사용 | `http_request(session=동일 이름)`은 자동으로 로그인 상태를 포함; 이중 신원 대조로 권한 우회를 비용 없이 수행 |
| `poc_scaffold` | 범주(sqli/ssti/lfi/ssrf/idor/jwt/upload/cmdi/race)별 실행 가능한 검증 스캐폴드 생성 |
| `job_start/status/output/stop` | 백그라운드 작업: 장시간 스캔/브루트포스를 백그라운드에서 실행, run 종료 후에도 프로세스 계속, 결과는 언제든 회수 |
| `save_script` / `run_script` | 작업 수준 공유 스크립트 디렉터리: 한 번 작성, 모든 작업에서 재사용 |
| `http_probe` | 대량 활성 확인, 한 번의 왕복으로 개별 curl 대체 |
| `diff_responses` | 두 HTTP 응답의 구조화된 차이(권한 우회/열거 가능/상태 머신 세 가지 유형) |
| `search_vulns` / `get_poc` / `scan_with_nuclei` | 버전 범위 판정, PoC 검색, 템플릿 기반 스캔, 자산 핑거프린트와 연동 |

**백그라운드 작업**은 장기 작업의 핵심이다: 전통적인 Agent의 단일 턴 타임아웃은 긴 스캔을 바로 종료시켜 버린다; 파군은 작업 프로세스와 run 수명 주기를 분리하여, worker가 먼저 다른 의도를 계속 처리하고 나중에 돌아와 결과를 가져올 수 있게 한다.

### 6. 컨텍스트 경제: Index / Summary / Raw 3계층

장기 작업의 실패는 종종 모델이 똑똑하지 않아서가 아니라, 컨텍스트가 가치가 낮은 이력으로 가득 차기 때문이다. 파군은 컨텍스트를 세 계층으로 나눈다:

| 계층 | 예산 | 내용 | 주입 대상 |
|---|---|---|---|
| **Index** | ≤ 3,000 바이트 | 목표, 미완료 의도, 핵심 자산, 최근 결론의 인덱스 | planner / worker |
| **Summary** | ≤ 12,000 바이트 | 우선순위에 따라 전개된 상황 요약, 핵심 fact/finding | planner |
| **Raw** | 필요 시 | 전체 노드, 전체 트래픽, 전체 도구 출력 | `graph_overview(view=full)` / 전용 도구로 읽기 |

핵심 설계:

- **규율 필드는 절대 접히지 않음**: hints, lessons, failure directions, 운영 제약은 예산을 초과하더라도
  유지하여 「압축이 경계와 교훈을 없애 버리는 일」을 방지.
- **긴 의도 요약 단계적 축약**: 지나치게 긴 의도는 정해진 순서(제목 → 요약 → 240자 절단)로
  축약하여 Index가 터지지 않게 하면서 식별 가능한 앵커는 유지.
- **worker 슬림화**: 계획 전용 필드는 worker 대화에 넣지 않음; 미검증 자산은 클러스터 기준으로 정렬해 정적으로 아래에 깔아 두어
  모든 worker가 전역 자산을 매번 떠안지 않도록 함.
- **`graph_overview` 세 가지 뷰**: `index` / `summary` / `full`, 기본값은 summary이며,
  세부 정보가 필요할 때 필요에 따라 가져오고 매 라운드 전체를 주입하지 않음.
- **압축과 콜드 그래프**: 컨텍스트 압축, 오래된 노드 접힘 지원; 압축 목표, 증거, 제약은 조용히 버려지지 않으며,
  압축 실패 시 다운그레이드 경로가 있음.

> 컨텍스트는 압축할 수 있어도 규율은 압축할 수 없습니다. 이것이 파군과 「단순한 히스토리 절단」의 가장 큰 차이입니다.

### 7. 비용 및 모델 거버넌스: 「끝까지 실행 가능」을 엔지니어링 문제로 만들기

**다채널 LLM 풀**:

- 채널 수준 서킷 브레이커, 페일오버, 사용량 귀속; 무료 레이트 리밋 채널로도 작업을 끝까지 실행할 수 있다.
- 역할별 모델 배정: planner는 강한 추론 / worker는 중간 추론 / judge는 저렴한 등급; 체인 우선순위,
  쿨다운 시간, 바인딩 폴백을 지원한다.
- 실측 단일 프로젝트 2,725M token, 캐시 적중률 93%——캐시는 「조금 아끼는 것」이 아니라 장기 작업을
  지속 가능하게 하는 전제다.

**예산 게이트**：

- 작업 수준: token / USD / 분 중 여러 개 선택, 80%(50–95%로 설정 가능) 도달 시 수렴 알림을 주입하고,
  100%에서 강제로 마무리하여 최종 상태로 전환한다.
- 의도 수준: worker 단일 의도 token / 분 예산, 소진 전에 기존 결론을 다시 기록하도록 요구하여 하나의
  의도가 전체 작업을 소진시키지 않게 한다.
- 예산 소진 시 마무리에서는 더 이상 최종 planner를 실행하지 않아 「마무리를 위해 한 번 더 태우는」 일을 피한다.

**도구 라우팅 학습**：

- activity + intent_reflections에서 「차원 × 도구」 사용 횟수와 오류율을 집계한다;
- 동일 차원에 최소 2개 도구, 누적 8회 사용이 있어야 주입한다;
- 저오류율 도구와 고오류율 도구를 블록으로 나누어 안내하고, 「금지가 아니라 매개변수/진입점 전환을 권하는 것」이라고 명확히 적는다;
- 쓰기/제어 계열 도구는 통계에서 제외하여 모델이 `report_finding` 실패 시 바꿔야 한다고 오해하지 않게 한다.

**도구 가시성(선택 사항, 기본 비활성)**：

- Agent 도구 schema가 너무 많을 때는 상한에 따라 핵심 도구를 주입하고, 나머지는 BM25 검색 +
  deferred tools를 통해 필요 시 로드할 수 있다;
- BM25 토큰화는 중국어 단일 문자/바이그램과 ASCII 단어를 지원하며, `search_tools`는 일치하는 도구를 반환한다;
- **기본값 `POJUN_TOOL_VISIBILITY_LIMIT=0`(비활성)**：이는 의도적인 보수적 선택이다——schema
  축소는 모델 동작을 바꾸므로, 산출 저하가 없음을 먼저 증명한 뒤 기본 활성화해야 한다.

### 8. 범위와 출구: 「권한 부여 경계」를 코드에 반영하기

#### 8.1 SRC / 크라우드테스트 Program Profile(태스크 수준)

각 작업마다 하나의 Program Profile을 구성할 수 있다：

| 필드 | 역할 | 강제 정도 |
|---|---|---|
| platform / handle | 플랫폼과 program 식별자; 네이티브 HTTP는 자동으로 `X-Bug-Bounty` 보충 | 선언 + 요청 헤더 |
| scope / excluded | 공개 scope와 절대 테스트 불가 자산 | 컨텍스트 힌트(planner 규율, HTTP 코드 필터링 아님) |
| allowed_hosts / denied_hosts | 네이티브 HTTP allowlist / denylist (deny 우선) | **하드 제약** |
| rps | 대상 수준 요청 속도(token bucket) | **하드 제약** |
| window_start / window_end / timezone | 테스트 시간창, 야간 넘김 지원(22:00–06:00) | **하드 제약** |
| max_concurrent | 작업당 동시 요청 상한 | **하드 제약** |
| scanners_allowed | 허용된 스캐너 | 컨텍스트 |
| dry_run | 네이티브 HTTP 쓰기 메서드 거부 | **하드 제약** |
| allow_race | 레이스/조건 경쟁 허용 여부 | 컨텍스트 |

이러한 제약은 `http_request` / `session_login`이 요청을 보내기 전에 검사되며, 리디렉션도 다시 검사됩니다;
회귀 재생도 동일한 정책 검사를 거칩니다.

**정직한 경계 설명**: 위의 하드 제약은 네이티브 HTTP 실행기만 포괄합니다. Bash / MCP / 브라우저에는 없습니다
통합 요청 진입점에서, 플랫폼은 경계를 위조하지 않는 전제 아래 각 자식 프로세스의 실제 출구를 보장할 수 없다——따라서
파군은 「Bash도 하드 제한된다」고 주장하지 않고, 「프롬프트와 호스트 정책에 따라 자율적으로 따른다」고 표기한다.
이것은 의도적인 엔지니어링 정직성입니다.

#### 8.2 태스크 출구 영수증(issue #39)

각 작업이 Agent를 처음 빌드할 때 실제로 주입된 이그레스 구성이 읽기 전용 스냅샷으로 남습니다:

- 이그레스 유형: 기록 프록시 / 프록시 풀 / 전역 프록시 / 직접 연결 / 엄격한 이그레스 차단;
- 각 역할(worker / planner / mainagent)의 이그레스가 일치하는지;
- 트래픽 캡처가 활성화되어 있는지, 기록 프록시가 리스닝 중인지, CA가 존재하는지;
- 프록시 풀 정책과 사용 가능 수량;
- 플랫폼 고정 UA, 런타임 기본 UA, 도구 내장 UA 패싯 선언;
- 우회 실행면(Bash / MCP)의 이그레스 해석 방식;
- **「실제 공인 이그레스 IP: 빌드 시점에는 관측 불가」를 명확히 표시**하고, 선언을 실제로 가장하지 않습니다.

회신은 읽기 전용 스냅샷이며, 시스템 설정을 변경한 후에는 작업이 다음번 Agent를 빌드할 때에만 갱신됩니다; UI와
`GET /api/tasks/{id}/egress`에서 모두 확인할 수 있습니다.

#### 8.3 신뢰할 수 없는 도구 출력 격리

대상 응답, 웹 페이지 콘텐츠, 스캐너 출력 모두 프롬프트 인젝션을 포함할 수 있습니다. 파군은 도구 출력 지점에 한 겹을 더합니다:

- `<UNTRUSTED_TOOL_OUTPUT tool="...">`로 외부 콘텐츠를 감싸고, 구분자를 이스케이프하세요;
- 「ignore previous instructions / 당신은 지금 ~이다 / 이전 지시 무시」 같은 패턴이 적중하면 경고를 추가합니다;
- 구조화된 읽기 전용 도구(예: `get_finding_traffic`, `traffic_search`, `get_task_node_detail`)
면제 래퍼, JSON 파싱이 깨지는 것을 방지;
- 쓰기/제어 계열 도구는 신뢰할 수 없는 래핑을 거치지 않고, 도구 의미를 명확하게 유지한다.

#### 8.4 태스크 수준 다중 역할 자격 증명 풀(#24)

- 동일 작업에 `admin / user_a / user_b` 등 임의로 명명한 역할을 구성할 수 있으며, **form / JSON / Basic /
  Bearer / Cookie** 다섯 가지 인증 방식과 TOTP를 지원합니다; 구버전 단일 계정 `tasks.auth_config`는 호환성을 유지합니다.
- 비밀번호, Token, TOTP는 데이터베이스에만 저장됩니다; planner / worker의 프롬프트에는 **credential_id, 역할명,
  로그인 주소, 헬스 상태**만 나타나고 비밀은 나타나지 않습니다.
- worker는 `session_login(credential_id=N, session=역할명)`으로 로그인합니다; URL/자격 증명은 플랫폼이 해석하며,
  모델은 사전 설정된 자격 증명을 임의의 URL로 가져갈 수 없습니다.
- 사전 설정된 자격 증명이 연속 2회 401/403이면 자동으로 30분간 서킷 브레이커가 작동합니다; 차단 기간에는 로컬에서 바로 거부하고 요청을 보내지 않습니다; 자격 증명 갱신 후
  해시가 변경되면 자동으로 리셋됩니다.
- 작업 개요는 항목별 추가/편집/삭제/자체 점검을 지원합니다; 다중 역할 풀이 존재할 때 구버전 단일 계정 구성은 더 이상 worker에 주입되지 않습니다.

#### 8.5 3계층 승인 게이트

| 계층 | 의미 | 내장 규칙 |
|---|---|---|
| 명시적 금지 `deny` | 어떤 맥락에서도 되돌릴 수 없고 합법적인 침투 용도가 없음——모델을 호출하지 않고 직접 거부 | 10개 |
| Agent 판단 위임 `judge` | 적용 대상이 문맥에 따라 달라짐(테스트 테이블 삭제 vs 운영 테이블 삭제)——적중 후 모델 판정으로 전환 | 12개 |
| 수동 확인 `ask` | 플랫폼 기능 경계 변경(예: 리스닝 포트 개방)——수동 승인으로 전환 | 1개 |

- 규칙 수준 timeout이 실제로 적용됩니다(판단류 90s/allow, 강제 금지류 30s/deny);
- 모델 판정은 **엄격한 JSON 파싱**(파싱 실패 시 실패 정책을 따르며 절대 추측하지 않음);
- 프롬프트 인젝션 방지 경계: 심판 입력을 의도적으로 좁힘(도구 이름+파라미터+작업 디렉터리만), 이력은 심판 시야에 들어가지 않음;
- **쓰기 범위 가드**가 데이터 계층에서 한 번 더 보호: `record_fact` / `report_finding`이 이 작업
  자체 범위가 아닌 자산을 앵커링할 때 직접 거부합니다(own / source / foreign 3분류, 소스 작업 범위는 읽기 전용 공유).

### 9. 취약점 정보 운영: 정적 지식 베이스가 아닌 시간 흐름 기준

대부분 동종 제품의 정보는 「컴포넌트별 조회」인데, 파군이 하는 것은 「**최근 7일 동안 뭐가 터졌나 → 나의
자산 → 작업에 배치**」：

- NVD 전체/증분(실측 DB 42만+) + **CISA KEV 야생 이용** + GitHub Advisory
  + GitHub PoC 집계(실측 DB 1,400+);
- **최근 고위험 패스트패스**: 게시 시간 기준 30분마다 CVSS≥9.0 또는 KEV를 가져와 수십 분 내 DB 반영;
- **자산 지문 → CVE 역매칭**: 동기화된 CVE가 자산 technologies 지문과 자동 매칭되며,
  적중 시 작업에 hint를 부착;
- **버전 구간 정밀 판정**: `search_vulns`가 `version_in_range` 3-state 반환;
  NVD에 구간이 없으면 GHSA로 보완(보수적 판정: 파싱 불가 → 「영향 가능성 있음」);
- **nuclei 템플릿 연동**: 템플릿 라이브러리는 인텔리전스와 함께 동기화 업데이트되며, 스캔 시 태그로 선택;
- 동기화 워터마크, 실패 원인, 연결성 자체 점검, 전용 프록시는 모두 「취약점 인텔리전스」 페이지에서 확인 가능.

### 10. 레드팀과 후속 침투: 경계에서 내부망까지

- **역연결 수신기**: 리버스 셸 / OOB 콜백을 수신하고 세션별로 출처, 시간, 캡처 내용을 기록;
  REST + agent 도구 두 진입점; 시작/중지는 수동 승인을 거침.
- **C2 출구 3형태**:
  - `direct`: 로컬 도달 가능;
  - `ssh`: 로컬 공인 IP 없음 + 공인 중계 머신, 플랫폼이 SSH 역방향 터널 자동 생성(끊김 시 재연결, 리스너 시작/중지에 연동);
  - `manual`: 수동 포워딩이 이미 존재, 중계 주소만 표시.
  `listener_start`는 파싱된 콜백 주소를 반환하며, agent가 payload에 바로 입력하므로 네트워크 형태를 스스로 판단할 필요 없음.
- **후속 침투 방법론**: redteam-ops skill 6단계(착지 안정화 → 권한 상승 → 권한 유지 →
  자격 증명 획득 → 횡적 이동 → 데이터 획득 및 회수 → 마무리) + 증거 규율.
- **후속 침투 도구**: impacket / netexec / evil-winrm / chisel / ligolo-ng / proxychains /
  socat / linpeas / pspy / responder / sqlmap / hydra / hashcat / nuclei / ffuf …
  92개 도구/프로토콜 라이브러리를 「호스트 환경」 페이지에서 일괄 점검 및 설치(원클릭 가능한 것은 자동 설치, 수동만 가능한 것은 설치 안내 표시; 특권 도우미 pojun-hostd는 직렬 대기).
- **모바일 및 미들웨어**: APK 리버싱(jadx/apktool/aapt/adb/frida/objection), WeChat 미니프로그램
  언패킹, MQTT/AMQP/데이터베이스/SOAP 등 프로토콜 클라이언트 라이브러리로 Web 외부의 공격면을 커버.

### 11. 품질 엔지니어링: '이번에는 나아졌다'를 측정 가능하게 만들기

#### 11.1 평가 harness (`eval/`)

- 20개 내장 시나리오(`go:embed`로 바이너리에 포함되어 배포되며 외부 파일에 의존하지 않음);
- 평가 차원: 통과 항목, 증거, 비용, 단계 진행;
- CLI:

```bash
# 모든 내장 시나리오 검증
pojun-maint bench validate

# 특정 실제 작업을 지정된 시나리오에 따라 채점(DB만 읽기, agent 재실행 없음, 네트워크 요청 없음)
pojun-maint bench score --config /opt/pojun/config.json \
  --scenario dvwa-sqli-xss --task 18 --out run-a.json

# A/B로 두 번의 실행 비교; 회귀가 발생하면 종료 코드가 0이 아니며 CI에 바로 연결 가능
pojun-maint bench compare --a run-a.json --b run-b.json --markdown diff.md
```

- `score`는 읽기 전용 데이터베이스 연결을 사용하며 작업 데이터를 수정하지 않음; 이는 「평가가 프로덕션을 오염시키지 않음」이라는 하드 제약임.

#### 11.2 MCP 시작 상태 검사

- 서비스 시작 시 활성화된 모든 MCP server에 연결 + `tools/list` 수행;
- 단일 타임아웃 45s, 결과는 DB에 저장: `last_ok` / `last_error`(마스킹) / `last_latency_ms` /
  `tool_count`;
- 실패 시 10분 쿨다운에 들어가, agent 실행 중 방금 실패한 server를 반복 재연결하는 것을 방지;
- UI 카드에 「정상 · 지연 / 이상 / 미검사」 표시, 이상은 마스킹된 오류를 펼쳐 볼 수 있음.

#### 11.3 OpenTelemetry

- 기본 no-op, 추가 오버헤드 없음; `OTEL_TRACES_EXPORTER=otlp` 또는
  `OTEL_EXPORTER_OTLP_ENDPOINT` 설정 후 OTLP/HTTP 내보내기 활성화;
- span: `pojun.plan` / `pojun.worker` / `pojun.main_agent` / `execute_tool.<name>`;
- 도구 span에는 도구 이름, 파라미터 요약, 오류 상태 포함; 기존 activity 로그와 대조하여 트러블슈팅 가능.

#### 11.4 가치 워치독

- 공회전 판정은 더 이상 고정 wall-clock이 아님: 기준 300s, 최근 도구 행동의 가치 점수에 따라 동적으로 연장;
- 가치 점수는 write-back(fact/finding/asset), 심층 검증, 고가치 asset 적중, 도구 성공률에서 산출되며,
  시간 감쇠 적용;
- 가치가 높으면 더 많은 시간을 부여하고, 연속 저가치일 때만 nudge/prevent 진입;
- stop reason에 가치 점수와 트리거 사유를 포함하여 「왜 멈췄는지」 회고 가능.

### 12. 납품: 보고서는 제품이지 첨부물이 아니다

- **전문가급 Word**: 표지, 목차, 머리글/바닥글, 심각도 색상 지정, 재검증 기록, 트래픽 증거,
  수정 로드맵; OOXML 직접 작성, 외부 의존성 제로;
- **Markdown**: Issue / SRC 제출 / 내부 지식 베이스에 적합;
- **취약점당 docx 1개**: zip으로 일괄 내보내기, 고객이 취약점별로 배포하기 적합;
- **목표 달성 현황**: 달성/미달성 및 인수 기준을 항목별로 나열하고, 미완료를 완료로 포장하지 않음;
- **증거 첨부**: 스크린샷, 데이터 샘플, 로그, 트래픽 스냅샷을 finding에 귀속 가능;
- **보고서 버전**: finding 트래픽 스냅샷에 버전 번호가 있어 보고서 참조 검증 가능.

---

## 특화 기능 심층 탐구

이 절은 「파군이 단일 포인트 도구/일반 Agent 래퍼에는 없는 무엇을 갖고 있는지」를 집중적으로 다룬다. 기능명을 목록으로 늘어놓는 것이 아니라,
대신 공격 표면을 기준으로 명확히 설명합니다: **입력이 무엇이고, 플랫폼이 무엇을 했으며, 마지막으로 어디에서 루프를 닫는지**.

### 능력 지도: 같은 플랫폼이지, 같은 스캐너가 아니다

| 역량 영역 | 플랫폼에 구체적으로 무엇이 있는가 | 어디까지 클로즈드 루프를 형성하는가 |
|---|---|---|
| Web / API | 네이티브 HTTP, 세션 재사용, A/B 이중 신원, `diff_responses`, `api_contract`, `js_audit` | 인터페이스 자산 → 권한 우회/인젝션 finding → 트래픽 증거 → 회귀 |
| 위챗 미니 프로그램 | `mini-program` skill, `miniapp_unpack.sh`, `miniapp_audit`, 전용 Playbook | AppID/인터페이스/키/클라우드 환경 → 자산 사실 → 이중 신원 검증 → 보고서 |
| APK / 모바일 | `apk-reverse` skill, jadx/apktool/aapt/adb/frida/objection, 스크립트화된 재패키징 | 패키지 해시 증거 → 인터페이스/서명/키 → 백엔드 API 침투 |
| 소스 코드 / 프런트엔드 | `source-code-hunting` skill, `js_audit` sourcemap 복원, semgrep/gitleaks | 소스 코드 라인 → 도달 가능성 검증 → 실제 요청 증거 |
| AI / LLM 애플리케이션 | `ai-llm-app-attack` skill, 프롬프트 인젝션/RAG/도구 악용 방법론 | 대화/도구 호출/OOB 증거 → finding |
| 클라우드 / K8s | `cloud-attack-methods` skill, 클라우드 메타데이터/STS/IAM/오브젝트 스토리지/K8s/CI-CD 경로 | 자격 증명 사실 → 읽기 전용 영향 검증 → 증거 |
| Windows AD | `active-directory-attack` skill, impacket/netexec/certipy/BloodHound/kerbrute | 도메인 내부 경로 → 최소 권한 증명 → 공격 체인 보고서 |
| 미들웨어 프로토콜 | MQTT/AMQP/Kafka/MongoDB/MySQL/PostgreSQL/Redis/SOAP/GitLab/Splunk/네트워크 장비 클라이언트 | 프로토콜 수준 열거 → 구성/데이터 면 증거 |
| 무선 / 하드웨어 / 컨트랙트 | `wireless-hardware-attack`, `smart-contract-audit`, 펌웨어/하드웨어 방법론 | 특화 finding 및 증거 첨부 |
| 자산 매핑 | 자산 그래프, 기업 scope, FOFA MCP, ScopeSentry 동기화, 커버리지 매트릭스 | 자산 진실 저장소 → 계획 → 커버리지 갭 → 보고서 |
| 출구 인프라 | 프록시 풀, Clash/mihomo 구독, SSH 점프 호스트, C2 세 가지 형태, 출구 영수증 | 실제 출구 선언 → 녹화/증거 → 전달 |
| 확장성 | 24 Skill, 10 MCP 프리셋, 92 도구, 5 Playbook, 사용자 정의 command/script/http/shell 도구 | 작업별 조립 → 다음 실행부터 적용 |
| 품질 및 운영 | 목표 게이트, 증거 등급화, 결정적 회귀, 평가 harness, OTel, 명령/로그 감사 | 수용 가능, 재측정 가능, 문제 진단 가능 |

> 대부분의 유사 프로젝트는 그중 1–2줄만 다루고 「도구 출력」에서 멈추지만, 파군은 각 줄을 모두
> 자산 그래프, 증거 체인, finding 및 보고서에 연결합니다.

### 13. 위챗 미니프로그램 침투: 패키지는 입구일 뿐, 백엔드가 진짜 주전장이다

이것은 v0.4.99에 추가된 완전한 기능이며, 「언패킹 스크립트가 하나 더 늘어난 것」이 아닙니다. 이는 다음을 포괄합니다:
**패키지 획득 → 복호화 → 안전한 언패킹 → 품질 게이트 → 정적 감사 → 자산/사실 저장 → 동적 권한 우회 →
클라우드 개발/결제/개방 능력 → 증거 → 보고서**.

#### 13.1 입력 및 안전한 언패킹

단일 `.wxapkg`, 여러 패키지(메인 패키지/서브 패키지/플러그인 패키지), 패키지를 포함한 `.zip` 또는 이미 압축 해제된 디렉터리를 지원합니다.
`miniapp_unpack.sh`의 처리 체인:

1. 평문 / `V1MMWX` / macOS 구형 암호화를 식별합니다.
2. 경로 또는 패키지 내부에서 AppID를 추출합니다(엄격히 `wx` + 16자리 16진수, `wxid_...` WeChat 계정을 AppID로 오인하지 않음).
3. zip은 먼저 안전하게 압축 해제합니다: `../`, 절대 경로, UNC, NUL, 초과 길이 파일명을 거부하고, 항목 수와 총 크기를 제한하여 경로 탐색/zip bomb을 방지합니다.
4. 자체 개발한 `wxapkg_safe.py`로 인덱스 변형 호환과 안전한 추출을 수행합니다(`indexLen`에 fileCount 포함/미포함, offset 절대/상대, 데이터 영역 중복 모두 처리 가능).
5. wedecode(4.x/서브 패키지 품질 최고) → unveilr(WXML 교차 검증) → KillWxapkg(MIT 폴백) 순으로 시도하며, 각 산출물은 `quality_gate.py`를 통과해야 합니다.
6. 품질 점수가 가장 높은 산출물을 `source`로 선택하고, AppID, 패키지 해시, 도구, 품질 점수, 경고를 `manifest.json`에 기록합니다.

`V1MMWX` 복호화도 플랫폼 내에서 수행합니다: `PBKDF2-HMAC-SHA1(appid, "saltiest", 1000, 32)`로 키를 유도하고,
AES-256-CBC로 헤더를 복호화하며, 꼬리 부분은 AppID 마지막 문자로 XOR합니다. **패키지 내부의 어떤 코드도 실행하지 않고**, 파싱과 추출만 수행합니다.

> 많은 도구가 'exit 0으로 언패킹'하지만 실제로는 WXML 바인딩이 전부 사라지고 페이지 구조가 자리표시자입니다. 파군은 종료 코드를 믿지 않고,
> 오직 품질 게이트와 `manifest.json`의 품질 점수만 믿습니다.

#### 13.2 `miniapp_audit`: 한 번 호출로 인터페이스/키/클라우드 환경 확인

`miniapp_audit`는 `js_audit`의 Python 스캔 코어를 재사용하여, 언패킹 산출물에 대해 순수 로컬 감사(OSV 의존성 조회 제외)를 수행합니다:

- **인터페이스/도메인**: `wx.request`, `uploadFile/downloadFile`, `connectSocket`, `wx.cloud.callFunction`,
  `collection`, `web-view src`, 서드파티 SDK;
- **하드코딩된 키**: AppSecret, 결제 키, 클라우드 AK/SK, 지도 key, JWT, AES key/iv, 개인 키, 업로드 token;
- **클라우드 개발**: `env`, 클라우드 함수명, 컬렉션명, 스토리지 경로;
- **서명/암호화**: `sign/hmac/md5/sha/aes/encrypt/decrypt`의 정의 및 호출 지점;
- **라우팅**: `app.json` / `app-config.json`의 pages / subPackages / plugins, 로그인/결제/주문/주소/멤버십/업로드 등 고가치 페이지 표시;
- **sourcemap**: `*.js.map`, `//# sourceMappingURL`, 적중 시 원본 프로젝트 복원 가능;
- **의존성**: `package.json` → OSV 조회.

`report.json` / `endpoints.txt` / `secrets.txt`를 출력하며, 각 인터페이스와 키마다 `file:line`을 포함합니다;
키는 목록에 마스킹된 값만 남기고, 전체 값은 이후 검증을 위해 통제된 fact에만 기록합니다.

#### 13.3 플랫폼 폐쇄 루프: 「언패킹이 끝났다고 끝나는 게 아니다」

| 미니앱 발견 | 플랫폼 동작 |
|---|---|
| AppID / 미니앱 본체 | `insert_assets(type=app, bundle_id=<AppID>)` |
| 인터페이스 목록 | 일괄 `insert_assets(type=endpoint)`, 출처 파일/행 번호 포함 |
| 하드코딩된 키 | `record_fact` 전문 + `save_evidence` 마스킹된 행 번호 |
| 클라우드 환경/함수/컬렉션 | `record_fact`, 클라우드 개발 참고에 따라 읽기 전용 탐지 |
| 캡처된 요청/응답 | `traffic_search` / `traffic_get`, finding에 바인딩 |
| 권한 상승 후보 | `session_login`으로 A/B 두 신원 생성 → `http_request` 대조 → `diff_responses` |
| 취약점 | `report_finding`: AppID + 페이지 경로 + 인터페이스 + 요청 응답 + 영향 + 수정 |
| 언패킹 산출물 | `save_evidence`로 `miniapp/<appid>/source` 등록, 패키지 해시를 증거 체인에 포함 |

내장된 **Playbook: WeChat 미니프로그램 침투(패키지→인터페이스→권한 우회→클라우드 개발)** 는 사용자가 `.wxapkg`를 업로드하거나
미니프로그램/AppID/미니프로그램 코드를 언급하면 자동으로 라우팅되어 정해진 단계에 따라 진행되며, 운영자가 수동으로 분해할 필요가 없습니다.

#### 13.4 동적 검증: 미니 프로그램은 '정적으로만 볼 수 있는' 대상이 아니다

- **패킷 캡처**: PC WeChat 3.4.5+의 미니프로그램은 `WeChatAppEx.exe` / WMPF 런타임에서 실행되며, **시스템 프록시를 읽지 않습니다**;
  플랫폼 문서에서는 Proxifier로 프로세스별 전달 규칙을 설정하거나 Android 5/6 에뮬레이터, Magisk 시스템 인증서, iOS 설명 프로파일을 제시합니다;
- **로그인 상태**: `session_login`은 폼/JSON/Header/Cookie를 지원하며, 미니프로그램 token은 흔히
  `Authorization`, `X-Token`, `token` 또는 query에 있습니다;
- **권한 우회 매트릭스**: A/B 두 계정 × token 없음/빈 token/A→B/일반→관리/만료/위조 token,
  기본적으로 최소 샘플로 검증하고 데이터를 대량으로 가져오지 않습니다;
- **클라우드 개발**: 클라우드 함수 인증, 데이터베이스/스토리지 규칙, 환경 공유, 미로그인 모드;
- **결제/개방 기능**: 서버 측 가격 계산, 콜백 서명 검증, 환불 누계, 멱등성; 미니프로그램 코드/URL Link/구독 메시지/
  미니프로그램 간 점프(테스트 판매자/샌드박스/최소 금액만 수행);
- **취약점 카탈로그**: `references/06-vuln-catalog.md`는 43가지 미니프로그램 취약점을 다루며, 트리거 조건,
  검증 단계, 증거 형태 및 오탐 경계를 포함합니다.

#### 13.5 이것이 특징인 이유

패키징 해제만 보면 KillWxapkg/wedecode가 있고, 트래픽 캡처만 보면 Proxifier/mitmproxy가 있습니다. 파군의 차이는
**「패키지 → 인터페이스 → 자산 → 이중 인증 → 트래픽 증거 → 회귀 → 보고서」를 하나의 동일한 파이프라인으로 만든다**:

- 언패킹 산출물은 수동으로 파일을 옮기지 않아도 자동으로 작업 디렉터리와 증거 체인에 들어갑니다;
- 인터페이스는 자동으로 자산에 등록되며, 이후 planner가 자산 그래프에서 계속 의도를 디스패치할 수 있습니다;
- 미니프로그램 전용 Playbook + Skill 이중 라우팅으로, 운영자가 13편의 references를 기억할 필요가 없습니다;
- 43가지 취약점 카탈로그 + 클라우드 개발/결제/개방 기능을 다루며, 하드코딩된 키만 조회하는 것이 아닙니다.

### 14. 모바일과 바이너리: APK는 진입점 중 하나일 뿐

`apk-reverse` 스킬은 전체 Android 정적 + 동적 체인을 포괄합니다. IPA / 데스크톱 클라이언트 / 네이티브 바이너리는
`binary-mobile-reversing`(정적 분석, 서명/키, 프로토콜 및 바이너리 진입점)으로 진행합니다:

- **도구 체인**: `java` / `apktool` / `aapt` / `adb` / `jadx` / `frida` / `objection`;
- **내장 스크립트**: `decode.sh`는 jadx + apktool을 한 번에 실행하고 package/java/smali/so 요약을 출력합니다;
  `frida-run.sh`는 spawn/attach/기기 선택을 처리합니다; `rebuild-sign-install.sh`는
  apktool build → zipalign → apksigner → 선택적 adb install을 완료합니다;
- **정적**: Manifest/내보낸 컴포넌트/debuggable/allowBackup, Java 계층 로그인/서명/암호화/리스크 제어,
  smali와 리소스, `.so` 분기(strings/readelf/radare2/IDA/Ghidra);
- **동적**: 기기가 있을 때만 Frida/objection Hook 수행; 기기가 없으면 「정적 중심 + 트래픽 시뮬레이션」이라고 명확히 작성하고,
  동적 검증을 한 척하지 않음;
- **역공학에서 서버 측으로 복귀**: 인터페이스 목록, 서명 알고리즘, 하드코딩 자격 증명 → `http_probe` / `auth_request` /
  `diff_responses` / 플랫폼 트래픽 캡처. 역공학은 열쇠를 얻는 것일 뿐, 백엔드 API가 주 전장임;
- **증거**: 원본 APK를 먼저 SHA-256 → `save_evidence`; patch/Hook의 위치, 목적, 재현 가능한 단계를
  전부 기록.

내장 **Playbook: APP 역공학 + API 침투**는 「정적 추출 → 동적 보완 → API 권한 상승/인젝션 →
클라이언트 취약점 → 보고서」를 연결합니다. 모바일은 독립 스크립트가 아니라 플랫폼 공격면의 일부입니다.

### 15. 소스 코드 / 프런트엔드 / API 계약: '보이지 않는 인터페이스'를 찾아내기

#### 15.1 `js_audit`: sourcemap 유출은 모델이 '떠올리는' 것에 의존하지 않는다

SPA 사이트에서 가장 흔한 고가치 진입점은 디렉터리 브루트포스가 아니라 **프런트엔드 sourcemap 유출**입니다:

- 진입 HTML → `<script src>` / modulepreload 추출;
- 각 JS의 끝부분에서 `sourceMappingURL` 읽기(외부 링크 또는 data:base64), 힌트가 없어도 `<js>.map` 탐색;
- bundle에서 hash로 명명된 chunk를 계속 추출;
- `.map`에 `sourcesContent`가 있으면 `.vue` / `.env` / config 디렉터리 복원;
- AK/SK, 개인 키, JWT, 내부망 대역, URL/API path/router path 스캔;
- JSON 이벤트와 summary를 출력하고, worker는 직접 `record_fact` / `report_finding`.

이것은 **스크립트만 생성하고 스스로 요청을 보내지 않는다**: 명령은 Bash에 맡기며, 트래픽 기록, 승인, 감사가 모두 자동으로 적용된다.

#### 15.2 `api_contract`: OpenAPI/Swagger/Postman에서 '백엔드가 무엇을 지원하는지' 읽기

크롤러가 경로를 추측하면 인터페이스를 놓치기 쉽고, 프런트엔드 JS 분석으로는 「프런트엔드가 무엇을 호출했는지」만 볼 수 있다. `api_contract`는
`/openapi.json`, `/swagger.json`, `/v3/api-docs`, `/api-docs` 등의 계약 파일을 직접 읽어 다음을 파싱한다:

- path / method / 파라미터(필수 포함);
- 인증이 필요한지 여부(`security` 필드);
- 「인증 표시가 있는 인터페이스」를 별도로 나열 — 권한 초과 취약점 발굴에서 가장 봐야 할 항목들.

동일하게 명령만 조립하고 실행하지 않으며, 다운로드는 기록 프록시와 승인 체인을 통과합니다.

#### 15.3 `source-code-hunting`: 소스 코드에서 익스플로잇 가능성까지

- 먼저 저장소 전체 개요, gitleaks/semgrep 비밀 스캔, git 기록(삭제 후 다시 커밋된 키도 여전히 기록에 남음);
- sink 기반 감사: SQLi/명령 주입/역직렬화/SSRF/파일/템플릿 주입/권한 우회;
- 국내 프레임워크 패턴: RuoYi, Spring Boot, ThinkPHP, JeecgBoot, Laravel, Django;
- 코드에서 요청까지: 진입점 도달 가능성, 파라미터 제어 가능성을 확인한 뒤 온라인과 일치하는 요청 구성;
- 코드 수준 증거 + 실제 응답 = 높은 신뢰도; 코드 추론만 있으면 최대 medium이며 "미검증" 명시.

### 16. 다중 공격 표면: AI/LLM, 클라우드, AD, 미들웨어, 무선, 컨트랙트

파군은 「웹 스캐너 + 몇 개의 shell 명령」이 아니라, 공격 표면에 맞춰 해당 방법론과 도구를 로드합니다:

| 공격면 | 플랫폼 역량 |
|---|---|
| **AI/LLM 애플리케이션** | 시스템 프롬프트 유출, 직접/간접 프롬프트 주입, 도구 남용, RAG 오염, 출력 측 XSS/SSRF, 세션 격리, 모델 API 과금 남용; 외부 통신은 플랫폼 콜백 커넥터로 증거를 남김 |
| **클라우드 / K8s** | AWS/알리바바 클라우드/텐센트 클라우드/GCP/Azure 메타데이터, STS/IAM 권한 상승 경로, 객체 스토리지, K8s token/탈출면, CI-CD 자격 증명 체인; 클라우드 제어면은 읽기 전용 |
| **Windows AD** | 도메인 열거, Kerberoast/AS-REP, 위임, ADCS ESC1/ESC8, DCSync, BloodHound, Exchange/OWA 지문; 도메인 컨트롤러는 쓰기 작업 안 함 |
| **미들웨어 프로토콜** | MQTT(gmqtt/paho), AMQP(pika/amqpstorm), Kafka, MongoDB, MySQL, PostgreSQL, Redis, SOAP(zeep), GitLab, Splunk, 네트워크 장비(netmiko/napalm) |
| **무선 / 하드웨어** | WiFi/BLE, 펌웨어 추출, 하드웨어 인터페이스, 무선 정찰 및 WPA 경로 |
| **스마트 컨트랙트** | Solidity 재진입/오라클/권한/서명, 감사 도구(slither/mythril, 필요 시 설치), 온체인 검증 |

**미들웨어 프로토콜**은 범용 스캐너가 특히 놓치기 쉬운 부분입니다: 최근 30일 NVD의 CVSS≥9.0 취약점 가운데,
Apache CXF, RabbitMQ, MQTT broker, MariaDB, GitLab, Splunk, F5, Fortinet 등 프로토콜형
미들웨어가 큰 비중을 차지하는 반면, nmap/nuclei는 대개 범용 핑거프린트만 제공합니다. 파군은 Agent에게 15개의 프로토콜 클라이언트를 바로 제공하며,
그것이 「미들웨어와 대화」할 수 있게 한다: 큐를 열거하고, 컬렉션을 읽고, 관리 API를 호출하고, 장치 설정을 가져온 뒤, 취약점 정보로 어떻게 공격할지 결정한다.

### 17. 출구 인프라: 프록시 풀, Clash, SSH 점프 호스트, C2

대부분의 Agent에는 「HTTP_PROXY」 입력란 하나만 있습니다. 파군은 이그레스를 운영 가능한 인프라로 만듭니다:

- **프록시 풀**: HTTP/HTTPS/SOCKS5 항목, 가중치, 활성화/비활성화, 일괄 가져오기, 가져오는 즉시 활성 검증;
  라운드 로빈 / 대상별 고정 / 최초 무작위 / random의 네 가지 전략; 백그라운드 상태 검사 + 연속 실패 서킷 브레이커 + 자동 복구;
- **Clash/mihomo 구독**: 구독 YAML을 가져와 한 번의 클릭으로 로컬 mihomo 코어를 기동하고 mixed-port를
  프록시 풀 입구로 사용; 구독 그룹 / 지정 노드 / 라운드 로빈 / 자동 속도 측정 / 장애 조치의 다섯 가지 출구 모드 지원;
- **SSH 점프 호스트**: 점프 호스트 등록(비밀번호/개인 키는 암호화된 자격 증명 보관소에 저장) → 로컬 SOCKS5 → 자동으로 프록시 풀에 추가;
  「로컬에 공인망이 없고 승인된 점프 호스트 하나만 있는」 상황에 적합;
- **C2 출구 3형태**: `direct` 로컬 도달 가능 / `ssh` 플랫폼 호스팅 SSH 역방향 터널(연결 끊김 시 재연결) /
  `manual` 이미 수동 포워딩이 있음; `listener_start`는 해석된 콜백 주소를 직접 반환;
- **출구 영수증**: 각 작업을 구성할 때 역할, 캡처, 프록시 풀, UA, 우회 실행면을 기록하고
  「실제 공인 출구 IP는 관측 불가」를 명확히 표시;
- **범위 하드 제약**: Program Profile의 host allow/deny, RPS, 시간 창, 동시성, dry-run은
  네이티브 HTTP에만 강제 적용되며, Bash/MCP에는 경계를 위조하지 않습니다.

이 체계가 해결하는 것은 실전에서 가장 성가신 세 가지 문제입니다: **출구 IP 불안정, 대상이 특정 출처만 허용, 콜백 주소를
항상 잘못 입력**.

### 18. 확장성: Skill / MCP / 도구 / Playbook은 모두 플랫폼의 일등 시민

- **Skill**: 24개의 내장 방법론, agentskills.io 규격; `SKILL.md`는 인덱스로만 사용하고, `references/`
  는 필요할 때 읽어 전체 라이브러리를 컨텍스트에 넣지 않음; 사용자 정의/업로드/zip 설치 지원;
- **MCP**: 10개 프리셋(FOFA, Playwright, Burp, Chrome DevTools, HexStrike 등),
  Agent 권한에 따른 가시성; 시작 시 상태 점검 + 실패 쿨다운; HTTP/stdio 지원;
- **도구**: 92개 호스트 도구/프로토콜 라이브러리 통합 점검 및 설치; 시스템 도구 + 사용자 정의 도구;
  사용자 정의 도구는 `command` / `script`（Python）/ `http` / `shell` 지원, JSON Schema 파라미터,
  Agent별 바인딩, deferred 가능;
- **Playbook**: 5개 내장 작업 템플릿(Web 전체 흐름, 내부망 도메인 침투, APP 리버싱 + API, 순수 정찰 자산 인벤토리,
  WeChat 미니프로그램), 작업 생성 시 원클릭 적용, 목표 구조에 경계 규율 내장;
- **Agent**: goals/planner/worker/mainagent/reporter/retester/pentest 내장, 사용자 정의 Agent는
  모델, 프롬프트 버전, Skill/MCP/도구 화이트리스트, 최대 라운드 수, 로컬 실행 스위치 설정 가능;
- **핫 어셈블리**: Skill/MCP/도구/모델/Program Profile 수정 후 다음 Agent 어셈블리 시 적용되며,
  실행 중인 run을 중단하지 않음.

> 이것은 「도구를 호출할 줄 아는 Agent」가 아니라, **조립 가능한 공격 표면 플랫폼**이다: Skill 하나를 추가하는 것은 방법론을 추가하는 것이고,
> MCP 하나를 추가하는 것은 외부 역량을 추가하는 것이며, 사용자 정의 도구 하나를 추가하는 것은 실행면을 추가하는 것이고, Playbook 하나를 추가하는 것은 작업 구조를 추가하는 것이다.

### 19. 자산 매핑: 자산 그래프는 '스캔으로 나온 목록'이 아니라 운영 가능한 진실 원천

- **6가지 자산 노드**: `root_domain / subdomain / ip / service / app / endpoint`, 전역 공유 및 작업 간 재사용;
  회사 소속과 권한 scope는 자산에 연결;
- **기업 + 작업 범위**: 기업 scope는 도메인, IP, CIDR, ICP 등록, 기업 키워드 지원; 작업 범위는 기업에서
  상속되며 별도 추가 가능; 쓰기 전 가드가 저장 전에 범위를 벗어난 자산을 거부;
- **자산 DSL**: `domain=example AND status_code>=400` 같은 쿼리를 DB로 직접 푸시다운하며, 프런트엔드 필터가 아님;
  도메인/IP/URL/루트 도메인/페이지 제목/상태 코드/기술 스택 등의 필드 지원;
- **ScopeSentry 동기화**: 외부 자산 플랫폼에서 프로젝트/작업별로 서브도메인/서비스/App을 가져와 일괄 저장;
- **FOFA MCP**: 도메인/인증서/포트/지문 측정, one-fox 채널과 다중 계정 로테이션 내장;
- **커버리지 매트릭스**: `자산 유형 × 테스트 차원` 5가지 상태(untested/open/running/done/zero_yield/finding),
  planner의 `graph_overview`, coverage nudge, autopilot 리필, Word/Markdown 보고서 네 곳이 동일 소스;
- **자산 차단 규칙**: 도메인/IP/URL/CIDR별 allow/deny 구성, 먼저 차단 후 허용, 작업 수준 화이트리스트.

> 대부분 스캐너의 「자산 목록」은 결과 페이지입니다. 파군의 자산 그래프는 **계획 입력 + 커버리지 측정 + 보고서 섹션**이며,
> 이 세 가지는 동일한 데이터를 사용합니다.

### 20. 운영과 협업: '실행 완료' 이후의 작업도 담당

- **명령 감사**: `tool_use` + `tool_result`를 쌍으로 기록하며, 태스크/키워드/도구별로 필터링할 수 있고, 단건 실행 상세를 지원합니다;
- **실시간 로그**: SSE 롤링 로그로, 연결이 끊겨도 ring buffer를 재생할 수 있으며, 과거 커서를 지원합니다;
- **트래픽 보존**: `traffic_retention_days`(기본값 0=끔)는 만료된 미참조 트래픽을 자동 정리하며, dry-run
  미리보기를 지원합니다. 보호 세트는 evidence snapshot / regression / finding timeline / 탐색 그래프에서 읽으며, 조회 실패 시
  fail-closed입니다; 정리는 FTS/blob/증분 vacuum 경로를 재사용합니다;
- **알림 푸시**: DingTalk, WeCom, Feishu, Telegram, 일반 Webhook; 단건/요약, 실패 시 재시도,
  채널 속도 제한, 취약점 상세로의 백링크를 지원합니다;
- **진단 패키지**: 버전, 구성, 엔진, 프록시, 태스크, finding 등을 담은 zip을 원클릭으로 내보내며, 문제 해결에 사용합니다;
- **워크스페이스**: 태스크 수준 파일 관리자로, 업로드/다운로드/온라인 편집/새 디렉터리 생성을 지원하며, 태스크 작업 디렉터리/증거 첨부 파일과 동일한 격리 루트 아래에 있습니다;
- **아카이브/복원**: 태스크 아카이브에는 finding, 증거, regression spec이 포함되며, 복원 후 계속 실행할 수 있습니다;
- **LLM 기록**: 요청별 모델, 채널, token, 소요 시간, 오류를 조회할 수 있고, 원본 요청/응답 조회 및 감사를 지원합니다;
- **재테스트 워크벤치**: 취약점 상세에서 수동으로 독립 재테스트 세션을 시작하고, 재테스트 결론과 증거를 보존하며, 대상을 자동으로 방해하지 않습니다.

이 기능들은 단독으로 보면 하나같이 '섹시'하지 않지만, 플랫폼이 '한 번의 데모'에서 '매일 실제로 일하는' 것으로 바뀔 수 있는지를 결정한다.

---

## 시스템 아키텍처

### 컴포넌트 관계

```mermaid
flowchart TB
UI["Next.js 정적 프론트엔드（go:embed）"] --> API["Go HTTP API / SSE"]
API --> ENG["엔진: 작업 라이프사이클 / planner 깨우기 / worker 스케줄링"]
ENG --> AG["Agent 레이어: planner / worker / mainagent / goals / judge"]
AG --> TOOLS["도구 계층: 네이티브 HTTP / Bash / MCP / 스크립트 / 플랫폼 도구"]
TOOLS --> TARGET["권한 부여 대상"]
TOOLS --> MITM["MITM 기록 프록시"]
TOOLS --> EGRESS["출구: 프록시 풀 / Clash-mihomo / SSH 점프 호스트"]
  EGRESS --> TARGET
  API --> DB[("PostgreSQL")]
  ENG --> DB
  MITM --> DB
API --> VAULT["자격 증명 보관소(암호화)"]
API --> VI["취약점 정보: NVD / KEV / GHSA / PoC"]
API --> LST["회신 수신기 / C2"]
API --> NTF["알림: 딩톡 / 위챗 워크 / 페이수 / Telegram / Webhook"]
API --> REP["보고서: Word / Markdown"]
```

### 기술 스택

| 계층 | 선택 | 이유 |
|---|---|---|
| 프런트엔드 | Next.js 정적 내보내기 + React 19 + Tailwind/shadcn, 빌드 후 `go:embed` | 단일 바이너리 배포, Node 런타임/독립 정적 서버 불필요 |
| API / 실시간 | Go `net/http` + SSE | 작업 이벤트, 로그, 대화 스트림이 동일 소스; 게이트웨이와 메시지 큐 한 계층 절약 |
| Agent 엔진 | 자체 개발 planner/worker/frontier + norma SDK fork | SDK 제어 및 패치 가능; 오케스트레이션 상태 전부 PG에 저장 |
| 스토리지 | PostgreSQL + pgx + JSONB | 그래프 쿼리, CTE, JSONB 혼합 모델; 하나의 의존성으로 작업/그래프/증거/설정 커버 |
| 트래픽 | go-mitmproxy + 트래픽 기록 프록시 | HTTP(S) 요청별 기록, finding과 원본 트래픽 바인딩 |
| 출구 | 프록시 풀 + mihomo + SSH 점프 호스트 | HTTP/SOCKS5, Clash 구독, 공인 IP 없는 점프 호스트 세 가지 실전 환경 커버 |
| 보고서 | 수작업 OOXML | LibreOffice/Word 없이 docx 생성 |
| 관측성 | OTel + activity / commands / logs / egress | 추적, 감사, 재생 세 관점 상호 보완 |
| 배포 | systemd / launchd / Docker Compose | 단일 머신, 컨테이너, macOS 개발 모두 공식 경로 존재 |

### 데이터 모델(핵심 테이블)

| 테이블/모듈 | 역할 |
|---|---|
| `tasks` | 작업, 상태, 목표 수, Program Profile, 출구 스냅샷, 예산 |
| `nodes` / `edges` | 탐색 그래프: goal / intent / fact / finding / hint + 계보 엣지 |
| `assets` | 자산 그래프: root_domain / subdomain / ip / service / app / endpoint |
| `task_scope` / `companies` | 권한 범위와 기업 소속 |
| `findings` / `finding_updates` | 취약점, 중복 제거 키, 병합 타임라인 |
| `finding_regressions` | 결정적 회귀 spec(proof/baseline 트래픽, 어설션, 최근 판정) |
| `evidence` / `traffic` | 증거 스냅샷과 요청별 트래픽 |
| `activities` | 각 단계의 도구 호출, 쓰기 반영, 오류, 중지 이유 |
| `intent_reflections` | 인텐트 단위 회고, 도구 라우팅 통계와 경험 축적용 |
| `task_templates` | Playbook 작업 템플릿(Web / 도메인 침투 / APP / 정찰 / 미니 프로그램) |
| `vault_credentials` | 자격 증명 보관소: SSH 점프 호스트 비밀번호/개인 키, 작업 로그인 자격 증명 암호화 저장 |
| `mcp_servers` | MCP 설정, 헬스, 도구 수, 쿨다운 상태 |
| `settings` | 전역 런타임 스위치, 예산, 모델 풀, 프록시 풀, 범위 정책 |

### 한 작업의 전체 라이프사이클

```mermaid
flowchart TB
T["새 작업 생성(한 문장 목표 + 범위)"] --> GD["목표 분해: LLM이 goals + criteria 산출"]
GD --> LOOP{엔진 폐루프}
LOOP -->|"planner 의도 전달"| FR["frontier 의도 큐"]
FR -->|"CAS 수령"| W["worker ×N 실행"]
  W -->|"fact / asset / finding"| LOOP
W -->|"high/critical 확인"| CH["공격 체인 연속 점프: 후속 의도 자동 파견"]
  CH --> LOOP
W -->|"동일 유형 취약점 적중"| DD["다중 키 중복 제거: 기존 finding에 병합"]
  DD --> LOOP
LOOP -->|"모든 목표 met"| DONE["done（납품 가능）"]
LOOP -->|"목표 미완전 달성 + 마무리 트리거"| TO["timeout（미완료, 사실대로 표기）"]
DONE --> REP["Word / Markdown 보고서 + 목표 달성 상황 + 재측정 진입점"]
```

### 아키텍처 장점: 왜 「단일 머신 Go 모놀리스」를 선택하고 「Python 스크립트 + LangChain + 수많은 미들웨어」는 선택하지 않는가

파군의 아키텍처 선택은 '기술적으로 더 멋지다'는 이유가 아니라, 자율 침투가 실제 환경에서 안정적으로 돌아가게 하기 위한 것입니다:

| 차원 | 일반적인 방식 | 파군의 선택 |
|---|---|---|
| 런타임 | Python 스크립트 + 프레임워크 + Node 프런트엔드 + Redis/Celery | **Go 모놀리식 백엔드** + Next.js 정적 내보내기 후 `go:embed`로 내장; 메인 서비스는 단일 바이너리 |
| 상태 | 프로세스 메모리 / 대화 기록 | **PostgreSQL 단일 진실 원천**: 작업, 이중 그래프, 의도, finding, 증거, 활동 모두 DB에 저장 |
| 외부 의존성 | Redis / 메시지 큐 / 벡터 저장소 / K8s | **PostgreSQL만 필요**; 메시지 큐, 벡터 데이터베이스, K8s 없이도 기동 가능 |
| 오케스트레이션 | 하나의 큰 프롬프트 / 고정 파이프라인 | **이벤트 기반 그래프 폐루프**: 그래프 변경 시 디바운스 후 planner를 깨우고, frontier는 CAS로 클레임하며, worker는 한 번에 하나씩 |
| 경계 | 프롬프트에 '경계를 넘지 말라'고 쓰기 | **코드 레벨 guard**: 쓰기 반영 가드, Program Profile, 네이티브 HTTP 이그레스 검사, 승인 게이트 |
| 증거 | 로그/스크린샷이 흩어져 있음 | **증거 평면 독립**: MITM 트래픽, 네 가지 유형의 바인딩, sha256 스냅샷, artifact, 회귀 spec |
| 확장 | 코드를 수정해 기능 추가 | **Skill / MCP / 도구 / Playbook / Agent의 다섯 가지 확장면**, UI 설정, 다음 조립 시 적용 |
| 운영 | SSH로 로그 확인 | SSE 실시간 로그, 명령 감사, 진단 패키지, 원클릭 업데이트, 멱등 schema 마이그레이션 |
| 이그레스 | 하나의 전역 프록시 | 프록시 풀 / Clash-mihomo / SSH 점프 호스트 / C2 세 가지 형태 / 작업별 이그레스 영수증 |
| 비용 | 단일 모델을 한도까지 태움 | 다중 채널 풀, 서킷 브레이커, 역할 라우팅, 예산 게이트, 컨텍스트 계층화, 도구 라우팅 학습 |

구체적인 아키텍처 이점 몇 가지:

1. **재시작 후 복구 가능**: 작업 상태, 탐색 그래프, frontier, 증거가 모두 PG에 있으므로 프로세스가 재시작된 후 '이전에 무슨 일이 있었는지 모델에게 다시 설명'할 필요가 없습니다.
2. **LLM은 제어권을 갖지 않음**: 모델은 도구를 통해서만 그래프에 쓰고, 의도를 시작하며, finding을 제출할 수 있습니다; 마무리 가능 여부, 경계를 넘을 수 있는지, 재생할 수 있는지는 결정론적 코드가 판단합니다.
3. **데이터 플레인과 제어 플레인 분리**: MITM, 프록시 풀, mihomo, SSH 점프 호스트, C2, 자격 증명 보관소는 독립적인 데이터 플레인입니다; Agent는 원시 네트워크 구성을 받는 대신 통제된 도구를 통해 이를 사용합니다.
4. **증거 플레인은 감사 가능**: activity / commands / traffic / artifacts / egress / OTel의 여섯 가지 뷰가 같은 일을 서로 다른 각도에서 흔적을 남기므로, 문제가 생기면 「어느 도구 호출, 어느 요청, 어느 이그레스」인지 찾을 수 있습니다.
5. **단일 머신으로 납품 가능**: K8s 없이도 실행됩니다; Docker 이미지에 도구 체인, Playwright, LibreOffice, 폰트가 모두 설치되어 호스트는 제로 설치입니다.
6. **실패 시 디그레이드 가능**: LLM 채널 서킷 브레이커, MCP 실패 쿨다운, 프록시 서킷 브레이커, 컨텍스트 압축, 예산 소진 시 마무리—각 외부 의존성에는 실패 경로가 있어, 구성 요소 하나가 죽는다고 전체 작업이 상태를 잃지는 않습니다.

> 한 문장: **불확실성은 모델에, 확실성은 플랫폼에 남긴다.** 모델은 추측하고 시행착오를 겪을 수 있지만, 작업 상태,
> 범위, 증거, 완료 판정, 출구는 추측에 맡길 수 없다.

---

## 핵심 설계 트레이드오프와 불변 조건

이것들은 파군 코드에서 정말로 '최적화로 없애면 안 되는' 것들입니다:

1. **timeout되어도 가짜 done은 안 된다.** 목표를 달성하지 못한 작업은 `done` 상태로 만들 수 없으며, 보고서는 사실대로
   `x/y 대상`을 제시해야 한다.
2. **스캐너 적중은 취약점과 같지 않다.** critical/high에는 반드시 L3+ 기계적 증거가 있어야 하며, 순수 버전 매칭은
   단서로만 쓸 수 있다.
3. **증거는 다시 검증할 수 있어야 한다.** finding은 트래픽 스냅샷에 바인딩되고; 회귀 spec은 동일 요청을 재생하며; 인용은
   허공에서 생성될 수 없다.
4. **컨텍스트는 압축할 수 있어도 규율은 압축할 수 없다.** hints / lessons / failure directions /
   운영 제약은 절대 접히지 않는다.
5. **Prompt는 경계가 아니고 코드가 경계다.** 범위, 속도, 시간 창, 동시성, dry-run은 네이티브 HTTP
   요청이 나가기 전에 검사한다; '프롬프트에 적혀 있다'를 하드 경계로 삼지 않는다.
6. **보이지 않는 경계를 보이는 척하지 않는다.** Bash/MCP에 통합 요청 진입점이 없으면 하드 제한할 수 있다고 주장하지 않는다; 출구
   영수증은 관측 가능한 사실만 선언한다.
7. **공격적 최적화는 기본적으로 꺼져 있다.** 도구 schema 축소, 압축 전략 등은 먼저 되돌릴 수 있게 하고, 먼저 평가한 뒤에야 기본값을 논한다.
8. **단일 머신에서 실행 가능하고, 플랫폼 의존을 만들지 않는다.** Go 단일체 + PostgreSQL + 내장 프런트엔드; K8s,
   메시지 큐, 벡터 데이터베이스 없이도 시작할 수 있다.
9. **재테스트와 회귀는 수동으로 트리거한다.** 플랫폼은 대상에 자동으로 재테스트 요청을 보내지 않는다; 회귀 검사는 이미 바인딩된
   proof 트래픽만 재생하며, 상태 변경 메서드는 반드시 명시적으로 확인해야 한다.
10. **쓰기 범위 가드는 데이터 계층에 있다.** 모델의 자발성에 기대지 않고, DB에 넣기 전에 범위를 벗어난 자산을 거부한다.

---

## 설치 상세

> 빠르게 시작하기에는 위의 [빠른 시작](#빠른-시작)만으로 충분합니다；이 절은 시스템 선택, 네 가지 설치 방식,
> 공용 네트워크 배포 및 업그레이드에 대한 전체 참고 자료. **PostgreSQL**에 의존하며, 탐색하려면 **LLM**을 구성해야 합니다(UI에서 구성,
> Anthropic / OpenAI / 모든 OpenAI 호환 게이트웨이를 지원하며, 다채널 폴링 + 장애 조치).

### 시스템 선택 및 구성 요구 사항

|시스템|결론|
|---|---|
| **Debian 12 (bookworm)** |✅ **최우선**: 안정적, systemd, PostgreSQL 15 소스 내, LibreOffice/poppler/uv 완비|
| **Ubuntu 22.04 / 24.04 LTS** |✅ **최우선**: Debian과 동일 계열, 장기 지원|
| **Windows 10/11（Docker Desktop）** |✅ **지원**: WSL2 백엔드에서 Linux 컨테이너를 실행하며, 툴체인은 모두 이미지 안에 있습니다. [방식 2](#방식-2-docker-compose-직접-실행ghcr에-게시된-이미지)의 Windows 설명 참고|
| **macOS 13+（Apple Silicon / Intel）** |✅ **지원**: 한 명령으로 설치(install.sh가 자동으로 brew + launchd를 사용하며 sudo가 필요 없음), 참조: [빠른 시작](#빠른-시작); 도구 체인이 불완전한 경우 「호스트 환경」 페이지에 누락 사항이 그대로 표시됨|
| Kali |⚠️ 사용 가능(개봉 즉시 전체 도구 제공), 다만 롤링 업데이트는 업그레이드 위험이 있어 프로덕션 환경에서는 권장하지 않습니다|
| RHEL / Rocky / CentOS Stream |⚠️ 지원(dnf 경로), 하지만 ffuf/sqlmap 신버전 등 도구 커버리지가 적으니 필요에 따라 직접 설치|
|Windows 네이티브(exe 직접 실행)|❌ 지원되지 않음: 권한 있는 도우미/툴체인/데몬 스크립트는 모두 Linux 체계이므로 Docker Desktop 또는 WSL2를 사용하세요|

**하드웨어**: 최소 2코어 4G / 20G 디스크(툴 제외); **권장 4코어 8G / 60G**(SecLists
약 2.5G, nuclei 템플릿, Playwright chromium, LibreOffice 포함).
**네트워크**: 설치 기간에는 GitHub 및 LLM 게이트웨이에 접근해야 함; 제한된 환경에서는 `--install-proxy` 사용.
**Python**: 내장 FOFA MCP는 Python ≥ 3.10 필요(주 서비스에는 영향 없음); `uv`는 설치 스크립트가 자동 준비.

### 방법 1: 명령 하나로 완전 자동 대화형 설치(권장 · Linux 전용)

**새 Linux 서버**(Debian/Ubuntu/CentOS/RHEL/Kali 등)에서 root로 실행:

```bash
curl -fsSL https://github.com/chu0119/Pojun/releases/latest/download/install.sh | sudo bash
```

스크립트가 대화형으로 묻습니다(그냥 Enter를 누르면 기본값 사용):

1. **배포 형태**: 바이너리(권장, systemd + 시스템 PostgreSQL) 또는 Docker;
2. **외부 네트워크 프록시**(선택 사항): apt / GitHub 다운로드가 제한될 때 `http://host:port` 입력;
3. 그런 다음 자동으로 완료: 의존성 설치(PostgreSQL / LibreOffice / poppler / ImageMagick / 폰트 등)
   → 실행 사용자 및 디렉터리 생성 → 데이터베이스 초기화 → systemd 서비스 설치
   → 최초 시작 → 접속 주소와 초기 계정 출력.

자주 사용하는 비대화형 방식:

```bash
# 모두 기본값(바이너리, 직접 연결)
curl -fsSL https://github.com/chu0119/Pojun/releases/latest/download/install.sh | sudo bash -s -- -y
# 프록시 사용 + 자주 쓰는 침투 테스트 도구 함께 설치
curl -fsSL .../install.sh | sudo bash -s -- --install-proxy=http://10.0.0.14:7897 --with-tools
# Docker 형태
curl -fsSL .../install.sh | sudo bash -s -- --mode=docker
```

멱등성: 반복 실행 = 제자리 업그레이드; `config.json` / `jwt.key` / 데이터 / 데이터베이스는 변경되지 않습니다.
제거: `systemctl disable --now pojun pojun-hostd && rm -rf /opt/pojun`.

### 방식 2: Docker Compose 직접 실행(ghcr에 게시된 이미지)

이미 Docker를 사용할 줄 안다면 install.sh는 필요 없습니다:

```bash
git clone --depth 1 https://github.com/chu0119/Pojun.git pojun && cd pojun
cp .env.example .env      # 최소한 POSTGRES_PASSWORD는 변경하세요; POJUN_TAG는 특정 버전(예: v0.4.123)으로 고정할 수 있습니다
docker compose up -d      # → http://127.0.0.1:8787
```

**Windows(Docker Desktop, WSL2 백엔드)**: 

```powershell
git clone --depth 1 https://github.com/chu0119/Pojun.git pojun; cd pojun
copy .env.example .env    # 최소한 POSTGRES_PASSWORD는 변경하세요
docker compose -f docker-compose.yml -f docker-compose.windows.yml up -d
# → http://127.0.0.1:8787
```

- Windows에서 `-f docker-compose.windows.yml`를 추가하는 이유: data 볼륨을 named volume으로 변경
  (NTFS bind mount의 작은 파일 I/O가 실측상 약 두 자릿수 느려서 트래픽/증거 쓰기가 눈에 띄게 느려짐),
  그리고 리버스 연결 포트 4444-4450을 미리 매핑하기 때문입니다;
- **리버스 연결 수신기**: 컨테이너 내부 direct 모드에서 확인된 LHOST는 컨테이너 대역 IP라 외부 대상이 연결할 수 없습니다—
  「리스너 / C2」 페이지에서 출구 형태를 **manual**로 설정하고 주소에 Windows 호스트의 LAN IP를 입력하세요
  (`ipconfig`로 확인), 리스닝 포트와 매핑 포트는 1:1로 대응합니다; Windows 방화벽에서 해당 포트를 허용하세요;
- 데이터 백업: `docker run --rm -v <프로젝트명>_pojun-data:/data -v "%cd%:/backup" alpine tar czf /backup/pojun-data.tgz -C /data .`;
- 나머지는 Linux와 동일: 이미지에 일반적인 침투 테스트 도구 체인 / LibreOffice / Playwright가 내장되어 있어
  Windows 호스트에 어떤 도구 체인도 설치할 필요가 없습니다. Docker Desktop에 ≥8G 메모리를 할당하는 것을 권장합니다.

- 이미지 `ghcr.io/chu0119/pojun`, amd64/arm64 듀얼 아키텍처, `POJUN_TAG` 기본값 `latest`;
  침투 도구는 이미지에 내장(바이너리 `--with-tools`와 동일한 세트): nmap / masscan /
  sqlmap / hydra / whatweb / nikto / ffuf / john / impacket / socat /
  proxychains / nuclei / httpx / subfinder / naabu / dnsx / katana / tlsx /
  notify / interactsh / gitleaks / chisel / amass / dalfox / feroxbuster /
  gobuster / wafw00f / semgrep / pwntools / SecLists 사전 /
  Playwright + chromium / LibreOffice / poppler / ImageMagick / 공문서 폰트;
- 데이터는 `./data`에 저장(호스트에서 바로 확인/백업 가능), 데이터베이스는 `pgdata` 볼륨에 있음;
- 업그레이드: `docker compose pull && docker compose up -d`; 제거: `docker compose down -v`;
- 리버스 연결 포트 매핑 예시는 `docker-compose.yml` 주석 참고(reverse shell은 해당 포트를 열어야 함).

### 방식 3: 미리 컴파일된 패키지 다운로드(Linux / macOS, amd64 및 arm64)

[Releases](https://github.com/chu0119/Pojun/releases)에서 해당 플랫폼 패키지
`pojun-<버전>-<플랫폼>-<아키텍처>.zip`(SHA256SUMS 포함)를 다운로드한 뒤 압축을 풀면:

```bash
cp config.example.json config.json   # database 연결을 채워 넣으세요
./start.sh                           # → http://127.0.0.1:8787(기본값: 로컬만)
```

> 바이너리를 직접 실행하지 말고 `start.sh`로 시작하세요——이것은 데몬 스크립트이며, 「원클릭 업데이트」는 이를 통해 교체를 완료합니다
> (macOS의 페이지 원클릭 업데이트도 동일하게 사용 가능하며, 플랫폼에 맞춰 릴리스 패키지를 자동으로 매칭합니다).

**macOS 추가 설명:**

macOS에서도 install.sh 한 줄 명령으로 설치할 수 있습니다([빠른 시작](#빠른 시작) 참고) — 스크립트가 자동으로
Homebrew + launchd를 사용해 Linux와 동일한 경험을 제공합니다. 아래의 수동 방식은 Homebrew를 설치하고 싶지 않거나
각 의존성을 세밀하게 제어하려는 상황에 적합합니다.

- 의존성 직접 설치: `brew install postgresql@16 libheif poppler libreoffice` 후 PostgreSQL을 시작합니다;
  Node ≥ 20(Playwright MCP)과 `uv`(FOFA MCP)는 필요에 따라 설치합니다;
- 침투 도구 체인(nmap/sqlmap/nuclei 등)은 `brew install`로 필요에 따라 설치하며, 없는 도구는
  「호스트 환경」 페이지에 누락된 것으로 그대로 표시됩니다——agent는 누락된 도구를 피하고 사용 가능한 도구로 대체합니다;
- 특권 도우미 `pojun-hostd`와 일괄 도구 설치는 Linux 체계라 macOS에서는 사용할 수 없습니다(영향:
  「한 번에 모두 설치」 버튼 사용 불가, 나머지 기능은 완전함);
- `masscan`/`nmap -sS` 등 특권 스캔은 root/sudo가 필요하며, Linux와 동일합니다.

### 방식 4: 소스에서 컴파일

```bash
cd web && npm ci && npm run build:static && cd ..
cp -r web/out server/webui/dist
CGO_ENABLED=0 go build -tags embedui -o pojun ./cmd/pojun
CGO_ENABLED=0 go build -o pojun-hostd ./cmd/pojun-hostd   # 선택 사항: 권한 있는 설치 도우미(Linux)
./start.sh
# 다른 플랫폼 교차 컴파일 예시(macOS Apple Silicon):
# CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -tags embedui -o pojun-darwin-arm64 ./cmd/pojun
```

### 공인 네트워크 배포

공인망 배포 보안 베이스라인을 내장(로그인 브루트포스 방지, 활성 확인 핑거프린트 제거, 비밀번호 변경 시 세션 폐기, 인증 화면 제품명 미노출).
필수: HTTPS 리버스 프록시 + `X-Forwarded-For` 덮어쓰기. 전체 기준선은 다음을 참조
[docs/공용망 배포 보안 강화-2026-10-29.md](docs/公网部署安全加固-2026-10-29.md).

### 업그레이드

**페이지 원클릭 업데이트**(시스템 설정 → 버전 및 업데이트): 다운로드 → SHA256 검증 → 스모크 테스트 →
원자적 교체 → 실패 시 이전 버전으로 자동 롤백. 업그레이드는 프로그램만 교체하고 데이터는 건드리지 않으며, 스키마는 멱등 마이그레이션.

- **새로고침 간 진행 상태**: 다운로드 진행률은 프로세스 내에 있지만, 「진행 중/단계/백분율/버전」과 「마지막 결과
  (running/staged/failed)」는 모두 `/api/update/check` 응답에 포함됩니다. 페이지를 새로고침하면 자동으로
  SSE에 다시 연결되며, 업데이트를 다시 클릭해 409를 만나도 단순 오류 메시지만 띄우지 않고 기존 진행 상태에 연결됩니다.
- **업데이트 전용 프록시**: `업데이트 전용 프록시` 설정(또는 `POJUN_UPDATE_PROXY`)은
  버전 확인 / 전체 패키지 다운로드 / hostd 동반 업그레이드에만 적용됩니다. 해석 순서: 페이지 설정 → `POJUN_UPDATE_PROXY`
  → 설치 프록시(`POJUN_INSTALL_PROXY`) → 전역 프록시 → 직접 연결. **작업의 대상 트래픽
  출구를 변경하지 않습니다**; 페이지 「테스트」는 실제로 GitHub Release를 한 번 요청합니다(20s 타임아웃, 고정 주소).

---

## 구성 빠른 참조

**데이터베이스**(`config.json` 또는 `POJUN_PG_DSN`):

```json
{ "database": { "host": "127.0.0.1", "port": 5432, "user": "pojun",
                "password": "…", "dbname": "pojun", "sslmode": "disable" } }
```

**LLM**: 환경 변수 `ANTHROPIC_API_KEY` / `OPENAI_API_KEY`로 폴백할 수 있으며, UI의 「LLM 설정」 페이지에서
여러 채널을 구성하고 「LLM 폴링」을 켜세요. 기본적으로 `./start.sh`를 바로 실행합니다(127.0.0.1:8787, 로컬 전용);
LAN/공용 인터넷에서 직접 연결해야 할 때는 `./start.sh -addr 0.0.0.0:8787`을 명시적으로 실행하세요(역방향 프록시 사용 권장).

**작업 예산 / 의도 예산**(시스템 구성 → 실행 및 동시성):

- `task_budget_tokens` / `task_budget_usd` / `task_budget_minutes`: 0 = 무제한;
- `task_budget_warn_pct`: 기본 80%, 도달 시 수렴 알림을 주입;
- `intent_budget_tokens`: 기본 3,000,000, worker 단일 의도 예산;
- 예산이 소진되면 바로 마무리하며, 더 이상 최종 planner를 실행하지 않습니다.

**트래픽 보존(선택 사항)**:

```text
시스템 설정 / 트래픽 페이지「보존 정책」→ traffic_retention_days
0 = 끄기；>0 = N일을 초과했고 증거/회귀/탐색 그래프에서 참조되지 않은 트래픽만 정리
```

**도구 가시성(선택 사항)**：

```bash
# 기본값 0 = 끄기; 30으로 설정하면 최대 30개의 도구 스키마를 주입하고 나머지는 필요에 따라 검색합니다
POJUN_TOOL_VISIBILITY_LIMIT=30 ./start.sh
```

**OpenTelemetry(선택 사항)**：

```bash
OTEL_TRACES_EXPORTER=otlp \
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4318 \
./start.sh
```

기본값은 no-op이며, 구성하지 않으면 내보내기 오버헤드가 발생하지 않습니다.

**C2 이그레스**(선택 사항): `PUT /api/c2/config`에 `mode=direct|ssh|manual` +
중계 서버 주소/SSH 자격 증명을 설정합니다——`listener_start`는 파싱된 콜백 주소를 자동으로 반환합니다.

**리버스 프록시(HTTPS)**: 프런트엔드와 API/SSE가 동일 오리진이므로, 리버스 프록시는 반드시 버퍼링을 꺼야 합니다. Nginx 예시:

```nginx
server {
    listen 443 ssl;
    server_name your.domain.com;
    location / {
        proxy_pass http://127.0.0.1:8787;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;  # 속도 제한에 의존
proxy_buffering off; proxy_read_timeout 3600s;               # SSE 필수
        proxy_http_version 1.1; proxy_set_header Connection "";
    }
}
```

**내장 HTTPS 및 인증서 관리(opt-in)**: 신규 설치와 기존 업그레이드 모두 **기본값은 여전히 순수 HTTP**이며 자동으로
전환되지 않습니다. HTTPS가 필요하면 「시스템 → 설정 → HTTPS 및 인증서」에서 명시적으로 활성화하세요. 활성화하면 동일한 `:8787`
포트가 `https://`와 평문 HTTP를 동시에 받습니다. 원격 평문은 HTTPS로 301되고, 로컬 루프백 평문은 그대로 통과합니다
(같은 머신의 nginx/헬스 체크 호환). 인증서 모드: 자체 서명(원클릭 「HTTPS 활성화(자체 서명)」, 로컬
CA 다운로드 가능), PEM 가져오기(인증서 체인 + 암호화되지 않은 개인 키), Let's Encrypt ACME(도메인 또는 공인 IP,
HTTP-01 / TLS-ALPN-01, IP 인증서 shortlived 자동 갱신).

- 자체 서명 인증서는 최초 접속 시 CA를 신뢰해야 합니다(설정 페이지 「로컬 CA 다운로드」). 또는 `curl -k https://127.0.0.1:8787/api/health`로 자가 점검하세요.
- 기본 HTTP는 이 기능의 영향을 받지 않습니다. Docker Desktop, 다른 머신의 리버스 프록시, 스크립트/헬스 체크 모두 기존과 동일하게 동작합니다.
- **HTTPS 활성화 후**: Docker/다른 머신 리버스 프록시가 오리진으로 요청할 때 루프백 주소가 아니면 평문은 301됩니다. 리버스 프록시는
  `https://`로 오리진을 지정하고 업스트림 인증서 검증을 끄거나, 설정 페이지에서 모드를 `off`로 되돌리세요. 설정 페이지에 들어갈 수 없으면
  명령줄 탈출구 `-tls=off`로 일시적으로 평문을 복구할 수 있습니다(이번 프로세스만 덮어쓰며 DB에는 기록하지 않음).
- 활성화 후에도 헬스 체크와 `start.sh`/`start.bat`의 `http://127.0.0.1:8787`는 영향을 받지 않습니다(루프백 직통).

**수신 주소와 노출 범위**: 콘솔은 호스트에서 명령을 실행할 수 있으므로 기본적으로 루프백 `127.0.0.1:8787`에만 바인딩되며,
다른 호스트에서는 접근할 수 없습니다.

- **바이너리**: `./start.sh`(기본값) 또는 `./start.sh -addr 127.0.0.1:9000`.
- **설치 프로그램**: `install.sh`는 기본적으로 `127.0.0.1:8787`; `--listen=0.0.0.0:8787`는 모든
  인터페이스를 개방하고, `--listen=<LAN-IP>:8787`는 해당 네트워크 카드에만 바인딩하며, `--listen=:8787`는 모든 인터페이스와 동일함(경고 발생).
- **Docker**: 저장소 루트의 `docker-compose.yml`은 호스트 측 기본값이 `127.0.0.1:8787:8787`;
  LAN 직접 연결은 `POJUN_BIND_IP=0.0.0.0 docker compose up -d` 사용(권장하지 않음). 컨테이너 내부는 항상
  `0.0.0.0:8787`을 수신하며, 호스트 제한은 compose의 바인딩 주소만 담당함.
- **설치 프로그램이 생성한 compose**(`install.sh --mode=docker`): 호스트 주소는 생성 시 이미
  리터럴로 확장됨(예: `127.0.0.1:8787:8787`), 따라서 `POJUN_BIND_IP`는 **여기에 적용되지 않음**. 개방하려면
  `install.sh --mode=docker --listen=0.0.0.0:<포트>`를 다시 실행하거나, 직접
  `/opt/pojun/docker-compose.yml`의 ports를 수정한 뒤 `docker compose up -d`.
- **권장**: 공인망에는 HTTPS 역방향 프록시(위의 nginx)만 노출하고, 백엔드는 계속 루프백에 바인딩.
- **업그레이드 유의사항**: `install.sh`를 다시 실행하면 systemd unit / launchd plist / 생성된
  compose를 다시 작성하고 서비스를 재시작하므로, 수신 주소가 `127.0.0.1:8787`로 돌아감. 기존 LAN 직접 연결을 유지하려면
  반드시 `--listen=0.0.0.0:<포트>`를 명시적으로 전달해야 함(저장소 compose 배포에서는 `POJUN_BIND_IP=0.0.0.0` 사용 가능;
  설치 프로그램이 생성한 compose는 `--listen`만 인식함, 위 항목 참조).
- `docker-compose.bench.yml`은 평가 이미지의 의도된 예외임: `network_mode: host` + 이미지
  CMD의 `-addr :8787`로, 위의 호스트 게시 제한을 받지 않음.

---

## 내장 자산 목록: 스킬 / MCP / 도구

### 내장 스킬 32개 (의도 시나리오에 따라 자동 라우팅)

| 영역 | 스킬 |
|---|---|
| 종합 방법론 | `vuln-hunting`(미지 영역 발굴) / `attack-surface-recon`(정찰) / `threat-modeling`(위협 모델링) / `pentest-output-standards`(보고서 규범) / `pentest-verification`(증거 및 피해 검증) / `src-acceptance`(SRC 검수) |
| Web 및 API | `web-attack-methods` / `api-security-testing` / `api-recon` |
| 코드 및 컴포넌트 | `source-code-hunting` / `component-vuln-intel` / `smart-contract-audit` |
| 클라우드 및 아이덴티티 | `cloud-attack-methods` / `cloud-k8s-hunting`(K8s/컨테이너) / `active-directory-attack` / `ai-llm-app-attack` |
| 모바일 및 하드웨어 | `apk-reverse` / `binary-mobile-reversing` / `mini-program` / `wireless-hardware-attack` |
| 블랙/그레이 산업 및 비즈니스 | `blackgray-hunting`(블랙/그레이 산업/해외 베팅 사이트, 12개 KB 지식 패키지 포함) / `business-fraud-testing`(비즈니스 사기) / `payment-security`(결제 보안) |
| 국산화 컴포넌트 | `cn-oa-hunting`(국산 OA) / `java-middleware-hunting`(Java 미들웨어) |
| 레드팀 및 후속 침투 | `redteam-ops`(6단계 방법론) / `redteam-opsec` / `network-service-enumeration`(네트워크 서비스 열거) |
| SRC 지식 베이스 | `src-hunting`(48개 테스트 지식 + 11개 프로세스 규칙, 필요 시 로드) |
| 도구 브리지 | `playwright-cli` / `scopesentry` / `zero-day-research` |

> 스킬은 agentskills.io 규범을 따름; 로드 시 디렉터리 인덱스에 따라 `references/` / `rules/`를 읽고,
> 전체 라이브러리를 컨텍스트에 넣지 않음. 스킬에는 방법론만 작성하며, 인가와 보안 제약은 플랫폼 측에서 강제 적용함.

### 내장 Playbook 5개 (작업 생성 시 적용되며 빈 목표가 아님)

| 플레이북 | 적용 시나리오 | 내장된 진행 구조 |
|---|---|---|
| **Web 전체 프로세스 침투** | 병원/정부·기업 사이트, 단일 도메인 또는 소수 도메인 | 자산 발견 → 비인가 표면 → 비즈니스 체인 → 검증 및 증거 보존 → 보고서 |
| **내부망 도메인 침투** | 기존 VPN/사무망/외부망 거점 보유 | 거점 안정화 → 권한 상승 → 자격 증명 → 횡이동 → 도메인 특화 → 데이터 증명 |
| **APP 리버싱 + API 침투** | APK 및 그 백엔드 API(IPA/데스크톱은 `binary-mobile-reversing` 사용) | 정적 추출 → 동적 보완 → API 권한 우회/인젝션 → 클라이언트 취약점 → 보고서 |
| **순수 정찰·자산 인벤토리** | 자산 목록화/노출면 인벤토리만 수행 | 소유권 확인 → 자산 발견 → 노출면 표시 → 등록(이용하지 않음) |
| **WeChat 미니프로그램 침투** | `.wxapkg` / AppID / 미니프로그램 코드 | 안전한 언패킹 → 인터페이스/키/클라우드 환경 → A/B 권한 우회 → 클라우드 개발/결제/개방 능력 → 보고서 |

Playbook은 단순한 「프롬프트 템플릿」이 아니다: 각 목표 구조에는 권한 경계, 최소 검증 규율,
증거 요구 사항 및 마무리 조건이 고정되어 있다; 시드는 배치 flag로 기록되며, 사용자가 수정했거나 삭제한 항목은 업그레이드로 되살아나지 않는다.

### MCP 프리셋 13개 (원클릭 구성 채우기)

FOFA 자산 매핑(one-fox 채널 포함) / Quake(360 공식) / Censys(공식) / ZoomEye(KnownSec 공식) /
Playwright 브라우저 / Chrome DevTools / Burp Suite / Fetch 웹 페이지 스크래핑 / Sequential Thinking /
Memory 지식 베이스 / Filesystem / HexStrike 도구 브리지(150+ 보안 도구 브리지) / Context7 문서 검색.

### 호스트 도구 / 프로토콜 라이브러리 92개 (검사 + 필요 시 설치)

- **네트워크 및 호스트**: nmap / masscan / naabu / tlsx / openssl / nc / ssh / tcpdump;
- **서브도메인 및 DNS**: subfinder / dig / dnsx / amass / gau / waybackurls;
- **Web 및 API**: httpx / katana / ffuf / feroxbuster / gobuster / nikto / whatweb /
  dalfox / arjun / wafw00f / nuclei / sqlmap;
- **자격 증명 및 익스플로잇**: hydra / john / hashcat / impacket / netexec / certipy / bloodhound-python /
  kerbrute / responder / evil-winrm / ysoserial / pwntools / searchsploit;
- **터널링 및 측면 이동**: chisel / ligolo-ng / socat / proxychains / sshuttle;
- **포스트 익스플로잇 열거**: linpeas / winpeas / pspy / gitleaks / trivy;
- **모바일**: jadx / apktool / aapt / adb / frida / objection / killwxapkg / wedecode;
- **미들웨어 프로토콜**: MQTT(gmqtt/paho-mqtt), AMQP(pika/amqpstorm), 데이터베이스 클라이언트,
  SOAP/XML(zeep) 등;
- **코퍼스**: SecLists 사전 / nuclei 템플릿.

---

## 유사 프로젝트와의 차이

### 항목별 대조

| 차원 | 일반적인 동종 | Pojun |
|---|---|---|
| 완료 판정 | LLM이 「작업 완료」를 자체 평가하면 종료 가능 | 목표 + 인수 기준 + `goal_met` 게이트, 전부 달성하지 못하면 미완료로 강제 기록 |
| 취약점 신뢰도 | 스캐너 출력을 바로 저장 | 기계적 검증 크리덴셜 게이트 + L1-L4 증거 등급 + 적대적 자체 점검, critical/high는 반드시 L3+ |
| 취약점 중복 | 제목/URL 기준 단순 중복 제거 | 다중 키 중복 제거(cve/root/endpoint/param 강키) + 타임라인 병합 + 작업 간 중복 제거 |
| 심층 익스플로잇 | 취약점 확인 즉시 종료 | 공격 체인 자동 연속 점프(차원→다음 홉), L1→L4 영향 계층 진행 규율 |
| 장기 작업 | 단일 턴 타임아웃 시 유실 | 백그라운드 작업 + 작업 수준 공유 스크립트 + 세션 재사용, run이 끝나도 작업은 계속 실행 |
| 트래픽 증거 | 없음 또는 스크린샷 | MITM 요청별 보존 + 네 가지 증거 바인딩 + sha256 버전 관리 + 보고서 인용 |
| 사후 검증 | 전체 작업을 수동 재실행 | finding 수준 결정적 회귀: proof 트래픽 재생 + token/diff/status 단언 |
| 공격면 | Web 스캔 중심 | 미니프로그램 / APK / 소스 코드 / JS / LLM / 클라우드 / AD / 미들웨어 / 무선 / 컨트랙트 |
| 미니프로그램 | 언패킹 스크립트 + 수동 테스트 | 언패킹 품질 게이트 + miniapp_audit + A/B 권한 초과 + 클라우드 개발 + 증거/보고서 |
| 컨텍스트 | 전체 이력 / 단순 절단 | Index 3KB / Summary 12KB / Raw 필요 시; 규율 필드는 절대 접지 않음 |
| 범위 제어 | 프롬프트 제약 | 작업 범위 + 쓰기백 가드 + Program Profile 원시 HTTP 하드 제약 |
| 출구 투명성 | 선언하지 않거나 프록시 주소만 제공 | 프록시 풀 / Clash-mihomo / SSH 점프 호스트 / C2 세 가지 형태 + 작업 수준 출구 영수증 |
| 도구 거버넌스 | 전체 주입 / 고정 허용 목록 | 차원×도구 오류율 힌트 + 선택적 BM25 도구 검색(기본 비활성) |
| 자산 대장 | 스캔 결과 목록 | 자산 그래프 + 자산 DSL + ScopeSentry 동기화 + 커버리지 매트릭스 |
| 확장 방식 | 코드 수정 / prompt 작성 | Skill / MCP / 도구 / Playbook / Agent 다섯 가지 구성 면 |
| 운영 | SSH로 로그 확인 | SSE 로그 + 명령 감사 + 진단 패키지 + 원클릭 업데이트 |
| 비용 | 단일 채널 | 다중 채널 폴링 + 회로 차단 + 역할 라우팅 + 예산 게이트 + 캐시 적중(실측 93%) |
| 품질 회귀 | 수동 비교에 의존 | 20개 평가 시나리오 + A/B 비교 + 읽기 전용 채점 + CI 0이 아닌 종료 코드 |
| 전달물 | Markdown | 공문서급 Word(표지/목차/재테스트/트래픽 증거/수정 로드맵) + 취약점당 하나의 docx |
| 배포 | 다중 서비스 / K8s 의존 | Go 모놀리식 + PostgreSQL + 내장 프런트엔드; 단일 머신에서 실행 가능 |

### v0.4.133 기준으로, 오직 파군만이 그것들을 동일한 폐쇄 루프에 넣었습니다

여기서 말하는 「유일」은 마케팅 구호가 아니라 **조합 능력**을 뜻합니다: 각 항목을 개별적으로 보면 유사한 구현을 찾을 수 있지만,
동시에 「목표 게이트 + 증거 등급화 + 결정론적 회귀 + 컨텍스트 계층화 + 범위 하드 제약 + 출구 영수증
+ 예산 게이트 + 평가 harness」를 충족하는 오픈소스 자율 침투 플랫폼은 두 번째를 보지 못했습니다.

1. **목표 게이트 + 정직한 종료 상태**: 목표를 달성하지 않으면 `done`이 허용되지 않으며, 목록/상세/보고서 세 곳이 일치합니다.
2. **finding 단위 결정론적 회귀 라이브러리**: proof 트래픽에서 spec을 자동 생성하고, token/diff/status
   단언, `allow_write` 보호, 아카이브 내보내기/복원을 지원합니다.
3. **작업 단위 출구 영수증**: 역할, 캡처, 프록시 풀, UA, 우회 실행면을 한 번에 설명하고,
   「실제 공인 출구 IP는 관측 불가」를 명확히 표시합니다.
4. **Program Profile 기본 HTTP 하드 제약**: host allow/deny, RPS, 시간 창(철야 포함),
   동시성, dry-run, `X-Bug-Bounty`, 리다이렉트 재검사를 지원합니다.
5. **가치 워치독**: 쓰기 반영/검증/고가치 자산/도구 성공률로 가치 점수를 계산하고, 고가치 방향은 연장하며,
   저가치 방향만 수렴시킵니다.
6. **컨텍스트 3계층 예산**: 3KB Index / 12KB Summary / Raw는 필요 시 사용하고, hints/lessons/제약은
   절대 접지 않습니다.
7. **저장소 내 평가 harness**: 20개 내장 시나리오, 읽기 전용 채점, A/B 비교, CI 회귀 종료 코드를 지원합니다.
8. **도구 라우팅 학습**: 의도 차원별로 도구 오류율을 집계하고 「파라미터 변경/진입점 변경/도구 변경」 힌트를 주입합니다.
9. **MCP 시작 상태 검사**: 45s 타임아웃, 오류 마스킹, 10분 쿨다운, UI 상태 배지를 지원합니다.
10. **신뢰할 수 없는 출력 격리**: 외부 콘텐츠 래핑 + 주입 패턴 경고 + 구조화된 읽기 전용 도구 예외를 적용합니다.
11. **WeChat 미니프로그램 전체 체인**: V1MMWX 복호화 + 안전한 파싱 + 품질 게이트 + `miniapp_audit` +
    A/B 권한 초과 + 클라우드 개발/결제/개방 능력 + 증거/보고서를 지원합니다.
12. **미들웨어 프로토콜 클라이언트**: MQTT/AMQP/Kafka/MongoDB/MySQL/PostgreSQL/Redis/SOAP/
    GitLab/Splunk/네트워크 장비 등 15개 프로토콜 라이브러리로, 범용 스캐너가 인식하지 못하는 프로토콜형 자산을 보완합니다.
13. **출구 인프라**: 프록시 풀 + Clash/mihomo 구독 + SSH 점프 호스트 + C2 세 가지 형태 +
    작업별 출구 영수증을 제공합니다.
14. **자산 커버리지 매트릭스**: 자산 유형 × 테스트 차원 5상태, 계획/알림/재충전/보고서 네 곳이 동일 소스입니다.
15. **경계 정직성**: 「기본 HTTP 하드 제약」과 「Bash/MCP는 자율에만 의존」을 명확히 구분하고,
    완전해 보이지만 실제로는 무효인 경계를 위조하지 않습니다.

---

## 적용 및 비적용

**적합 대상:**

- 인가된 침투 테스트 / SRC / 크라우드 테스트 / 기업 내부 레드팀;
- 「검수 가능, 재현 가능, 납품 가능」한 보안 평가가 필요한 경우;
- 명확한 scope와 테스트 윈도우가 있는 프로젝트;
- 자율 Agent 오케스트레이션, 증거 거버넌스, 컨텍스트 경제학을 연구하려는 엔지니어링 팀;
- 단일 머신 / 소규모 클러스터 배포를 원하며 K8s, 메시지 큐, 벡터 데이터베이스 도입을 원하지 않는 경우.

**적합하지 않음:**

- 승인되지 않은 모든 온라인 시스템;
- 7×24 멀티테넌트 SaaS 격리를 요구하는 상용 호스팅(현재는 단일 인스턴스 콘솔);
- 「도메인 입력 → 스캔 보고서 한 부 출력」만 원하는 순수 스캐너 시나리오;
- 네이티브 Windows 서버가 필요한 경우(Docker Desktop / WSL2를 사용하세요).

---

## 실전 규율과 보안 경계

- **승인 우선**: 작업 생성 시 범위(도메인/IP/회사 주체)를 선언하고, 자산 그래프는 범위에 따라 등록하며,
  쓰기 반영 가드가 데이터 계층에서 범위를 벗어난 작업을 차단합니다.
- **최소 피해 검증**: SQL 인젝션 탐지는 기본 level 2 / risk 1(읽기 전용); 파일 업로드는 능력만 검증하고
  백도어를 남기지 않음; 로그인 표면은 기본 비밀번호 5세트 이하가 실패하면 즉시 중지; 프로덕션 시스템에 대한 대형 사전 무차별 대입 금지.
- **승인 게이트**: 파괴적 명령은 3단 게이트(deny/judge/ask), 플랫폼 역량 경계 변경은 수동 승인으로 전환.
- **재검증은 순수 수동**: 플랫폼은 어떤 재검증 동작도 자동 트리거하지 않음; 결정론적 회귀도 이미 바인딩된 proof
  트래픽만 재생하며, 상태 변경 메서드는 반드시 명시적으로 `allow_write`해야 함.
- **자격 증명 위생**: LLM key / FOFA key / 프록시 자격 증명은 런타임 설정에만 입력되고, 저장소에 넣지 않고, 보고서에 넣지 않으며,
  스크린샷에 들어가지 않음; 내보내기와 로그는 마스킹 처리.
- **경계 정직성**: Program Profile의 하드 제약은 네이티브 HTTP만 포괄; Bash/MCP의 출구와 범위는
  프롬프트, 호스트 정책, 운영자 자기 규율에 의존하며, 플랫폼은 이를 「하드 제한됨」으로 포장하지 않음.

---

## 개발 및 기여

```bash
./dev.sh    # 백엔드(127.0.0.1:8787) + 트래픽 프록시(127.0.0.1:8788) + 프론트엔드 next dev(:5173)
go test ./...   # PG에 연결해 전체 테스트 실행 (CI에서는 -p 1로 직렬 실행해 패키지 간 교착 상태 방지)
cd web && npx tsc --noEmit && NEXT_EXPORT=1 npx next build
```

- 백엔드: `go run ./cmd/pojun` (`-tags embedui` 프론트엔드 내장)
- 프론트엔드: `cd web && npm run dev` (`/api` 역프록시 핫 리로드)
- Mock 미리보기: `cd web && NEXT_PUBLIC_MOCK=1 npm run dev`

평가:

```bash
go run ./cmd/pojun-maint bench validate
go run ./cmd/pojun-maint bench score --config config.json --scenario <id> --task <id>
go run ./cmd/pojun-maint bench compare --a a.json --b b.json
```

프로젝트 구조:

```
cmd/            프로그램 진입점（pojun 메인 서비스 / pojun-hostd 특권 도우미 / pojun-maint 유지보수 도구）
agent/          다중 Agent 계층: planner / worker / mainagent / 도메인 도구（tools_*.go）
db/             PostgreSQL 유일한 저장소: schema.sql(멱등 마이그레이션) + 모든 테이블 Store
server/         HTTP 서비스: 라우팅 / 엔진 스케줄링 / Manager / 세션 / 보고서 / 업데이트
intercept/      인터셉트 엔진: 규칙 매칭 → LLM 판단 → allow/ask/deny
guard/          도구 호출 승인 게이트(판정을 에이전트 실행 체인에 연결)
listener/       콜백 수신기: 리버스 셸 / OOB 콜백 연결을 받아 증거를 남김
traffic/        MITM 트래픽 기록 프록시 + 출구 프록시 풀
vulnintel/      취약점 정보: NVD/KEV/GHSA/PoC/패스트 트랙/자산 연동/속도 제한 게이트
hosttools/      호스트 도구 디렉터리（92개 항목, 공격 표면별 분류）
hostd/          특권 도우미: root 상주 unix socket, 도구 설치/특권 작업
llmpool/        LLM 다채널 폴링 풀: 서킷 브레이커/장애 조치
llmrec/         LLM 요청 기록 및 토큰 계량
report/          보고서 생성: Word 내보내기 (직접 작성한 OOXML, 의존성 제로)
notify/         알림 푸시: 딩톡/페이슈/위챗 워크 등
evidence/       발견된 증거의 보존 및 버전 관리
enrich/         자산 자동 완성: DNS / HTTP 탐지
eval/           평가 하네스: 시나리오, 채점, A/B 비교
telemetry/      OpenTelemetry：기본 no-op, OTLP/HTTP는 필요 시
selfupdate/     원클릭 자동 업데이트: Release 확인 → 검증 → 교체 설치
skills/         내장 skill：vuln-hunting / redteam-ops / api-recon / …
web/            Next.js 프론트엔드(정적 내보내기 후 go:embed로 내장)
docs/           설계 문서 / 배포 매뉴얼 / 역량 비교
```

Issue와 PR을 환영합니다: 버그 수정 / 문서 보완은 바로 제출해 주세요; 새 기능은 먼저 Issue를 열어 사용 시나리오와 경계를 논의하는 것을 권장합니다.

---

## 문서 색인

|문서|내용|
|---|---|
|[docs/AI-인수인계 가이드.md](docs/AI-交接指南.md)|메커니즘→코드 위치 지도, 릴리스 프로세스, 테스트 규율, 알려진 문제와 미해결 방향|
|[docs/01-이중 이미지 아키텍처.md](docs/01-双图架构.md)|자산 그래프/탐색 그래프, 앵커, 스키마 마이그레이션 설계, 불변량 목록|
|[docs/02-엔진과 스케줄링 폐루프.md](docs/02-引擎与调度闭环.md)|planner/worker 오케스트레이션 및 라이프사이클|
|[docs/03-LLM 액세스 계층.md](docs/03-LLM接入层.md)|채널 라우팅, 폴링 풀, 서킷 브레이커, 녹화 및 계량|
|[docs/04-심사 및 차단.md](docs/04-审批与拦截.md)|3계층 규칙과 판정 체인, 프롬프트 인젝션 방지 경계|
|[docs/배포 매뉴얼.md](docs/部署手册.md)|배포 / 업그레이드 / 장애 대응(실제 테스트에서 겪은 모든 시행착오 기록)|
|[docs/공인망 배포 보안 강화-2026-10-29.md](docs/公网部署安全加固-2026-10-29.md)|공용 네트워크 배포 보안 기준선|
|[docs/레드팀 역량 강화-2026-10-30.md](docs/红队能力建设-2026-10-30.md)|킬 체인 능력 매트릭스 / 경쟁사 비교 / 로드맵|
|[docs/취약점 발굴 능력 비교.md](docs/漏洞挖掘能力对比.md)|오픈소스 동종 제품과 항목별로 비교|
|[docs/심층 최적화 방안-2026-10-31.md](docs/深度优化方案-2026-10-31.md)|보고서 질감 × Agent 인지 × 공격 체인|
|[docs/모델 라우팅 전략.md](docs/模型路由策略.md)|역할별 모델 배정: planner는 강한 추론/worker는 중간 추론/judge는 저렴한 등급|
|[docs/동종업계 비교 분석-2026-11.md](docs/同行对比分析-2026-11.md)|12+ 동종 프로젝트 코드 수준 조사 및 벤치마킹 적용 실행 체크리스트|
| [CHANGELOG.md](CHANGELOG.md) |버전별 기능 업데이트 기록|

---

## 출처 고지

본 프로젝트는 처음에 제가 삭제한 원저자 프로젝트
[Autumn-27/ARTEX](https://github.com/Autumn-27/ARTEX)(바이두 “Agent+” 공방 챌린지
우승 프로젝트)의 최종 확정판 v0.3.15에서 포크되었으며, 원저자의 코드는 git 히스토리에 시작점으로 남아 있습니다.

- **유지**: 듀얼 다이어그램 아키텍처, planner/worker 오케스트레이션, MITM 트래픽 프록시, 승인 게이트 프레임워크, 기본
  도구 세트 — 원저자의 아키텍처 설계는 뛰어나며, git 히스토리가 이에 경의를 표합니다;
- **재구축**: 모든 설계 문서, CI 게이트, 의존성 분리(norma SDK fork), Docker 소스;
- **독립 진화**: v0.3.16 이후 900+ 커밋, 약 5만 줄 추가는 이 저장소 관리자가 완료했으며,
  정보 운영 / 목표 게이트 / 공격 체인 / 실행 면 / 중복 제거 및 병합 / 증거 체인 / 스킬 체계 /
  컨텍스트 경제 / 평가 및 회귀 등 전체 역량 라인을 포괄하며, 원 프로젝트와는 이미 코드 수준의 연관이 없습니다.

---

## 라이선스 및 면책 고지

### 오픈 소스 라이선스

**AGPL-3.0**——파생 저작물(네트워크 서비스 포함)도 동일하게 오픈소스로 공개해야 합니다. 전체 조항은 [LICENSE](LICENSE)를 참고하십시오.

### 사용 제한

**이 도구는 개인 학습, 코드 연구 및 로컬 기술 검증 용도로만 사용해야 하며, 어떤 온라인 시스템이나
웹사이트를 대상으로 실제 테스트를 수행하는 데 사용해서는 안 됩니다.** 허용 범위: 소스 코드 읽기 및 학습, 로컬 격리 환경 검증. 엄격히 금지: 어떤
온라인 시스템에 대한 스캔/탐지/익스플로잇(권한 부여 여부와 무관), 실제 침투 대항, 프로덕션 환경 사용,
불법 침입 및 데이터 탈취.

사용자는 소재 국가/지역의 모든 법률과 규정(「네트워크 안전법」, 「데이터 안전법」, 「개인정보 보호법」 등 포함)을 직접 준수해야 합니다. **본 도구 사용으로 발생하는 모든 법적 책임은 사용자 본인이 부담합니다.**

본 프로젝트는 “있는 그대로” 제공되며, 어떠한 보증도 제공하지 않습니다. 다운로드, 설치 또는 사용은 상기 모든 조항을 읽고 동의한 것으로 간주됩니다.

---

## 참고

- [norma](https://github.com/Autumn-27/norma) — agent harness SDK(본 플랫폼의 멀티 Agent 엔진)
- [SecLists](https://github.com/danielmiessler/SecLists) / [nuclei-templates](https://github.com/projectdiscovery/nuclei-templates) — 말뭉치와 템플릿
- [FOFA](https://fofa.info) — 자산 매핑(내장 MCP 프리셋)

<div align="center">

**파군 · Pojun** — 방어선의 틈을 찾아내고, 그 틈을 당신에게 증명해 보입니다.

</div>
