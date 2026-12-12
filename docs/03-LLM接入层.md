# ARTEX 설계 문서 03: LLM 액세스 계층

> v0.3.15 코드에서 재구성했으며 원래 설계 문서는 유실되었습니다. 이 문서는 `llmpool/`, `llmrec/`, `server/task_llm.go`, `server/llmpool.go`, `agent/provider.go`, `db/llmretry.go`, `db/llmhealth.go`, `db/llm_usage.go` 등의 구현을 바탕으로 역추론했습니다.

**이 글에서 다루는 것**: 전체 시스템(planner/worker/메인 agent/대화/목표 분해/최후 판정자)이 “구성 해석 → 재시도 → 서킷 브레이커 → 장애 조치 → 기록 → 계량”의 단일 LLM 접속 파이프라인을 공유한다. 이렇게 계층을 나눈 이유는: 모의 침투 테스트는 수천 번의 모델 호출이 일상적이며, 잔액 고갈, 키 무효화, 속도 제한, 게이트웨이 흔들림이 예외가 아니라 상시적이기 때문이다; 또한 한 세션 도중 모델을 전환하더라도 절대 중복 산출해서는 안 된다(그렇지 않으면 대화 기록이 손상되고 도구 부작용이 배가된다). 이 글은 세 계층 라우팅 우선순위, 두 단계 서킷 브레이커의 판정 기준, “제출 전 안전 윈도”라는 핵심 안전 불변식, 그리고 다섯 계층 재시도와 token 계량의 귀속 규칙을 명확히 설명한다.

## 1. 세 계층 라우팅 우선순위

모든 실제 호출은 `taskLLMRuntime.current()`가 해석하며(`server/task_llm.go:110`), 우선순위는 고정이다:

1. **agent 바인딩**(`agents.llm_profile_id`): 특정 역할에 모델이 명시적으로 지정되면 계속 그 모델 위에서 실행된다——기본은 **전용**이며, 실패하면 그대로 실패다; `llm_pool_bind_fallback`이 켜져 있을 때만 체인으로 폴백한다(`poolForBinding`, `server/llmpool.go:147`).
2. **작업 LLM 구성 체인**(`task_llm_profiles`, schema.sql:696-730): 작업이 체인을 구성하면 `position` 순으로 정렬된다; 각 항목은 `ready | quota_exhausted` 상태를 가지며, **할당량 소진 항목은 사용자가 체인을 저장/재설정할 때까지 건너뛴다**(재설정은 동시에 모든 실패 상태를 지운다, `ReplaceTaskLLMProfiles`, `server/manager.go:1050`). 체인 헤드는 `active_llm_profile_id`다.
3. **전역 구성**: DB의 활성 구성, 또는 환경 변수(`FromEnv`, `agent/provider.go:145`)가 최후 수단이다.

해석 실패는 계층별로 처리한다: 작업 체인이 존재하지만 전부 소진됨 → `taskLLMError{chainExhausted}`를 반환하고 강제 중지한다(**절대 조용히 전역으로 폴백하지 않는다**, `SetAuthoritativeAgentResolver`가 이를 전담해 보장한다, `server/engine.go:713`)—— exhausted 체인에 있는 작업이 몰래 전역 key로 계속 실행되면 남의 비용을 태울 뿐 아니라 사용자가 체인을 구성한 의도에도 어긋난다.

```mermaid
flowchart TB
  REQ["planner / worker / main / 对话 / 拆解 的每次调用"] --> A{"agent 绑定?"}
  A -->|有| B["独占该 profile<br/>(bind_fallback 开启才接链)"]
  A -->|无| C{"任务链非空?"}
  C -->|是| D["链头 = active_llm_profile_id<br/>跳过 quota_exhausted 项"]
  C -->|否| E["全局激活配置 / env"]
  B --> SDK["norma llm.Provider<br/>(SDK 内层: 建连重试+空响应重试+限流)"]
  D --> POOL["llmpool.Pool(可选, 全局开关)<br/>跳过熔断中/窗口放不下的成员"]
  E --> POOL
  POOL --> SDK
```

## 2. 순차적 페일오버 체인(llmpool)

`llmpool.Pool`은 `llm.Provider` 인터페이스를 구현하고 순서가 있는 멤버 체인을 감쌉니다(`llmpool/pool.go:82`). 체인 구축은 server 측에서 이루어집니다(`poolChain`, `server/llmpool.go:80`): **체인 선두는 항상 현재 유효한 설정**(전역 활성화 또는 바인딩 항목, Rank=`RankActive`가 모든 사용자 우선순위를 압도)이며, 그 뒤로 `priority DESC` 순으로 정렬되고 `pool_exclude=true`인 설정은 체인에 들어가지 않습니다. 같은 rank의 멤버들은 **교대로 선두를 맡습니다**(`rotateGroups`, `pool.go:189`) — 동일 우선순위로 여러 개를 배치하면 자연스럽게 부하 분산이 됩니다.

호출할 때마다 `order()`가 필터링합니다: 서킷브레이커 쿨다운 중인 멤버를 건너뛰고, 컨텍스트 윈도우에 이 요청이 들어가지 않는 멤버를 건너뜁니다(대략 ~3.5자/토큰으로 추정, 과대평가 쪽을 선호, `estimateTokens`, `pool.go:274`); **모두 걸러졌을 때도 여전히 체인 선두를 시험합니다** — 엔진이 멈춰버리는 것이 한 번 더 실패하는 것보다 나쁘기 때문입니다(`pool.go:181`).

**유일한 강경 규칙(이 모듈의 정수)**: 멤버는 **호출 측에 아직 어떤 이벤트도 전달하지 않은** 상태에서만 포기할 수 있습니다(`pool.go:79-82`). 일단 text/tool_use가 yield되어 나가면, 모델을 바꿔 재전송하면 출력이 중복되고 세션 이력이 오염되므로, 스트림 중간 실패는 그대로 위로 던져 harness의 재개 로직에 맡깁니다. 다행히 이 메커니즘이 대응해야 할 장애(402 잔액, 401 키, 429, 5xx)는 모두 연결 수립 단계에서 드러나므로 자연히 안전 창 안에 들어옵니다.

장애 조치 판정 기준(`shouldFailover`, `pool.go:231`):
- ctx 취소로는 **절대** 전환하지 않음 — 이는 사용자가 작업을 중지했거나 작업이 타임아웃된 것이므로, 예비 key를 태우는 것은 낭비일 뿐 아니라 최종 진단을 오염시킴;
- 400으로는 **절대** 전환하지 않음 — 요청 자체에 문제가 있으므로 어디서든 마찬가지임;
- 401/402/403/404/408/429와 5xx는 전환; 상태 코드 없음(연결 리셋/DNS/타임아웃)은 전환.

## 3. 2단계 서킷 브레이커와 백오프 단계

`llmpool.Registry`(`llmpool/health.go:44`)는 **프로세스 수준 공유** 서킷 브레이커 레지스트리입니다——Pool을 재생성해도(무관한 설정 하나를 바꿔도) 알려진 결론은 비워지지 않습니다. 어떤 태스크가 특정 구성의 요금 미납을 발견하면 다른 태스크는 즉시 그 구성을 건너뜁니다. 2단계 판정(`Trip`, `health.go:138`):

- **결정적 실패**(`isHardFailure`: 401/402/403/404, 즉 요금 미납/키 무효/모델 없음) → **첫 번째에 바로 서킷 브레이커 작동**. 이런 장애는 사람이 고치지 않으면 나아지지 않으므로 연속 횟수 집계는 무의미합니다.
- **소프트 실패**(429/5xx/네트워크) → 연속 `softTripAfter=3`회여야 서킷 브레이커가 작동합니다(설정 가능, 음수=소프트 서킷 브레이커 절대 안 함).
- 쿨다운은 단계적으로: 1번째 서킷 브레이커 작동 시 1분, 2번째 5분, 이후 매번 30분(`backoff`, `health.go:21`; 고정값으로 설정 가능). `Pass` 성공 시 즉시 0으로 초기화하고 DB 행을 삭제합니다.

메모리 상태가 기준이며, `llm_profile_health` 테이블은 **재시작해도 쿨다운 윈도를 잃지 않기 위해서만** 존재합니다(`newLLMHealthRegistry`, `server/llmpool.go:22`): 로드 시 `open_until > now()`인 행만 가져옵니다——재시작 중 쿨다운이 만료된 구성은 자연히 건강 상태로 돌아가며, 다음 호출에서 하프 오픈으로 탐색합니다. 쓰기는 비동기 best-effort이며, UI에서 수동으로 「즉시 복구」할 수 있습니다(`Reset` → `ClearLLMHealth`).

## 4. 태스크 수준 할당량 장애 조치(`task_llm`)와 제출 전 안전 윈도

전역 체인 위에는 **작업 체인 전용** 페일오버 계층이 하나 더 있습니다(`streamTaskLLM`/`completeTaskLLM`, `server/task_llm.go:287/237`). 이 계층은 한 가지 일만 처리합니다: **잔액/한도 소진을 명확히 표현한 오류**입니다. 판정은 의도적으로 좁혀져 있습니다(`IsQuotaExhaustedMessage`, `agent/provider.go:292`): 일반 429, 속도 제한 문구("quota metric"/"rate limit"/rpm/tpm), 401/403/5xx는 일괄적으로 로테이션을 **트리거하지 않습니다** — 공급자가 일반 속도 제한을 "quota exceeded"라고 말하는 경우가 너무 흔하기 때문에, `insufficient_quota`, `billing_hard_limit`, `credit balance`, `余额不足` 같은 엄격한 표현(그리고 속도 제한 문구를 포함하지 않고, 401/5xx 상태를 포함하지 않음)만 인정됩니다.

전환 시퀀스:

```mermaid
sequenceDiagram
  participant R as 角色(planner/worker)
  participant T as task_llm 运行时
  participant DB as task_llm_profiles
  R->>T: Stream(req)
  T->>T: current() 选 active profile
  loop 提交前安全窗口(默认 2 次, 0.5s 起指数封顶 4s)
      T->>T: 同 provider 重放(仅瞬时错误且 committed=false)
  end
  alt 明确额度耗尽
      T->>DB: MarkTaskLLMProfileQuotaExhaustedAtRevision(带 revision 防陈旧)
      T->>T: activity 记 llm_switch / llm_failover(审计)
      T->>T: 换下一 profile 重放同一逻辑请求(零输出已交付,安全)
  else 链耗尽
      T-->>R: taskLLMError{chainExhausted}
      R->>R: 意图标 blocked + blocked_reason=llm_quota_exhausted
  end
```

`committed`의 정의는 `streamEventCommitOutput`(`task_llm.go:386`)에 있습니다: text delta / thinking delta / tool_input JSON / message 경계 이벤트가 나타나면 전달된 것으로 간주합니다. commit 전의 모든 재시도 가능한 실패는 그대로 재생할 수 있고, commit 후에는 위로 던지기만 합니다. **한도 소진은 예외입니다**: 이미 commit되었더라도 먼저 해당 profile을 소진으로 표시해야 하며(체인 진행은 되돌릴 수 없는 부기입니다), 오류는 **비** chainExhausted인 `taskLLMError`로 감쌉니다. worker 측은 이에 따라 대체 모델에서 전체 의도를 **재생하지 않습니다**(`isTaskLLMRouterError`가 이를 model_error 재실행에서 제외합니다, `server/engine.go:82`) — 일부 스트리밍 출력이 이미 도구 실행을 구동했으므로 재생하면 부작용이 중복됩니다.

체인 상태 변경(revision으로 스테일 방지: 사용자가 중간에 체인을 바꾸면 이전 진행 결과는 무효화됨)은 activity 감사 행을 발생시킵니다(`emitTaskLLMTransition`, `task_llm.go:618`). kind=`llm_switch`(자동 전환)/`llm_failover`(체인 소진)/`llm_switch`+mode=manual(사용자 수동 전환)입니다.

## 5. 5계층 재시도

동일한 순간 장애에 다섯 개의 독립 방어선이 있으며, 각각 독립적으로 구성된다(`RetryRule` 의미 통일: 횟수 0=내장 기본값, -1=끔, >0=사용자 지정; 간격 0=지수 백오프, >0=고정 밀리초, `db/llmretry.go:20`; 파싱 우선순위 profile 오버라이드 → 전역 정책 `llm_retry_policy` → 내장 기본값, `sameProviderRetryPolicy`, `task_llm.go:414`):

| 계층 | 적용 범위 | 내장 기본값 | 구현 |
| --- | --- | --- | --- |
| connect(연결 수립) | SDK 내, 스트림 시작 전(재설정/타임아웃/429/5xx) | 3회, 지수 백오프 최대 8s | `llm.Config.MaxRetries` |
| empty(빈 응답) | SDK 내, 완료되었지만 content block 0개(openai 형식만) | 2회 | `llm.Config.EmptyResponseRetries` |
| stream(동일 provider 안전 창) | 본 프로젝트, 출력 전달 전의 스트림 끊김/과부하/스트림 내 429 | 2회, 0.5s부터 지수 백오프 최대 4s | `streamTaskLLM` 재생 루프 |
| breaker(서킷 브레이커 쿨다운) | llmpool, 요청 간 | 3회 소프트 서킷 브레이커 + 1/5/30min | `llmpool.Registry` |
| intent(의도 재실행) | engine, model_error로 종료된 후 전체 의도 | 2회, 고정 3s | `runIntent` 재시도 루프 |

계층화 이유: SDK는 "200을 받기 전"까지만 관리할 수 있어, 스트림이 시작된 후의 중간 끊김은 전혀 재시도하지 않는다; stream 계층이 이를 보완한 후, `isRetryableStreamError`(`task_llm.go:431`)는 할당량(체인에 위임), 컨텍스트 초과(harness 압축에 위임), 결정적 4xx를 제외한다——**재시도 가능 판단 기준은 "동일 유형 실패의 재생에 의미가 있는가"**.

## 6. 요청 기록 데코레이터(llmrec)

`llmrec.Recorder`는 각 provider 바깥 계층을 감싸며(`llmrec/llmrec.go:118`), 호출마다 두 줄을 기록한다:

- **경량 계량 행**(`llm_usage` 테이블): **항상 기록되며 녹화 설정의 제어를 받지 않음**——구성 페이지의 token 통계를 구동하므로 실패/중단된 호출도 포함해야 정확하다(`recordUsage`, `llmrec.go:267`).
- **중량 추적 행**(`llm_records` 테이블, 전체 요청/응답 포함): `llm_record` 설정으로 켜고 끈다. 정규화된 뷰 외에 **원시 wire 메시지**도 포함한다: `llmrec.Capture`가 ctx에 연결되고, `quotaAwareTransport`(실제로 바이트를 볼 수 있는 계층)가 채운다——norma 내부에서 body를 직접 build하고 SSE를 직접 해석하므로 Recorder가 보는 것은 이미 디코딩된 뷰이며, 운영 환경의 게이트웨이를 디버깅할 때 ground truth는 wire 바이트뿐이다. norma의 연결 재시도는 한 번의 Stream이 여러 HTTP 시도를 발행할 수 있음을 의미하며, 각 시도의 상태 코드와 body를 각각 보존한다(버려진 시도야말로 rate limit/게이트웨이 장애를 진단하는 핵심이다, `llmrec/capture.go:23`).

use의 환산 세부 사항: Anthropic 계열은 token을 두 이벤트에 나눠 담는다——`message_start`는 입력 측만, `message_delta`는 출력 측만 가지므로 반드시 `Usage.Add`로 접어야 하며, 직접 덮어쓰면 입력이 0으로 지워진다(`llmrec.go:189-209`).

Recorder는 profile별로 각각 한 겹씩 감싸므로 **실패한 시도도 해당 시도 자신의 profile 명의에 귀속된다**(`server/llmpool.go:60`의 주석).

## 7. 세션 헤더 / 프록시 / 429→402 정규화

- **세션 헤더**: `session_header_key`가 비어 있지 않으면 각 요청에 사용자 정의 HTTP 헤더를 하나 붙이며, 헤더 값 = 현재 세션 id이다(ctx에서 `transcript.SessionIDFrom`을 읽음, `agent/provider.go:338-347`). 이는 session-id 기준으로 프롬프트 캐시/스티키 라우팅을 하는 게이트웨이를 위한 것이다(예: opencode zen은 이 헤더가 없으면 바로 400). 동일한 공유 provider라도 세션별로 다른 헤더 값을 보낼 수 있는데, 값이 provider가 아니라 요청 ctx에 붙기 때문이다.
- **User-Agent**: `user_agent`가 비어 있지 않으면 각 모델 요청의 UA를 교체한다(`agent/provider.go:377-384`). 기본값이 비어 있음 = SDK/Go의 `Go-http-client/1.1`을 유지; 일부 게이트웨이/WAF는 이 기본 특징을 그대로 차단한다. 설정 페이지는 두 그룹으로 템플릿을 제공한다: **프로그래밍 도구**(Claude Code, Codex CLI, Gemini CLI, OpenCode, Zed, GitHub Copilot, Roo Code, Kilo Code——이 UA들은 `도구명/버전 (플랫폼; 아키텍처) 터미널` 또는 `도구명/버전 sdk/... runtime/...` 형태로, 브라우저와 완전히 다르다)와 **브라우저**(Chrome/Safari/Edge/Firefox 등), 직접 입력도 가능하다. 주입 지점은 `quotaAwareTransport`이므로 SDK의 연결 재시도, 빈 응답 재시도, 그리고 「테스트 연결」「모델 로드」가 보내는 요청에도 모두 붙는다; profile 저장 후 즉시 적용된다. 저장 경로는 CR/LF를 거부하며(`server/server_mgmt.go`), transport 측은 제어 문자를 공백으로 바꿔 직접 DB를 수정해 검증을 우회하는 것도 막는다.
- **프록시**: `proxy`는 http/https/socks5를 지원; **비어 있음 = 직접 연결이며 *_PROXY 환경 변수로 폴백하지 않음**(`agent/provider.go:400-419`, 명시적으로 `transport.Proxy=nil` 설정)——LLM 출구는 사용자가 명확히 구성한 경계이므로 환경 변수에 의해 뜻밖에 우회되어서는 안 된다. 이는 대상 트래픽의 전역 출구 프록시(`m.ProxyAddr`)와는 두 개의 독립된 경로다.
- **429→402 정규화**: `quotaAwareTransport`가 429 응답을 가로채고, body가 `IsQuotaExhaustedMessage`에 매칭되면 상태 코드를 402로 바꿔 반환한다(`agent/provider.go:364-379`). 이유: SDK의 재시도 루프는 모든 429를 일시적이라고 보는데, 정규화하지 않으면 잔액 부족 구성이 헛된 재시도로 소진된 뒤에야 로테이션된다; 상태 코드를 바꾸면 작업 라우팅이 즉시 전환되며, 동시에 원본 body를 분류와 감사용으로 보존한다. 읽지 않고 tee: 200은 계속 스트리밍 전송해야 하는 SSE이고, 429 분기에서 읽는 body는 tee를 통해 Capture로 들어간다.

## 8. token 계량 귀속

귀속은 세 계층의 정보를 조합해 판별한다:

1. **세션 id 파싱** (`parseSession`, `llmrec.go:90`): `exp<N>-planner` / `exp<N>-worker-i<意图>` / `exp<N>-goals` / `conv-<id>`…… exploration id와 역할이 모두 들어 있다. 작업 등록 id는 task runtime이 명시적으로 `llmrec.WithTaskID`를 ctx에 붙인다(파싱된 id와 이름이 다를 때는 명시적인 것을 기준으로 한다).
2. **Lane 오버라이드**: 표준 세션을 거치지 않는 호출(폴백 심판)은 `llmrec.WithWorker(ctx, "judge")`로 lane을 명시적으로 변경하여, 설정 페이지에서 심판 소비를 별도로 표시할 수 있게 한다(`server/intercept.go:51`).
3. **두 개의 장부**: `llm_usage`(호출마다 한 행, profile/lane/model 기준 집계, 설정 페이지 뷰)와 `activity.kind='result'`(run마다 한 행, 작업 페이지 뷰)이다. 작업 측 통계는 work#N이 아니라 **의도** 기준으로 집계한다(`TokenStatsBySession`, `db/exploration.go:1445`) — worker 슬롯은 재사용될 수 있으므로 재시도/재할당은 반드시 같은 행에 귀속되어야 한다.

## 9. 메인테이너 유의사항

- 새로운 LLM 호출 경로(새 agent/새 심판)를 추가할 때: 반드시 동일한 `llm.Provider` 해석 체인(공유 속도 제한/서킷 브레이커/기록)을 거쳐야 하며, 우회하여 자체 HTTP를 구축해서는 안 된다 — 목표 분해 당시 바로 이 때문에 provider를 호출자 주입 방식으로 바꾼 것이다(`agent/goals.go:81` 주석).
- "전환/재시도해야 하는가"를 판정할 때 먼저 물어야 한다: **이번 실패를 다른 모델로 재생했을 때 중복 산출이나 중복 부작용이 발생하는가?** 발생한다 → 오직 상위로 전달해야 한다; 발생하지 않는다 → 그때만 교체를 허용한다. 이것이 다섯 계층을 관통하는 일관된 판단 기준이다.
- 할당량 판정 문구(`IsQuotaExhaustedMessage`)를 수정할 때는 반드시 "좁히는" 경향을 유지해야 한다: rate limit을 미납으로 오인하면 무의미하게 교체하며 체인상의 모든 key를 소진하게 된다.

## 10. 네이티브 비전(이미지 입력)

**능력 판정**(`llmpresets.ResolveVisionStored`)은 다음 순서로 해석하며, 결과는 요청 측 가드와 설정 페이지 UI에 동시에 사용됩니다(둘은 반드시 동일 소스여야 함):

1. 사용자 3상태 `llm_profiles.vision_mode`: `''`=자동 / `on` / `off` (`profile` 출처, 모든 것을 덮어씀);
2. 탐지 캐시: `vision_probe`(`on`/`off`)이고 `vision_probe_sig`가 현재 `format|base_url|model` 지문과 같음(`probe` 출처);
3. 프리셋 모델 항목의 명시적 `ModelEntry.Vision`(`preset`);
4. 모델명 휴리스틱(`*-vl`, `vision`, `claude-3/4/5`, `gpt-4o/4.1/5`, `gemini-*`, `glm-4v`, `qwen*vl*`, `pixtral/llava/internvl` 등; `o1-mini/o3-mini` 제외, `name`);
5. 기본 **비활성**(`default`) — 텍스트 전용 모델이 받는 요청에는 이미지가 나타나지 않으며, 이전 버전과 바이트 단위로 동일합니다.

**요청 측 가드**(`agent.VisionGuard`): 비활성 시 모든 image 블록(`tool_result` 내장 포함)을 재귀적으로 `[이미지 생략됨: …]`로 바꿉니다; 활성 시 단일 요청에서 최근 6장만 유지하고 더 이른 것은 자리표시자로 바꿉니다. 가드는 server 측에서 `llmrec.Wrap` **바깥**에 감싸져 있으므로(`providerForProfileEffort`), 감사 테이블에는 실제로 전송된 바이트가 기록됩니다; `llmrec`는 저장 전에 `image` 블록의 base64(작은 이미지 포함, `llmrec/llmrec.go:scrubImageB64`)도 정리하며, transcript 디스크 기록의 이미지 제거는 Norma v0.4.5가 담당합니다.

**view_image**(`agent/tools_image.go`): 읽기 전용이며, 경로는 `codeAuditResolve` + `EvalSymlinks`를 거쳐 작업 디렉터리 내로 고정됩니다; magic으로 png/jpeg/gif/webp를 판별합니다; 단일 ≤5MB, 1회 ≤4장, 총량 ≤10MB; 「텍스트 헤더 + image 블록」을 반환하며, 텍스트 헤더에는 이미지가 대상/외부에서 왔고 데이터로만 사용된다고 명시합니다. worker / mainagent 도구 목록과 비전 활성화 시의 chat 도구 세트에 등록됩니다; 비전 구성이 아닌 호출은 바로 실행 가능한 오류를 반환합니다(설정 페이지에서 비전을 자동/지원으로 설정하고 「비전 테스트」를 누르세요).

**「테스트 비전」과 자동 탐지**（`server/vision_probe.go`, `POST /api/llm/vision-probe {profile_id}`）: 64×64 순수 빨간 PNG를 보내 색상을 물어보고, 응답에 빨강/red/crimson이 포함되면 통과한다; `max_tokens=64`, `thinking=disabled`, 30s 타임아웃. 쉽게 빠지는 두 가지 함정: `SessionHeaderKey`가 설정된 게이트웨이는 반드시 일회용 session id를 붙여야 하고(그렇지 않으면 400), `Provider.Complete`의 두 번째 반환값은 **본문이 아니라 stopReason**이다——오직 `msg.Text()`만 인정한다. 설정 저장 후 자동 모드이고 “한 번도 테스트하지 않음/지문이 바뀜”이면 백그라운드에서 한 번 보충 테스트한다; 동일 profile의 동시 저장은 중복 제거; 네트워크/게이트웨이 오류는 DB에 기록하지 않음; 시작 20s 후 기존 설정을 순차적으로 보충 테스트; `POJUN_VISION_AUTOPROBE=0`으로 끌 수 있다.

**MCP 이미지**: `mcphttp`의 `content[type=image]`는 더 이상 버려지지 않고 `llm.ImageBase64Block`으로 변환되며(한 번에 최대 4장, base64 ≤7MB), `[工具返回 N 张图片]` 텍스트가 보충된다; 텍스트는 여전히 `<UNTRUSTED_TOOL_OUTPUT>` 경계를 거치고, 이미지 블록은 원형 그대로 유지된다.
