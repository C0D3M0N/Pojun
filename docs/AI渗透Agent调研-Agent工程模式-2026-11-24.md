# Agent 엔지니어링 패턴 조사: Go 장기 실행 침투 오케스트레이터의 채택/배제(2025-2026)

> 조사일: 2026-11-24. 증거 등급: 강=공개 벤치마크/통제 실험/재현 가능; 중=벤더 내부 평가 또는 대규모 프로덕션 텔레메트리; 약=단일 사례/프리프린트/벤더 홍보.

---

## 결론 요약

1. **장기 작업의 병목은 이제 '모델이 할 수 있는가'에서 'harness가 상태를 유지하고, 컨텍스트를 제어하며, 제때 마무리할 수 있는가'로 이동했다**. 동일 모델에서 harness를 바꾸면 SWE-bench Verified 해결률이 44퍼센트포인트 차이날 수 있고, 문제 하나를 해결할 때마다 토큰은 20배 이상 차이날 수 있다; Terminal-Bench에서는 50% 이상의 실패가 못 해서가 아니라 타임아웃이다.
2. **멀티 Agent의 올바른 사용법은 '읽기 전용 병렬 + 쓰기 단일 스레드'다**. Anthropic 연구형 멀티 Agent 내부 평가는 단일 Agent보다 90.2% 높았지만 토큰 비용은 15배였다; Cognition 2026 회고는 다음과 같이 수렴했다: 병렬 agent는 정보만 기여하고 쓰기 작업은 단일 스레드를 유지한다.
3. **컨텍스트 관리의 비용 대비 효과 순위: 안정적 프리픽스 캐시 > 도구 결과 가역 압축 > 요약 > 전용 메모리 서비스**. Anthropic 프로덕션 agent 입력의 중앙값 84%가 캐시에서 나온다; 캐시를 사용하지 않으면 SWE-bench Pro 비용은 3.3배다. 전용 메모리 시스템의 공개 벤치마크는 서로 모순되며, 이득은 '파일 시스템 + SQL + 좋은 검색 도구'보다 훨씬 작다.
4. **침투 분야의 공개 증거는 '단계화 + 인간 보조'를 지지한다**. AutoPenBench 완전 자율 21%, 인간 보조 64%; PentestEval 엔드투엔드 31%, PentestGPT 39%; CVE-Bench 최고 agent는 13%만 활용했다. 장기 작업을 검증 가능한 단계로 나누는 것이 엔드투엔드 자율성보다 현실적이다.
5. **Go 오케스트레이터가 가장 흡수할 만한 것은 런타임 규율이지 특정 Python 프레임워크가 아니다**: 이벤트 로그/체크포인트, 멱등 부작용, 명시적 예산, 타입화된 종료 사유, 증거 원장, OTel span 트리. ADK Go 2.0(2026-06 GA)은 유일하게 성숙한 Go 네이티브 그래프/HITL 런타임이며, 참고하거나 의존할 수 있다.

---

## 1. 패턴 목록

### 1.1 오케스트레이션과 계획

| 패턴 | 대표 | 근거 | 비용 | Go 적합성 | 우선순위 |
|---|---|---|---|---|---|
| 단일 스레드 선형 agent + 압축 | Cognition, Claude Code, Codex | Cognition의 두 원칙: 전체 trace 공유, 액션에 암묵적 결정 포함; 2026년에도 여전히 단일 스레드 쓰기를 주장. 중 | 컨텍스트 증가, 압축기 필요; 병렬성 낮음 | 매우 적합: 단일 goroutine 상태 머신 + ctx 취소 | P0 |
| Planner-Executor + 롤링 재계획 | Manus planner agent; Magentic-One Task/Progress Ledger; Codex Plan.md | Manus todo.md가 한때 액션의 1/3을 차지했고, planner agent로 바꾼 뒤 token을 절약했으며 외부 시각을 확보; 진행이 없으면 ledger를 다시 작성. 중 | 매 라운드 계획 한 번 더; 계획 흔들림 | 매우 적합: planner는 상태 없는 함수, 계획은 버전화해 DB에 저장 | P0 |
| Supervisor + 격리된 하위 agent | Claude Code subagents(5 계층), Anthropic 다중 Agent, OpenAI Agent.as_tool | 3-5개 병렬 하위 agent, 1-2k token 요약 반환, 연구 작업 90.2% 높음, 총 token 15배; 하위 agent 설명이 >15k token이면 경고. 중 | 동기 차단; 컨텍스트 중복 | 매우 적합: goroutine + channel, 각 worker 독립 예산 | P0 |
| 그래프/DAG + 인간 게이트 | LangGraph 1.0; ADK Go 2.0 | LangGraph는 super-step마다 checkpoint, pending writes 복구 시 재실행하지 않음; ADK Go 2.0은 노드 수준 retry/timeout, durable HITL. 강/중 | 프레임워크 추상화 비용; 그래프 비대화 | 매우 적합: ADK Go 2.0은 이미 GA, 또는 자체 DAG + 이벤트 로그 | P1 |
| 대등한 agent 팀 | Claude Code agent teams(실험); A2A 1.0 | token이 현저히 더 높고 복구/종료에 제한이 있음. 약 | 조정 복잡, 일관성 나쁨 | 중간 | P2 |
| Actor/Crew | AutoGen v0.4; CrewAI | CrewAI는 결정성을 Flows에 두고, Crews는 자율 단위로만 쓰도록 권장. 중 | 운영 복잡, 역할극 제어성 나쁨 | 중간, 프레임워크 이득 낮음 | P2 |

### 1.2 컨텍스트, 기억, 스킬

| 패턴 | 대표 | 근거 | 비용 | Go 적합성 | 우선순위 |
|---|---|---|---|---|---|
| 안정적 접두사 + append-only | Manus, Claude Code, Anthropic caching | Manus 입력/출력 약 100:1, 캐시 읽기 0.3 vs 미캐시 3달러/MTok; Anthropic 중앙값 84% 캐시, 상위 10% 94%; 캐시 없을 때 SWE-bench Pro 비용 3.3배. 강 | 접두사 변경 시 캐시 무효화; 직렬화는 반드시 결정적이어야 함 | 매우 적합: 고정 struct 필드 순서, map 직렬화 금지, prefix hash 기록 | P0 |
| 2단계 압축: 가역 compaction → summarization | Manus, Claude Code, Codex /responses/compact | Manus 도구 결과는 full/compact 두 형식, compact는 path/URL만 유지; 가장 오래된 50%를 먼저 압축, 최근 3-5쌍 유지; Anthropic context editing은 100라운드에서 token 84% 감소, agentic search +29%(memory tool +39%). 중 | 구현 복잡; 요약은 비가역 | 매우 적합: 도구 결과는 artifact store에 저장, 컨텍스트에는 handle만 둠 | P0 |
| 도구 결과 정리/context editing | Anthropic clear_tool_uses, Claude Code | 기본적으로 100k input에서 트리거, 최근 3쌍 유지; clear_at_least는 캐시가 헛되이 깨지는 것을 방지; exclude_tools는 증거 보호. 중 | 너무 일찍 삭제하면 관측 손실 | 매우 적합: evidence를 디스크에 저장한 뒤 임계값에 따라 정리 | P0 |
| 구조화 노트 + 파일 시스템이 곧 기억 | Manus todo.md, Claude Code TodoWrite, Anthropic progress.txt, Letta Filesystem | Anthropic 장기 작업: 200+ 기능 JSON에서 passes만 변경 허용; 각 session은 먼저 progress, git log를 읽고 init.sh를 실행. Letta 파일 시스템 agent LoCoMo 74.0%, Mem0가 보고한 68.5%보다 높음. 중 | 파일 부패, schema/GC 필요 | 매우 적합: SQLite/Postgres + workspace 파일 | P0 |
| 전용 기억 서비스/수면 연산 | MemGPT/Letta, mem0, Zep/Graphiti | Zep LongMemEval 71.2% vs 전체 컨텍스트 60.2%, 컨텍스트 1.6k vs 115k; mem0는 p95 -91%, token -90%를 주장; 그러나 DMR 전체 컨텍스트 기준선 98%, Letta/Mem0 결과는 서로 의문 제기. 약-중 | 운영/일관성/평가 비교 불가 | 중간, 먼저 하지 않는 것을 권장 | P2 || Skills 점진적 공개 | Anthropic Agent Skills(2025-10, 2026-10 AAIF 기부), Codex, deepagents, ADK | 3단계: 메타데이터 약 100 token/스킬, 본문 <5k, 인용은 필요 시; Codex 초기 목록 기본 2%/8k 문자, 10k 조정 가능; Claude Code는 압축 후 공유 예산에 따라 재주입. 중 | 설명 예산 제한적; 선택 오류 가능 | 매우 적합: go:embed + frontmatter + 버전/출처 서명 | P1 |

### 1.3 도구, 증거, 보고서

| 모드 | 대표 | 증거 | 비용 | Go 적합성 | 우선순위 |
|---|---|---|---|---|---|
| ACI/단일 bash 인터페이스 | SWE-agent, mini-SWE-agent | mini-SWE-agent는 bash만으로 >74%; ACI는 shell-only 대비 상대 +64%; 그러나 harness-model 조합에 따라 44pp 차이 가능. 강 | 단일 bash는 구조화된 증거 어려움 | 매우 적합: exec + 구조화 wrapper 병존 | P0 |
| 도구 카탈로그 거버넌스: 네임스페이스+병합+가시 상한 | Anthropic 도구 가이드, Manus mask-don't-remove | MCP server 5개, 도구 58개 약 55k token, 134k도 관측; >30-50 도구에서 선택 정확도 하락; schedule_event 병합으로 도구 수와 컨텍스트 감소. 중-강 | 설계 비용; 병합은 유연성 저하 | 매우 적합: `recon.http.probe` 네임스페이스 + 위험 등급/scope | P0 |
| 도구 검색 + 프로그램화 도구 호출 | Anthropic Tool Search, PTC | Tool Search 컨텍스트 77k→8.7k(-85%), Opus4 49%→74%; PTC 43,588→27,297 token(-37%), 200KB 원본 데이터는 1KB만 반환. 중 | 검색 한 라운드 추가; 샌드박스 실행 | 매우 적합: bleve/BM25 + 제한된 runner | P1 |
| MCP/A2A 상호운용 | MCP 2025-11-25, A2A 1.0 | MCP tasks durable 상태 머신; elicitation form/url; A2A Agent Card/Task/Artifact. 강/약 | 공격 표면 확대; 도구 주입/권한 초과 | MCP 클라이언트 우선; A2A P2 | P1/P2 |
| 증거 원장 + 독립 인용 pass | Anthropic CitationAgent, A2A Artifact, 침투 milestone 점수 | 연구 시스템은 별도 CitationAgent로 claim→source 수행; 단계 milestone이 최종 flag보다 진단에 유용. 중 | 호출 한 라운드 추가; 저장 비용 | 매우 적합: 콘텐츠 주소 지정 + findings↔evidence 다대다 | P0 |

### 1.4 런타임, 보안, 평가

| 모드 | 대표 | 증거 | 비용 | Go 적합성 | 우선순위 |
|---|---|---|---|---|---|
| 영속 실행/checkpoint/resume | LangGraph, ADK Go 2.0, Codex sessions, Temporal/Restate | super-step마다 checkpoint; pending writes 복구 시 재실행 없음; durability 3단계; ADK는 session history에서 재구성. 강/중 | 저장/직렬화; 멱등성 요구 | 매우 적합: Temporal Go SDK 또는 이벤트 로그 + outbox | P0 |
| Idle-stop/wrap-up/목표 평가기 | 본 저장소 idlestop/wrapup; Claude Code /goal + Stop/TeammateIdle; SDK max_turns/max_budget_usd | 본 저장소 프로덕션: done 18 / exhausted 99 / blocked 82, exhausted는 done의 5.5배; summary 평균 737자, 최장 2267; 3세대 연속 체인. Claude Code /goal은 독립 소형 모델이 판정, 연속 도구 호출 없으면 중지. 강 | 평가기 비용; 오중지 | 매우 적합: 이미 이중 훅 보유, USD 예산과 평가기 보완 | P0 |
| 예산 거버넌스 + 모델 라우팅 | Claude Code max_budget_usd; Anthropic effort 등급; Batch API | Opus 5.5 SWE-bench Pro 하위 집합: low 87.4%/$0.11, medium 92.8%/$0.21, high 95.3%/$0.29, xhigh 96.7%/$0.74; 연구 high는 low보다 3.3점 높고 3.2배 비쌈; Batch 50% 할인. 중-강 | 라우팅 오류로 품질 저하; 예산 지연 | 매우 적합: 예산 구조체를 ctx와 함께 전달, 단계마다 과금 | P0 |
| HITL + 샌드박스 네트워크 범위 | Claude Code permission modes, Codex approvals, LangGraph interrupt, E2B/Firecracker/Daytona/gVisor | AutoPenBench 21% vs 64%; Claude Code 연속 3회/누적 20회 차단 시 사람으로 전환; E2B create→first command 중앙값 264ms, Daytona 819ms, 버스트 시 37% 성공. 강/중 | 처리량 하락; 샌드박스 비용 | 매우 적합: 승인 DB 신호; scope 사전 + 샌드박스 egress 이중 계층 | P0 |
| OTel + 궤적 평가 | OTel GenAI semconv, Langfuse/Phoenix, pass^k | OTel은 invoke_agent/plan/execute_tool span과 gen_ai.* 정의; Langfuse는 모델 호출마다 별도 generation, 도구는 별도 tool, 이진 평가 우선; Terminal-Bench 고정 wall-clock은 20pp 격차를 바꿈.중-강 | 계측/저장; 평가 유지보수 | 매우 적합: OTel Go SDK + OTLP, trace_id를 evidence에 기록 | P1 |

---

## 2. 가장 흡수할 가치가 있는 10가지 방법

1. **안정적인 프리픽스를 일급 시민으로 대우**: system prompt/도구 정의/scope/출력 규범을 맨 앞에 두고, 한 engagement 내에서는 불변으로 유지; 타임스탬프/랜덤 ID/동적 도구 목록은 끝이나 외부에 둠; JSON은 고정 필드 순서, map 반복 순서 금지; prefix hash와 캐시 적중률 기록.
2. **컨텍스트 축소는 두 단계로**: 도구 결과 full은 artifact store에 넣고, compact에는 path/URL/hash/한 줄 요약만 남김; 임계값 도달 시 가장 오래된 50%를 먼저 압축하고 최근 3-5쌍은 완전히 유지; 이득이 부족할 때만 요약; 요약은 full 기반, 요약 후 scope/규칙/현재 계획 재주입.
3. **외부 상태에는 schema 사용**: plan.json(작업/가설/검증 단계/상태/evidence_ids), progress.md(현재 가설/배제됨/다음 단계), findings.jsonl(추가 전용); agent는 상태 필드만 변경 가능, 수용 기준은 변경 불가; 새 session은 먼저 상태를 읽고 스모크 테스트 실행.
4. **Planner를 독립 agent로 분리하고 진행 원장으로 재계획**: planner는 실행 도구를 호출하지 않음; 입력은 목표/scope/증거 요약/이전 라운드 결과; 출력은 1-3개의 다음 단계 + 성공 판정 기준 + 포기 조건; 연속 N 라운드 동안 새 증거가 없으면 재계획; planner와 worker는 서로 다른 프롬프트/모델 사용.
5. **Worker 인계 계약**: 최소 컨텍스트만 제공; 구조화된 결과 + artifact 참조 반환, 요약은 1-2k token; worker는 finding을 '제안'만 가능하고 전역 원장에 직접 작성 불가; 쓰기는 단일 스레드, 읽기 전용 정찰은 병렬 가능.
6. **도구 카탈로그는 적고 깊게**: 네임스페이스 `recon.http.probe`; 5-10개의 CLI를 작업 수준 도구로 병합; 기본으로 20-30개의 고빈도 도구 노출, 나머지는 지연 + BM25; 결과는 25k token 상한, concise/detailed 지원; 오류 메시지는 실행 가능하게.
7. **Skills 점진적 공개**: 시작 시 name/description만 로드(약 100 token), 히트 시 본문 읽기(<5k), 스크립트는 출력만 반환; 적용 단계/도구/위험/검증 체크리스트 선언; 압축 후 예산에 따라 활성화된 skill 재주입.
8. **증거 원장 + 독립 보고 pass + 완료 게이트**: 도구 출력은 내용 주소 지정; finding은 evidence_ids만 저장하고 반드시 claim/severity/asset/재현 명령/요청 응답 hash/타임스탬프/confidence 포함; 보고 agent는 evidence DB만 읽고 항목별 인용; 증거 없으면 자동으로 '검증 대기'로 강등; 보고 전 일관성 검사.
9. **지속 실행**: 각 step마다 이벤트 추가(step_id/parent/type/input_hash/output_hash/status/cost/idempotency_key); 부작용 도구 중복 제거 테이블; 복구 시 '마지막 진행 + 미완료 작업 + 최근 증거' resume prompt 구성; 종료 이유 enum success/budget/timeout/no_progress/scope_violation/error.
10. **예산 + 무진행 감지 + 강제 마무리**: turns/USD/wall-clock 세 가지 상한, 80% 경고; 매 라운드 신규 증거/성공 도구/신규 자산 기록, 연속 N 라운드 0이면 마무리 트리거; 마무리 고정: findings 디스크 기록→미검증 표시→보고 골격→handoff→typed reason 종료; 고위험 HITL; 저렴한 모델 열거/파싱, 강한 모델 계획/익스플로잇 체인.

## 3. 다섯 가지 안티패턴

1. **planner가 고정된 긴 계획을 한 번에 생성하고 worker가 맹목적으로 실행**: 침투 증거 기반이므로 초기 계획은 필연적으로 구식이 됨; PentestEval 엔드투엔드 31%, 실패는 단계에 집중; 롤링 재계획 + 단계 게이트가 필요.
2. **여러 agent가 공유 상태를 병렬로 쓰거나 자유롭게 협업**: 액션에 암묵적 결정이 포함되고 병렬 작성자 간 충돌 발생; 다중 agent는 읽기 전용 정보 수집 + 단일 스레드 쓰기만 수행.
3. **각 CLI를 1:1로 도구화**: 도구 >30-50이면 선택 정확도 하락; 5개 MCP 55k token; 작업 단위 병합, 네임스페이스, 지연 로딩, 결과 token 상한이 필요.
4. **너무 이르고 공격적이며 비가역적인 요약**: 보고서에는 원본 요청/응답/payload/타임스탬프가 필요; 먼저 가역 압축, 증거는 먼저 디스크에 기록한 뒤 압축.
5. **예산/중지 조건 없는 자율 루프, 반성을 능력으로 착각**: Terminal-Bench 50%+ 실패는 타임아웃; 비용 제어 없는 accuracy는 의미 없음; 단순 retry 베이스라인은 복잡한 System 2 agent와 대등해질 수 있음; 올바른 방법은 검증 가능한 완료 판정 + 세 가지 예산 + 무진전 감지 + 강제 마무리.

> 주의 항목: 전용 메모리 서비스/벡터 DB를 최우선순위로 두지 말 것; DMR 전체 컨텍스트 98%, Letta 파일 시스템 LoCoMo 74%가 Mem0 보고보다 높음; 먼저 파일 + SQL + 좋은 검색 도구를 사용.

---

## 4. 이 저장소의 현황과 비교

**이미 있음**: planner 이벤트 기반 유일 intent 생성기(agent/planner.go), worker(agent/worker.go), idlestop(PreToolUse+Stop 이중 훅, 프로덕션 telemetry), compaction(콜드 노드 digest, 6 노드/블록, 4-way 동시성, 64k 출력 예산), deferred(스킬 게이팅 MCP + 복구 재생), goal_gate(능력형 목표는 부정 증거로 종결 불가), wrapup(agent 설정에 따라 마무리), terminalreason, taskclock, evidence/store(콘텐츠 주소 지정, 크래시 일관성, traffic 스냅샷), toolcatalog(DB가 설명/schema/바인딩을 오버라이드), verification_depth(피해 증명 하드 테일).

**보완 제안**:
1. **예산 차원**: 현재 MaxTurns/MaxDuration/task clock은 있으나 per-task/per-intent USD/token 예산과 80% 경고가 없음; cost를 이벤트 필드로 두고 마무리 사유에 budget 추가.
2. **도구 가시성 상한과 검색**: deferred가 MCP 지연은 이미 처리하지만, 카탈로그가 계속 커지므로 “기본 20-30 + BM25 검색 + 결과 25k 상한” 하드 제약이 필요.
3. **스킬 메타데이터 예산**: 27개 스킬, 초기 목록에 token/문자 상한(예: 2%/8k)을 두고, 초과 시 설명을 자르며, 압축 후 예산에 따라 활성화된 스킬을 재주입할 것을 제안.
4. **평가 harness**: Vulhub/DVWA/Juice Shop/AD 랩으로 20-50개 시나리오를 만들고 PentestEval 단계 점수 + pass^k + 문제당 해결 비용 회귀; agent 역할을 하나 더 추가하는 것보다 장기 완료율을 더 높일 수 있음.
5. **OTel 의미론 정렬**: invoke_agent/plan/execute_tool/chat span을 매핑하고 gen_ai.usage.*, 모델, 도구명, 오류 유형을 모두 기록해 Langfuse/Phoenix 연동을 쉽게.

---

## 5. 참고 링크

**Anthropic/Claude Code**：building effective agents、effective context engineering、effective harnesses for long-running agents、multi-agent research system、writing tools for agents、Agent Skills、AAIF、advanced tool use、context management、Claude Code how it works/sub-agents/skills/checkpointing/best practices/agent teams/goal/agent loop/hooks、pricing、context editing、tool search。

**OpenAI/Codex**：run long horizon tasks with Codex、harness engineering、Codex prompting guide、Agents API、sandbox agents、Agents SDK、multi-agent。

**프레임워크/프로토콜**: LangGraph overview/checkpointers/interrupts, LangChain 1.0, Deep Agents, AutoGen v0.4, Magentic-One, ADK Go 2.0, adk-go, MCP 2025-11-25(tasks/elicitation/tools), A2A 1.0.

**Manus/회고**: Context Engineering for AI Agents, Cognition Don't Build Multi-Agents / Multi-Agents: What's Actually Working, 12-Factor Agents.

**장기 작업/컨텍스트/메모리 증거**: METR long tasks, Chroma context rot, Letta sleep-time compute / memory benchmark, Mem0 논문, Zep 논문, SWE-agent ACI, mini-SWE-agent, harness-model 통제 실험, AI Agents That Matter, Agentless, Terminal-Bench 2.0/2.1, SWE-Bench Pro V2, OSWorld 2.0, ComponentBench, Browser Use 엔지니어링, OTel GenAI agent spans, Langfuse best practices.

**침투 증거**: PentestEval(346개 작업, 단계별 점수, 엔드투엔드 31%), CVE-Bench(최고 agent 13%), AutoPenBench(자율 21% vs 보조 64%), CAIBench, PACEbench, Red-MIRROR 프리프린트, LLM 침투 테스트 리뷰.

**샌드박스**: E2B/Daytona/Modal 독립 기동 벤치마크, 2026 샌드박스 비교 평가, 자체 호스팅 Firecracker/gVisor, Temporal Go SDK.

（전체 URL은 조사 원본 출력에서 확인할 수 있으며, 필요 시 항목별로 검색할 수 있습니다.）
