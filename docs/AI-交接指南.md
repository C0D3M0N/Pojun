# AI 인수인계 가이드(이 프로젝트를 이어받는 AI는 먼저 끝까지 읽어 주세요)

> 최종 업데이트: 2026-11-07(v0.4.62 릴리스 및 테스트 머신 배포 완료)
> 독자: 파군 Pojun 프로젝트를 이어받는 AI 어시스턴트. 이 문서는 당신이 코드를 읽고, 테스트를 실행하고, Linux를 다룰 수 있다고 가정합니다.
> 자격 증명(SSH/데이터베이스 비밀번호/LLM key)은 **이 저장소에 작성하지 않습니다**(공개 저장소이므로) — 유지 관리자의 로컬 메모 파일에만 존재하며, 필요할 때 유지 관리자에게 요청하세요.

## 1. 프로젝트란 무엇인가

**파군 Pojun**(`github.com/chu0119/Pojun`, 2026-11-02 이전 이름 ARTEX)은 **LLM 멀티 에이전트 자율 침투 테스트 플랫폼**으로, 한 문장의 목표를 주면 「목표 분해 → 정찰 → 취약점 발굴 → 익스플로잇 → 후속 침투 → 보고서」 전 과정을 자동으로 수행하며, 사람이 언제든 개입해 방향을 교정할 수 있습니다.

- **Go 모놀리식 백엔드**(`github.com/chu0119/pojun`, Next.js 정적 프런트엔드 `-tags embedui` 내장)
- **PostgreSQL**이 유일한 영속 계층(schema.sql 멱등 마이그레이션)
- Agent 엔진은 **norma SDK** 기반(fork: `go.mod` replace가 `github.com/chu0119/Norma`를 가리킴)
- 포지셔닝: Linux 서버 상주 배포, 승인된 침투 테스트/SRC 전용
- 이력: 삭제된 Autumn-27/ARTEX(v0.3.15 기준선)에서 fork되었으며, 이후 700+ 커밋은 현 유지보수자가 독립적으로 발전시킨 것임; 대외 설명은 일관되게 **독립 신규 프로젝트**로 함

**전체 버전 역사는 [CHANGELOG.md](../CHANGELOG.md) 참고**(각 버전마다 상세 기록 있음); 본문은 「현재 어떤 상태인지, 구성 요소가 어디에 있는지, 어떻게 작업하는지」만 다룹니다.

## 2. 저장소와 환경 지도

| 위치 | 내용 |
|---|---|
| `D:\xiangmu\aiai\ARTEX` | 주 저장소 작업 공간(Windows, Git Bash) |
| `github.com/chu0119/Pojun` | 주 저장소(PUBLIC, ghcr.io/chu0119/pojun 이미지는 tag에 따라 자동 배포) |
| `D:\xiangmu\ARTEX-SKILL` → `chu0119/pojun-skill` | 단일 스킬 이식판(v2.0, 플랫폼 방법론과 동일 소스, 변경은 양방향 동기화 필요) |
| `github.com/chu0119/Norma` | 에이전트 하네스 SDK fork(go.mod replace가 이를 가리킴; SDK 변경 시 별도 릴리스 후 replace 버전 bump 필요) |
| **Kali 테스트 머신** | 실제 실행 인스턴스(내부망 주소와 SSH 사용자는 로컬 메모리 참조, paramiko 직접 연결)|서비스: `systemctl {pojun,pojun-hostd}`, 디렉터리 `/opt/pojun`, DB는 PostgreSQL 데이터베이스 **`artex`**(과거 잔재 이름), 인스턴스는 `pojun` 사용자로 실행 |
| 로컬 Docker | 테스트 PG: 컨테이너 `pojun-audit-pg`(포트 15432, 테스트 실행 전 `docker start`) |
| 공인망 머신 | 반배포 인수인계 상태(IP는 로컬 메모리 참조; 사용자 자체 관리, v0.3.85+nginx), 주도적으로 건드리지 말 것 |

**테스트 데이터베이스**: 로컬 `POJUN_PG_DSN='postgres://pojun:pojuntest@127.0.0.1:15432/pojun_ci?sslmode=disable'`; 테스트 실행 전 `docker exec pojun-audit-pg psql -U pojun -d postgres -c "DROP DATABASE IF EXISTS pojun_ci; CREATE DATABASE pojun_ci;"`(공유 DB의 잔여 데이터가 가짜 실패를 유발할 수 있음).

## 3. 핵심 메커니즘 → 코드 위치(어디를 수정할지)

| 메커니즘 | 코드 | 요점 |
|---|---|---|
| 다중 에이전트 오케스트레이션 폐루프 | `server/engine.go`(plannerLoop/workerLoop/runIntent), `agent/planner.go`, `agent/worker.go`, `agent/mainagent.go` | 그래프 변경 디바운스로 planner 깨우기 → add_intent 디스패치 → worker가 가져가 실행 후 쓰기 회신; **오케스트레이션 로직을 수정하기 전에 engine.go 머리말과 각 분기 주석을 먼저 읽을 것(전부 실측 삽질 기록임)** |
| 이중 그래프 아키텍처 | `db/exploration*.go`(탐색 그래프), `db/task_scope.go`+`db/assets*.go`(자산 그래프) | 노드 테이블 `exploration_nodes`(kind=goal/intent/fact/finding/hint/digest), payload는 JSONB——**summary 컬럼은 없고 `payload->>'summary'`로 가져옴**; `activity` 테이블은 **task_id 컬럼이 없고 `exploration_id`를 사용** |
| 인텐트 종료 상태와 중단 원인 | `server/engine.go` runIntent 끝부분 분기, `db/task_context.go` 상수 | 원인 코드는 `blocked_reason` 컬럼에 기록: max_turns/timeout/error/task_timeout/shutdown/killed/**idle_stop**; `ReasonStopHookPrevented`도 전용 분기가 있음(v0.4.62) |
| idle-stop(증분 없음 종료) | `agent/idlestop.go` | nudge 3회 → prevent 5회 → **run context 취소**(`AbortIdleStop` cause)로 실제 종료; 쓰기 회신 계열 도구(record_fact/insert_assets/report_finding/save_evidence)는 막지도 않고 라운드도 세지 않음; 종료 원인은 `blocked_reason=idle_stop`에 기록(v0.4.62에서 이전에 보이지 않던 문제 수정) |
| 작업 종료 상태 마무리 | `server/engine_timeout.go`(settleTaskWithReason/runFinalPlannerRound/TaskClock), `server/auto_finish.go` | goal_met/timeout/auto_idle/auto_coverage/auto_rounds; goalless 작업(open goal 없음)은 frontier를 모두 소진하면 바로 done; 마무리 전 `warnFindingsWithoutReport`가 빈 보고서 누락을 지목 |
| 종료 상태 부활 | `server/goals.go` admitTaskWhen + `server/engine_timeout.go` resetTerminalRevival | 모든 종료 상태(done/failed/timeout) 부활: first_run_at/deadline_at 초기화(새 예산) + 엔진 게이트 초기화 + 대기 중 마무리 초기화 + **canceled blocked 인텐트 재개**; 회귀 테스트 `server/task_revival_deadline_test.go` |
| 증거 등급과 기계적 검증 | `agent/finding_recorder.go`(validateFindingEvidence/validateMechanicalEvidence), `agent/tools.go` addFinding(ToolOutputLedger 증거 출처 검증) | critical/high는 반드시 기계적으로 재현 가능한 증빙(HTTP 상태 코드/curl 출력/도구 적중)이 있어야 하며, 순수 버전 매칭은 반려됨; 보고 시 동일 인텐트 산출물에 자동 역추적 바인딩, 자산 자동 앵커링 |
| 스킬 체계 | `skills/` 디렉터리(21개), `agent/assembly.go`+`server/assembly.go`(wireAgentAugment + SkillIndexBlock를 renderSystem에 주입), `db/db.go` builtinSkillVisibility | **새 skill은 반드시 세 가지를 해야 함**: ①SKILL.md frontmatter(name/description, 하나라도 없으면 로드 시 비어 있음) ②builtinSkillVisibility 기본 바인딩에 추가(그렇지 않으면 가드 테스트 실패) ③배포 패키지/이미지에 포함(build.sh가 이미 `cp -R skills`). 가드 테스트: `db/skill_visibility_test.go`(각 skill은 바인딩되거나 optOut이 있어야 함; src-hunting 지식베이스 무결성) |
| Skill 메타 도구 호출률 | `server/assembly.go`(SkillIndexBlock → renderSystem에 빠른 참조 블록 주입) | **교훈**: Skill은 메타 도구라서 system prompt에서 명시적으로 알려주지 않으면 모델이 거의 호출하지 않음(과거 56k 호출 중 단 8회). 어떤 「agent가 주도적으로 쓰길 바라는 것」이든 system prompt에 넣어야 함 |
| MCP | `server/server_mgmt.go`(pgSaveMCP 등), `mcphttp/client.go`(HTTP/SSE), norma `mcp` 패키지(stdio), 프런트엔드 프리셋 `web/src/app/(main)/system/mcp/page.tsx` mcpPresets | 내장 FOFA MCP는 `mcp-servers/fofa/`에 있음(uv로 기동, 상대 경로는 서비스 cwd=/opt/pojun 또는 /app에 의존); **프리셋 9개**; 새 프리셋 추가 시 mcpPresets 배열 수정 |
| js_audit（SPA 소스 유출） | `agent/tools_jsaudit.go` | 탐지 체인: HTML→script/chunk→sourceMappingURL+`.map` 폴백→sourcesContent 복원 후 디스크 저장→키/인터페이스 스캔; **SPA fallback 200≠적중**（JSON+sources여야만 인정） |
| http_probe / auth_request / diff_responses / api_contract | `agent/tools_probe.go` 등 | 패턴 통일: **스크립트만 생성+명령 조립, 직접 요청 보내지 않음**——트래픽은 평소처럼 MITM을 거쳐 증거 남기고, 승인도 평소대로 적용. 새 도메인 도구도 이 패턴으로 작성 |
| 취약점 정보 | `vulnintel/`, `agent/tools_vulnintel.go`（search_vulns/get_vuln/get_poc/scan_with_nuclei） | NVD+KEV+GHSA+PoC 동기화; 버전 구간 삼상태 판정; 「버전 일치≠취약점」 |
| 차단 3계층 게이트 | `intercept/`, `guard/`, `db/intercept_builtin_rules.go` | deny/judge/ask; 규칙 배치별 시드（settings flag에 배치 기록, 사용자가 삭제/수정하면 부활 안 함） |
| 작업 Playbook | `db/task_playbook_seed.go` | 내장 템플릿 4개（Web 전체 프로세스/내부망 도메인/APP+API/순수 정찰）; settings flag `task_playbooks_v1` |
| Word 보고서 | `report/`（수제 OOXML 제로 의존성）, `report/fonts/` 공문서 글꼴 | 글꼴 odttf 내장; docx→PDF 렌더링 검증 레시피는 메모리 「docx 렌더링 검증 레시피」 참조 |
| 프런트엔드 | `web/src/`（Next.js 정적 내보내기）, 빌드 `NEXT_EXPORT=1 npx next build` → `web/out` 복사 → `server/webui/dist` | 이미지 확대 ZoomableImageDialog; 데이터 뷰어 ArtifactDataViewerDialog; MCP 프리셋은 system/mcp/page.tsx |

## 4. 릴리스 절차（표준 동작, 단계 생략 금지）

1. **코드 수정 + 테스트**: `go build ./... && go vet ./...`; 테스트 DB 갱신（§2 참조）; `go test ./... -count=1`（알려진 병렬 flake는 §6 참조, 단독 실행 재검증으로 판정）; 프런트엔드 변경 시 `cd web && npx tsc --noEmit && NEXT_EXPORT=1 npx next build` 실행。
2. **프런트엔드 동기화**: `rm -rf server/webui/dist && cp -r web/out/. server/webui/dist/`（**프런트엔드를 수정했으면 반드시 다시 해야 함**, 아니면 바이너리에 구 프런트엔드가 내장됨）。
3. **CHANGELOG.md** 항목 추가（앵커에 `assert`를 써서 replace 조용한 실패 방지）。
4. **commit + tag + push**: `git add -A && git commit && git tag v0.4.x && git push origin main v0.4.x`. 버전 번호는 소폭 증가（사용자가 명시적으로 메이저 버전 올리지 말 것을 요구）. 본기 네트워크가 GitHub에 불안정: push 실패 시 먼저 재시도, 그다음 저장소 수준 프록시 사용（`git config http.proxy http://127.0.0.1:7897` 설정됨）。
5. **CI（release.yml）자동**: 크로스 컴파일 linux amd64+arm64 → zip+SHA256SUMS → GitHub Release → **docker 멀티 아키텍처 이미지 ghcr 푸시**. ⚠️ CI는 자체 패키징으로 수동 업로드한 동명 자산을 덮어씀（정상, 최종적으로 자기 일관성 유지）; CI의 SHA256SUMS 내용이 오래되었으면 수동으로 덮어써야 함。
6. **Kali 배포**（paramiko 레시피）: sftp로 `dist/pojun-linux-amd64/pojun` 업로드 → `systemctl stop pojun`（hostd 포함）→ `install -m 0755 /tmp/pojun /opt/pojun/.pojun.new && mv -f ... /opt/pojun/pojun`（ETXTBSY 안전 교체）→ `chown pojun:pojun` → start → `journalctl -u pojun | grep POJUN`으로 버전 라인 확인 → `/api/health` 200. skills/mcp-servers/프런트엔드를 수정했다면 이것들도 동기화해야 함（또는 install.sh를 직접 실행해 file:// 로컬 소스 사용）。

## 5. 테스트 규율

- **병렬 flake 목록**（전체 실행 시 간헐적 실패, 단독 실행 시 반드시 통과, 코드 문제 아님）: `TestChatMentionWorkerReceivesServerDetails`, `TestConversationBatchDeleteReportsMissing`, `TestNotifyDeliveriesHistoryAndRetry`, `TestNotifyChannelAPICreateValidation`, `TestTaskTemplateHTTPCRUD` 등——판정법: 단독 실행 재검증. **새 코드로 인한 새 실패는 반드시 수정, flake를 핑계로 삼지 말 것**. 
- Windows 로컬에서 `go test ./docpreview`가 간헐적으로 Defender에 exe 잠김——`go test -c -o`로 수동 컴파일 후 실행. 
- Git Bash에서 중국어 curl은 GBK 깨짐: JSON body를 UTF-8 파일로 작성 후 `--data-binary @file`. 
- paramiko의 shell은 bash 배열을 인식 못 함; 다단계 스크립트는 `bash -s`에 stdin으로 작성. 
- Kali에서 psql: `activity`는 `exploration_id` 사용, `exploration_nodes`는 `payload->>'summary'` 사용; 복잡한 SQL은 파일로 작성해 base64 전송 후 `psql -f`.

## 6. 알려진 문제 및 미결 사항(인수 후 할 수 있는 방향)

1. **skill 사용률 관측**(v0.4.60 빠른 참조 주입 후 검증 대기): 작업 하나를 실행해 activity에 `Skill` tool_use가 나타나는지 확인한다.

## 7. 사용자 선호 속기(위반 시 재작업, 자세한 내용은 메모리 파일 참조)

3. **Metasploit RPC 브리지**(PentAGI 아이디어): HexStrike 프리셋이 이미 제공됨(v0.4.60), 연동 효과를 관찰한 뒤 네이티브 브리지 여부를 결정한다.

4. **Kali에 SecLists 미설치**(2.5G, GitHub 대용량 파일 다운로드 차단) —— 네트워크가 좋을 때 설치.

- [CHANGELOG.md](../CHANGELOG.md) — 모든 버전 상세 기록(권위)
- [회고-2026-11-06.md](复盘-2026-11-06.md) — 12개 작업 효율/비용/채널 데이터 기준선
- [유사 도구 비교-2026-11-06.md](同类工具对比-2026-11-06.md) — 14개 프로젝트 비교 및 통합 체크리스트
- [01-이중 다이어그램 아키텍처.md](01-双图架构.md) ~ [04-승인과 차단.md](04-审批与拦截.md) — 아키텍처 설계
- [배포 매뉴얼.md](部署手册.md) — 배포/업그레이드/장애 대응 시행착오 총정리
- [공인망 배포 보안 강화-2026-10-29.md](公网部署安全加固-2026-10-29.md) — 공인망 기준선
- [모델 라우팅 전략.md](模型路由策略.md) — 역할별 모델 배정
