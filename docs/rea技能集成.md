# rea 스킬 통합: 평가 및 방안(issue #119)

> 관련 issue: #119 「rea 도구 및 부속 Skills 통합, 독립적 적응과 스크립트 기반 업데이트 지원」
> 업스트림: https://github.com/morluto/rea (TypeScript/Node, MIT License, desc:
> "Reverse engineer anything with agents, from app behavior down to native binaries.")
> 정찰 기준: 업스트림 main @ eac728f39d5daa45654ba29363b13fe45a383973 (2026-12-01)

## 0. 결론(TL;DR)

**「스킬 계층 통합」 채택**: rea를 통째로 이식하지 않고(248MB Node 대형 리포지토리, Pojun Go 모놀리식 아키텍처와 불일치),
대신 rea의 가장 가치 있는 리버싱 방법론을 3개의 Pojun 내장 스킬로 고정한다
(`rea-binary-reversing` / `rea-app-behavior-analysis` / `rea-vuln-verification`),
도구 측은 모두 Pojun 기존 역량(Bash + 호스트 도구 + code_audit/js_audit/트래픽/자산/증거 체계)을 재사용하며,
`scripts/sync-rea-skills.sh`를 함께 두어 pin 기준의 스크립트 기반 업데이트를 수행한다.
rea의 bridge 분석기(Ghidra/IDA/Cutter/pwndbg 등)는 **Go 래핑을 하지 않는다**, 이유는 §4 참조.

## 1. rea 역량 목록(업스트림 실측)

| rea 자산 | 내용 | 침투 테스트와의 관련성 |
|---|---|---|
| `.agents/skills/reverse-engineer-anything/SKILL.md`(34KB) + 8개 references | 핵심 방법론: 먼저 대상 유형 라우팅, 요약 우선, Evidence 원장, 정적/동적 대조, 관찰-추론-미지 삼분 | **높음**: 방법론 이식 가능 |
| `bridge/ghidra` `bridge/ida` `bridge/cutter` `hopper_bridge.py` | 외부 디스어셈블러의 MCP/Python 브리지 | 중간: 본질적으로 GUI 도구를 Agent가 호출할 수 있게 노출 |
| `bridge/android` `bridge/mitmproxy` | APK 분해/트래픽 캡처 브리지 | 중간: Pojun에 이미 동일 역량 있음(apk-reverse skill + 플랫폼 traffic) |
| `bridge/pwndbg` `bridge/pwntools` | 디버깅/익스플로잇 개발 브리지 | 중간: 호스트 gdb/pwntools로 직접 대체 가능 |
| `bridge/native` `bridge/nativeaot` `bridge/process` `bridge/agentenv` | 네이티브 분석/프로세스 캡처/환경 패키징 | 중저: Bash 네이티브 명령과 동등; AgentEnv는 rea 고유 제품 형태 |
| `docs/guides/native/*`(ELF/PE/Mach-O/Go/Rust/펌웨어), `docs/guides/runtime/*`(frida/process-capture), `docs/guides/web/*` | 포맷별 심층 분석 매뉴얼(native-investigation 141KB 등) | 높음: 지식 밀도 높음, 필요 시 번역 |
| `.agents/skills/rea-*`(bug-fix/changelog/ci-tests-audit/tool-design/analysis-optimization) | rea 개발자 자체 사용 스킬 | 없음: 침투 목표와 무관, 이식하지 않음 |

## 2. 역량 매핑 표(의사결정 근거)

### A. 직접 매핑(코드를 옮기지 않음, Pojun에 이미 동등한 역량 있음)

| rea 역량 | Pojun 기존 동등 항목 | 설명 |
|---|---|---|
| APK 분해/Jadx/apktool/Frida 브리지(bridge/android) | `apk-reverse`(decode/frida-run/rebuild-sign-install 스크립트 내장) + 호스트 도구 | 이미 있음, 브리지보다 플랫폼 증거 체인에 더 부합 |
| 트래픽 캡처(bridge/mitmproxy) | 플랫폼 traffic 캡처(기본 활성화) + mitmproxy 호스트 | 이미 있음, 플랫폼 캡처는 MITM 흔적을 남김 |
| 브라우저 시나리오 재생(capture_browser_scenario) | `playwright-cli` skill | 이미 있음 |
| Electron/JS 정적 표면 | `js_audit` + `binary-mobile-reversing`(asar 언패킹 절) | 이미 있음 |
| 컴포넌트/의존성 → CVE(inspect_go_binary/rust 의존성 목록 아이디어) | `go version -m` + `search_vulns`/`scan_with_nuclei` | 기존 도구 체인 있음 |
| 바이너리 보호 기법 검사(inspect_binary_hardening) | Bash `checksec`/`readelf -lW` | 명령 수준 동등 |
| 프로세스 관찰(bridge/process) | Bash `strace`/`gdb`/`frida attach` | 명령 수준 동등 |
| 증거/결론 원장(Evidence 체계) | `save_evidence` + `record_fact` + `report_finding` | 플랫폼 네이티브, 매핑 관계는 evidence-workflows.zh.md 참조 |

### B. 새 skill 필요 (이 PR에서 구현)

| rea 방법론 | 새 skill | 이유 |
|---|---|---|
| 네이티브 바이너리/펌웨어/패키징 산출물의 「먼저 라우팅-다음 분해」 워크플로 + 포맷별 매뉴얼 | `rea-binary-reversing` | 기존 `binary-mobile-reversing`은 모바일 중심이고 네이티브 바이너리는 4줄뿐; rea의 native 매뉴얼은 동류 중 가장 완전함 |
| 런타임 관찰(누가 실행-누구를 관찰, 정적↔동적 대조, hook/캡처 규율) | `rea-app-behavior-analysis` | Pojun에는 독립된 「동적 행위 분석」 방법론 스킬이 없음; frida/strace/playwright가 곳곳에 흩어져 있음 |
| 역공학 결론 → 재계산 가능한 최소 검증(재계산/실측 조정/차이 대조/대장 마감) | `rea-vuln-verification` | `pentest-verification`은 DB 기록 전 영향 사다리 자체 점검이며, 「역공학→검증」의 기술 실행 체인이 빠져 있음 |

### C. 도구 래핑 평가 (평가 후 미수행)

| 후보 | 결정 | 이유 |
|---|---|---|
| bridge/ghidra, ida, cutter, hopper의 Go 래핑 | **미수행** | 이 브리지들은 호스트의 GUI/서버(Ghidra/IDA 프로세스)에 의존하며, 래핑은 프로토콜을 한 겹 더 감싸는 것일 뿐; Bash로 headless 명령을 직접 호출하는 것이 동등하고 유지보수도 없음 |
| rea MCP server 전체 연동 | **미수행** | Pojun Go 모놀리식 + norma 스킬 체계와 맞지 않음; Node 런타임과 MCP 등록 복잡성을 도입하는 것이 스킬 계층 통합보다 이득이 적음 |
| AgentEnv 환경 패키징(environments/desktop-build) | **미수행** | rea 고유의 제품 형태로, Pojun에 대응 개념이 없음(AgentEnv 소비자 없음) |
| 펌웨어 추출(extract_firmware) | **래핑하지 않고 명령 직접 사용** | `binwalk -e`/`unblob` 한 줄 명령이며, 스킬에 명확히 적으면 됨 |

### D. 후속 선택 사항 (진화 항목에 기록, 이 PR 아님)

- 현장에서 「Ghidra headless 배치 처리가 필요하다」는 요구가 자주 제기된다면, 경량
  `scripts/ghidra_headless.sh` 래퍼(Go 도구 아님)를 검토할 수 있으며, 먼저 사용량을 수집한 뒤 결정한다.

## 3. 선택 이유(왜 전체를 그대로 옮기지 않는가)

1. **크기와 형태**: rea 저장소는 ~248MB, Node/TypeScript이며 멀티 agent 프레임워크 어댑터 계층
   (.claude-plugin/.cursor-plugin/.codex-plugin)을 포함한다. Pojun은 Go 모놀리식 + PostgreSQL이고,
   skills는 norma가 `skills/` 디렉터리에서 로드하는 SKILL.md이다——전체를 그대로 옮긴다는 것은 무관한
   런타임 일체를 도입한다는 뜻이며, 대부분의 내용(프레임워크 어댑터, npm 배포, CI)은 침투 작업에 가치가 없다.
2. **능력 중복**: rea의 APK/트래픽/브라우저 능력은 Pojun에 이미 자체 증거 체인에 더 적합한 구현이
   있으며(§2-A), 옮기기만 하면 이중 채널과 유지보수 부담만 생긴다.
3. **방법론이야말로 핵심 자산**: rea에서 진짜 희소한 것은 「역공학 워크플로 규율」——라우팅 우선,
   요약 우선, 관찰/추론/미지의 3분법, 정적≠실행, 증거 원장이다. 이를 SKILL.md 형식으로
   로컬 스킬로 번역하면 비용이 가장 낮고 모델 프롬프트에 가장 직접적이다.
4. **라이선스와 지속가능성**: rea는 MIT이므로 번역하고 출처를 명시하면 준수된다; 스킬 텍스트는 저장소와 함께 버전 관리되며,
   업스트림 업데이트는 pin 스크립트를 통해 통제 가능하게 도입하고(§5), 「업스트림 main 추종」 드리프트를 피한다.

## 4. 세 가지 스킬 라인 설계(본 PR에서 제공)

| skill | 역할 | 바인딩(builtinSkillVisibility) | 트리거 시나리오 |
|---|---|---|---|
| `rea-binary-reversing` | 실행 계열 | pentest, worker | ELF/PE/Mach-O/.so, 펌웨어, Go/Rust/NativeAOT, 패키징된 실행 파일 |
| `rea-app-behavior-analysis` | 방향+실행 | planner, pentest, worker | 동적 Hook, 프로세스/네트워크 동작, 정적↔동적 대조(planner가 이에 따라 방향 판단) |
| `rea-vuln-verification` | 실행 계열 | pentest, worker | 서명 재계산, 키 실제 호출, 인터페이스 실제 테스트, 최소 PoC, 버전 차이 대조 |

각 skill의 구조는 통일되어 있습니다:

```
skills/rea-*/
  SKILL.md                    # 触发条件/核心纪律/工作流/工具链映射/输出规范/出处标注
  references/*.zh.md          # 手写中文浓缩参考件（分格式深挖/运行时观察/证据对照）
  references/upstream/*.md    # 上游原文镜像（脚本生成，勿手改）
skills/rea-version.json       # 版本记录：pin/commit/fetched_at/文件-bloб sha 映射
```

## 5. 스크립트화된 업데이트(scripts/sync-rea-skills.sh)

- **pin**: 기본 pin은 스크립트에 고정되어 있으며(현재 eac728f3…), `--pin <commit|tag>`로 업데이트합니다;
  오버라이드가 없으면 `skills/rea-version.json`의 기존 pin을 우선 읽습니다.
- **가져오기**: blobless 얕은 클론(`--filter=blob:none`, 248MB 저장소에서 선택한 경로의 blob만 가져옴),
  실패 시 `REA_RETRIES`(기본 3)회 제곱 백오프로 재시도합니다.
- **변환**: 업스트림 references 원문 + 출처 헤더 주석(출처/커밋/blob sha1) → 로컬
  `references/upstream/` 미러; **수작성 SKILL.md와 *.zh.md는 절대 건드리지 않습니다**.
- **diff 후 업데이트**: 파일별 `cmp`, 변경된 경우에만 기록; `--check` 모드에서는 업데이트 대상만 보고합니다(종료 코드 2).
- **멱등성**: pin과 업스트림이 모두 변하지 않으면 반복 실행 시 파일 변경이 없고 버전 파일을 다시 쓰지 않습니다
  (fetched_at은 실제 변경 시에만 갱신).
- **매핑 화이트리스트**: 세 가지 skill 라인과 강하게 관련된 5개 references만 동기화합니다;
  environments/desktop-build/connection-and-recovery는 명시적으로 가져오지 않습니다(§2-C 이유).
- 사용 방법과 캐시 디렉터리(기본 `~/.cache/pojun/rea-upstream`)는 스크립트 상단 주석과
  `skills/rea-version.json`의 note 필드를 참고하세요.

## 6. 프롬프트 및 등록 조정

- `db/db.go` `builtinSkillVisibility`: 바인딩 3개 추가(§4), 시작 시
  `seedBuiltinSkillVisibility`가 자동 삽입(ON CONFLICT DO NOTHING, 사용자 토글을 되살리지 않음).
- `agent/ops_tails.go` `skillRoutingGuidance`(prompt_chain.go에 등록된
  `skill_routing` 하드 테일): 바이너리/행위 분석/리버싱 후 검증의 라우팅 항목 3개를 추가하고,
  「비 APK」 경계를 표시하여 `binary-mobile-reversing`/`apk-reverse`와 겹치지 않게 합니다.
- planner 측은 테일을 수정할 필요가 없습니다: 바인딩이 테이블에 들어가면 planner의 `skill_index` 블록
  (server/assembly.go `SkillIndexBlock`)이 바인딩된 skill을 자동으로 나열합니다.

## 7. 라이선스 준수

rea는 MIT License입니다. 세 개의 SKILL.md와 *.zh.md 상단에는 모두
「방법론은 morluto/rea(MIT)에서 번역 및 각색되었으며, 업스트림 커밋 eac728f3…」이라고 명시되어 있습니다;
업스트림 원문 미러 파일의 헤더 주석에는 출처/커밋/blob sha1이 포함되어 있으며, `skills/rea-version.json`
에는 source/license가 기록되어 있습니다. 코드 복사가 없고 재배포 라이선스 위험도 없습니다.

## 8. 품질 검증

- `db/rea_skill_integration_test.go`: norma 로딩, 가시성 바인딩, 출처 표기,
  참고 파일/미러 완비, 버전 기록 파싱 가능 및 미러와 일치.
- `agent/rea_skill_routing_test.go`: 라우팅 꼬리에 세 가지 안내와 시나리오 단서가 포함되며,
  rea 항목과 모바일 스킬 경계가 공존.
- 기존 가드 테스트(`TestEveryShippedSkillIsBoundOrExplicitlyOptOut` 등)는
  이 PR의 신규 디렉터리에 자동 적용됩니다: 새 스킬이 바인딩되지 않으면 바로 실패합니다.
- 빌드 게이트: `go build ./...`, `go vet ./db ./agent`, `gofmt -l` 모두 통과(PR 설명 참조).

## 9. 후속 진화

1. 세 스킬의 실제 로드율(skill 사용 통계)을 관찰하고, 로드율이 낮은 항목은
   `skillRoutingGuidance`에서 트리거 단어를 조입니다;
2. 업스트림 rea가 업데이트되면 `--pin`에 따라 업그레이드하고 diff를 review합니다(스크립트 출력은 이미 파일별로 변경 사항을 나열합니다);
3. 현장에서 고빈도 요구가 나타난 뒤 §2-D의 headless 래핑을 평가합니다.