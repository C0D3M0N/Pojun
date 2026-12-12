---
name: rea-app-behavior-analysis
description: "대상 App의 런타임 동작을 관찰해야 할 때 사용하세요—프로세스/파일/네트워크/호출 동작, 동적 Hook 및 계측, Android/iOS App 실행 관찰, Electron/브라우저 JS 런타임 동작, 데스크톱 프로세스 동작, 그리고 「정적 결론」과 「실행 사실」의 대조 검증. frida/objection 동적 계측, 트래픽 캡처(플랫폼 traffic/mitmproxy), 프로세스 및 시스템 호출 관찰(strace/gdb), 브라우저와 Electron 런타임 관찰(playwright-cli/--inspect)을 포함합니다. 정적으로 설명할 수 없는 문제(실제 분기, 키 런타임 값, 도메인 실제 호출)는 반드시 이 스킬로 실행 사실을 확보하고 추측하지 마세요."
tags:
  cwe: [CWE-321, CWE-312, CWE-295, CWE-798]
  attack: [T1059, T1120, T1518, T1409]
  class: [mobile, dynamic-analysis, runtime, reverse]
---

# App 행동 분석 · rea 방법론 번역

> **출처**: 이 스킬의 방법론은 [morluto/rea](https://github.com/morluto/rea)
> (MIT License)의 `reverse-engineer-anything` 스킬 및 그
> `references/runtime-observation.md`(업스트림 커밋 eac728f39d5daa45654ba29363b13fe45a383973)에서 번역·적응한 것입니다.
> 방법론과 도구 체인 매핑만 수행하며 rea 코드를 이식하지 않습니다. 업스트림 원문 미러는 `references/upstream/`에 있으며,
> `scripts/sync-rea-skills.sh`가 pin 버전에 따라 유지 관리합니다.

## 트리거 조건

**이 스킬을 사용**: 정적 분해(`rea-binary-reversing` / `binary-mobile-reversing`)로는 답할 수 없고, 실행 사실을 직접 봐야 하는 질문 — 어떤 분기가 실제로 어느 쪽으로 가는지, 서명/키의 런타임 값, App이 실제로 호출하는 도메인/인터페이스, root/인증서 검증을 어떻게 통과하는지, Electron/브라우저 페이지의 JS 동작, 프로세스가 어떤 파일을 썼고 어떤 포트에 연결했는지, 그리고 「정적으로는 X를 한다」는 주장의 진위 검증.

**이 스킬을 사용하지 않음**: 순수 정적으로 답할 수 있는 질문(문자열, 내보내기 테이블, 상수); 기기/실행 환경이 없을 때는 「기기 필요/실행 환경 필요」를 명확히 적은 뒤 정적 + 트래픽 시뮬레이션 경로로 돌아간다.

## 플랫폼과의 연결

| 시나리오 | 플랫폼 기능 |
|---|---|
| 트래픽 행위 | 플랫폼 트래픽 캡처(`traffic_*`, 기본 켜짐) 또는 mitmproxy; 캡처한 인터페이스는 `insert_assets`로 |
| 실행 증거 | 핵심 출력(hook 로그, strace 조각, 캡처 파일) → `save_evidence` 보관 |
| 행위 결론 | `record_fact` (관찰 환경 명시: 기기/프로세스/주입 방식/시간 창) |
| 백그라운드 장기 관찰 | 장시간 계측/캡처 → `job_start` 백그라운드 작업 |
| 정적↔동적 대조 | `rea-binary-reversing` 결론과 상호 링크: 동일 행위를 양쪽에 각각 fact 하나씩 남김 |

## 핵심 규율(rea 번역)

1. **누가 실행하는지, 그 누구를 관찰한다**: 먼저 실행자가 어느 프로세스/페이지/기기인지 확인한다(adb에서는 다중 프로세스일 수 있고, 브라우저에서는 service worker일 수 있음). 그다음 관찰면을 붙인다 — 프로세스를 잘못 붙이면 잡히는 것은 전부 노이즈다.
2. **실행 관찰은 사실, 정적 해석은 추론**: `loadUrl("https://x")`를 hook한 것은 사실이다; 정적으로 문자열 `https://x`를 본 것은 후보일 뿐이다. 둘 다 기록해야 하지만 결론은 사실 쪽에만 세운다.
3. **동작면을 확대하지 않는다**: 관찰은 관찰일 뿐 — 주입, 시작, 부착 자체가 대상의 생명주기를 바꾼다. 무엇을 했는지(spawn/attach, 어떤 hook을 바꿨는지) 기록하고, 슬쩍 대상 행위를 바꾼 뒤 바뀐 행위를 결론으로 삼지 않는다.

## 워크플로

### 1. 관찰 지점 선택(문제에 따라 고르고, 전부 다 담지 않기)

| 답해야 할 질문 | 관찰 지점 |
|---|---|
| 어떤 API/도메인을 호출했고 어떤 파라미터를 전달했는가 | 트래픽 캡처(플랫폼 traffic 또는 mitmproxy) |
| 특정 함수의 실제 인자/반환값, 분기 흐름 | frida hook(함수 진입/종료에 로그 출력) |
| 검증 통과 방식(root/인증서/서명/frida 탐지) | frida hook으로 검증 함수 반환값 후킹; 필요 시 spawn 주입 |
| 프로세스 동작(파일/네트워크/자식 프로세스) | `strace -f -e trace=file,network`(데스크톱) 또는 `adb logcat` |
| 브라우저/Electron 페이지 JS 동작 | playwright-cli 시나리오 재생 / Electron `--inspect` + CDP |
| 메모리 내 키/문자열 | frida `Memory.scan` / gdb `find` |

### 2. Android/iOS 동적 체인(실기기 또는 에뮬레이터)

```bash
frida-ps -U                          # 먼저 대상 프로세스 이름/pid 확인(누가 실행하는지)
frida -U -f <pkg> -l hook.js         # spawn 주입(시작 초기 동작을 보려면 spawn, 아니면 attach)
objection -g <pkg> explore           # 빠른 상호작용: 메모리/파일/SSL 피닝 탐지
adb logcat -s <tag>                  # 플랫폼 로그로 교차 검증
```

hook 템플릿(hook.js에 작성, 입력과 출력 모두 로그 출력, 타임스탬프 포함):

```js
Java.perform(function () {
  const Sign = Java.use('<서명 클래스 전체 이름>');
  Sign.<메서드>.implementation = function () {
    console.log('[hook] in=' + JSON.stringify(Array.prototype.slice.call(arguments)));
    const r = this.<메서드>.apply(this, arguments);
    console.log('[hook] out=' + r);
    return r;
  };
});
```

- **인증서/root 검증**: 자체 테스트 패키지에만 hook 우회를 수행(frida 스크립트 또는 objection `ssl pinning`),
  목적은 「트래픽을 읽을 수 있다」는 최소 증명이며, 서드파티 프로덕션에는 사용하지 않음.
- **기기 없음**: 정적 + 트래픽 시뮬레이션으로 돌아감(`binary-mobile-reversing`의 대체 경로), 명확히 작성
  「동적 동작 미확인, 기기 필요」.

### 3. 데스크톱 / 네이티브 프로세스

```bash
strace -f -e trace=file,network,execve -o trace.log ./target 2>&1
gdb -batch -ex 'break <sym>' -ex run -ex bt ./target     # 중단점 적중 시 호출 스택 확보
frida -f ./target -l hook.js                             # 네이티브 함수 hook(심볼/오프셋 기준)
```

### 4. 브라우저 / Electron

- SPA/로그인 상태 시나리오: `playwright-cli`(플랫폼에 설치됨)로 클릭/탐색/입력 재생, 플랫폼 트래픽
  캡처와 함께 행동 + 인터페이스 두 경로의 증거를 확보;
- Electron: `--inspect` 또는 CDP로 메인 프로세스 JS 동작 읽기; js_audit로 정적 측면을 확보하고, 실행 동작은 이 체인으로 확인(예: preload에서 IPC가 실제로 호출되는지);
- 페이지 동작만 관찰하고, DOM을 수정한 뒤 변경된 동작을 원래 동작으로 기록하지 않는다.

### 5. 정적 ↔ 동적 대조(rea의 signature 워크플로)

동일한 결론에 대해 양측에 기록한다:
- 정적 측: 바이트/문자열/디스어셈블리 사실(`rea-binary-reversing`의 fact에서 유래);
- 동적 측: hook/패킷 캡처/로그 사실(본 스킬);
- 대조 결론: 일치 → 신뢰도 상승; 불일치 → 동적 측을 기준으로 하고, 정적 측 fact에는 「실행 사실과 충돌」을 명시.
- 버전 비교(rea의 compare 절차): 두 버전에서 각각 같은 함수의 hook 출력/같은 경로의 패킷 캡처를 취하고, 차이는 「사실 차이」로 기록하며 동기를 추론하지 않는다.

## 출력 규격

- fact 필수 포함: 관찰 환경(디바이스/프로세스/페이지), 주입 방식(spawn/attach), 시간 창, 원본 로그 발췌;
- hook 로그/패킷 캡처 파일 → `save_evidence`(원본 그대로 저장, 가공하지 않음);
- 결론에는 「무엇을 관찰했는가」만 작성; 「왜 그런가」는 별도로 추론이라고 표시;
- 정적과 동적이 충돌할 때는 누가 누구를 덮는지 명확히 쓰고 양측 증거 링크를 보존.

## 도구 체인 매핑(rea bridge → 플랫폼 기존 역량)

| rea 역량 | 플랫폼 구현 방식 | 결정 |
|---|---|---|
| frida 계측(bridge/android) | Bash `frida`/`objection`(호스트 환경, apk-reverse 자체 스크립트 재사용) | 직접 매핑 |
| mitmproxy 트래픽(bridge/mitmproxy) | 플랫폼 traffic 캡처 / mitmproxy 호스트 | 직접 매핑, 플랫폼 우선 |
| 프로세스 캡처(bridge/process) | `strace`/`gdb`/`frida attach` | 직접 매핑 |
| 브라우저 시나리오 재생(capture_browser_scenario) | `playwright-cli` skill | 직접 매핑 |
| Electron 실행 관찰(list_electron_targets) | `--inspect` + CDP + js_audit | 직접 매핑 |
| pwndbg/pwntools(bridge) | 호스트 gdb/pwntools, `rea-vuln-verification` 참조 | 호스트 재사용 |
| AgentEnv 환경 패키징(environments/desktop-build) | 이전하지 않음(rea 고유 제품 형태, 플랫폼에 대응 개념 없음) | 이전하지 않음, docs 참조 |
