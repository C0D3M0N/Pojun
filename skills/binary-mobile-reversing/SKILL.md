---
name: binary-mobile-reversing
description: "대상에 APP(APK/IPA), 데스크톱 클라이언트가 있거나 바이너리를 리버싱해 인터페이스/키/취약점을 찾아야 할 때 사용하세요 — 정적 분석, Jadx/apktool, 모바일 흔한 취약점(하드코딩된 키, 내보낸 컴포넌트, 인증서 검증 우회, WebView), 그리고 리버싱 결과에서 서버 측 테스트로 돌아가는 경로."
tags:
  cwe: [CWE-798, CWE-312, CWE-926, CWE-295]
  attack: [T1409, T1552.001]
  class: [mobile, reverse, apk, ipa, binary]
---
# 모바일 / 바이너리 리버싱 빠른 참조

## APK 정적 분석

1. `apktool d app.apk -o out/`: 리소스, `AndroidManifest.xml`(내보낸 컴포넌트/권한/deep-link);
2. `jadx -d src/ app.apk`: Java 소스 복원;
3. 비밀 정보 찾기(전체 내용에 fact 기록):
   ```bash
   grep -rnE "https?://|api[_-]?key|secret|token|password|AKID|accessKey" src/ | head -50
   gitleaks detect --source src/ 2>/dev/null
   ```
4. 인터페이스 캡처: `okhttp`/`retrofit` 어노테이션, `/api/` 상수, 암호화 파라미터 구성 로직(서명 알고리즘);
5. 내보낸 컴포넌트: `adb shell dumpsys package <pkg> | grep -A2 exported`, `activity`/`service`/`receiver` 내보내기 가능 → 시작 파라미터 주입.

## IPA / 데스크톱

- IPA 언패킹 `unzip app.ipa`, Mach-O는 `strings`/`otool` 사용; Flutter는 `flutter_engine` 특징 사용;
- Electron: `app.asar` 언패킹(`npx asar extract`) → preload와 IPC 표면 찾기;
- 바이너리: `strings -n8`로 URL/키 찾기; `radare2/Cutter`, `ghidra` 디컴파일(호스트 도구는 필요에 따라 설치).

## 모바일 흔한 취약점 검증

| 취약점 | 검증 방식 |
|---|---|
| 하드코딩된 키 | 패키지 내부에서 AK/SK/token 추출→직접 API 호출로 검증(데이터 조회/인터페이스 호출 가능 시 L3) |
| 미인증/권한 초과 API | 리버싱으로 인터페이스 획득→token 없이 호출→비즈니스 데이터 반환 |
| 익스포트된 컴포넌트 | `adb shell am start -n pkg/.Activity --es key value`로 실행 및 파라미터 전달 가능 여부 검증 |
| 인증서 검증 우회 | 자체 테스트 패키지에만 수행(Frida/objection), 서드파티 프로덕션에는 미사용; 중간자 공격 가능성만 증명하면 됨 |
| WebView 주입 | deep-link 파라미터가 `loadUrl`/`addJavascriptInterface`로 진입 → URL 구성하여 검증 |
| 백업/디버깅 | `android:allowBackup=true` → `adb backup`으로 데이터 내보내기; `debuggable=true` |

## 클라이언트에서 서버로

- 리버싱으로 얻은 인터페이스/파라미터/서명 알고리즘은 **서버 테스트의 열쇠**입니다:
  스크립트로 서명을 복원 → 직접 API를 호출해 권한 초과/주입 수행(APP에서 클릭하는 것보다 훨씬 빠름);
- 클라이언트 검증(서명/암호화)은 보통 서버에서 검증하지 않음——서버가 실제로 검증하는지 중점 확인;
- 인터페이스 목록은 fact에 기록하고 `api-security-testing`에 넘겨 계속 진행.

## 도구와 경계

- 도구: jadx/apktool/frida/objection/radare2/ghidra(호스트 환경 페이지에서 필요 시 설치);
- 권한이 부여된 대상의 패키지만 리버싱; 비테스트 목적으로 유료/저작권 보호를 크랙하지 않음;
- 인증서 검증 우회는 자체 테스트 환경에서만 수행하고, 프로덕션 대상에서는 「트래픽을 읽을 수 있음」만을 보이는 최소 증명만 수행.
