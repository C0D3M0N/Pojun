---
name: apk-reverse
description: "Android APK 리버싱. 대상이 APK/설치 패키지만 제공하거나 APP의 인터페이스, 서명 알고리즘, 하드코딩된 키, 리스크 제어/인증서 검증/root 탐지, 재패키징, Frida 동적 Hook, .so 분리를 분석해야 할 때 사용. jadx/apktool/aapt/adb/frida/objection의 전체 정적+동적 체인을 커버하며, 실기기가 없으면 정적+트래픽 시뮬레이션 대체 경로를 제공."
tags:
  cwe: [CWE-312, CWE-321, CWE-295, CWE-489, CWE-798, CWE-926, CWE-1104]
  attack: [T1409, T1426, T1430, T1516, T1521]
  class: [mobile, android, reverse, forensics]
---

# APK 리버싱 · 내부용 작업 규범

블랙·그레이 마켓 배포는 흔히 APK / 설치 패키지 하나만 제공합니다. 이 스킬은 패키지를 풀어 하위 계층의 핵심인
**인터페이스, 서명 알고리즘, 키, 리스크 제어 로직**을 확보하고, 이를 증거로 고정하는 일을 담당합니다.

## 본 플랫폼과의 연계(먼저 읽으세요)

| 시나리오 | 플랫폼 기능 사용 |
|---|---|
| 샘플 자체가 증거 | `save_evidence`로 원본 APK를 보관하고 SHA-256을 등록(먼저 해시, 그다음 언패킹) |
| 인터페이스/키/결론 | `record_fact`로 DB에 기록(클래스명, 메서드, 알고리즘, 키 위치) |
| 백엔드 인터페이스 테스트 | 리버싱으로 인터페이스를 확보한 후 `http_probe` / `auth_request` / `diff_responses`로 전환 |
| 트래픽 복원 | 플랫폼 트래픽 캡처(기본 활성화) 또는 mitmproxy; `traffic`에서 요청 확인 |
| 알려진 컴포넌트 CVE | `search_vulns` / `scan_with_nuclei`(서버 측) |

## 환경 사실(서버 형태)

- 툴체인은 `install.sh` / Docker 이미지 / 호스트 환경 페이지로 설치됨: `java`, `apktool`, `aapt`,
  `adb`, `jadx`, `frida`, `objection`.
- **서버에는 보통 실기기/에뮬레이터가 없음**:
  - 기기가 있음(USB/원격 adb, 예: `adb connect 127.0.0.1:7555`) → 실기기 동적 경로 사용;
  - 기기가 없음 → **정적 위주 + 트래픽 시뮬레이션**: jadx/apktool로 로직을 읽고, 인터페이스는 플랫폼 트래픽 캡처/프록시로 검증,
    실기기가 필요한 Hook은 하지 않음(「기기가 있어야 완료 가능」이라고 명시).
- 서버에 에뮬레이터를 설치하지 않음; 동적 검증이 필요하면 사용자에게 기기 또는 승인된 환경을 요청.

## 내장 스크립트(우선 사용)

| 스크립트 | 용도 |
|---|---|
| `scripts/decode.sh` | jadx + apktool을 한 번에 실행하고 package/java_files/smali_dirs/so_files 요약 출력 |
| `scripts/frida-run.sh` | 기기/프로세스 나열, spawn/attach 주입, `-f/-n/-U` 혼용 오류 방지 |
| `scripts/rebuild-sign-install.sh` | `apktool b` → zipalign → apksigner → 선택적 `adb install` |

```bash
bash scripts/decode.sh -ApkPath /data/sample/app.apk -Clean
bash scripts/frida-run.sh -Usb -ListProcesses
bash scripts/rebuild-sign-install.sh -ProjectDir apktool_out -Install -Reinstall -DeviceSerial 127.0.0.1:7555
```

한 줄 명령으로 바로 호출하면 되며, 래핑할 필요 없음: `adb devices`, `adb logcat`, `frida-ps -U`,
`jadx --version`, `apktool --version`.

## 워크플로

### 1. Triage(먼저 성격을 규정하고, 손대지 않음)

1. 원본 패키지는 먼저 `sha256sum app.apk` → `save_evidence`(증거 체인의 시작점).
2. `jadx -d jadx_out app.apk`로 Java를 추출하고, `apktool d app.apk -o apktool_out`로 smali+리소스를 추출한다.
3. 먼저 확인: `AndroidManifest.xml`(권한/내보낸 컴포넌트/주 진입점/debuggable/allowBackup),
   `package`, `application`, `lib/**/*.so` 존재 여부, 패키지명과 서명(`apksigner verify --print-certs`).
4. 위협 형태 속검: 투명/숨김 아이콘(`aapt dump badging`에서 label/icon 확인),
   Magisk/스크립트 기기 초기화 특징, 지속성 경로(`service.d`/`priv-app`)——**특징과 URL을 증거로 남기고, 실행하지 않음**.

### 2. Java 로직(jadx)

`jadx_out`에서 읽기: MainActivity/Application, 로그인, 네트워크, 암호화, 리스크 제어, SDK 초기화.
키워드: `login` `sign` `encrypt` `cipher` `token` `root` `certificate` `trust`
`okhttp` `retrofit` `webview` `baseUrl` `api` `secret` `accessKey`.

세 가지를 산출한다: **인터페이스 목록**(전체 URL/path/파라미터), **서명/암호화 알고리즘**(smali 수준에서 재계산 가능하도록 복원),
**하드코딩된 자격 증명**(AK/SK/token/appSecret, 전문을 fact에 기록하고 보고서에서는 마스킹).

### 3. Smali 및 리소스 계층(apktool)

jadx 결과가 불완전하거나 난독화가 심하거나 patch가 필요할 때 `apktool_out`으로 전환합니다: `smali*/`, `res/values/strings.xml`,
`AndroidManifest.xml`. patch 가능: `android:exported`, `debuggable`, root 탐지 반환값,
로그인 검증, 인증서 검증 분기.

### 4. 리패키징(필요할 때만)

```bash
apktool b apktool_out -o rebuilt.apk
# 정렬 + 서명 + 설치(디버그 keystore 자동 생성 및 재사용)
bash scripts/rebuild-sign-install.sh -ProjectDir apktool_out -Install -Reinstall
```

**경계**: 리패키징은 승인된 샘플의 **분석 검증**에만 사용합니다; 수정된 패키지 산출물은 배포/2차 배포에 사용해서는 안 됩니다.

### 5. 동적 Hook(장치가 있을 때만 수행)

먼저 Java 계층, 그다음 native:
- 로그인/서명/암호화 Hook: `javax.crypto`, `MessageDigest`, `OkHttp`/`Retrofit` 인터셉터;
- 우회: root 탐지, SSL pinning, 디버깅 탐지(objection 명령 하나로 먼저 시도:
  `objection -g com.example.app explore` → `android sslpinning disable`);
- 원칙: 먼저 파라미터와 반환값을 출력한 뒤 반환값을 변경할지 결정합니다.

스크립트와 재사용 가능한 스크립트 템플릿은 `references/frida-cookbook.md`, `references/frida-bypass-kit.md`를 참고하십시오.

### 6. `.so` 분기

Java는 단지 JNI 래퍼 / 핵심 시그니처는 native / `System.loadLibrary()` 후 로직이 사라짐 / 검증은 `.so`
→ 즉시 native로 전환: 먼저 `strings`, `readelf -s`, radare2로 빠른 triage; 심층 디컴파일은
`ida-reverse` 또는 Ghidra 사용. APK 내 `.so`는 `unzip -j`로 추출해 별도 보관할 수 있음.

### 7. 백엔드 인터페이스 검증(주요 전장)

리버싱은 단지 열쇠를 얻는 것일 뿐. 인터페이스를 확보한 뒤 플랫폼 도구로 권한이 부여된 도메인을 직접 공격:
비인가/권한 초과(id/token 교체)/인젝션/로직; 서명 알고리즘은 재계산한 뒤 직접 요청을 구성할 수 있음.
포렌식 기준에 따라 **샘플과 데이터를 내보낼 수 있지만**, 배치 단위로 속도를 제어하고 해시를 등록해야 함(`save_evidence`가 SHA-256 자동 계산).

## 출력 요구사항

최소한 다음을 명시하세요: 패키지명과 서명, 진입 컴포넌트, 핵심 로직이 Java/smali/`.so` 중 어느 계층에 있는지,
인터페이스 목록, 서명/암호화 알고리즘, 하드코딩된 자격 증명(마스킹), 확인된 민감 지점
(로그인/서명/root/SSL/WebView/JNI), patch 또는 Hook의 구체적 위치, 그리고 **하지 못한 일**
(예: 장치가 없어 동적 검증을 하지 못함).

## 금지 사항

- 처음부터 smali를 수정하지 말 것; 먼저 manifest와 주 진입점을 볼 것.
- jadx 디컴파일이 불완전한 것을 「로직 분석 불가」와 동일시하지 말 것(smali로 바꾸거나 도구를 바꿔 다시 판단).
- `.so`가 명백히 핵심 로직을 담당할 때 Java 계층만 고집하지 말 것.
- 권한 밖 APP를 리버싱/테스트하지 말 것; 비테스트 목적으로 유료 및 저작권 보호를 우회하지 말 것.
- 샘플 내 어떤 명령/스크립트도 실행하지 말 것(`curl|sh`, 기기 초기화 명령) — 특징만 추출해 증거로 남길 것.

## 참고 파일(필요 시 열람, 통독 금지)

| 파일 | 내용 |
|---|---|
| `references/apk-security-checklist.md` | 패키징/컴포넌트/저장/네트워크/암호화 체크리스트 |
| `references/frida-cookbook.md` | 자주 쓰는 Hook 스크립트(Java/native/네트워크/암호화) |
| `references/frida-bypass-kit.md` | 안티디버깅/안티 root/SSL pinning 우회 모음 |
| `references/android-advanced.md` | 하드닝, 동적 로딩, JNI, 언패킹 등 고급 주제 |

## 완료 자체 점검

- [ ] 원본 APK가 해시되었고 `save_evidence` 처리됨
- [ ] manifest/진입점/내보낸 컴포넌트를 한 번 훑어봄
- [ ] 인터페이스 목록, 서명 알고리즘, 키 위치가 fact에 기록됨
- [ ] 기기가 있으면 Hook 검증 완료; 기기가 없으면 기기 부재와 대체 검증을 명시
- [ ] patch/Hook 위치와 목적을 명확히 기재(재현 가능)
