# Frida Bypass Kit — Android 범용 보안 우회 프레임워크

> 출처: [FridaBypassKit](https://github.com/okankurtuluss/FridaBypassKit)(2025)
> 적용 시나리오: APK 동적 분석 시 root 탐지, SSL pinning, 에뮬레이터 탐지, 안티 디버깅을 우회해야 하는 경우

## 개요

FridaBypassKit은 네 가지 우회 기능을 통합한 Frida 스크립트로, 특정 APP에 맞춤화할 필요 없이 바로 사용할 수 있습니다.

## 4대 우회 기능

### 1. Root 탐지 우회

- `File.exists()`를 Hook하여 su 바이너리를 숨김
- `Runtime.exec()`의 root 검사 호출을 가로챔
- PackageManager에서 root 관련 패키지(Magisk, SuperSU 등)를 숨김
- 시스템 속성을 수정하여 기기가 루팅되지 않은 것처럼 보이게 함

### 2. SSL Pinning 우회

- `TrustManagerImpl.verifyChain()`를 Hook
- `TrustManagerImpl.checkTrustedRecursive()`를 Hook
- 인증서 체인 검증을 우회
- 빈 인증서 체인을 반환하여 검증을 피함
- OkHttp, Retrofit 및 사용자 정의 구현과 호환

### 3. 에뮬레이터 탐지 우회

- TelephonyManager 반환값 위조
- 가짜 전화번호와 통신사 이름 반환
- Build 속성 수정

### 4. 안티 디버깅 우회

- `Debug.isDebuggerConnected()` 후킹
- 디버거 탐지 방지
- 안티 디버깅 검사 우회

## 사용 방법

```bash
# 사전 조건
pip install frida-tools
adb push frida-server /data/local/tmp/
adb shell chmod 755 /data/local/tmp/frida-server
adb shell su -c /data/local/tmp/frida-server &

# 대상 APP에 주입
frida -U -f com.example.app -l FridaBypassKit.js
```

## 기타 추천 Frida 우회 스크립트

| 프로젝트 | 특징 | 링크 |
|------|------|------|
| httptoolkit/frida-interception-and-unpinning | 모든 HTTPS 트래픽을 직접 MitM | [GitHub](https://github.com/httptoolkit/frida-interception-and-unpinning) |
| 0xCD4/SSL-bypass | 일반적인 비커스텀 SSL 우회 | [GitHub](https://github.com/0xCD4/SSL-bypass) |
| incogbyte/ssl-bypass gist | 일반적인 SSL 피닝 방법 우회 | [Gist](https://gist.github.com/incogbyte/1e0e2f38b5602e72b1380f21ba04b15e) |
| Zero3141/Frida-OkHttp-Bypass | OkHttp CertificatePinner 전용 | [GitHub](https://github.com/Zero3141/Frida-OkHttp-Bypass) |

## 이 패키지와의 통합

`apk-reverse` 워크플로에서 다음과 같은 상황이 발생할 때 사용합니다:

1. APP가 root를 감지하여 실행을 거부함 → Root Detection Bypass 활성화
2. 패킷 캡처 시 HTTPS 요청의 평문을 볼 수 없음 → SSL Pinning Bypass 활성화
3. APP가 에뮬레이터를 감지하여 실행을 거부함 → Emulator Detection Bypass 활성화
4. Frida를 연결한 후 APP가 충돌함 → Debug Detection Bypass 활성화

조합 사용을 권장합니다: 먼저 전체 FridaBypassKit을 실행한 후, 대상에 맞게 조정하십시오.
