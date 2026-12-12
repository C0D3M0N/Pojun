# APK 보안 테스트 치트시트

> OWASP MASTG(Mobile Application Security Testing Guide)를 기반으로 정리했습니다.
> 정적 분석, 동적 분석, 네트워크 통신, 데이터 저장, 인증 및 권한 부여, 코드 보호의 여섯 가지 차원을 다룹니다.

---

## 정적 분석 체크리스트

### Manifest 감사

```text
□ android:debuggable="true" → 디버깅 가능(프로덕션 환경에 있으면 안 됨)
□ android:allowBackup="true" → 데이터 백업 및 추출 가능
□ android:exported="true"인 컴포넌트 → 노출된 Activity/Service/Receiver/Provider
□ 사용자 정의 권한 protectionLevel → normal인지 여부(signature여야 함)
□ intent-filter의 scheme → 사용자 정의 deeplink가 하이재킹될 수 있는지
□ android:usesCleartextTraffic="true" → 평문 HTTP 허용
□ minSdkVersion이 너무 낮음 → 보안 기능이 누락될 수 있음
```

### 코드 감사 핵심 포인트

```text
□ 하드코딩된 키/Token ("key", "secret", "password", "api_key" 검색)
□ 안전하지 않은 난수 (SecureRandom 대신 java.util.Random)
□ 안전하지 않은 암호화 (ECB 모드, DES, 비밀번호에 MD5 사용)
□ WebView 설정 (setJavaScriptEnabled + addJavascriptInterface = RCE 위험)
□ SQL 인젝션 (rawQuery에 사용자 입력 연결)
□ 경로 순회(ContentProvider의 openFile 경로 미검증)
□ 로그 유출(Log.d/Log.i에서 민감 정보 출력)
□ 클립보드 유출(ClipboardManager에 민감 데이터 저장)
□ 암시적 Intent 유출(sendBroadcast에 패키지명 미지정)
```

### 서드파티 라이브러리 감사

```text
□ 구버전 OkHttp/Retrofit(알려진 취약점)
□ 구버전 WebView 엔진
□ 알려진 취약점이 있는 SDK(CVE 확인)
□ 광고 SDK 데이터 수집 범위
□ 푸시 SDK 설정(token 유출 여부)
```

---

## 동적 분석 체크리스트

### Frida Hook 우선 대상

| 대상 | Hook 지점 | 목적 |
|------|---------|------|
| 로그인 인증 | `LoginActivity.login()` | 자격 증명 처리 관찰 |
| 서명 생성 | `*Sign*`, `*sign*`, `*encrypt*` | 서명 알고리즘 복원 |
| SSL Pinning | `CertificatePinner.check` | 패킷 캡처 우회 |
| Root 탐지 | `*root*`, `*su*`, `*magisk*` | 탐지 우회 |
| 암호화 작업 | `javax.crypto.Cipher` | 키/IV 추출 |
| Token 저장 | `SharedPreferences.getString` | token 읽기/쓰기 관찰 |
| 네트워크 요청 | `OkHttpClient.newCall` | 요청 구성 관찰 |

### 자주 사용하는 Frida 한 줄 명령

```bash
# 모든 암호화 작업 추적
frida-trace -U -f com.target.app -j '*Cipher*!*'

# 모든 HTTP 요청 추적
frida-trace -U -f com.target.app -j '*OkHttp*!*'

# SharedPreferences 읽기/쓰기 추적
frida-trace -U -f com.target.app -j '*SharedPreferences*!*'

# 모든 native 함수 호출 추적
frida-trace -U -f com.target.app -i 'Java_*'
```

### Objection 빠른 명령

```bash
# 연결
objection -g com.target.app explore

# 자주 쓰는 명령
android hooking list activities
android hooking list services
android sslpinning disable
android root disable
android clipboard monitor
env                              # 앱 디렉터리 확인
sqlite connect <db_path>         # 데이터베이스 연결
```

---

## 네트워크 통신 보안

### 패킷 캡처 설정

```text
방법 1: 시스템 프록시 + Burp/mitmproxy
- WiFi 프록시 설정 → Burp 수신 주소
- 기기에 CA 인증서 설치
- Android 7+에서는 network_security_config 또는 Frida 우회가 필요함

방법 2: VPN 모드(권장)
- HttpCanary / Packet Capture 사용
- root 필요 없음, 프록시 설정 필요 없음
- 단, SSL Pinning 트래픽은 복호화할 수 없음

방법 3: Frida + r2frida
- 프로세스 내에서 직접 네트워크 호출 가로채기
- 프록시/VPN 제한 없음
```

### 검사 항목

```text
□ HTTPS 사용 여부(모든 API 호출)
□ SSL Pinning(인증서 고정) 여부
□ 인증서 검증 정상 여부(자체 서명 불허)
□ 인증서 투명성(CT) 검사 여부
□ API 키 요청 내 평문 전송 여부
□ Token 만료 메커니즘 여부
□ 요청 서명을 통한 변조 방지 여부
□ 재전송 공격 방어 여부(nonce/timestamp)
□ WebSocket 암호화 여부
□ URL 파라미터에 민감 데이터 포함 여부(로그에 기록됨)
```

---

## 데이터 저장 보안

### 검사 위치

| 위치 | 위험 | 검사 명령 |
|------|------|---------|
| SharedPreferences | token/비밀번호를 평문 저장 | `adb shell cat /data/data/pkg/shared_prefs/*.xml` |
| SQLite 데이터베이스 | 암호화되지 않은 민감 데이터 | `adb pull /data/data/pkg/databases/` |
| 외부 저장소 | 모든 앱에서 읽을 수 있음 | `adb shell ls /sdcard/Android/data/pkg/` |
| 애플리케이션 로그 | 디버그 정보 유출 | `adb logcat \| grep pkg` |
| 백업 파일 | allowBackup=true | `adb backup -f backup.ab pkg` |
| 키보드 캐시 | 입력 이력 | `inputType`이 `textPassword`인지 확인 |
| 화면 캡처 보호 | 민감한 페이지 캡처 가능 | `FLAG_SECURE` 확인 |

### 암호화 저장 방식 비교

| 방안 | 보안성 | 설명 |
|------|--------|------|
| SharedPreferences 평문 | ❌ | root 후 직접 읽기 |
| EncryptedSharedPreferences | ✓ | AndroidX Security 라이브러리 |
| SQLCipher | ✓ | SQLite 암호화 |
| Android Keystore | ✓✓ | 하드웨어 수준 키 보호 |
| 사용자 정의 AES 암호화 | ⚠️ | 키 관리에 따라 달라짐 |

---

## 인증 및 권한 부여

### 일반적인 취약점

| 취약점 | 테스트 방법 |
|------|---------|
| 약한 비밀번호 정책 | 123456, password 등 시도 |
| 잠금 메커니즘 없음 | 로그인 인터페이스 브루트 포스 |
| Token 만료되지 않음 | 로그아웃 후 이전 token 재사용 |
| 권한 초과 접근 | 요청의 user_id 수정 |
| SMS 인증 코드 무차별 대입 가능 | 4/6자리 숫자에 빈도 제한 없음 |
| OAuth 구성 오류 | redirect_uri 변조 가능 |
| 생체 인증 우회 | BiometricPrompt 후킹 |
| 기기 바인딩 우회 | device_id 수정 |

### 테스트 Payload

```bash
# 권한 우회 테스트
curl -H "Authorization: Bearer USER_A_TOKEN" \
     "https://api.target.com/users/USER_B_ID/profile"

# Token 재전송
# 1. 정상 로그인으로 token 획득
# 2. 로그아웃
# 3. 이전 token으로 요청 → 401 반환 예상

# SMS 인증번호 브루트포스
for code in $(seq 0000 9999); do
    curl -X POST "https://api.target.com/verify" \
         -d "phone=13800138000&code=$code"
done
```

---

## 코드 보호 평가

| 보호 조치 | 탐지 방법 | 우회 난이도 |
|---------|---------|---------|
| ProGuard 난독화 | jadx로 클래스명이 a/b/c인지 확인 | 낮음(단순 이름 변경) |
| 문자열 암호화 | 복호화 함수를 검색하고 Hook으로 평문 획득 | 중간 |
| 안티 디버깅 | debugger attach 시도 | 중간(Frida로 우회 가능) |
| Root 탐지 | root 기기에서 실행 | 중간(범용 스크립트로 우회) |
| 에뮬레이터 탐지 | 에뮬레이터에서 실행 | 낮음-중간 |
| 무결성 검증 | APK 수정 후 설치 | 중간(검증 함수 patch) |
| 강화/패킹 | 진입 클래스 및 .so 확인 | 중간-높음(언패킹 필요) |
| Native 보호 | 핵심 로직이 .so에 있음 | 높음(IDA 분석 필요) |
| VMP 가상화 | 코드가 가상화되어 실행됨 | 매우 높음 |

---

## 빠른 테스트 절차(30분)

```text
1. [5min] 앱 언패킹 + Manifest 점검
   apktool d app.apk
   debuggable/allowBackup/exported/cleartext 확인

2. [10min] 코드 빠른 점검
   jadx -d out app.apk
   검색: password, key, secret, token, http://

3. [5min] 네트워크 테스트
   프록시 설정 → APP 조작 → 평문/약한 암호화 여부 확인

4. [5min] 저장소 점검
   adb shell → shared_prefs 및 databases 확인

5. [5min] 동적 검증
   Frida hook 핵심 함수 → 발견 내용 확인
```
