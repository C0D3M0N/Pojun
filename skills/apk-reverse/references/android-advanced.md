# Android 고급 리버싱 참고

> Native SO 분석, Frida 고급 사용법, SSL Pinning 우회, Root 탐지 대응, 패킹 해제, Flutter/React Native 리버싱을 다룹니다.

---

## Native SO 리버싱

### 분석 흐름

```text
1. APK에서 .so 파일 추출
   unzip app.apk lib/arm64-v8a/*.so -d extracted/

2. 아키텍처 및 기본 정보 확인
   file libxxx.so
   rabin2 -I libxxx.so

3. JNI 진입점 찾기
   - JNI_OnLoad 검색(동적 등록)
   - Java_com_xxx_yyy 검색(정적 등록)
   - nm -D libxxx.so | grep -i java

4. IDA/Ghidra 로드 분석
   - JNI 헤더 파일(jni.h 타입) 가져오기
   - JNIEnv* 매개변수 표시
   - RegisterNatives 호출 찾기(동적 등록 함수 테이블)

5. 핵심 로직 식별
   - Java 계층 native 메서드 이름에서 추적
   - 문자열(키, URL, 오류 메시지)에서 교차 참조
   - crypto 라이브러리 함수(AES/MD5/SHA) 호출 추적
```

### JNI 함수 등록

```c
// 정적 등록: 함수명 = Java_패키지명_클래스명_메서드명
JNIEXPORT jstring JNICALL Java_com_example_app_Security_getSign(
    JNIEnv *env, jobject thiz, jstring input) { ... }

// 동적 등록: JNI_OnLoad에서 RegisterNatives 호출
static JNINativeMethod methods[] = {
    {"getSign", "(Ljava/lang/String;)Ljava/lang/String;", (void*)native_getSign},
};

JNIEXPORT jint JNI_OnLoad(JavaVM *vm, void *reserved) {
    JNIEnv *env;
    vm->GetEnv((void**)&env, JNI_VERSION_1_6);
    jclass clazz = env->FindClass("com/example/app/Security");
    env->RegisterNatives(clazz, methods, sizeof(methods)/sizeof(methods[0]));
    return JNI_VERSION_1_6;
}
```

### IDA에서 JNI를 분석하는 팁

```text
1. JNI 타입 라이브러리 임포트
   File → Load File → Parse C Header → jni.h

2. 첫 번째 매개변수를 JNIEnv*로 표시
   우클릭 매개변수 → Set type → JNIEnv*
   이렇게 하면 env->FindClass / env->GetMethodID 등의 호출이 자동으로 인식됩니다

3. RegisterNatives 찾기
   JNIEnv vtable offset 0x35C (ARM64)에 대한 호출 검색
   → 세 번째 매개변수는 JNINativeMethod 배열입니다
   → 배열에서 모든 native 함수 주소 추출
```

---

## Frida 고급 사용법

### Native 함수 Hook하기

```javascript
// Hook libc 함수
Interceptor.attach(Module.findExportByName("libc.so", "open"), {
    onEnter: function(args) {
        this.path = args[0].readUtf8String();
        console.log("[open] " + this.path);
    },
    onLeave: function(retval) {
        if (this.path.includes("su") || this.path.includes("magisk")) {
            console.log("[open] Blocked root check: " + this.path);
            retval.replace(-1);  // 실패 반환
        }
    }
});

// 사용자 정의 SO의 함수 후킹
var base = Module.findBaseAddress("libsecurity.so");
var targetFunc = base.add(0x1234);  // 오프셋 주소
Interceptor.attach(targetFunc, {
    onEnter: function(args) {
        console.log("arg0: " + args[0].readUtf8String());
    },
    onLeave: function(retval) {
        console.log("return: " + retval.readUtf8String());
    }
});
```

### Java 메서드 Hook하기

```javascript
Java.perform(function() {
    // 인스턴스 메서드 후킹
    var Security = Java.use("com.example.app.Security");
    Security.getSign.implementation = function(input) {
        console.log("[getSign] input: " + input);
        var result = this.getSign(input);  // 원본 메서드 호출
        console.log("[getSign] output: " + result);
        return result;
    };

    // 생성자 후킹
    Security.$init.overload('java.lang.String').implementation = function(key) {
        console.log("[Security.<init>] key: " + key);
        this.$init(key);
    };

    // 오버로드된 메서드 후킹
    Security.encrypt.overload('java.lang.String', 'int').implementation = function(data, mode) {
        console.log("[encrypt] data=" + data + " mode=" + mode);
        return this.encrypt(data, mode);
    };
});
```

### 메모리 검색과 수정

```javascript
// 메모리 내 문자열 검색
Process.enumerateModules().forEach(function(module) {
    if (module.name === "libtarget.so") {
        Memory.scan(module.base, module.size, "48 65 6C 6C 6F", {  // "Hello"
            onMatch: function(address, size) {
                console.log("Found at: " + address);
            }
        });
    }
});

// 메모리 수정(patch 명령)
var addr = Module.findBaseAddress("libsecurity.so").add(0x5678);
Memory.patchCode(addr, 4, function(code) {
    var writer = new Arm64Writer(code, {pc: addr});
    writer.putNop();  // NOP로 교체
    writer.flush();
});
```

---

## SSL Pinning 우회

### 일반 방안(권장)

```javascript
// Frida 범용 SSL Pinning 우회
// 출처: https://github.com/0xCD4/SSL-bypass
Java.perform(function() {
    // 1. TrustManager 우회
    var TrustManager = Java.registerClass({
        name: 'com.custom.TrustManager',
        implements: [Java.use('javax.net.ssl.X509TrustManager')],
        methods: {
            checkClientTrusted: function(chain, authType) {},
            checkServerTrusted: function(chain, authType) {},
            getAcceptedIssuers: function() { return []; }
        }
    });

    // 2. SSLContext 교체
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var sslContext = SSLContext.getInstance("TLS");
    sslContext.init(null, [TrustManager.$new()], null);

    // 3. OkHttp CertificatePinner 우회
    try {
        var CertificatePinner = Java.use('okhttp3.CertificatePinner');
        CertificatePinner.check.overload('java.lang.String', 'java.util.List').implementation = function() {};
    } catch(e) {}
});
```

### 각 프레임워크별 우회

| 프레임워크 | 우회 방법 |
|------|---------|
| OkHttp3 | `CertificatePinner.check`를 Hook하여 빈 값을 반환 |
| Retrofit | OkHttp와 동일(하위에서 OkHttp 사용) |
| Volley | `HurlStack`의 SSL 팩토리를 Hook |
| Flutter | `dart:io`의 `SecurityContext`를 Hook(특수 스크립트 필요) |
| React Native | `OkHttpClientProvider`를 Hook |
| WebView | `WebViewClient.onReceivedSslError`를 Hook |

### Flutter 전용

```javascript
// Flutter SSL Pinning 우회 (ssl_verify_peer_cert 함수를 찾아야 함)
var flutter_lib = Module.findBaseAddress("libflutter.so");
// ssl_verify_peer_cert의 시그니처 검색
var pattern = "FF 03 05 D1 FD 7B 0F A9";  // ARM64 특징
Memory.scan(flutter_lib, Module.findModuleByName("libflutter.so").size, pattern, {
    onMatch: function(address) {
        Interceptor.replace(address, new NativeCallback(function() {
            return 0;  // 성공 반환
        }, 'int', []));
    }
});
```

---

## Root 탐지 우회

### 일반적인 탐지 방식

| 탐지 방식 | 우회 방법 |
|---------|---------|
| `/system/app/Superuser.apk` 확인 | `File.exists()`를 Hook하여 false 반환 |
| `su` 명령 확인 | `Runtime.exec()`를 Hook하여 su 호출 가로채기 |
| `/proc/self/mounts` 확인 | 파일 읽기를 Hook하여 magisk 관련 항목 필터링 |
| SafetyNet/Play Integrity | Magisk Hide / Zygisk + Shamiko |
| Magisk 패키지명 확인 | Magisk 패키지명 무작위화 |
| `/data/adb/` 확인 | `opendir`/`access` Hook |

### Frida 범용 Root 우회

```javascript
Java.perform(function() {
    // Hook File.exists
    var File = Java.use("java.io.File");
    File.exists.implementation = function() {
        var path = this.getAbsolutePath();
        var blacklist = ["su", "Superuser", "magisk", "busybox", "xposed"];
        for (var i = 0; i < blacklist.length; i++) {
            if (path.toLowerCase().includes(blacklist[i])) {
                return false;
            }
        }
        return this.exists();
    };

    // Hook System.getProperty
    var System = Java.use("java.lang.System");
    System.getProperty.overload('java.lang.String').implementation = function(key) {
        if (key === "ro.debuggable" || key === "ro.secure") {
            return "1";
        }
        return this.getProperty(key);
    };
});
```

---

## 보호/패커 식별 및 언패킹

### 주요 보호 솔루션 업체

| 보호 | 식별 특징 | 언패킹 방식 |
|------|---------|---------|
| 360 보호 | `libjiagu.so`, `com.stub.StubApp` | FART / Frida dump dex |
| Tencent Legu | `libshell*.so`, `com.tencent.StubShell` | FART / BlackDex |
| Bangcle 보호 | `libDexHelper.so`, `com.secneo.apkwrapper` | FART |
| iJiami | `libexec.so`, `s.h.e.l.l` | Frida dump |
| NetEase Yidun | `libnesec.so` | Frida dump |
| Naga | `libnaga.so` | Frida dump |

### 범용 언패킹 방법

```text
방법 1: FART(ART 환경 언패킹)
- FART ROM을 플래시하거나 Frida 버전 FART 사용
- 모든 ClassLoader가 로드한 dex를 자동으로 dump

방법 2: Frida DEX Dump
- frida -U -f com.target.app -l dex_dump.js
- DexFile::OpenMemory에 hook을 걸어 메모리의 dex를 dump

방법 3: BlackDex
- root 없이 언패킹 도구
- BlackDex APK를 직접 설치하고 대상 앱을 선택해 언패킹

방법 4: 수동 dump
- Frida로 모든 ClassLoader 열거
- 앱의 ClassLoader 찾기 → DexFile 객체 획득
- dex 메모리 영역을 읽고 저장
```

### Frida DEX 덤프 스크립트

```javascript
Java.perform(function() {
    Java.enumerateClassLoaders({
        onMatch: function(loader) {
            try {
                var dexFiles = loader.getDexFileList();
                console.log("ClassLoader: " + loader);
                console.log("  DEX files: " + dexFiles);
            } catch(e) {}
        },
        onComplete: function() {}
    });
});
```

---

## React Native / Flutter 리버싱

### React Native

```text
1. APK 압축 해제 → assets/index.android.bundle(JS 코드)
2. JS 포맷 → API 주소, 키, 서명 로직 검색
3. Hermes 바이트코드(.hbc 파일)가 있으면 → hermes-dec로 디컴파일
4. Hook: Frida로 Java 계층의 ReactBridge 후킹
```

### Flutter

```text
1. Flutter 코드는 libapp.so로 컴파일됨(Dart AOT)
2. Dart 소스 코드로 직접 디컴파일할 수 없음
3. 분석 방법:
   - reFlutter 도구: libflutter.so를 패치해 snapshot 획득
   - Doldrums: Dart snapshot을 파싱해 클래스/함수 정보 복원
   - Frida로 libflutter.so 내 핵심 함수 후킹
4. 네트워크 분석: Flutter는 시스템 프록시를 사용하지 않으므로 SSL을 특별히 처리해야 함
```

---

## 도구 빠른 참조

| 도구 | 용도 | 설치 |
|------|------|------|
| jadx | Java 디컴파일 | bootstrap에 이미 포함됨 |
| apktool | 언패킹/리패키징 | bootstrap에 이미 포함됨 |
| Frida | 동적 Hook | `pip install frida-tools` |
| Objection | Frida 래퍼(더 사용하기 쉬움) | `pip install objection` |
| MobSF | 자동화된 모바일 보안 분석 | Docker 배포 |
| BlackDex | 루트 없이 언패킹 | APK 설치 |
| FART | ART 언패킹 | ROM 플래싱 또는 Frida 버전 |
| hermes-dec | Hermes 바이트코드 디컴파일 | npm 설치 |
| reFlutter | Flutter 리버싱 보조 | pip 설치 |
| Magisk + Shamiko | Root 숨김 | 플래싱 |

---

## 참고 자료

| 자료 | 설명 | 링크 |
|------|------|------|
| OWASP MASTG | 모바일 보안 테스트 가이드 | https://mas.owasp.org/ |
| FridaBypassKit | 범용 우회 프레임워크 | https://github.com/okankurtuluss/FridaBypassKit |
| SSL-bypass | 범용 SSL Pinning 우회 | https://github.com/0xCD4/SSL-bypass |
| awesome-frida | Frida 자료 모음 | https://github.com/dweinstein/awesome-frida |
| Android Security Awesome | Android 보안 자료 | https://github.com/ashishb/android-security-awesome |
