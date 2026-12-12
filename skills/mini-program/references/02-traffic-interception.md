# 02 · 패킷 캡처 방안과 트러블슈팅

## 방안 비교

| 방안 | 적용 | 장점 | 제한 |
|---|---|---|---|
| PC WeChat + Proxifier + Burp/Yakit | Windows/macOS 데스크톱 미니앱 | 가장 안정적이며 미니앱+내장 브라우저를 캡처할 수 있고 root에 의존하지 않음 | 프로세스별 포워딩 필요; WeChat 업데이트로 프로세스명이 바뀔 수 있음 |
| PC WeChat + Fiddler + Burp 2차 프록시 | Proxifier 사용 불가 | Fiddler 시스템 프록시, 상위 Burp | Fiddler 루트 인증서 설치 필요; WeChat 재시작 |
| Android 에뮬레이터 + Burp/Charles | root/시스템 인증서/구버전 WeChat 필요 | 시스템 인증서 설치 가능; 패키지 수정/재패키징 가능 | Android 7+ 사용자 인증서 불신; 최신 WeChat은 자체 인증서 목록만 신뢰 |
| Android 실기기 + Postern/SOCKS | 실기기 동작 | 실제 환경에 근접 | root 또는 VPN 모드 필요; 인증서 문제 |
| iOS + Burp/Charles | iOS 미니앱 | 시스템 프록시가 일반적으로 적용됨; 인증서 간단 | iOS 15+ 수동 “인증서 신뢰 설정” 필요; 일부 pinning |
| 투명 프록시/Clash TUN/mitmproxy | 시스템 프록시를 사용하지 않음 | 앱 프록시 설정에 의존하지 않음 | 게이트웨이/DNS/인증서 필요; 트러블슈팅 복잡 |
| r0capture/Frida/objection | SSL pinning/상호 인증 | Java 계층에서 평문 캡처; pinning 우회 | root/탈옥 필요; 계정 정지 위험 있음 |
| CDP/WMPF 디버깅 | F12/라우팅 확인/JS 수정 필요 | 동적 디버깅, storage 확인, JS 실행 | 버전 민감; 계정 정지 위험 |

## PC WeChat(권장)

1. 플랫폼에서 MITM 기록을 활성화하고 MITM 주소와 CA를 얻습니다.
2. Windows에 Proxifier를 설치합니다:
   - 프록시 서버를 플랫폼 MITM 주소로 지정합니다.
   - 규칙 프로세스: `WeChat.exe;WeChatAppEx.exe;WeChatPlayer.exe;WechatBrowser.exe;WeChatAppEx*.exe`.
   - `Use target hostname in proxy request if available`를 체크합니다(대상이 프록시 IP의 SNI 차이를 확인하지 않도록).
3. 플랫폼 CA를 “신뢰할 수 있는 루트 인증 기관”에 설치하고 WeChat을 재시작합니다.
4. 기준 검증: 먼저 브라우저에서 HTTPS 사이트에 접속해 캡처되는지 확인한 후 미니앱을 엽니다.
5. 규칙/인증서를 변경할 때마다 WeChat을 재시작합니다.

## Android

- Android 5/6 에뮬레이터를 우선합니다(사용자 인증서가 여전히 신뢰됨).
- 최신 버전: root + Magisk 시스템 인증서; 또는 Postern 전역 SOCKS; 또는 Frida/JustTrustMe/r0capture.
- Android 11+의 분할 저장소는 `/sdcard/Android/data`를 제한할 수 있으므로 `/data/data`를 우선합니다.

## iOS

- Wi-Fi 프록시를 Burp로 지정; 구성 프로파일 설치; '정보 > 인증서 신뢰 설정'에서 완전 신뢰를 켭니다.
- iOS 15+에서는 새 인증서를 설치할 때마다 다시 켜야 합니다.

## 패킷 캡처 실패 원인 트리(순서대로)

1. **PC WeChat 3.4.5+ 미니 프로그램은 `WeChatAppEx.exe`/WMPF에 의해 호스팅되며 시스템 프록시를 읽지 않음** → Proxifier/ProxyCap에서 프로세스별 강제 포워딩.
2. **Android 7+는 사용자 인증서를 신뢰하지 않음; WeChat은 자체 인증서 목록만 신뢰** → 시스템 인증서/Android 5-6/Frida/r0capture.
3. 인증서 미설치/미신뢰/잘못된 위치에 설치; Burp가 `0.0.0.0`이 아닌 `127.0.0.1`에서 수신; 방화벽; 다른 네트워크 세그먼트.
4. 프록시 소프트웨어 충돌(Clash/Proxifier 루프 감지); DNS 오염; IPv6; QUIC/HTTP3.
5. 애플리케이션 계층 SSL pinning/상호 인증 → Frida/objection/r0capture/클라이언트 인증서.
6. WebSocket/장기 연결, 사설 프로토콜(WeChat mmtls)은 Burp를 거치지 않음; 일반적으로 비즈니스 인터페이스가 아님.

## 요청 샘플 임포트

- 요청을 캡처한 후 플랫폼 `http_request`로 바로 재전송할 수 있음; HAR은 도구로 변환 가능.
- 미니 프로그램의 `Referer`/`User-Agent`는 브라우저와 다를 수 있음; 재전송 시 원래 헤더를 유지해 리스크 제어가 트리거되지 않도록 할 것.
- 로그인 상태: storage/요청 헤더에서 token을 가져옴; `session_login`으로 세션을 생성하고 이후 `http_request(session=...)`가 자동으로 Cookie를 포함.
- 서명: `10-automation.md`의 서명 복원 절차 참고.
