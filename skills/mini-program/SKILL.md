---
name: mini-program
description: "위챗 미니프로그램 침투: wxapkg 복호화/언패킹, API/키/클라우드 환경 추출, 로그인 세션 및 권한 상승, 클라우드 개발, 결제 및 개방 기능, 증거와 보고서"
license: MIT
when_to_use: "사용자가 .wxapkg/.zip을 업로드하거나 위챗 미니프로그램/AppID/미니프로그램 QR 코드를 언급하며 보안 테스트, 코드 감사, 인터페이스 발굴 또는 권한 우회 검증을 요구할 때"
tags:
  cwe: [CWE-306, CWE-639, CWE-798, CWE-862]
  attack: [T1190, T1552]
  class: [mobile, api, cloud]
---

# 위챗 미니프로그램 침투

미니프로그램 취약점의 주체는 **API 인증 누락, 수평/수직 권한 우회, 비즈니스 로직, 프런트엔드 신뢰, 클라우드 개발 설정 오류, 하드코딩된 키**이며, 전통적인 Web 인젝션이 아니다. 핵심 사고방식: **패키지는 입구일 뿐, 백엔드가 주 전장이다**.

## 0. 입력 판별

- 첨부 파일은 보통 `tasks/<id>/uploads/`(작업 페이지) 또는 `sessions/<id>/uploads/`(대화 페이지)에 있으며, 작업 설명/메시지에 절대 경로가 포함되어 있습니다.
- 단일 `.wxapkg`, 여러 패키지(메인 패키지+서브패키지), 패키지가 포함된 `.zip`, 또는 이미 압축 해제된 디렉터리를 지원합니다.
- AppID 추출: 경로 세그먼트/디렉터리 이름/파일 이름에 있는 `wx[0-9a-f]{16}`; 사용자가 직접 제공하게 할 수도 있습니다.
  **WeChat 계정 `wxid_...`를 AppID로 착각하지 마십시오** — V1MMWX 복호화 시 잘못 입력하면 깨진 문자만 나오고 비밀번호 오류가 나지 않습니다.
- 미니프로그램 패키지는 PC WeChat 3.x/4.x 캐시, Android/iOS 캐시, 사용자 내보내기에서 올 수 있습니다. PC 패키지는 보통 `V1MMWX` 셸을 가지며, 모바일 쪽은 보통 평문입니다.

## 1. 언패킹(먼저 이 항목부터 실행)

```bash
bash "${SKILL_DIR}/scripts/miniapp_unpack.sh" \
  --in "<wxapkg 또는 zip 또는 디렉터리의 절대 경로>" \
  --out "<taskRoot>/miniapp" \
  --appid "<wx...>"          # 생략 가능, 스크립트가 경로에서 추론
```

산출물(`<taskRoot>/miniapp/<appid>/`):

| 경로 | 내용 |
|---|---|
| `raw/` | 자체 개발한 안전 파서가 추출한 원본 파일(경로 트래버설 방지; 역컴파일에 실패해도 JS/JSON 감사 가능) |
| `decrypted/` | V1MMWX 복호화 후의 패키지 |
| `src_wedecode/` | wedecode 품질 언팩(설치된 경우; WXML 바인딩 보존이 가장 좋고 4.x 지원이 좋음) |
| `src_unveilr/` | unveilr 품질 언팩(`UNVEILR_DIR` 설정 시; WXML 교차 검증) |
| `src_killwxapkg/` | KillWxapkg 폴백(샌드박스/전용 디렉터리; WXML 바인딩이 유실될 수 있음) |
| `source` | 품질 점수가 가장 높은 산출물(심볼릭 링크, 감사에는 이것을 우선 사용) |
| `manifest.json` | AppID, 패키지 해시, 도구, 품질 점수, 경고 |

스크립트는 다음을 수행합니다: 평문/`V1MMWX`/mac 구형 암호화 감지 → AppID를 알면 복호화 → 인덱스 사전 검증(`../`, 절대 경로, UNC, NUL, 지나치게 긴 이름 거부) → 안전 추출 → wedecode/unveilr/killwxapkg 순차 시도 → 각 산출물에 품질 게이트 적용 → 최적 산출물 선택.

**도구의 종료 코드만 보지 마세요**: KillWxapkg 실패도 exit 0일 수 있습니다; `manifest.json`의 `quality.status`와 `source` 존재 여부를 기준으로 판단하세요. 품질이 `partial`이면 동적 검증으로 보완하는 것을 우선하세요.

## 2. 정적 감사

```text
miniapp_audit(dir="<taskRoot>/miniapp/<appid>/source")
```

출력(`runDir/miniapp-audit/`):

- `report.json`: routes / endpoints / secrets / cloud / sign_candidates / sourcemaps / osv / summary
- `endpoints.txt`: 각 줄 `METHOD URL  # file:line`
- `secrets.txt`: 마스킹된 값 + 유형 + `file:line` + 컨텍스트

감사 중점:
1. **인터페이스와 도메인**: `wx.request/uploadFile/downloadFile/connectSocket`, `wx.cloud.callFunction`, `collection`, `uploadFile/downloadFile`, `web-view src`, 서드파티 SDK.
2. **키**: AppSecret(32 hex), 결제 키, 클라우드 AK/SK, 지도 key, JWT, AES key/iv, 개인 키, 업로드 token.
3. **클라우드 개발**: `env`, 클라우드 함수 이름, 컬렉션 이름, 스토리지 경로.
4. **서명/암호화**: `sign/hmac/md5/sha/aes/encrypt/decrypt`의 정의와 호출 지점.
5. **라우팅**: `app.json`/`app-config.json`의 pages/subPackages/plugins; 고가치 페이지(로그인/결제/주문/주소/멤버십/업로드).
6. **sourcemap**: `*.js.map`, `//# sourceMappingURL`; 발견 시 고가치.
7. **의존성**: `package.json` → OSV.

출력 규칙: 각 인터페이스/키에는 반드시 `file:line`을 포함해야 하며, 키는 마스킹된 값만 남깁니다. 증거 없는 추측은 `hypothesis`로 작성하고 confirmed로 취급하지 마세요.

## 3. 본 플랫폼과의 연계

| 미니프로그램 발견 사항 | 플랫폼 동작 |
|---|---|
| AppID / 미니프로그램 본체 | `insert_assets(type=app, bundle_id=<AppID>, app_name=<이름>)` |
| 인터페이스 목록 | `insert_assets(type=endpoint)` (출처 및 상태 코드 포함) |
| 하드코딩된 키 | `record_fact`(전문, 후속 검증용) + `save_evidence`(마스킹된 파일/행 번호) |
| 클라우드 환경/함수/컬렉션 | `record_fact`; `references/04-cloudbase-security.md`에 따라 읽기 전용 탐지 수행 |
| 캡처한 요청/응답 | `traffic_search` / `traffic_get` + finding에 트래픽 바인딩 |
| 권한 우회 후보 | `session_login`으로 A/B 두 신원 생성 → `http_request` 대조 → `diff_responses` |
| 취약점 | `report_finding`(소스 줄 + 요청/응답 + 재현 명령 + 영향 + 수정) |
| 언패킹 산출물 | `save_evidence`(소스 줄, manifest, 감사 JSON) |

플랫폼의 기존 미니프로그램 항목(중복 구현하지 마세요):
- `skills/src-hunting/references/authbypass-test.md:108,309` (미니프로그램 코드/점프 코드, `loginByOpenId` 빈 값)
- `skills/src-hunting/references/idor-test.md:187,496` (클라우드 Registry, 패키징된 JS에 하드코딩된 token)
- `skills/src-hunting/references/breakthrough-shortlist.md:20,30-31,53,92` (클라우드 함수 Registry, 고객센터 체인, 빈 openId)

## 4. 동적 검증

### 4.1 패킷 캡처(PC 위챗 / 에뮬레이터 / iOS)

PC 위챗 3.4.5+의 미니프로그램은 `WeChatAppEx.exe`/WMPF 런타임에서 구동되며, **시스템 프록시를 읽지 않습니다**. Proxifier로 프로세스 기준 강제 포워딩:

- 프로세스 규칙: `WeChat.exe;WeChatAppEx.exe;WeChatPlayer.exe;WechatBrowser.exe;WeChatAppEx*.exe`
- 프록시는 플랫폼 MITM 주소를 가리킴; 플랫폼 CA를 설치하고 신뢰; `Use target hostname in proxy request if available` 체크
- Android 7+는 사용자 인증서를 신뢰하지 않음: Android 5/6 에뮬레이터를 사용하거나, root + Magisk 시스템 인증서, 또는 Postern SOCKS
- iOS: Wi-Fi 프록시 + 구성 프로필 + 인증서 신뢰 설정
- 패킷 캡처 불가: `references/02-traffic-interception.md`의 원인 트리에 따라 문제 해결(WMPF 네트워크 스택/인증서/pinning/QUIC/프록시 충돌)

### 4.2 로그인 상태와 권한 우회

- `session_login`은 폼/JSON/Header/Cookie를 지원; 미니프로그램 token은 흔히 `Authorization`, `X-Token`, `token` 또는 query에 있음.
- 테스트 계정 두 개의 session(A/B)을 만들고, 각 민감한 인터페이스에 대해 10가지 상태 매트릭스를 실행(참조 `references/03-auth-and-session.md`).
- 객체 ID는 A/B 두 계정으로 대조하고, 최소 샘플을 취함.
- `diff_responses`로 A/B 응답 구조 차이(길이/필드/상태 코드)를 비교.

### 4.3 클라우드 개발/결제/오픈 기능

- 클라우드 함수: 함수명 전체 집합, 파라미터 최소화/비우기/ID 교체, `getWXContext().OPENID` vs 입력 파라미터 openid.
- 데이터베이스/스토리지: 규칙 `read:true`/`write:true`, `doc.get`, `aggregate/watch`, fileID 열거.
- 결제: 서버 측 가격 계산, 콜백 서명 검증, 환불 누적, 멱등성(테스트 가맹점/샌드박스에서만 수행).
- 오픈 기능: 미니프로그램 코드 `scene/page`, URL Link `query`, 구독 메시지 `touser/page`, 미니프로그램 간 이동 `appId/path/extraData`.

## 5. 참고 파일(필요 시 열람, 통독 금지)

| 파일 | 언제 볼까 |
|---|---|
| `references/00-overview.md` | 미니프로그램 프로젝트를 처음 수행하며 전체 프로세스가 필요할 때 |
| `references/01-recon-and-unpack.md` | 패키지 경로 확보, 복호화, 언패킹 실패 문제 해결 |
| `references/02-traffic-interception.md` | 패킷 캡처 불가/인증서/pinning |
| `references/03-auth-and-session.md` | 로그인 체인, session_key, 휴대폰 번호, 권한 우회 매트릭스 |
| `references/04-cloudbase-security.md` | 클라우드 함수/데이터베이스/스토리지 규칙 |
| `references/05-open-capability-abuse.md` | 미니프로그램 코드/URL Link/구독/고객 서비스/결제/배송 |
| `references/06-vuln-catalog.md` | 43개 취약점 유형의 트리거/단계/증거/오탐 |
| `references/07-webview-plugin-worker.md` | web-view/H5/플러그인/Worker/미니프로그램 간 이동/CPRF |
| `references/08-casebook.md` | 돌파구 찾기, 실제 사례의 공통점 확인 |
| `references/09-checklists.md` | 정보 수집/인터페이스/클라우드 개발/결제/개인정보 다섯 가지 체크리스트 |
| `references/10-automation.md` | AST/오염/LLM/동적 auth matrix/난독화 해제 |
| `references/11-reporting.md` | 보고서 구조 및 SRC 반려 사유 |
| `references/12-sources.md` | 공식 문서/도구/연구 출처 |

## 6. 완료 자체 점검

- [ ] AppID, 패키지 SHA-256, 언패킹 도구 및 품질 점수가 `manifest.json`에 기록되었다.
- [ ] 인터페이스 목록이 `insert_assets(type=endpoint)`로 등록되었고, 각 항목에 출처가 포함되었다.
- [ ] 키가 `record_fact`/`save_evidence`로 기록되었으며, 값은 마스킹되었다.
- [ ] 클라우드 환경/함수/컬렉션이 등록되고 규칙이 평가되었다.
- [ ] 고가치 페이지(로그인/결제/주문/주소/회원/업로드)가 커버되었다.
- [ ] 권한 우회 매트릭스가 최소한 다음을 커버한다: 토큰 없음, 빈 토큰, A→B, 일반→관리자, 만료/위조 토큰.
- [ ] 각 finding에는 소스 코드 라인/요청 응답/재현 명령/영향/수정이 있으며, high/critical은 `evidence_check`를 통과했다.
- [ ] 패키지 내 안전하지 않은 파일명/언패킹 `partial` 등의 제한 사항이 보고서에 명시되었다.
