# 01 · 정보 수집 및 패키지 확보·언패킹

## 패키지 확보 경로

### Windows WeChat 3.x```
C:\Users\<user>\Documents\WeChat Files\Applet\<appid>\<version>\
  __APP__.wxapkg        # 메인 패키지
  __FULL__.wxapkg       # 전체 패키지 (일부 캐시에 존재)
  __SUBCONTEXT__.wxapkg # 서브 컨텍스트
  _pages_xxx_.wxapkg    # 서브 패키지
  plugin.wxapkg         # 플러그인
```
- 일반적으로 `V1MMWX`로 암호화되며, 폴더명이 곧 AppID입니다.
- `publicLib`/`publicTestLib`는 기본 라이브러리이며, 비즈니스 코드가 아닙니다.

### Windows 위챗 4.x(Radium)
```
C:\Users\<user>\AppData\Roaming\Tencent\xwechat\radium\users\<hash>\applet\packages\<appid>\<version>\
C:\Users\<user>\AppData\Roaming\Tencent\xwechat\radium\Applet\packages\<appid>\<version>\
C:\Users\<user>\AppData\Roaming\Tencent\WeChat\radium\Applet\packages\<appid>\<version>\
```
- `xwechat_files`는 채팅 파일 디렉터리이며 일반적으로 wxapkg를 포함하지 않습니다.
- 여전히 일반적으로 `V1MMWX`입니다. 서브패키지는 필요할 때 다운로드되며, **한 번도 진입하지 않은 페이지는 디스크에 저장되지 않습니다** — 테스트 전에 먼저 사용자에게 대상 페이지를 모두 순회하도록 하세요.
- 두 radium 경로 모두 존재할 수 있으므로 재귀적으로 스캔해야 합니다.

### macOS
```
~/Library/Containers/com.tencent.xinWeChat/Data/.wxapplet/packages/<appid>/<version>/__APP__.wxapkg  # 3.x
~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/radium/users/<hash>/applet/packages/<appid>/<version>/  # 4.x
~/Library/Containers/com.tencent.xinWeChat/Data/Documents/app_data/radium/Applet/packages/<appid>/<version>/
```
- 3.8.0+는 대부분 평문입니다. <3.8.0은 AES-ECB + 말미 `WAPkgEncryptedTagForMac`이며, Frida로 key를 추출해야 합니다. 4.x는 파일 헤더를 확인하세요.

### Android
```
/data/data/com.tencent.mm/MicroMsg/<hash>/appbrand/pkg/*.wxapkg
/data/data/com.tencent.mm/MicroMsg/appbrand/pkg/general/*.wxapkg
/data/user/999/com.tencent.mm/MicroMsg/<hash>/appbrand/pkg/
```
- root/root 에뮬레이터가 필요합니다. 패키지명은 대부분 숫자이며 AppID가 아닙니다. 일반적으로 평문입니다.

### iOS
```
/var/mobile/Containers/Data/Application/<UUID>/Library/WechatPrivate/<hash>/WeApp/LocalCache/release/<appid>/<n>.wxapkg
```
- 탈옥이 필요합니다. 폴더명이 곧 AppID입니다. 일반적으로 평문입니다.

### 개발자 도구
“아무 미니프로그램이나 열면 평문 wxapkg가 있다”는 안정적인 경로는 존재하지 않습니다. `WeappFileSystem`은 런타임 파일 시스템이고, `WeappVendor`는 프레임워크 코드입니다.

## AppID

- 형식은 `wx` + 16자리 소문자 16진수입니다.
- PC/macOS/iOS: `packages/<appid>/<version>` 폴더명입니다.
- Android: 패키지명은 AppID가 아닙니다. "추가 정보"/패킷 캡처/설정 연결로 확인하십시오.
- **`wxid_...`는 위챗 계정이며 AppID가 아닙니다**; 잘못 입력하면 깨진 문자만 나옵니다.

## 패키지 형식(평문)

```
0xBE + u32 info1 + u32 indexLen + u32 bodyLen + 0xED + u32 fileCount
+ entries(nameLen + name + offset + size) + data
```
호환:
- `indexLen`에 4B fileCount가 포함되거나 포함되지 않을 수 있음 → `14+indexLen+bodyLen` 또는 `18+indexLen+bodyLen`.
- offset은 절대값이거나 데이터 영역 기준 상대값일 수 있음; 첫 파일 offset으로 판단.
- 데이터 영역은 겹칠 수 있음; 연속이라고 가정하지 말 것.
- 파일명은 `/`로 시작할 수 있으며 `__plugin__/`, `plugin-private://`를 포함할 수 있음.

## V1MMWX 복호화

```python
key = PBKDF2-HMAC-SHA1(appid, b"saltiest", 1000, 32)
head = AES-256-CBC-decrypt(key, IV=b"the iv: 16 bytes", data[6:1030])[:1023]
xor = ord(appid[-2])
plain = head + bytes(b ^ xor for b in data[1030:])
```
복호화 후 `plain[0]==0xBE`, `plain[13]==0xED`, 길이 일관성을 검증합니다.

## 언패킹 도구 단계

1. **자체 개발 안전 추출**: `scripts/wxapkg_safe.py`——인덱스 사전 검증, `../`/절대 경로/UNC/NUL 거부, 안전 추출. 디컴파일 실패해도 JS/JSON은 감사 가능.
2. **wedecode** (설치된 경우): 4.x/서브패키지 지원 최고, WXML 바인딩 보존.
3. **unveilr** (`UNVEILR_DIR` 설정 시): WXML 품질 교차 검증.
4. **KillWxapkg** (최후 수단): 빠름, MIT; 그러나 WXML이 `{{}}/wx:if/wx:for`를 잃을 수 있고 실패해도 exit 0일 수 있으므로 산출물을 반드시 확인.

## 품질 게이트

- `app.json/app-config.json` 파싱 가능, `pages` 비어 있지 않음.
- WXML 비어 있지 않은 비율, 바인딩 비율(`{{`), 플레이스홀더 비율.
- JS 비어 있지 않은 비율, `Page({data:{}})` 플레이스홀더 비율.
- `batchAddCompiledTemplate`/`__wxCodeSpace__` 감지 → `partial`.
- 품질이 `partial`일 때 WXML 로직이 누락될 수 있으므로 동적 검증으로 보완 우선.

## 흔한 실패 원인

| 현상 | 원인 |
|---|---|
| 깨진 문자로 풀림/첫 마커 오류 | AppID 오류(wxid 사용/대소문자 오류) |
| 파일을 하나도 찾지 못함 | `-in`에 AppID 디렉터리가 아닌 버전 디렉터리를 전달(KillWxapkg는 재귀하지 않음) |
| 파일 수가 0 | 인덱스 길이 변형/offset 기준 비호환 |
| 경로 탐색 경고 | 패키지 내 파일명에 `../` 포함(신뢰할 수 없는 패키지) |
| WXML 빈 껍데기 | 새 템플릿/도구 복원 능력 부족/서브패키지 미다운로드 |
| 플러그인 설정 유실 | 일부 도구가 `plugins`를 삭제하므로 `app-config.json` 또는 플러그인 패키지에서 복구 필요 |