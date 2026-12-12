# 03 · 로그인 상태와 권한 초과

## 표준 로그인 흐름

```
미니 프로그램                          개발자 서버                      위챗 서버
  | wx.login() -> code(5min, 일회용) |                                |
  | ---- code --------------------> |                                |
  |                                | GET /sns/jscode2session        |
  |                                | appid+secret+js_code+grant_type|
  |                                | -----------------------------> |
  |                                | <---- openid, session_key, unionid
  |                                | 사용자 정의 token 생성 (openid 바인딩) |
  | <---- token ------------------- |                                |
  | storage에 저장, 이후 요청에 token 포함     |                                |
```

- `code`는 5분 동안 유효하며 일회성입니다; `code2Session`은 반드시 서버에서 호출해야 합니다.
- `session_key`는 오픈 데이터 AES 키이며 **클라이언트에 내려보내면 안 됩니다**; 유출되면 `encryptedData/iv`와 함께 전화번호 등을 복호화할 수 있습니다.
- `unionid`는 동일 오픈 플랫폼의 여러 앱을 연결하는 데 사용됩니다; 유출되면 앱 간 연관이 가능합니다.
- 사용자 정의 로그인 상태: 무작위 token에 openid + 만료 시간을 바인딩합니다; openid/unionid를 token으로 사용하지 마세요; URL에 넣지 마세요.

## 휴대폰 번호 빠른 검증

새 흐름:
1. `<button open-type="getPhoneNumber">` 콜백에서 `e.detail.code`를 받습니다(5분, 일회성).
2. 서버에서 `POST https://api.weixin.qq.com/wxa/business/getuserphonenumber?access_token=...`, body `{"code":"..."}`.
3. `phone_info.phoneNumber / purePhoneNumber / countryCode / watermark`를 반환합니다.
4. 서버에서 `watermark.appid`를 검증한 후 바인딩합니다.

이전 흐름: `encryptedData + iv + session_key`, AES-128-CBC/PKCS#7:
```
aeskey = Base64_Decode(session_key)
iv     = Base64_Decode(iv)
plain  = AES-128-CBC-Decrypt(aeskey, iv, Base64_Decode(encryptedData))
```
복호화 후 `watermark.appid`를 검증합니다.

테스트 포인트:
- 요청/응답에 `session_key`/`sessionKey`/`sk`가 나타남 → 고위험; 복호화/재암호화 가능 여부 검증.
- 바인딩 인터페이스가 클라이언트의 `phoneNumber`만 신뢰하는지; 두 번째 전화번호/타인 전화번호로 변경.
- `code` 재사용 가능 여부; 서버가 한 번만 소비하는지; appid 검증 여부.
- 프론트엔드 복호화 여부, 프론트엔드에 AES key 내장 여부.
- 전화번호 변경 시 기존 번호 검증 생략 여부.
- 전화번호를 로그인/인증 자격 증명으로 사용하는지.

## 비인가/권한 초과 매트릭스（민감 인터페이스마다 최소 10개 상태）

| # | 신분/자격 증명 | 목적 |
|---|---|---|
| 1 | 토큰 없음 | 비인가 |
| 2 | 빈 token / `Bearer ` / `null` | 인증 빈값 우회 |
| 3 | 만료된 token | 만료 검증 |
| 4 | A의 token + A의 리소스 | 정상 기준선 |
| 5 | A의 token + B의 리소스 ID | 수평적 권한 초과 |
| 6 | B의 token + A의 리소스 ID | 양방향 검증 |
| 7 | 일반 사용자 token + 관리자 인터페이스 | 수직적 권한 초과 |
| 8 | 위조/변조 token（alg none, 약한 키, kid/jku） | 토큰 위조 |
| 9 | token 파라미터 삭제/파라미터명 변경/메서드 변경/Content-Type 변경 | 인증 우회 |
| 10 | 이전 요청/이전 code/이전 서명 재전송 | 재전송 |

보충:
- `userId/openid/unionid/member_id/uid/customerId/phone` 치환.
- `role/isAdmin/vip/level/status` 클라이언트가 제어 가능한 비트.
- `X-WX-OPENID`/`X-WX-UNIONID`/`X-Forwarded-For`가 백엔드에서 오용되는지.
- token이 URL/Referer/로그에 존재; 로그아웃 시 무효화; 다중 클라이언트 동시 접속.
- GraphQL: `node(id:)`, `viewer`, `me`, 대량 조회, introspection.
- 대량/내보내기: `pageSize` 확대, `export`, `download`, `listAll`.

## 계정 탈취의 일반 경로

1. session_key 유출 → `encryptedData` 복호화 → 전화번호 변경 → 재암호화 후 재전송.
2. 전화번호 바인딩이 클라이언트만 신뢰 → 요청의 `phoneNumber` 직접 변경.
3. 인증 코드 에코/브루트포스 가능/삭제 가능/재사용 가능.
4. 전화번호 변경 시 기존 전화번호 검증 불필요.
5. 프론트엔드에서 token 서명（SecretKey 하드코딩）→ 임의의 userId/openid 위조.
6. 응답 패킷 `code=0`/`false→true`를 백엔드가 신뢰.

## JWT 점검

- header/payload를 디코딩하고 `alg`, `exp`, `aud`, `iss`를 확인한다.
- `alg:none`, 약한 HMAC 키, `kid` 주입, `jku/x5u`.
- 서버 측에서 디코딩만 하고 검증하지 않는지; token이 URL에 있는지.
- 만료된 token이 여전히 사용 가능한지; 로그아웃 후 무효화되는지.

## 세션 관리

- 로그아웃 후 이전 token으로 여전히 접근할 수 있는지.
- 여러 기기에서 동시 로그인 시 상호 강제 로그아웃되는지.
- token 엔트로피/예측 가능성.
- 세션 고정/동시 로그인.