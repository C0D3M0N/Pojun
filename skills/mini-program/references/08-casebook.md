# 08 · 사례 라이브러리(비식별화)

| # | 사례 | 유형 | 핵심 수법 | 재사용 포인트 |
|---|---|---|---|---|
| 1 | 특정 교육용 미니프로그램 | 인가 없음 + 관리자 비밀번호 유출 | 디컴파일하여 `user/getUserInfoByUsername` 발견; `username/school` 구성으로 관리자 MD5 비밀번호를 바로 획득; 이어서 `loginByUsernameAndPassword`로 로그인 | 라우팅 명명 `xxxByUsername/ByPhone/ById`는 인가 누락 고빈도 지점 |
| 2 | 동일 | 인증 우회 + 로직 | `token` 매개변수 삭제로 우회; 응답 `code=0`으로 로그인; Cookie `NetId` 순회 | 인증 매개변수 삭제, 응답 패킷 변조, Cookie 매개변수 권한 우회 |
| 3 | 동일 | 임의 비밀번호 재설정 + AppSecret 유출 | 비밀번호 변경 시 검증 코드 우회 가능; `%%`로 오류를 유발해 appid/secret 반사 출력 | 오류 반사 출력, 검증 코드 로직 |
| 4 | 특정 공익 SRC의 네 개 미니프로그램 | 정보 유출/프런트엔드 우회/권한 초과 | `phone/mobilePhone`을 비우면 전체 주문 반환; 응답 `code=0`, `false→true`로 백오피스 진입; `member_id` 순회로 배송지 조회 | 빈 매개변수 퍼지 조회, 응답 변조, `member_id` IDOR |
| 5 | 특정 미니프로그램 임의 사용자 로그인 | session_key 유출 | `encryptedData/iv/sessionKey` 캡처; AES 복호화로 `phoneNumber` 수정; 재암호화 후 재전송; 인터페이스로 사용자 정보 조회 | `sessionKey`가 요청에 나타나면 고위험; AES-128-CBC/PKCS#7 |
| 6 | 특정 sign 암호화 미니프로그램 | 서명 리버싱 + 계정 탈취 + IDOR | 뺄셈으로 sign 매개변수 확정; 디컴파일로 HMAC-MD5 발견; Python 재현; sessionKey 변경으로 타인 로그인; `addressId` 순회로 주문 조회 | 서명 알고리즘 리버싱, 매개변수 정렬, URL 디코딩 |
| 7 | 특정 클라우드 개발 미니프로그램 | 클라우드 데이터베이스 권한 초과 | 디컴파일에서 `wx.cloud.database().collection("checkUser").where({userId})` 확인; 재패키징하여 쿼리 변경; `inotifywait`로 캐시 패키지 교체 | 클라우드 DB 프런트엔드 직접 조회, 재패키징/패키지 교체 |
| 8 | 특정 크라우드테스트 미니프로그램 | 미인가 우회 접근 | 응답 헤더 `Access-Control-Allow-Origin`에서 다른 도메인 발견; 405 페이지 고객센터 QQ; 특정 성 IP만 가능함을 확인; IP 변경 후 H5 테스트 페이지 진입 | 응답 헤더/고객센터/지역 제한 우회 |
| 9 | 특정 대학원 입시 미니프로그램 | 하드코딩 키 + IDOR + 유료 결제 우회 | 클라우드 스토리지 SecretKey, SMS key; `GET /certifications/:uid`로 타인 이름/학교 조회; `PUT /certifications/:id`로 덮어쓰기; 로컬 캐시로 VIP 판별 | 클라우드 스토리지 키, RESTful IDOR, 클라이언트 측 권한 판단 |
| 10 | 특정 대학 출석 체크 미니프로그램 | 클라이언트 키로 token 위조 | 교사/학생 공용 API 기반; 프런트엔드 SecretKey로 임의 학번 token 서명 가능; 대리 출석/휴가 위조 | 공용 API 기반, 클라이언트 token 서명 || 11 | 특정 이커머스 미니프로그램 | 결제 금액 변조 | 클라이언트가 `total_fee` 전송; 서버가 재계산하지 않음; 0.01위안으로 주문 성공 | 서버 측 가격 계산, 주문 금액 일관성 |
| 12 | 특정 콘텐츠 미니프로그램 | 구독 메시지 남용 | `touser`가 임의 openid 가능; `page` 제어 가능; 테스트 계정에 피싱 페이지 전송 | `touser/page` 허용 목록, 빈도 제어 |

## 공통 패턴

- 진입점은 "정상 페이지 + 정상 요청"에 있고, 취약점은 "파라미터"와 "백엔드 신뢰"에 있다.
- 고빈도 파라미터: `xxxByUserId/ByPhone/ByUsername`, `member_id`, `addressId`, `orderId`, `uid`, `openid`, `role`, `status`.
- 고빈도 근본 원인:
  - 프런트엔드에서 숨긴 버튼을 인증으로 간주
  - 응답 패킷을 권한으로 간주
  - 클라이언트가 가격 계산/VIP 판별
  - 클라우드 함수가 로그인만 검증
  - DB 규칙 `read:true`
  - 키 하드코딩
- 고빈도 증거: A/B 두 계정, 응답 차이, 주문 금액 비교, session_key 복호화, 클라우드 함수가 타인 데이터 반환.

## 빠른 돌파 지점

1. `ByUserId/ByPhone/ByUsername/ByOpenId` 라우트를 검색한다.
2. 클라이언트가 제어 가능한 `role/isAdmin/vip/level/status` 필드를 검색한다.
3. `session_key/sessionKey/encryptedData/iv`를 검색한다.
4. `appsecret/mch_key/aesKey/iv/privateKey`를 검색한다.
5. `cloud.callFunction` 함수명, 특히 `admin/delete/export/listAll`을 검색한다.
6. `collection(` 컬렉션명을 `read:true` 규칙과 함께 검색한다.
7. `getPhoneNumber` 바인딩 로직을 검색한다.
8. `sign/hmac/md5/sha` 서명 함수를 검색한다.
9. `web-view src`와 `navigateToMiniProgram`을 검색한다.
10. `check_path/env_version/trial/develop`를 검색한다.
