# 05 · 위챗 오픈 기능 남용

| 기능 | 핵심 인터페이스/파라미터 | 악용 방식 | 테스트 포인트 | 증거 |
|---|---|---|---|---|
| 미니프로그램 코드 | `wxacode.getUnlimited`: `scene`(≤32), `page`, `check_path`, `env_version` | `scene/page`에 SQL/NoSQL/URL 주입; `check_path:false`로 미배포 페이지 열기; `env_version:develop/trial`로 테스트 버전 열기 | 서버 측이 사용자 입력을 결합하는지; `page` 화이트리스트; `env_version`이 클라이언트에서 제어 가능한지 | 생성된 코드/요청, 열린 페이지 |
| URL Link | `urllink.generate`: `path`, `query`, `expire_*`, `env_version` | 오픈 리다이렉트, 피싱, 장기 링크, 할당량 남용 | 대상 페이지가 `query`를 신뢰하는지; 임의 path; 만료 기간이 너무 긴지 | 링크, 랜딩 페이지, 요청 |
| URL Scheme | `generatescheme`: `jump_wxa.path/query`, `expire_*` | scheme 하이재킹, 피싱, 테스트 버전 진입점 | `env_version` 제어 가능 여부; 출처 검증 | scheme, 실행 결과 |
| Short Link | `shortlink.generate`: `page_url`, `is_permanent` | 영구 단축 링크 피싱, 도메인 검사 우회 | 임의 page_url; 영구 여부 | 단축 링크, 랜딩 페이지 |
| 구독 메시지 | `subscribeMessage.send`: `touser`, `template_id`, `page`, `data` | 임의 openid로 메시지 전송, `page` 피싱, 템플릿 데이터 주입, 중복 구독 | `touser`가 현재 사용자로 제한되는지; `page` 화이트리스트; 데이터 이스케이프 | 전송 요청, 수신 스크린샷 |
| 고객 서비스 메시지 | `customerServiceMessage.send`: `touser`, `msgtype`, `miniprogrampage.pagepath` | 고객 서비스 사칭, 피싱 페이지, 괴롭힘 | `touser` 제어 가능 여부; `pagepath` 제어 가능 여부; 48시간 윈도우 | 전송 요청, 메시지 스크린샷 |
| 위챗 페이 | `requestPayment`, 주문 생성/콜백/환불/배송 | 금액/수량 변조, 콜백 위조, 리플레이, 환불 초과, 0원 구매 | 서버가 DB 가격으로 재계산하는지; 콜백 서명 검증; 환불 누계 검증; 상태 머신 | 주문 상세, 결제 파라미터, 콜백 로그 |
| 배송 정보 | `uploadShippingInfo`, `notifyConfirmReceive`, `setMsgJumpPath` | 허위 배송, 주문 소유권 변조, 물류 정보 주입 | 주문 소유권; 타인 주문 배송; 물류 운송장 번호 | 요청, 주문 상태 |
| 콘텐츠 안전 | `msgSecCheck`, `mediaCheckAsync` | 검사 우회, 할당량 남용 | 인코딩/분할/이미지 변형; 프런트엔드에서만 호출 | 요청, 검사 결과 |
| 공유/모멘트 | `onShareAppMessage`, `onShareTimeline`, `shareTicket` | 파라미터 주입, CPRF, 그룹 정보 유출 | `path` 파라미터를 신뢰하는지; `shareTicket` 복호화 과도 수집 | 공유 경로, 피해자 상태 |
| 미니프로그램 간 이동 | `navigateToMiniProgram`, `openEmbeddedMiniProgram`: `appId/path/extraData/envVersion` | 임의 appId/path 피싱, extraData 신뢰, 테스트 버전 | 사용자 제어 가능한 appId/path; envVersion; 대상 페이지의 extraData 신뢰 | 이동 요청, 랜딩 페이지 |
| 위챗 운동 | `wx.getWeRunData` | 걸음 수 위조, 과도한 프라이버시 수집 | 서버 측 복호화; watermark 검증 | 복호화 결과 |
| 생체 인증 | `wx.startSoterAuthentication` | challenge 리플레이, 결과 위조 | challenge 일회성; 서버 측 서명 검증 | 요청, 인증 결과 |

## 미니프로그램 코드/URL Link 발급 체인

1. 백엔드 발급 인터페이스(`getUnlimited`/`urllink.generate`의 래퍼)를 찾는다.
2. `page/path/query/scene`이 사용자 입력에서 오는지 관찰한다.
3. 자체 테스트 값을 구성한다(실제 SQL을 주입하지 않고; `test123` 같은 무해한 표식을 사용).
4. 생성된 코드/링크를 열어 랜딩 페이지가 파라미터를 신뢰 입력으로 처리하는지 확인한다(리다이렉트, 조회, 렌더링).
5. `check_path:false`, `env_version:develop/trial`로 미배포/테스트 버전 페이지를 열 수 있는지 테스트한다.
6. `expire_type/time`을 장기/영구로 설정할 수 있는지 테스트한다.

## 결제 체크리스트

- [ ] 주문 가격이 서버 측 데이터베이스에서 오며 클라이언트에서 오지 않는지.
- [ ] 상품 ID/수량/가격/쿠폰의 일관성.
- [ ] 금액 단위(분/위안), 음수/0/소수/매우 큰 수, 통화.
- [ ] 주문 소유권 openid; 타인 주문을 결제할 수 없는지; `out_trade_no`를 변경할 수 없는지.
- [ ] `prepay_id`가 appid/mchid/openid에 바인딩되는지; `requestPayment` 파라미터 서명이 올바른지.
- [ ] 콜백 서명 검증(`Wechatpay-Signature` + 플랫폼 인증서/공개키), 타임스탬프 윈도우, `Wechatpay-Serial`, APIv3 키 복호화.
- [ ] 콜백에서 `mchid/appid/out_trade_no/amount.total/payer.openid` 검증.
- [ ] `return_code=SUCCESS`를 유일한 근거로 받아들이지 않는지; 클라이언트의 “결제 성공”을 받아들이지 않는지.
- [ ] 환불: 권한, 금액≤실결제액, 누계≤실결제액, 원결제 수단으로 반환, 콜백 서명 검증, 상태 머신, 동시성.
- [ ] 배송: 주문 소유권, 물류 운송장 번호, 가상 배송, `notifyConfirmReceive`.
- [ ] 대사: 일일 정산서, 이상 주문, 중복 결제, 누락 주문.

## 구독/고객센터 메시지 점검

- `touser`가 현재 사용자만 될 수 있는지.
- `page`가 화이트리스트인지.
- 템플릿 데이터가 이스케이프되는지(피싱 문구 방지).
- 빈도 제어/중복 제거가 있는지.
- 고객센터 메시지의 `pagepath`가 제어 가능한지(외부/피싱 페이지를 가리킬 수 있음).
- 48시간 창/세션 상태가 우회되는지.
