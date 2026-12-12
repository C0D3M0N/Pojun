# 07 · web-view / 플러그인 / Worker / 미니프로그램 간 이동

## web-view

- 백엔드에 구성된 비즈니스 도메인만 로드 가능; HTTPS만 가능하며 IP/localhost 불가.
- 리스크:
  - `src`가 사용자 입력/API 응답으로 제어됨 → 오픈 리다이렉트/피싱; 초기 도메인이 합법적이더라도 H5 내부에서 외부 도메인으로 302 이동하는 경우 WeChat이 차단하거나 허용할 수 있으므로 실측 필요.
  - H5 자체 XSS → JSSDK(`wx.miniProgram.navigateTo`, `postMessage`, `getEnv`) 호출 가능, 미니프로그램 페이지 이동/데이터 전달에 영향.
  - `postMessage` 데이터 미검증 → 미니프로그램이 H5 데이터를 신뢰 입력으로 처리(`token`, `userId`, `redirect`).
  - Cookie/localStorage 공유 범위, 종료 시 정리.
- 테스트: 자체 H5/테스트 도메인 사용; `src` 파라미터 구성; H5에서 `console.log`로 실행 증명; `bindmessage` 처리 로직 확인.

## 플러그인

- 플러그인은 서드파티 미니 프로그램이며, 프레임워크는 능동적으로 전달하지 않는 한 데이터 격리를 보장합니다.
- 위험: 플러그인 제공자가 침해되었거나 악의적으로 업데이트됨; 플러그인 페이지가 사용자 정보를 수집함; 플러그인이 호출하는 API 권한이 과도함; 플러그인 버전이 고정되지 않음; 플러그인 기능 페이지(결제/배송지/인보이스)의 파라미터 변조.
- 테스트: `plugin.json`, `requirePlugin`, 플러그인 AppID/버전을 정리; 플러그인 페이지의 입력 파라미터 확인; 플러그인이 민감 데이터를 회신하는지 확인; 플러그인 CVE/공지 확인.

## Worker

- `wx.createWorker`는 독립 스레드로 UI를 조작할 수 없습니다; 여전히 미니 프로그램 샌드박스 안에 있습니다; `postMessage`를 사용할 수 있습니다.
- 위험은 주로 CPU/메모리 남용, 키/알고리즘을 worker에 두는 것(여전히 리버싱 가능), worker 스크립트 변조(재패키징 필요)입니다.
- 흔한 취약점 지점은 아니며, 테스트는 주로 안정성/리소스에 중점을 둡니다.

## 미니 프로그램 간 이동

- `wx.navigateToMiniProgram({appId, path, extraData, envVersion})`; `wx.openEmbeddedMiniProgram`; `wx.navigateBackMiniProgram`.
- 위험: `appId/path`가 사용자 제어 → 피싱/테스트 버전으로 이동; 대상 페이지가 `extraData`를 신뢰 → 파라미터 주입/권한 상승; `envVersion: 'develop'/'trial'`로 미출시 버전을 엽니다.
- 테스트: `appId`를 직접 만든 테스트 미니 프로그램으로 변경; `path` 변경; `extraData` 주입; 대상 페이지 동작 관찰.

## CPRF(페이지 간/미니 프로그램 간 요청 위조)

- 원리: 페이지 `onLoad(options)`가 매개변수를 받고, 로컬에 이미 로그인된 token/openid와 결합하여 자동으로 요청을 보냄; 공격자는 공유 경로/미니프로그램 코드를 구성하여 피해자가 로그인 상태에서 열도록 하고, 한 번의 요청을 완료하게 함.
- 테스트:
  1. 자신의 두 계정 사용; 계정 A 정상 로그인.
  2. `path?action=...&id=...` 형태의 공유 경로/미니프로그램 코드 구성.
  3. 계정 B가 연 뒤 계정 A의 상태가 변하는지 확인(읽기 전용/롤백 가능 작업만 수행).
  4. 증거: 피해자 계정 상태 변화 + 요청 로그; 이용 조건(링크를 열어야 함) 설명.
- 오탐: 사용자 확인 필요; 상태 변경 없음; token 자동 포함 안 됨.

## 페이지 라우팅 매개변수 감사

- `app-config.json`/`app.json`에서 모든 페이지를 추출.
- `onLoad(options)`, `options.xxx`, `decodeURIComponent`, `navigateTo`, `redirectTo`, `switchTab` 검색.
- 매개변수가 다음으로 직접 들어가는지 확인:
  - `wx.request`의 URL/data/header
  - `web-view src`
  - `wx.navigateToMiniProgram`의 appId/path
  - `wx.setStorage`/`eval`
- 고가치 매개변수: `redirect`, `url`, `path`, `id`, `userId`, `openid`, `token`, `action`, `type`.