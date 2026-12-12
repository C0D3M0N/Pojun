# 프런트엔드 정적 산출물의 HTTP 계약

내장 프런트엔드(`server/webui/dist`, `web/out`에서 복사됨)는
`server/webui_handler.go`에서 제공된다. 이 파일은 해당 핸들러의 동작 계약이다: 변경하기 전에 먼저
여기를 보고, 변경한 뒤에는 여기와 `server/webui_handler_test.go`를 함께 갱신하라.

## 1. 네임스페이스

하나의 요청 경로는 하나의 네임스페이스에만 속하며, 판정은 `classifyWebuiPath`에 집중되어 있다:

| 경로 | 네임스페이스 | 동작 |
|---|---|---|
| `/`, `/login/`, `/system/agents/chain`(확장자 없음) | 문서 | 내보낸 HTML과 일치하면 제공; 일치하지 않으면 404 페이지 반환 |
| `*.html` | 문서 | 정확히 일치해야 함; 301을 하지 않음(`/x/index.html` → `./x/` 방지) |
| `/_next/*`, `/__next.*` | 에셋 | 반드시 정확히 일치해야 함 |
| 그 밖의 확장자가 있는 경로(`.js` `.css` `.txt` `.ico` `.woff2` `.map` …) | 에셋 | 반드시 정확히 일치해야 함 |
| `/_pojun_build.txt` | 아이덴티티 | 가상 파일, §3 참고 |

**왜인가**: 문서는 “하나의 페이지로 폴백”할 수 있지만, 에셋은 그럴 수 없다. 역사적으로 매칭되지 않은 모든 경로(더 이상 존재하지 않는 `_next/static` 아래의 chunk, `dashboard/index.txt` 같은 RSC 페이로드 포함)가
200 루트 HTML로 반환되어, 404 의미가 사라지고 `text/javascript`가 `text/html`로 바뀌며,
브라우저에 1년간 캐시될 수 있었다.

## 2. 캐시와 상태 코드

| 상황 | 상태 | Cache-Control | 기타 |
|---|---|---|---|
| `_next/static/**` 실제 파일 | 200 | `public, max-age=31536000, immutable` | `ETag`; Next는 파일명을 콘텐츠 주소 지정 방식으로 사용 |
| 기타 자산 히트 | 200 | `no-cache` | `ETag`, Range/304 지원 |
| 자산 미스 | **404** | `no-store` | `text/plain`, **절대 HTML을 반환하지 않음** |
| 문서 히트 | 200 | `no-cache` | `Vary: Accept`, `ETag`, build meta 주입 |
| 문서 미스 | **404** | `no-store` | 내보낸 `404.html` 본문을 반환 |
| `/_pojun_build.txt` | 200 | `no-cache` | `text/plain`, `ETag`, `If-None-Match` → 304 |
| GET/HEAD 이외 | **405** | `no-store` | `Allow: GET, HEAD` |

모든 응답에는 `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`,
`Referrer-Policy: no-referrer`가 포함됩니다(이전에는 `/api`에만 있었지만 문서에서는 사이트 전체에 적용된다고 주장했습니다).

Content-Type은 확장자 표에서 명시적으로 지정합니다(`text/javascript`, `text/css`, `font/woff2`
등). `mime.TypeByExtension`을 사용하지 않습니다: Windows는 레지스트리를 읽기 때문에 동일한 바이너리가 서로 다른 호스트에서 `.js`에 서로 다른 MIME을 부여합니다.

## 3. 빌드 아이덴티티

- 출처: 내장된 `dist`의 전체 파일을 `relpath \0 content \0`(경로 정렬) 기준으로
  sha256 계산하고, 앞 16자리 16진수를 취한다. **동일한 산출물은 항상 같고, 한 바이트만 바뀌어도 달라진다**.
- 노출 지점:
  - 내보낸 모든 HTML의 `<head>` 뒤에
    `<meta name="pojun-build" content="<16 hex>">`를 주입한다;
  - `GET /_pojun_build.txt` → 순수 텍스트 16자리 (제품명 없음, 인증 없이 읽을 수 있음, 검수 및
    살아 있는 페이지 자체 점검용);
  - `GET /api/version` (인증) → `{"service","version","web_build"}`.
- 클라이언트는 `^[0-9a-f]{16}$`만 허용한다; 유효하지 않으면 "판정 불가"로 보고 세대 기반의
  모든 자동 동작을 비활성화한다 (구 서버가 HTML을 build.txt로 반환할 때 영구적인 오탐이 발생하는 것을 방지).

## 4. 프런트엔드와의 관계

`web/src/lib/build-policy.ts`와 두 개의 guard(`components/runtime/`)는 이 계약에 따라 동작한다:
페이지 시작 시 meta를 읽어 자신의 세대로 삼고, mount / bfcache `pageshow` / `focus` /
가시 상태일 때 60초마다 `/_pojun_build.txt`를 가져와 비교한다. "연결 페이지 + 저장되지 않은 초안 없음 + 페이지를 막 연
15초 이내"인 경우에만 자동으로 한 번 다시 로드한다(30초 쿨다운 + 지터), 그 외의 경우에는 상시 배너를 표시해 사용자가 클릭하게 한다.

## 5. 동작 변경 사항(업그레이드 시 유의)

| 경로 | 기존 동작 | 새 동작 |
|---|---|---|
| `/_next/static/chunks/<존재하지 않음>.js` | 200 `text/html` + 1년 immutable | 404 `text/plain` + `no-store` |
| 임의의 알 수 없는 딥링크(`/no-such-route/`) | 200 첫 페이지 | 404 페이지(`404.html` 본문, 상태 코드 404) |
| `dashboard/index.txt` 등 RSC 페이로드 누락 | 200 HTML | 404 `text/plain` |
| `GET /api`(정확히) | 301 → `/api/` | API로 바로 진입(401/404) |
| `/404/`, `/_not-found/` | 200 | 200(내보낸 페이지 본문이 여전히 존재하며 Next 동작과 일치) |

### 폴백 스위치

`POJUN_WEBUI_SHELL_FALLBACK=1`: **오직** 문서 네임스페이스의 미스만 셸로 폴백하게 하고
(200 + `no-cache`), 자산 네임스페이스는 404를 유지한다. 엄격한 404로 인해 예기치 않은 딥링크 문제가 발생할 때
비상용으로 사용하며, 한 릴리스 주기 후 삭제한다. "누락된 chunk가 200 HTML로 반환되는" 동작을 되살리지는 않는다.

## 6. 인수 테스트 매트릭스

```bash
B=localhost:8787
curl -sI  $B/_next/static/chunks/nonexistent.js   # 404, text/plain, no-store, 无 immutable
curl -sI  $B/_next/static/chunks/<当前存在的>.js    # 200, text/javascript, immutable
curl -sI  $B/                                     # 200, text/html, no-cache, 含 meta pojun-build
curl -sI  $B/no-such-route/                       # 404, text/html(404 页), no-store
curl -sI  $B/api                                  # 401（不再是 301/200 HTML）
curl -s   $B/_pojun_build.txt                     # 16 位 hex；带 If-None-Match → 304
curl -s   -H "Authorization: Bearer <token>" $B/api/version   # version + web_build 一致
```

이 매트릭스를 스크립트(또는 CI 단계)로 작성하면 매번 교체 후 한 명령으로 인수 검증할 수 있다. 이 저장소에는 해당 스크립트가 내장되어 있지 않다.
