# JS 리버싱을 활용한 API 발굴 가이드

> 사이트 진입 시 필수 단계는 `dig-scope` §4.1 참고: **`/api/` path만 추출하지 말 것**. salt, 암호문 id 공개키, hidden/admin 라우트, 하드코딩된 데모 계정이 있으면 목록에 넣고, 없으면 「없음」이라고 씁니다. 데모 계정은 열쇠로 쓰는 것이지 로그인 폼 사전이 아닙니다.

## 사용 시나리오

- 페이지 인터페이스에 암호화된 파라미터가 있어 curl로 직접 재전송할 수 없음
- 프론트엔드 JS에서 숨겨진 API 인터페이스를 발견해야 함
- 임의 요청을 구성하기 위해 서명/token 생성 로직을 이해해야 함
- 라우트 테이블의 hidden/admin, webpack 비동기 chunk, 하드코딩된 데모 번호/테스트 테넌트

---

## 프로세스 1: 인터페이스 발견

### 1. 네트워크 요청 확인

js-reverse MCP 도구 사용(브라우저에서 대상 페이지를 이미 연 경우):

```
작업: list_network_requests()
필터: resourceTypes=["xhr", "fetch"]
주의: 사용자 데이터를 포함한 인터페이스(/user/, /api/, /order/, /account/)
```

### 2. JS 소스 코드에서 인터페이스 일괄 추출

```javascript
// evaluate_script에서 실행하여 페이지의 모든 XHR 경로 추출
() => {
  const scripts = Array.from(document.querySelectorAll('script[src]'))
    .map(s => s.src);
  return scripts;
}
```

```bash
# 모든 JS 파일 다운로드 후 API 경로 grep
for url in $(cat js_files.txt); do
  curl -s "$url" | grep -oP '"(/api/[^"]+)"' | tr -d '"'
done | sort -u > discovered_apis.txt

# 키워드 검색
grep -E "(userId|uid|token|sign|order|payment)" discovered_apis.txt
```

### 3. search_in_sources로 검색하기

```
search_in_sources("userId")          // 사용자 ID 관련 API 찾기
search_in_sources("/api/")           // 모든 API 경로 찾기
search_in_sources("Authorization")   // token 설정 위치 찾기
search_in_sources("signature")       // 서명 파라미터 찾기
```

---

## 절차 2: 암호화 파라미터 분석

요청에 `sign`/`_token`/`x-sign` 등의 암호화 파라미터가 있는 경우에 적용됩니다.

### Step 1: XHR 중단점 위치 파악

```
1. break_on_xhr("/api/target-endpoint")
2. 페이지에서 해당 작업 트리거
3. 실행 일시 중지 후: get_paused_info()
4. 호출 스택을 확인해 암호화 파라미터를 설정하는 함수를 찾으세요
```

### Step 2: 호출 스택 분석

```
get_paused_info() 반환 예시:
  Frame 0: setRequestHeader (XMLHttpRequest)
  Frame 1: signRequest (utils.js:342)     ← 여기를 주목하세요
  Frame 2: sendApiRequest (api.js:89)
  Frame 3: onClick (page.js:234)
```

Frame 1을 찾아 소스 코드를 읽습니다:

```
get_script_source(url="utils.js", startLine=335, endLine=355)
```

### Step 3: 서명 로직 추출

일반적인 서명 알고리즘 패턴:

```javascript
// 패턴 1: 파라미터 정렬 + MD5
function signRequest(params) {
  const sorted = Object.keys(params).sort().map(k => `${k}=${params[k]}`).join('&');
  return md5(sorted + SECRET_KEY);
}

// 패턴 2: timestamp + nonce + HMAC
function sign(data) {
  const ts = Date.now();
  const nonce = Math.random().toString(36).substr(2);
  return hmacSha256(ts + nonce + JSON.stringify(data), APP_SECRET);
}

// 패턴 3: 고정 salt 연결
const sign = md5(userId + ':' + timestamp + ':' + SALT);
```

### Step 4: 브라우저에서 서명 함수 실행

```javascript
// evaluate_script로 페이지 내 서명 함수를 직접 호출
() => {
  // 함수가 전역 스코프에 있는 경우
  return window.signRequest({userId: "victim_id", action: "getInfo"});
}
```

### Step 5: Python으로 서명 재현

```python
import hashlib
import hmac
import time
import random
import string

# MD5 서명 재현
def sign_request(params: dict, secret_key: str) -> str:
    sorted_str = '&'.join(f"{k}={params[k]}" for k in sorted(params.keys()))
    return hashlib.md5((sorted_str + secret_key).encode()).hexdigest()

# HMAC-SHA256 서명 재현
def sign_hmac(data: str, app_secret: str) -> str:
    ts = str(int(time.time() * 1000))
    nonce = ''.join(random.choices(string.ascii_lowercase, k=8))
    msg = ts + nonce + data
    return hmac.new(app_secret.encode(), msg.encode(), hashlib.sha256).hexdigest()

# 검증: Python 결과는 브라우저 JS 실행 결과와 일치해야 합니다
```

---

## 흐름 3: 숨겨진 인터페이스 발견

### Webpack chunk에서 추출

```bash
# chunk 파일 찾기
curl -s "https://target.com" | grep -oP 'chunk\.[a-z0-9]+\.js'

# 모든 chunk 다운로드
for chunk in $(curl -s "https://target.com" | grep -oP '"/static/js/[^"]+\.js"' | tr -d '"'); do
  curl -s "https://target.com$chunk" >> all_js.txt
done

# 경로 추출
grep -oP '"(/[a-z]+){1,5}"' all_js.txt | sort -u | grep -v node_modules
```

### 라우트 설정에서 추출

```bash
# Vue/React 라우팅 설정
grep -oP 'path:\s*["\x27][^"'\'']+' all_js.txt
grep -oP '"route":\s*["\x27][^"'\'']+' all_js.txt

# Axios 기본 URL
grep -oP 'baseURL:\s*["\x27][^"'\'']+' all_js.txt
grep -oP 'BASE_API\s*=\s*["\x27][^"'\'']+' all_js.txt
```

---

## 절차 4: API 파라미터 열거

인터페이스를 발견한 후 파라미터를 열거하여 권한 초과/인젝션 지점을 찾습니다:

```python
import requests

# 발견된 인터페이스를 하나씩 테스트
discovered_apis = [
    "/api/v1/user/info",
    "/api/v1/order/list",
    "/api/v2/account/profile",
]

session = requests.Session()
session.headers.update({"Authorization": "Bearer YOUR_TOKEN"})

for api in discovered_apis:
    r = session.get(f"https://target.com{api}")
    print(f"[{r.status_code}] {api} - {len(r.text)} bytes")
    if r.status_code == 200:
        # 응답의 ID 필드를 기록하여 이후 권한 우회 테스트에 사용
        data = r.json()
        print(f"  응답 필드: {list(data.keys()) if isinstance(data, dict) else 'array'}")
```
