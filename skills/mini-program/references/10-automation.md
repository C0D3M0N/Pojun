# 10 · 자동화 감사

## 파이프라인

```
수집(메인 패키지+모든 분할 패키지) → 보안 추출/디컴파일 → 품질 게이트
→ 정적 추출(라우트/인터페이스/키/클라우드 환경/서명/web-view/플러그인)
→ AST/테인트 → LLM 의미 검토(샤딩, 증거 우선)
→ 동적 auth matrix → 수동 검토 → 증거/보고서
```

## 정적 추출 규칙

```python
PATTERNS = {
  "url":        r"https?://[^\s\"'<>]+",
  "api_path":   r"[\"'](/[a-zA-Z0-9_\-/{}.:]+)[\"']",
  "wx_request": r"wx\.(?:request|uploadFile|downloadFile|connectSocket)\s*\(\s*\{[^}]*url\s*:\s*[\"']([^\"']+)",
  "cloud_fn":   r"wx\.cloud\.callFunction\s*\(\s*\{[^}]*name\s*:\s*[\"']([^\"']+)",
  "cloud_env":  r"env\s*:\s*[\"']([a-zA-Z0-9\-]+)[\"']",
  "secret":     r"(?i)(appsecret|accesskey|secretkey|api[_-]?key|mch[_-]?key|aes[_-]?key|private[_-]?key)\s*[:=]\s*[\"'][^\"']{8,}",
  "jwt":        r"eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+",
  "sign":       r"(?i)(sign|signature|hmac|md5|sha1|sha256)\s*[:=]",
}
```

- 키 엔트로피 검사(Shannon ≥4.0 및 길이 ≥20)와 컨텍스트 판단.
- API 추출은 문자열 연결, 템플릿 문자열, 상수 폴딩을 처리해야 하며, 순수 정규식만으로는 미탐이 발생한다.
- 래퍼 계층: `request.js/http.js/api.js`의 `request.get('/api')`, `request({url})`.
- `baseURL/apiHost/globalData.baseUrl/config.js` 상수는 별도로 추출한 뒤 경로와 연결한다.

## AST / 테인트

- `@babel/parser` + `@babel/traverse`(또는 acorn/esprima)로 `app-service.js`를 파싱한다.
- Source: `options.query`, `event.detail`, `wx.getStorageSync`, `wx.getUserProfile`, `this.data`.
- Sink: `wx.request`, `wx.uploadFile`, `wx.cloud.callFunction`, `web-view src`, `wx.navigateTo`, `wx.setStorage`, `eval`.
- 관찰 포인트: url 연결, data가 source에서 직접 유입되는지, sign이 전체 파라미터를 포함하는지, token 하드코딩.
- 페이지 라우팅: `Page({onLoad(options)})`의 options가 sink로 흐르는지(CPRF 단서).

## LLM 계층화

- 스크립트 전수 스캔으로 규칙 커버리지를 보장하고, LLM은 의미론적 재검토/오탐 필터링/컨텍스트 연관만 수행한다.
- 분할은 파일/함수 단위로 하며, 각 분할은 JSON을 출력한다: `{file,line,type,confidence,evidence,missing_evidence}`.
- 증거 우선: 요청/응답/코드 줄 번호가 없으면 confirmed로 보지 않는다; `hypothesis/confirmed/rejected/blocked`를 구분한다.
- PII/키가 포함된 코드를 외부 LLM에 보내지 말고, 로컬 모델 또는 마스킹을 우선한다.

## 동적 auth matrix

- `app.json`에서 라우트를 추출하고 CDP/자동화로 페이지별 방문하며 모든 요청을 기록한다.
- 각 요청마다 4가지 상태: 자격 증명 없음, 실제 ID+빈 token, 실제 ID+가짜 token, 무작위 ID.
- 응답 분류: 인증 누락, 수평적 권한 상승, 수직적 권한 상승, 테넌트 간 접근, 404, 공개 리소스.
- 도구: Burp AuthMatrix/Authz, mitmproxy 스크립트, Playwright/CDP.

## 서명 복원 흐름

1. 디컴파일된 JS에서 `sign/signature/hmac/md5/sha`, `CryptoJS`, `encrypt`를 검색한다.
2. 서명 함수 정의를 찾는다: 매개변수 목록, 정렬, 연결, 타임스탬프, 난수, 키.
3. 감산 검증: 매개변수 하나를 삭제했을 때 서명이 여전히 허용되는지 확인하고, body를 바꾸고 재계산하지 않았을 때 통과하는지 본다.
4. 로컬에서 Python/Node로 서명을 재현하고 실제 요청과 비교한다.
5. 패킷 수정 후 재전송: 비즈니스 매개변수 수정 → 서명 재계산 → 전송.
6. 기록: 알고리즘, 매개변수 순서, 키 출처(하드코딩/API 전달), 타임스탬프 허용 창.

## 난독화 해제

| 도구 | 적용 대상 | 라이선스 | 주의 |
|---|---|---|---|
| webcrack | obfuscator.io, webpack/browserify | MIT | 격리 환경 |
| synchrony | javascript-obfuscator | GPL | 구버전은 실패할 수 있음 |
| restringer | obfuscator.io | MIT | 일부 모듈 eval |
| decode-js | jsjiami v6/v7, sojson | GPL | eval을 수행하므로 입력은 순수 난독화 코드여야 함 |
| Babel AST 자체 개발 | 문자열 배열/상수 폴딩 | — | 가장 제어 가능 |

원칙: 난독화 해제는 신뢰할 수 없는 코드를 실행하므로 네트워크와 자격 증명이 없는 컨테이너에서 실행해야 한다; 원본 파일을 보존한다; 산출물에는 “기계 복원”이라고 표시한다.

## 난독화 탐지

```python
obf = bool(re.search(r'_0x[0-9a-f]{4,6}', js)) and (
    'while (!![])' in js or 'debugger' in js or
    'constructor("return this")' in js
)
```

## 강화/신규 템플릿

- `__wxCodeSpace__`/`batchAddCompiledTemplate`: 기존 WXML 도구는 실패하거나 자리표시자로 남음; `partial`로 표시하고 동적 분석을 우선.
- JSVMP/WASM/SM4: 정적 복원은 제한적; 동적 Hook/LLM 보조; 보고서에 강화 등급 표기.
- `.wasm.br`: brotli 압축 해제; wabt/Ghidra/wasmtime 분석.
