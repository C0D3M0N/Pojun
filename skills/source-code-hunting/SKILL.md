---
name: source-code-hunting
description: "대상 소스 코드/리포지토리(화이트박스 또는 유출된 소스 코드)로 코드 감사를 수행할 때 사용 — 위험 sink 탐지, 프레임워크 패턴 식별, git 이력 탐색, 의존성 CVE, semgrep/gitleaks 사용법 및 코드에서 악용 가능성까지의 검증 경로."
tags:
  cwe: [CWE-89, CWE-78, CWE-502, CWE-22, CWE-798, CWE-287]
  attack: [T1552.001, T1213]
  class: [whitebox, code-audit, sast, secrets]
---

# 소스 코드 감사 방법론

## 먼저 세 가지를 수행하라 (한 줄씩 읽는 것보다 10배 빠르다)

1. **저장소 전체 개요 파악**: 언어/프레임워크/엔트리 파일/라우트 테이블/의존성 목록（pom.xml/package.json/go.mod/requirements.txt）;
2. **비밀 찾기**: `gitleaks detect --source . -v`, `semgrep --config p/secrets`; `.env`/설정/하드코딩된 AK;
3. **git 이력**: `git log --oneline --all | head -50`, `git log -p -- .env` (삭제한 뒤 다시 커밋한 키도 여전히 이력에 남아 있다).

## sink 기반 감사(위험 함수에서 역으로 입력을 찾기)

| 유형 | 언어 | sink 키워드 |
|---|---|---|
| SQLi | Java/PHP/Py/Go | `Statement.execute*`, `${}` 결합, `db.Raw`, `cursor.execute(f"` |
| 명령 주입 | 전체 | `Runtime.exec`, `ProcessBuilder`, `os.system`, `subprocess(...,shell=True)`, `exec.Command("sh","-c"` |
| 역직렬화 | Java | `ObjectInputStream`, `readObject`, Fastjson `JSON.parse*`, `XStream` |
| SSRF | 전체 | `http.Get(req.Param`, `requests.get(`, `urllib`, `new URL(input)` |
| 파일 | 전체 | `../` 결합, `os.path.join(base, user)`, `FileInputStream(user)`, `sendFile` |
| 템플릿 주입 | Java/Py | `Template.process`, `render_template_string`, `new Template(input)` |
| 권한 우회 | 전체 | 요청 id로 직접 DB 조회(소유자 검증 없음), `findById(param)` 후 현재 사용자와 비교하지 않음 |

## 프레임워크 패턴(국내에서 흔함)

- RuoYi: `@PreAuthorize` 누락, `/common/download?fileName=`(경로 순회), `gen` 모듈 SQL 인젝션;
- Spring Boot: `@RequestMapping` 와일드카드, Actuator 노출, SpEL 인젝션 지점(`#{...}`);
- ThinkPHP: `input()`이 `whereRaw`로 직접 전달, `invokeFunction`, 다국어 `lang` 파라미터 LFI;
- JeecgBoot: `/jmreport/*`, Freemarker 템플릿 인젝션, `queryTableData` SQL;
- Laravel: `unserialize`, `.env` 노출, `Debugbar`;
- Django: `raw()`/`extra()`, `mark_safe`, `DEBUG=True`.

## 코드에서 익스플로잇 가능성까지

1. 진입점 도달 가능 여부 확인(라우팅/인증 필터가 막는지);
2. 파라미터 제어 가능 여부 확인(누가 전달하는지, 검증이 있는지);
3. 로컬에서 서비스를 띄워 검증하거나 운영 환경과 동일한 요청 구성(`http_probe`/curl로 실제 대상 공격);
4. 코드 수준 증거 + 실제 응답 = 높은 신뢰도; 코드 추론만 있으면 → 최대 medium이며 「코드 감사, 미검증」 명시.

## semgrep / 의존성

- `semgrep --config auto .`로 빠르게 물량을 확보하고, high confidence 항목 위주로 확인;
- 의존성: `mvn dependency:tree`/`npm audit`/`gosum` + `search_vulns`로 버전 매칭;
- 의존성 매칭도 동일하게 동작 검증 필요(버전 매칭 ≠ 취약점).

## 출력

- 각 후보 지점마다 fact를 작성: 파일:행 번호, sink, 입력 출처, 도달 가능 여부, 검증 상태;
- 확인 후 report_finding의 evidence에 코드 스니펫 + 실제 요청 응답 첨부;
- 수정 제안은 함수 수준까지 구체화(매개변수화/화이트리스트/인코딩).
