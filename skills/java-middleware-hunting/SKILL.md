---
name: java-middleware-hunting
description: "Java 미들웨어/프레임워크 특화(Shiro/Fastjson/Log4j/Spring/Nacos/WebLogic/Jenkins/Confluence). 지문이 Java 스택을 보여주고, 컴포넌트 CVE를 판단해야 하며, 역직렬화/Actuator 표면을 찾거나 어떤 체인을 먼저 공격할지 결정할 때 호출합니다."
tags:
  cwe: [CWE-502, CWE-94, CWE-306]
  attack: [T1190, T1059]
  class: [java, middleware, deserialization, cve]
---

# Java 미들웨어 집중 점검

## 핑거프린트 먼저, 버전 다음, 동작 다음

1. **핑거프린트**: `Server`/`X-Powered-By`, 오류 페이지, Cookie(`rememberMe`), 정적 리소스 버전,
   favicon hash, Actuator/로그인 페이지 저작권.
2. **컴포넌트와 버전**: Shiro, Fastjson, Log4j2, Spring Boot, Tomcat, WebLogic, Nacos,
   XXL-JOB, Jenkins, Confluence, GitLab.
3. **CVE 절차**: `search_vulns` → `get_vuln` → `get_poc` → 동작 검증;
   버전 구간, backport, KEV 판정은 모두 `component-vuln-intel`을 참고하며, 이 페이지에서는 반복하지 않음.
4. **동작 검증**: 먼저 OOB(DNS/HTTP), 그다음 무해한 에코(echo 표식); 버전 일치만으로는 취약점으로 보지 않음.

## 빈출 공격면과 검증 순서

| 공격면 | 먼저 할 일 | 통과 기준 |
|---|---|---|
| Shiro | `rememberMe=deleteMe` 응답 확인 | Cookie가 Shiro에서 처리됨 + OOB/에코 |
| Fastjson | `@type` 탐지 + OOB | OOB 적중/버전 재현 가능 |
| Log4j2 | header/파라미터/UA에 JNDI 주입 | 자체 OOB에서 요청 수신 |
| Actuator | `/actuator/env`, `/actuator/heapdump` | 익명으로 실제 설정 읽기 가능 |
| Nacos | `/nacos/v1/auth/users` 등 | 익명으로 사용자/설정 반환 |
| WebLogic | 콘솔 + T3 핸드셰이크 | 버전 + 동작 검증 |
| Jenkins | 스크립트 콘솔/CLI | 무해한 `println` 에코 |
| Confluence | `/rest/api/`, `/setup/` | 버전/플러그인 동작 검증 |

## 오탐

- WAF가 일괄 403/200 로그인 페이지를 반환 → 먼저 경로/인코딩을 바꿔 실제 진입점인지 확인;
- 버전 번호가 보이지만 벤더가 이미 backport한 경우 → 반드시 동작 검증;
- heapdump/env 안의 자격 증명은 출처와 사용 가능성(로그인/API 호출 가능 여부)을 기록해야 하며, 문자열만 붙여 넣는 것은 영향으로 치지 않음.

## 보고 기준

컴포넌트 + 버전 + CVE/설정 + 검증 방식(OOB/에코/양방향 트래픽) + 영향 + 수정 버전/설정.
KEV 적중은 “실제 공격 중”으로 표시; 버전만 일치하는 경우 medium + “동작 미검증”으로 기재.
