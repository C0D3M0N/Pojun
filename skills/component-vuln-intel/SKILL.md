---
name: component-vuln-intel
description: "컴포넌트 지문이나 버전 번호를 확보했고, 알려진 CVE 존재 여부를 판단해야 하거나 PoC를 찾거나 공격할 가치가 있는지 결정할 때 호출 — 플랫폼 내장 취약점 인텔리전스(search_vulns/get_vuln/get_poc/scan_with_nuclei)의 표준 사용법과 버전 범위 판정, 오탐 회피. 의도가 「알려진 취약점/CVE/버전 매칭/PoC」와 관련될 때 사용."
tags:
  cwe: [CWE-1104, CWE-1395, CWE-1035]
  attack: [T1190, T1203]
  class: [vuln-intel, cve, fingerprint, exploit-selection]
---

# 컴포넌트 취약점 정보(플랫폼 내장 기능을 사용하고, 기억에 의존해 CVE를 보고하지 말 것)

## 왜 머리 대신 도구를 쓰는가

모델 기억 속 CVE 버전 범위는 자주 잘못 기억되거나 오래된 정보로 남습니다. 플랫폼 인텔리전스 저장소(NVD + CISA KEV + GHSA + PoC 집계)
가 유일하게 신뢰할 수 있는 출처입니다: **먼저 `search_vulns`를 호출하고, 그다음 공격 여부를 결정하세요**.

## 표준 절차

1. **정확한 지문 확보**: 컴포넌트 이름 + 정확한 버전(`Server: nginx/1.18.0`, `X-Powered-By`,
   `/actuator/info`, favicon, 정적 리소스 hash, 오류 페이지 버전 번호). 버전을 확실히 모르면 먼저 확실히 파악할 방법을 찾으세요;
2. `search_vulns` 조회: CVE, CVSS, KEV(실제 공격 중 이용), `version_in_range` 세 가지 상태를 반환합니다;
3. `get_vuln`으로 상세 정보와 영향 범위 설명을 확인하고, `get_poc`로 공개 PoC / 익스플로잇 링크를 찾으세요;
4. 적중 후 **반드시 동작 검증을 수행해야 합니다**: `scan_with_nuclei` 또는 수동 구성 요청으로 응답 특징을 확보해야만 취약점으로 인정됩니다;
5. `report_finding` 시 명시하세요: 컴포넌트+버전, CVE 번호, 검증 방식, 실제 응답 증거.

## 버전 범위 판정의 세 가지 함정

- **배포판 backport**: RedHat/Debian은 패치를 구 버전 번호로 되돌려 적용하므로, 버전 일치 ≠ 취약점 존재;
  증거에는 반드시 「동작 검증」이 포함되어야 하며, 순수 버전 번호만으로는 플랫폼의 기계적 검증 게이트에서 반려됩니다;
- **버전 번호 불신**: 많은 제품이 버전 번호를 바꾸거나 숨깁니다(`Server: nginx` 버전 없음, `X-Powered-By: PHP`);
  이때는 동작 기반으로만 테스트하세요(엔드포인트 존재 여부, 오류 특성);
- `version_in_range`가 「영향 가능」을 반환할 때: fact에 「버전 영향 가능, 동작 미검증」을 표기하고,
  검증 투입 여부를 결정하세요; 바로 취약점으로 보고하지 마세요.

## nuclei의 올바른 사용법

- 먼저 템플릿 커버리지를 확인하세요: `nuclei -t <일치하는 템플릿/태그> -u <url> -severity high,critical -stats`;
- 플랫폼 도구 `scan_with_nuclei`는 명령을 구성하고 트래픽을 남깁니다. 직접 실행할 때는 결과를 파일로 저장한 뒤 `save_evidence`를 사용하세요;
- 플랫폼에 아웃바운드 프록시가 설정된 경우 수동 `nuclei` 명령에는 항상 `-proxy "$EGRESS_PROXY"`를 추가하세요. `scan_with_nuclei`는 자동으로 포함하므로 중복 추가하지 마세요.
- 템플릿 매칭 ≠ 취약점: 요청/응답이 실제로 트리거되는지 확인하세요(일부 템플릿은 버전 banner만 매칭);
- 고위험 템플릿(예: RCE)은 대상에 대한 권한이 있고 비즈니스에 영향을 주지 않는지 먼저 확인한 후 실행하세요.

## PoC 사용 규율

- 공개 PoC에는 종종 리버스 연결/파일 쓰기 동작이 포함됩니다. 먼저 코드를 읽고 대상에 손상을 주지 않는지 확인하세요(rm 없음/암호화 없음/대량 처리 없음);
- OOB가 필요하면 플랫폼 콜백 리스너(`listener_start` 또는 interactsh)로 증거를 남기세요;
- 익스플로잇 실패도 fact로 기록하세요(어느 단계에서 실패했는지, 오류 특징). 다른 사람이 다시 시도하는 일을 피하세요.

## 고빈도 컴포넌트 우선순위 표(먼저 확인할 것)

- 웹 컨테이너/프레임워크: Tomcat, WebLogic, Spring(Boot), Struts2, ThinkPHP, 루오이(RuoYi), JeecgBoot;
- 미들웨어/리버스 프록시: Nginx, Apache, IIS, Kong, Nacos, Consul;
- 운영 영역: Jenkins, GitLab, Zabbix, Grafana, Kibana, Druid, Actuator;
- 컴포넌트: Fastjson, Log4j2, Shiro, XXL-JOB, RabbitMQ, Redis, Elasticsearch, MinIO;
- 사무/OA: Seeyon, Weaver, Tongda, Landray(중국 SRC 고빈도).

## 보고 기준

- 제목에 「컴포넌트+버전+CVE+영향」을 명확히 작성하세요; 증거에는 요청/응답 또는 nuclei 출력을 포함하세요;
- KEV 매칭은 「야생 익스플로잇」을 특별히 표시하세요;
- 실제 영향을 확인할 수 없는 버전 매칭: medium + 「버전 매칭, 동작 미검증」, 그리고 재검증 단계를 제시하세요.
