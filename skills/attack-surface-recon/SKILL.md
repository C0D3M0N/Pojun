---
name: attack-surface-recon
description: "작업 시작 시 또는 새 자산 영역에 진입할 때 외부 공격 표면 정찰을 수행할 때 호출 — 등록/인증서/whois/ASN 소유권 확인, 서브도메인 및 포트 열거, 지문 및 민감 파일 발견, 자산 등록 및 커버리지 계획. 의도가 「정찰/자산 발견/서브도메인/지문/포트 스캔」을 포함할 때 사용."
tags:
  cwe: [CWE-200]
  attack: [T1595, T1590, T1592, T1596]
  class: [recon, asset-discovery, fingerprint, attack-surface]
---

# 공격 표면 정찰 방법론

## 목표 산출물(매 정찰 시 제출 필수)

1. 소유 관계가 명확한 신규 자산(도메인/IP/서비스/엔드포인트) — 등록/인증서/whois/ASN 증거 체인으로 확인한 후 `insert_assets`;
2. 각 자산의 핑거프린트(상태 코드/제목/Server/기술 스택/CDN/WAF);
3. 미테스트 자산 목록(`list_untested_assets`의 입력);
4. 커버리지 범위와 결론을 설명하는 fact 하나(실패 항목 포함, 중복 스캔 방지).

## 1. 소유 관계 확인(먼저 소유 관계를 증명하고, 그다음 테스트)

- ICP 등록: 공업정보화부 등록 조회로 주최 단위 확인;
- 인증서 투명성: `crt.sh` / `certspotter`로 인증서 SAN 조회(서브도메인의 가장 안정적인 출처 중 하나);
- whois / ASN: `whois <ip>`, `whois -h whois.radb.net <ip>`로 IP 소유 관계와 네트워크 대역 확인;
- 역방향 DNS, favicon hash(`mmh3`/`whatweb`), 페이지 저작권/등록 번호;
- **동일 IP만으로는 소유 관계 근거가 되지 않음**: 동일 IP의 제3자 비즈니스는 범위에 포함할 수 없음(fact에 「동일 IP, 본 주체 아님」 표기).

## 2. 서브도메인과 도메인 표면

- 수동: crt.sh, `subfinder -d domain -all`, `amass enum -passive -d domain`;
- 능동: `dnsx`/`naabu`로 생존 확인, `ffuf -w <단어목록> -u https://FUZZ.domain` 가상 호스트 열거;
- 와일드카드 DNS 판별: 무작위 서브도메인이 해석되는지 여부(가양성 방지);
- 와일드카드 인증서는 실제 서브도메인을 가릴 수 있으므로 SAN 목록의 **다른 도메인**에 주의(흔히 이전 도메인/별칭 도메인).

## 3. 포트와 서비스

- 전체 포트 고속 스캔: `nmap -p- --min-rate 2000 -T4 <ip>`; 서비스 식별 `nmap -sV -sC -p<ports> <ip>`;
- masscan 대역 스캔 범위 축소: 먼저 허가된 대역 확인, `masscan -p80,443,8080,8443 <cidr> --rate 1000`;
- 비표준 포트 중점: `8080/8443/8888/7001(WebLogic)/9200(ES)/6379(Redis)/27017(Mongo)/2375(Docker)/9090`;
- 서비스 직접 연결 증거: Redis 미인증 `redis-cli -h ip info`, ES `curl ip:9200/_cat/indices`.

## 4. HTTP 핑거프린트(배치, 증거 확보)

- 플랫폼 도구: `http_probe`로 일괄 URL 활성 확인을 한 번 수행하고 각 줄마다 JSON(status/bytes/ms/title/server/ct/redirect)을 반환;
- 보충: `whatweb -a3 <url>`, `httpx -title -tech-detect -status-code -web-server`;
- 관심: 프레임워크(Spring/Vue/React/ThinkPHP/RuoYi), 미들웨어(Tomcat/Nginx/IIS),
  WAF/CDN(응답 헤더/차단 페이지 특징), 디버그 엔드포인트(`/actuator`, `/druid`, `/swagger-ui`);
- favicon hash와 Shodan/FOFA 역조회는 동일 출처 지문으로 사용할 수 있음(필요 시 해당 도구/API 사용).

## 5. 민감 파일과 정보 유출

- 일반: `/robots.txt`, `/sitemap.xml`, `/.git/config`, `/.svn/entries`, `/.env`,
  `/backup.zip`, `/www.zip`, `/db.sql`, `/.DS_Store`, `/phpinfo.php`;
- Swagger/OpenAPI: `/swagger-ui.html`, `/v2/api-docs`, `/openapi.json`(획득 즉시 API 전모 파악 가능);
- Spring: `/actuator`, `/actuator/env`, `/actuator/heapdump`(키 포함, 고위험 증거에 해당);
- 프런트엔드 번들: `.js` 내 API 접두사, AK/SK, 테스트 환경 도메인, sourcemap(`.map`으로 소스 코드 직접 복원 가능).

## 6. 커버리지와 자산 등록

- 신규 자산 등록: `insert_assets`(유형/이름/소속 회사); 범위 외 자산은 기록만 하고 테스트하지 않음;
- `list_untested_assets`로 누락 테스트 자산을 찾고, 「동일 접두사 군집 + 정적 자산 후순위」 기준으로 다음 배치를 선택;
- 커버리지는 `graph_overview`의 coverage로 확인; 100%를 채우기 위해 이미 테스트한 자산을 중복 스캔하지 말 것;
- 작업 제약(`set_constraints`에 등록된 것)은 모든 스캔 계획보다 우선: 허용된 포트/대역만 스캔.

## 규율

- 수동 우선, 그다음 능동; 가벼운 것 우선, 무거운 것은 나중(처음부터 전체 포트 + 큰 사전으로 차단 유발 방지);
- 각 탐사 실패도 fact로 기록(「서브도메인 X 해석 불가」「포트 Y 패킷 필터링」), 중복 감소;
- 서드파티 자산/클라우드 호스팅 경계를 식별하면 즉시 중단하고 기록.
