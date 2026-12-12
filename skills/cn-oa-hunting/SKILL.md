---
name: cn-oa-hunting
description: "중국산 OA/ERP/리포트 특화(Zhiyuan, Weaver, Tongda, Landray, RuoYi, JeecgBoot, Yonyou, Kingdee, FanRuan, Sangfor, Hikvision/Dahua). 핑거프린트가 이 제품들과 일치하고 비인가/업로드/역직렬화 공격면을 판단해야 할 때 호출합니다."
tags:
  cwe: [CWE-306, CWE-434, CWE-502, CWE-89]
  attack: [T1190, T1059]
  class: [cn, oa, erp, middleware]
---

# 국산 OA/ERP/리포트 특별편

## 일반 절차

1. **핑거프린트**: 로그인 페이지 저작권/정적 리소스/경로 접두사(`/seeyon/`, `/wui/`, `/general/`,
   `/ekp/`, `/jeecg-boot/`, `/webroot/decision`); 제품과 버전을 기록.
2. **미인증 공격면**: 로그인/회원가입/비밀번호 찾기/API/파일 다운로드/업로드/예약 작업/리포트.
3. **버전 매칭**: `search_vulns`로 벤더/제품/CVE 조회; 국산 제품은 NVD 커버리지가 불완전하므로
   벤더 공지 + 동작 검증을 기준으로 함. CVE 절차 세부 사항은 `component-vuln-intel` 참조.
4. **동작 검증**: 미인증 데이터, 업로드 파싱, SQL 불리언/시간, 역직렬화 OOB;
   각 유형은 최소 요청부터 시작한 뒤 응답에 따라 확장.
5. **증거**: 요청/응답, 계정 역할, 시간, 파일 해시; 업로드는 고유 marker가 있는 테스트 파일 사용.

## 제품 빠른 확인(이 진입점부터 확인)

| 제품 | 일반적인 진입점 | 우선 검증 |
|---|---|---|
| Seeyon | `/seeyon/`、`/seeyon/rest/`、`ajax.do` | 미인증 인터페이스, 업로드 |
| 판웨이 | `/wui/`、`/weaver/`、`/mobile/plugin/` | 미인가, 파일 읽기/업로드 |
| 퉁다 | `/general/`、`/ispirit/`、`/module/upload` | 로그인 우회, 업로드 |
| 란링 | `/ekp/`、`/ekp/sys/`、`/ekp/interface/` | SSRF, 업로드, 미인가 |
| 뤄이 | `/prod-api/`、`/druid/`、`/tool/gen` | Druid, 인터페이스 미인가 |
| JeecgBoot | `/jeecg-boot/`、`/jmreport/`、`/sys/common/upload` | SQLi, 업로드, 비인가 |
| 용유 | `/nc/`、`/portal/`、`/nccloud/` | 비인가, 역직렬화 |
| 킹디 | `/eas/`、`/k3cloud/`、`/KDService/` | 비인가, 업로드 |
| 판루안 | `/webroot/decision/`、`/ReportServer` | 비인가 시스템 정보/템플릿 |
| 상포 | `/por/login_psw.csp`、`/cgi-bin/` | 버전 CVE, 로그인 표면 |
| 하이크비전/다후아 | `/ISAPI/`、`/cgi-bin/` | 미인증 장치 정보/스냅샷 |

## 오탐

- 경로 200이지만 통합 로그인 페이지/게이트웨이 페이지 반환 → 인가되지 않은 접근이 아님;
- 버전 번호는 보이지만 이미 핫픽스됨 → 동작 검증;
- 업로드는 성공했지만 접근 불가/파싱 불가 → RCE 아님;
- 역직렬화에서 DNS 콜백만 있고 명령/파일 영향 없음 → OOB 증거를 기록하고 RCE로 바로 기재하지 않음.

## 보고 기준

제품 + 버전 + 진입점 + 검증 방식(미인가 응답/업로드 표시/SQL 차이/OOB) + 영향 + 수정
(버전 업그레이드/인터페이스 비활성화/네트워크 격리). 중국 국내 SRC 보고서에는 재현 가능한 curl과 계정 역할을 첨부.
