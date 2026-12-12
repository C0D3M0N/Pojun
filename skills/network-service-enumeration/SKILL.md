---
name: network-service-enumeration
description: "포트/내부망 호스트가 나타난 후 서비스를 하나씩 열거할 때 호출 — FTP/SSH/SMB/LDAP/Kerberos/MSSQL/MySQL/Redis/Mongo/ES/Docker/K8s/RDP/WinRM의 지문, 익명/기본 자격 증명 및 읽기 가능 표면 판별 기준."
tags:
  cwe: [CWE-306, CWE-521, CWE-284, CWE-1392]
  attack: [T1046, T1078, T1110, T1021]
  class: [network, service-enumeration, smb, ldap, database, lateral]
---

# 네트워크 서비스 열거

포트/내부 네트워크 호스트를 확보한 후, 서비스별로 「무엇을 읽을 수 있는지, 어떤 자격으로 사용할 수 있는지, 다음 단계로 어디까지 갈 수 있는지」를 항목별로 확인한다.

## 0. 먼저 서비스 표면을 파악한다

```bash
nmap -sV -sC -Pn -p- --min-rate 2000 <host> -oN nmap_full.txt
nmap -sV -Pn -p 21,22,25,53,80,88,139,389,443,445,636,1433,1521,2375,2379,3306,3389,5432,5900,5985,6379,8080,8443,9200,10250,27017 <host>
nmap -sU -Pn --top-ports 50 <host>
```

우선 본다: banner/버전, 익명 접근, 기본 자격 증명, 인증 없는 관리 인터페이스, 읽을 수 있는 공유/데이터베이스, 실행 가능한 API.
각 항목을 fact로 기록한다: host:port / 서비스 / 버전 / 인증 방식 / 읽은 객체 / 명령 출력.

## 1. 서비스 매트릭스

| 서비스 | 포트 | 먼저 시도 | 표면 열림 판정 기준 |
|---|---|---|---|
| FTP | 21 | `ftp <host>` → anonymous | 익명 디렉터리 나열/다운로드; banner 버전 |
| SSH | 22 | `ssh -v`로 auth methods 확인; `nxc ssh` | 비밀번호/키로 로그인 가능; 버전은 단서일 뿐 |
| SMTP | 25/465/587 | `VRFY`/`EXPN`/`RCPT TO` | 사용자 열거; 오픈 릴레이 |
| DNS | 53 | `dig AXFR @host`, `dnsrecon` | 영역 전송 성공; 재귀/캐시 포이즈닝 표면 |
| SMB | 139/445 | `nxc smb --shares --users` | 널 세션/guest 공유 나열; 읽기/쓰기 가능 공유 |
| LDAP | 389/636 | `ldapsearch -x -H ldap://host -s base` | 익명/빈 자격 증명으로 namingContexts, 사용자 읽기 |
| Kerberos | 88 | `nxc kerberos`, `GetNPUsers` | 도메인 사용자/사전 인증 없는 계정 열거 가능 |
| MSSQL | 1433 | `nxc mssql -u sa -p ''` | sa/약한 비밀번호 로그인; `xp_cmdshell` 사용 가능 |
| MySQL | 3306 | `mysql -h host -u root` | root 빈/약한 비밀번호; `FILE`/`sys_exec` 표면 |
| PostgreSQL | 5432 | `psql -h host -U postgres` | 약한 비밀번호/trust; `COPY PROGRAM` 표면 |
| Redis | 6379 | `redis-cli -h host INFO` | 인증 없이 읽기/쓰기; `CONFIG GET dir` |
| MongoDB | 27017 | `mongosh mongodb://host` | 인증 없이 DB/컬렉션 나열 |
| Elasticsearch | 9200 | `curl host:9200/_cat/indices` | 인증 없이 인덱스/문서 읽기 |
| Docker API | 2375/2376 | `curl host:2375/version` | 컨테이너/이미지 나열/exec |
| K8s API | 6443 | `/version`, `/api/v1/namespaces` | 익명/SA token으로 리소스 나열 가능 |
| Kubelet | 10250 | `/pods`, `/metrics` | 익명으로 pod 나열 |
| etcd | 2379 | `/v2/keys`, `etcdctl` | 인증 없이 keys 읽기 |
| IPMI | 623/UDP | `ipmitool -I lanplus -H host -U ADMIN -P ADMIN chassis status` | 기본 자격 증명; SOL/전원 제어 |
| SNMP | 161/UDP | `snmpwalk -v2c -c public host` | public/private로 시스템/프로세스/인터페이스 읽기 |
| RDP | 3389 | `nxc rdp`, `xfreerdp` | 약한 암호 로그인; NLA 정보 |
| WinRM | 5985/5986 | `nxc winrm -u user -p pass -x whoami` | 암호/hash로 명령 실행 가능 |

서비스별 명령과 반환 예시는 `references/services.md`를 참고하십시오.

## 2. 인증 검증 순서

1. **익명/빈 자격 증명**: FTP anonymous, SMB null/guest, LDAP anonymous, Redis 인증 없음, ES 인증 없음, Docker API.
2. **기본 자격 증명**: 제품 기본 암호(`admin/admin`, `root/root`, `sa/''`, `postgres/postgres`, `redis` 비밀번호 없음);
   먼저 banner/버전에 해당하는 기본 계정을 보고, 큰 사전은 돌리지 않습니다.
3. **기존 자격 증명 재사용**: 자산/설정/트래픽/다른 서비스에서 얻은 사용자 이름과 암호를 `host:port`별로 하나씩 시도합니다;
   같은 암호가 SMB/LDAP/WinRM/MSSQL 간에 흔히 통용됩니다.
4. **암호 정책**: 잠금 정책을 먼저 읽은 뒤 시도 횟수를 결정합니다; 방법은 `references/auth-lockout.md`를 참고하십시오.
5. **해시/티켓**: SMB/WinRM은 PtH 사용; Kerberos는 TGS/TGT 사용; 데이터베이스는 hash 인증 사용(예: MSSQL).

## 3. 서비스에서 다음 단계로

| 읽은 대상 | 다음 단계 |
|---|---|
| 공유 디렉터리 | 설정/백업/스크립트/자격 증명 찾기; `smbclient` 재귀 목록 |
| 데이터베이스 | 목록/개수/필드; 사용자 테이블, token, 설정 찾기; 읽기 전용 쿼리로 샘플 가져오기 |
| Redis | `KEYS *`, `GET` session/token, `CONFIG GET *`; 쓰기 측면은 RDB/AOF 경로 확인 |
| ES | `_cat/indices`, `_search`로 샘플 가져오기; 자격 증명/로그/사용자 인덱스 찾기 |
| Docker API | `containers/json`, `exec`로 컨테이너 진입; 마운트/환경 변수 확인 |
| K8s/Kubelet | pod/secret 나열; SA token 권한 상승 경로는 `cloud-k8s-hunting` 참고 |
| IPMI/SNMP | 장비 모델/펌웨어/프로세스/인터페이스; 기본 자격 증명으로 전원 제어 가능 |
| WinRM/RDP | 명령 실행/데스크톱; 동일 도메인 호스트로 횡적 이동 |

## 4. 증거

- banner 원문(`nc host port` 또는 nmap `-sV` 출력);
- 인증 성공/실패 요청과 응답(“약한 비밀번호”라고만 쓰지 말 것);
- 읽은 객체 목록: DB/테이블/인덱스/공유/컨테이너/키 이름, 수량과 샘플 포함;
- 명령 실행: `id`/`whoami`/`hostname` 원문;
- 대용량 데이터셋 `save_evidence` 디스크 저장 + sha256; 트래픽은 `traffic_refs`로 바인딩.

## 5. 흔한 오탐 포인트

- 포트는 열려 있지만 서비스가 허니팟/프록시/포트 재사용인 경우; banner와 동작이 일치하지 않으면 `references/deception-signals.md`를 참조.
- Redis가 `NOAUTH`를 반환한다고 해서 무인증 접근이 가능한 것은 아님; ES가 401을 반환한다고 해서 개방된 것은 아님; Docker 2375는 `/version`만 노출할 수 있음.
- SMB에서 공유 목록은 볼 수 있지만 읽기 권한은 없음; LDAP 익명은 schema만 읽을 수 있음.
- 데이터베이스 `root` 로그인은 성공했지만 `FILE` 권한이 회수됨; DB를 읽을 수 있다고 해서 시스템 명령을 실행할 수 있는 것은 아님.