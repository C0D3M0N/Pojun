# egress-guard 배포 및 운영(아웃바운드 트래픽 화이트리스트)

> 컴포넌트 위치: **민감 정보 외부 유출을 막는 마지막 강제 차단 장치(B4 승인 최후 방어)**. 트래픽은 「평가할 대상
> + 자주 쓰는 도구 사이트」로만 나갈 수 있으며, 나머지 목적지는 모두 차단——위험한 스크립트가 시스템에 섞여 들어와도 목적지가
> 화이트리스트에 없으면 데이터를 빼낼 수 없다.
>
> 소스: `egress-guard/`(BaaRai-ARTEX egress-guard에서 이식, dnsmasq + ipset 도메인 화이트리스트,
> 전체 구현은 `egress-guard/entrypoint.sh` 참고, 핵심 204줄 + 이 이식판에서 새로 추가된 SIGUSR1 핫 리로드).

## 1. 적용 범위: Linux + Docker 전용

egress-guard는 두 가지 Linux 호스트 기능에 의존하며, **Windows/macOS의 Docker Desktop에서는 모두 지원되지 않습니다**:

1. `network_mode: host` —— 컨테이너가 호스트 네트워크 네임스페이스를 직접 사용하므로 dnsmasq가 docker
   브리지 게이트웨이 주소를 수신하고 iptables가 호스트의 `DOCKER-USER` 체인을 관리할 수 있습니다;
2. `cap_add: NET_ADMIN/NET_RAW` —— 호스트 iptables/ipset을 수정합니다.

따라서 Windows/macOS에서는 **이 컴포넌트를 사용할 수 없으며 자동으로 다운그레이드되지 않습니다**: `docker-compose.egress-guard.yml`
은 windows/macos 변형을 제공하지 않으므로 `docker-compose.windows.yml` / `docker-compose.macos.yml`
과 **중첩하지 마십시오**. 비 Linux 환경에서 동등한 외부 유출 방지 기능이 필요하면 감사 기능이 있는 원격 이그레스 프록시로 대체하십시오
(§4 연동 관계 참조). 억지로 중첩하면 egress-guard 컨테이너는 NET_ADMIN 효과를 얻지 못해 시작에 실패하거나
조용히 차단하지 않습니다(fail-closed는 Linux 호스트에서의 동작만 보장합니다).

## 2. 아키텍처

```
                    ┌───────────────────────── 宿主机（Linux）─────────────────────────┐
 pojun-guard 网络   │                                                                    │
 172.31.250.0/24    │   ┌──────────┐      ┌───────────┐      ┌──────────────────────┐  │
                    │   │ postgres │◄────►│   pojun   │      │  egress-guard (host) │  │
                    │   └──────────┘ 内网 └────┬──────┘      │  dnsmasq 监听网关 .1  │  │
                    │  （同一子网，guard 不过滤） │ DNS 指向 172.31.250.1 ────────────►│  │
                    │                          │ 出站流量走桥接 → DOCKER-USER 链 ────►│  │
                    └──────────────────────────┼──────────────────────────────────────┘
                                               │ 命中 artex_allow/artex_scope → 放行
                                               │ 其余 → monitor 记日志 / enforce REJECT
```

- 전용 브리지 네트워크 `pojun-guard`는 고정 서브넷 `172.31.250.0/24`, 게이트웨이 `172.31.250.1`을 사용합니다(서브넷은
  미리 알 수 있어야 iptables/DNAT/dnsmasq에 규칙을 하드코딩할 수 있습니다);
- `pojun`의 DNS는 `172.31.250.1`(= egress-guard의 dnsmasq)을 가리킵니다. 다른 DNS 서버로
  가는 쿼리(dnsx, `dig @8.8.8.8`)는 iptables DNAT로 다시 리디렉션되므로 DNS를 하드코딩한 도구도 빠져나갈 수 없습니다;
- 화이트리스트 접미사와 일치하는 도메인은 확인된 IP가 `artex_allow` ipset에 들어갑니다(마지막 조회로부터 6h 후 만료);
  `lists/scope-cidrs.txt`의 CIDR은 `artex_scope`에 들어갑니다;
- 호스트의 `DOCKER-USER` 체인은 `pojun-guard` 서브넷의 **새** 아웃바운드 연결을 판정합니다: 대상 IP가
  ipset에 있으면 허용하고, 아니면 monitor는 커널 로그를 기록(접두사 `ARTEX-EGRESS-*`)하거나 enforce REJECT합니다;
- 서브넷 내 상호 접근(pojun→postgres)은 영향을 받지 않습니다(규칙은 서브넷을 떠나는 트래픽에만 일치합니다).

## 3. 활성화 및 자체 점검(컨테이너 시작 후 selftest를 실행해 화이트리스트가 적용되는지 검증)

```bash
# 1) 起容器（首次构建 guard 镜像；Linux 宿主、docker compose v2+）
cp .env.example .env          # 至少改 POSTGRES_PASSWORD
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml up -d --build

# 2) 等 egress-guard 健康（healthcheck 检查 dnsmasq pidfile）
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml ps
#    期望 egress-guard 状态 healthy

# 3) 自检一：容器内 selftest（不碰宿主机防火墙，验证镜像与核心逻辑）
docker build -t pojun-egress-guard:local ./egress-guard
docker run --rm --cap-add NET_ADMIN --cap-add NET_RAW \
  -e SELFTEST_SUBNET=172.31.250.0/24 -e SELFTEST_GATEWAY=172.31.250.1 \
  -v "$PWD/egress-guard/selftest.sh:/selftest.sh:ro" \
  --entrypoint bash pojun-egress-guard:local /selftest.sh
#    期望：10 项 PASS、fail=0（stale IP 被刷掉 / 规则落链 / enforce REJECT / DNS DNAT /
#          fail-closed DROP 保留 / 退出码非零等）

# 4) 自检二：实机验证规则已落到宿主机
sudo iptables -S DOCKER-USER | grep -E 'ARTEX-EGRESS|bootstrap-deny'   # 有跳转、无 bootstrap
sudo iptables -t nat -S PREROUTING | grep ARTEX-DNS                      # DNS 重定向存在
sudo ipset list artex_scope                                             # 任务范围 CIDR 已灌入

# 5) 自检三：从 pojun 容器验证 DNS 走 guard、白名单外域名解析但不通
docker compose -f docker-compose.yml -f docker-compose.egress-guard.yml exec pojun \
  sh -c 'nslookup github.com 172.31.250.1 && nslookup example.com 172.31.250.1'
#    两个域名都应能解析（dnsmasq 代理上游解析）；enforce 模式下
#    curl -m 5 https://example.com 应被 REJECT，curl https://github.com 应通。
```

> 설명: `start.sh`는 pojun 바이너리의 컨테이너 내부 데몬 스크립트로, docker 컨텍스트를 보유하지 않아
> guard 자체 점검을 연결할 수 없습니다. 자체 점검은 위 단계에 따라 호스트에서 실행하십시오(start.sh의 기본 동작은 변경하지 않음).

## 4. 출구 프록시와의 연동 관계

**egress-guard는 「어디로 갈 수 있는가」를 관리하고, 출구 프록시는 「어디서 나가는가」를 관리한다**, 둘은 서로 직교하며 중첩해서 사용한다:

| 차원 | egress-guard | 출구 프록시(프록시 풀/mihomo/SSH 점프 호스트/레코딩 MITM) |
|---|---|---|
| 답하는 질문 | 목적지 IP가 화이트리스트에 있는지 | 어떤 출구 신원으로, 어느 경로를 통해 나가는지 |
| 실행 위치 | 호스트 머신 DOCKER-USER 체인(컨테이너 외부) | 컨테이너 내부(레코딩 MITM / mihomo 로컬 노드) 또는 컨테이너 외부(원격 프록시) |
| 보호 성격 | 기본 거부(enforce 시) | 기본 출구 선택(엄격 출구가 켜져 있으면 실패 시 즉시 차단) |

- **프록시가 컨테이너 내부에 있는 경우**(레코딩 MITM, mihomo 로컬 노드, `127.0.0.1` 업스트림): 프록시가 대상 도메인을 해석
  → 컨테이너 DNS → dnsmasq → IP가 ipset에 들어감 → 프록시가 해당 IP에 연결할 때 guard가 허용한다. **guard가 최종
  목적지에 대해 완전히 적용되며**, 이것이 가장 엄격한 조합이다.
- **프록시가 컨테이너 외부에 있는 경우**(원격 HTTP/SOCKS 업스트림): guard는 「프록시 IP로 가는」 연결만 볼 수 있다 — 프록시
  의 도메인/IP를 `base-domains.txt`에 추가하면 연결은 수립되지만, **대상 도메인은 프록시에서 로컬로 해석되므로 guard
  가 판정할 수 없다**. 이때 외부 전송 방지는 원격 프록시 자체의 화이트리스트/감사에 의존하며, guard는 「알려진 프록시
  출구만 허용」하는 수준으로 퇴화하고 우회 직접 연결을 방지한다(enforce + `EGRESS_FILTER_GATEWAY=1`이면 서브넷→게이트웨이의
  비DNS 우회도 막을 수 있다. `egress-guard/README.md`의 알려진 공백 참고).
- **OAST 주의**: `base-domains.txt`의 interactsh 도메인(oast.*)과 GitHub gist는 모두
  임의 데이터 수신기이며, 그 자체가 외부 전송 채널이기도 하다 — OAST를 쓰지 않으면 이 줄들을 삭제하고, gist는 정말로
  gist를 내려받아야 할 때만 유지한다.

## 5. 화이트리스트 업데이트 절차

두 개의 목록 파일: `egress-guard/lists/base-domains.txt`(수동으로 유지 관리하는 자주 쓰는 도구 사이트)와
`scope-domains.txt` / `scope-cidrs.txt`(자동 생성되는 작업 범위).

- **작업 범위(자동)**: `scripts/egress_guard_sync.sh`는 PostgreSQL에서 `task_scope`
  테이블(kind=root_domain/subdomain→도메인; ip/cidr→CIDR; company→해당 회사 자산 환산)을 읽고, 삭제되지 않았고/보관되지 않았으며 상태 ∈ created/running/paused/timeout인 작업만 가져와 목록에 기록한 뒤 guard에
  **SIGUSR1 핫 리로드**를 보냅니다(변경이 없으면 그대로 두며, 멱등입니다). 새 작업/새 범위가 즉시 적용되어야 하면 한 번 실행하세요:

  ```bash
  ./scripts/egress_guard_sync.sh
  ```

  자동 연동(권장): crontab으로 5분마다 실행하여 새 작업 범위가 다음 주기에 자동으로 허용 목록에 추가됩니다:

  ```cron
  # crontab -e(root 또는 adm 그룹 사용자, 저장소 루트 디렉터리에서)
  */5 * * * * cd /opt/pojun && ./scripts/egress_guard_sync.sh >> /var/log/egress-sync.log 2>&1
  ```

  읽는 테이블: `task_scope`(필드 `kind/domain/net/company_id`) + `tasks`(`deleted_at/archived_at/status` 필터링) + `assets`(company 범위 환산 시 `root_domain/domain/ip` 사용).
- **자주 쓰는 도구 사이트(수동)**: `egress-guard/lists/base-domains.txt`를 수정하고(각 줄에 용도 주석), 그다음 `./scripts/egress_guard_sync.sh` 또는 `docker compose ... restart egress-guard`를 실행합니다.
- **교정**: `sudo egress-guard/report.sh`(또는 `"48 hours ago"`) — 차단된 기록과 허용 목록 밖에서 해석된 도메인을 보고 base-domains 추가/삭제를 결정합니다.
- **enforce로 전환**: `EGRESS_MODE=monitor` 교정 기간이 지나면 `docker-compose.egress-guard.yml`에서 `enforce`로 변경하고 `up -d egress-guard`를 실행합니다. enforce 시작은 fail-closed: 먼저 「서브넷 아웃바운드 전면 거부」를 설치한 뒤 허용 목록을 만들며, 중간에 실패하면 전면 거부를 유지하고 0이 아닌 코드로 종료합니다.

## 6. 문제 해결

| 증상 | 점검 순서 |
|---|---|
| pojun 컨테이너 DNS 전면 불통 | 1) `docker compose ... ps`로 egress-guard가 healthy인지 확인; 2) `docker logs pojun-egress-guard`로 dnsmasq가 리스닝 중인지, `dnsmasq --test`가 통과하는지 확인; 3) 호스트에서 `ss -lunp | grep :53`으로 53/udp가 172.31.250.1에서 리스닝 중인지 확인; 4) UPSTREAM_DNS 불통 — 내부망 환경에서는 .env에 `UPSTREAM_DNS=<内网DNS>`를 설정 후 재시작. |
| pojun 아웃바운드 전면 단절(enforce) | guard 기동 실패 시 bootstrap-deny가 유지됨(fail-closed 의도된 동작): `sudo iptables -S DOCKER-USER | grep bootstrap-deny`; `docker logs pojun-egress-guard`의 FATAL 라인 확인, 수정 후 guard가 자동 재시작되어 deny를 철회함. |
| 대상 도메인은 정상적으로 해석되나 연결 불가 | 1) 대상 IP가 `sudo ipset list artex_allow`에 포함됐는지; 2) 직접 연결 IP 대상은 `scope-cidrs.txt`에 있어야 함(`add_task_scope`로 범위 추가 후 동기화); 3) `sudo egress-guard/report.sh`로 커널 로그의 `ARTEX-EGRESS-*` 차단 기록 확인. |
| 작업 범위가 화이트리스트에 반영되지 않음 | 1) `./scripts/egress_guard_sync.sh` 출력 확인(DB 읽기/목록 쓰기/핫 리로드 세 단계 각각 로그 있음); 2) psql 오류 시 postgres 컨테이너 실행 중인지, `POJUN_DB_NAME`이 올바른지 확인; 3) 작업 상태가 created/running/paused/timeout이고 삭제/아카이브되지 않았어야 함; 4) `egress-guard/lists/scope-*.txt`가 방금 기록됐는지, guard가 USR1을 받았는지 확인(`docker logs`에 `SIGUSR1 received: reloading allowlist` 출현). |
| 핫 리로드 실패 | 동기화 스크립트는 `docker compose restart egress-guard`로 폴백함(컨테이너 전체 재시작, 규칙 재구성). 로그에서 `reload aborted: dnsmasq config test failed` 확인 — 대개 목록에 잘못된 행이 있음, `lists/`의 두 파일 점검. |
| enforce에서 새 도구 사이트를 허용하고 싶음 | `base-domains.txt` 추가 → 동기화 스크립트 핫 리로드; 한 번에 적용되지 않으면 `restart egress-guard`. || guard 반복 재시작 | `docker logs pojun-egress-guard`: 대개 `ARTEX_SUBNET/ARTEX_GATEWAY`와 compose 네트워크 불일치(수동으로 네트워크 대역 변경), 또는 호스트에 DOCKER-USER 체인 없음(dockerd 미실행), iptables 백엔드 비호환(legacy/nft 혼용, `IPTABLES_BIN`으로 재정의 가능, entrypoint.sh 상단 주석 참고). |

## 7. 알려진 제한(업스트림 설계를 따름, egress-guard/README.md 참고)

IPv6는 필터링하지 않음(네트워크는 IPv4-only 유지); 컨테이너→게이트웨이 트래픽은 INPUT 체인을 우회(선택적으로
`EGRESS_FILTER_GATEWAY=1`로 비활성화); CDN 공유 IP 허용에 따른 연쇄 허용; 허용된 목적지(gist/OAST/
범위 내 제어 호스트)를 경유한 외부 전송은 이 컴포넌트로 막을 수 없음 — 이는 화이트리스트 모델의 고유 경계이므로, 심층 방어를 위해 승인
차단과 출구 프록시 감사를 함께 적용할 것.
