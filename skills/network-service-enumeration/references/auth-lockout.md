# 패스워드 검증 및 잠금 정책

## 1. 정책을 먼저 읽은 뒤 시도

| 대상 | 명령/출처 | 읽을 항목 |
|---|---|---|
| AD 도메인 | `nxc smb <dc> -u <user> -p <pass> --pass-pol` | 잠금 임계값, 관찰 창, 잠금 지속 시간, 암호 정책 |
| 로컬 Windows | `net accounts` | 위와 동일(로컬 정책) |
| Linux | `pam_tally2`/`faillock` 설정, `/etc/pam.d/common-auth` | 실패 횟수와 잠금 해제 시간 |
| 애플리케이션 로그인 | 응답 문구/캡차/429/지연 | 실패 횟수, IP/계정 기준, 캡차 트리거 |

「임계값 / 관찰 창 / 잠금 시간 / 카운트 기준(계정/IP/장치)」을 fact에 기록하고, 이후 모든 시도는 이를 기준으로 계산한다.

## 2. 노이즈를 최소화한 암호 검증

1. **단일 계정 소량**: 동일 계정은 한 창 내에서 최대 `임계값-1`회 시도한다; 임계값이 불확실하면 먼저 1–2회 시도한다.
2. **다중 계정 단일 암호**(암호 스프레이): 각 계정 1회, 계절/회사명/제품명 변형을 우선 사용한다;
   `locked`, `disabled`, `must change` 차이가 나타나는지 관찰한다.
3. **고정 간격**: 요청 사이에 1–3초 지터를 넣는다; 대량 처리에는 `nxc --delay` 또는 스크립트 sleep을 쓴다.
4. **응답별 분류**:
   - `STATUS_LOGON_FAILURE` = 암호 오류;
   - `STATUS_ACCOUNT_LOCKED_OUT` = 잠김, 즉시 중지;
   - `STATUS_PASSWORD_EXPIRED` / `STATUS_PASSWORD_MUST_CHANGE` = 암호는 맞지만 변경 필요;
   - `STATUS_ACCOUNT_DISABLED` = 계정 비활성화.
5. **Kerberos 사전 인증**: `GetNPUsers`는 “사전 인증이 필요 없는” 계정에만 AS-REP를 반환하며 잠금을 트리거하지 않는다;
   먼저 열거하는 데 적합하다.
6. **NTLM 해시**: PtH는 암호 실패 횟수를 트리거하지 않는다(단, 계정 비활성화/보호 그룹의 영향을 받는다).

## 3. 흔한 인증 표면

| 서비스 | 도구 | 비고 |
|---|---|---|
| SMB | `nxc smb` | `--continue-on-success`로 동일 암호의 여러 호스트를 찾음 |
| WinRM | `nxc winrm` | 성공 시 바로 `-x` 실행 가능 |
| LDAP | `nxc ldap` | 설명 필드의 암호 힌트를 읽을 수 있음 |
| MSSQL | `nxc mssql` | `sa` 빈 암호는 내부망에서 흔함 |
| MySQL | `nxc mysql` | root 빈 암호/localhost만 허용 |
| SSH | `nxc ssh`/`hydra` | 키 우선; 암호 시도는 fail2ban의 영향을 받음 |
| RDP | `nxc rdp` | NLA 오류와 암호 오류를 구분 가능 |
| Web | `http_request`/`session_login` | 캡차/429/응답 차이를 확인 |

## 4. 성공 판정

- 서비스가 명확한 로그인 성공을 반환함(SMB `Pwn3d!`, WinRM `whoami` 출력, SQL `SELECT` 결과);
- 해당 신원으로 볼 수 있는 객체(공유/DB/테이블/명령)를 읽을 수 있음;
- 기록: 계정, 출처 비밀번호/해시, 대상, 서비스, 성공 응답, 권한 수준.

## 5. 실패도 증거로 남기기

- 시도한 계정/비밀번호 패턴, 횟수, 시간 창, 응답 분류를 기록;
- `locked/disabled/expired`는 서로 다른 결론이므로 모두 “비밀번호 오류”로 쓰지 말 것;
- 동일 비밀번호가 여러 서비스에서 나타난 결과는 “비밀번호 재사용” 증거 체인을 구성할 수 있음.