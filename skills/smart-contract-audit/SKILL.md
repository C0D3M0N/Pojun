---
name: smart-contract-audit
description: "대상에 Solidity/스마트 컨트랙트, Web3 DApp, 온체인 자산 관련 시스템이 포함될 때 호출 — 일반적인 컨트랙트 취약점(재진입/오라클/권한/서명), 감사 도구(slither/mythril), 온체인 검증 및 영향 판정."
tags:
  cwe: [CWE-682, CWE-367, CWE-284, CWE-347]
  attack: [T1195]
  class: [blockchain, solidity, smart-contract, web3]
---

# 스마트 컨트랙트 감사 빠른 참조

## 자주 발생하는 취약점

| 취약점 | 특징 | 검증 |
|---|---|---|
| 재진입 | 송금 후 상태 변경; 외부 호출에 잠금 없음 | 공격 컨트랙트 작성, 로컬 포크 메인넷 재현 |
| 권한 누락 | `onlyOwner` 누락, `initialize` 반복 호출 가능 | 제한 함수 직접 호출해 성공 여부 확인 |
| 오라클 조작 | 현물 가격을 담보 가격 책정에 사용 | 플래시론으로 가격 조작 경로 추론/로컬 재현 |
| 서명 재사용 | nonce/체인 ID/컨트랙트 주소 없음 | 동일 서명 두 번 사용 |
| 무권한 전송 | `transferFrom`에 allowance 검증 누락 | 로컬 재현 |
| 정수 문제 | SafeMath 미사용(구 Solidity), 정밀도 손실 | 경계값 테스트 |
| 난수 예측 가능 | `block.timestamp/blockhash`를 난수로 사용 | 로컬 재현 |
| delegatecall | 프록시 패턴 저장소 레이아웃 충돌/임의 주소 | 저장소 슬롯 비교 |

## 툴체인

- `slither .`(정적 빠른 검사): reentrancy-eth, arbitrary-send, controlled-delegatecall;
- `mythril analyze`(심볼릭 실행, 느림);
- `forge test`(로컬 fork 재현, 가장 신뢰할 수 있음);
- 온체인 컨트랙트 디컴파일: etherscan 소스 → 소스가 없을 때 `heimdall`/`panoramix`.

## 온체인 검증(읽기 전용)

- 컨트랙트 읽기: `cast call <addr> "balanceOf(address)(uint256)" <user>`;
- 이벤트와 트랜잭션: `cast logs`/브라우저;
- 승인 없이 온체인 데이터를 읽는 것은 취약점이 아님(온체인은 원래 공개); **컨트랙트 비즈니스 로직이 누구나 악용할 수 있는지**에 주목.

## DApp / Web3 프론트엔드

- 프라이빗 키/니모닉 하드코딩(프론트엔드 bundle) — 즉시 fact로 기록;
- RPC 엔드포인트 미승인/임의로 `eth_sendRawTransaction` 가능;
- 서명 피싱(`eth_sign` 임의 메시지), `permit` 승인 악용;
- 프론트엔드가 호출하는 컨트랙트 주소가 감사 대상과 불일치(프록시 업그레이드).

## 경계

- 테스트넷 또는 로컬 fork에서만 검증하고, 메인넷에서는 읽기 전용 호출만 수행한다;
- 자산을 이동시키는 트랜잭션은 전송하지 않는다;
- 재현 스크립트와 트랜잭션 해시를 증거에 기록한다.
