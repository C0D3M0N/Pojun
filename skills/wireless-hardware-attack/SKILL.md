---
name: wireless-hardware-attack
description: "대상에 WiFi/블루투스/무선 장치, IoT 또는 물리 하드웨어가 포함된 경우 호출 — 무선 정찰, WPA 공격 경로, 블루투스/BLE, 펌웨어 추출 및 하드웨어 인터페이스 테스트의 기본 경로."
tags:
  cwe: [CWE-321, CWE-798, CWE-1188]
  attack: [T1465, T1557]
  class: [wireless, hardware, iot, firmware]
---

# 무선 및 하드웨어 빠른 참조

## WiFi

- 정찰: `iw dev`, `airodump-ng <iface>`(AP/클라이언트/암호화 유형 확인);
- WPA/WPA2: 4-way handshake 캡처 → `aircrack-ng -w rockyou.txt cap`; WPS: `reaver`(먼저 인가!);
- 엔터프라이즈급 (802.1X): EAP 다운그레이드/evil twin은 고위험 테스트이며, 모의훈련 인가 시에만 수행;
- 결론: 평문 패스워드를 얻거나 내부망에 접속할 수 있어야 L3.

## 블루투스 / BLE

- `bluetoothctl scan on`, `hcitool lescan`;
- BLE 특성 읽기/쓰기: `gatttool -b <mac> --char-read`, 권한 없는 쓰기 가능 특성 → 기기 제어;
- 페어링 모드/기본 PIN(0000/1234) 검증.

## IoT / 펌웨어

- 펌웨어 추출: 공식 사이트 다운로드 / 업그레이드 인터페이스 패킷 캡처 / Flash 읽기(`binwalk -e firmware.bin`);
- 언패킹 후 찾기: `/etc/shadow`, 하드코딩된 키, 디버그 인터페이스(telnet/uart), `squashfs-root/www`;
- 에뮬레이션: `firmadyne`/`qemu`로 펌웨어 기동(주의, 격리 네트워크);
- 하드웨어: UART/JTAG 핀 식별(`picocom -b 115200 /dev/ttyUSB0`), 먼저 읽기 전용으로.

## 경계

- 무선 공격은 타인에게 간섭을 줄 수 있으므로 명확히 승인된 훈련/테스트 시간에만 수행;
- 운영 무선에 간섭하지 않고 deauth 플러딩을 하지 않음;
- 펌웨어/하드웨어 테스트는 격리 환경에서 수행하고 운영 네트워크에 연결하지 않음.
