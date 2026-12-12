---
name: rea-binary-reversing
description: "대상이 네이티브 바이너리, 펌웨어 또는 패키징 산출물의 바이너리 리버싱을 포함할 때 사용합니다—ELF/PE/Mach-O/.so/.dylib, UEFI 펌웨어와 ESP 이미지, Go/Rust/.NET NativeAOT 바이너리, PyInstaller/Bun/Deno 패키징 실행 파일, 커널 모듈, 크래시 덤프, PE 인증서/가져오기 테이블/오버레이 등 형식 인식 파싱을 다룹니다. 「먼저 형식별 라우팅, 그다음 정적 분해」의 전체 체인을 포괄합니다: 샘플 고정, 형식 식별, 보호/강화 검사, 심볼/문자열/메타데이터 복구, 디스어셈블리와 의사코드 복원, 그리고 「정적 결론 ≠ 실행 사실」의 증거 규율. 모바일 APK/IPA의 Java/리소스 계층 분해는 binary-mobile-reversing 또는 apk-reverse로 가며, 이 스킬은 그중 네이티브(.so/Mach-O) 부분과 데스크톱/서버 바이너리를 담당합니다."
tags:
  cwe: [CWE-798, CWE-312, CWE-200, CWE-489, CWE-295]
  attack: [T1027, T1105, T1409, T1587.001]
  class: [reverse, binary, native, forensics]
---

# 바이너리 리버싱 · rea 방법론 번역


> **출처**: 이 스킬의 방법론은 [morluto/rea](https://github.com/morluto/rea)
> (MIT License)의 `reverse-engineer-anything` 스킬 및 `references/native-and-artifacts.md`를
> 번역·적응한 것입니다(업스트림 커밋 eac728f39d5daa45654ba29363b13fe45a383973). 방법론과 툴체인 매핑만 수행하며,
> rea 코드를 이식하지 않습니다. 업스트림 원문 미러는 `references/upstream/`에 있으며, `scripts/sync-rea-skills.sh`가
> pin 버전에 따라 유지 관리합니다.

## 트리거 조건

**이 스킬을 사용하는 경우**: 작업에서 `.so/.dylib/.exe/.elf/Mach-O 실행 파일`, 펌웨어 이미지, 커널 모듈,
core/crash 덤프, PyInstaller/Bun/Deno 단일 파일, PE 리소스/인증서/오버레이, Go/Rust 메타데이터 복구,
APK/IPA에서 분리해 낸 `.so` 심층 분석, Unity IL2CPP `global-metadata.dat` 등이 주어지거나 발견된 경우.

**이 스킬을 사용하지 않는 경우**:
- 순수 소스 코드 저장소 분석 → `source-code-hunting`(code_audit/code_trace 툴체인);
- APK/IPA의 Java/Smali/리소스 계층 → `binary-mobile-reversing`(입구) 및 `apk-reverse`(심층);
- 미니 프로그램 패키지 → `mini-program`; JS/Electron의 JS 계층 → js_audit + `rea-app-behavior-analysis`.

## 플랫폼과의 연결(먼저 읽기)

| 시나리오 | 플랫폼 기능 |
|---|---|
| 샘플 고정 | 바이너리를 받으면 먼저 `sha256sum` → `save_evidence`로 보관 등록 해시 (해시 먼저, 그다음 작업) |
| 분해 결론 | 함수/문자열/키/메타데이터 → `record_fact`에 저장(주소, 출처 파일, 신뢰도) |
| 키/인터페이스/서명 | 리버싱으로 확보한 뒤 검증으로 전환: `rea-vuln-verification`; 인터페이스는 `insert_assets`에 입력 |
| 알려진 컴포넌트 CVE | 버전/의존성 복원 후 → `search_vulns` / `scan_with_nuclei` |
| 장시간 분석 작업 | 대형 펌웨어 일괄 추출 → `job_start` 백그라운드 작업, 단일 의도의 wall-clock 시간을 점유하지 않도록 |

## 핵심 규율 (rea 3대 철칙, 번역)

1. **먼저 라우팅 후 작업**: 모든 바이너리는 먼저 `file` + magic 바이트로 형식을 정한 뒤 툴체인을 선택한다.
   형식이 틀리면 이후는 전부 노이즈—파일명/확장자로 형식을 추측하지 말 것.
2. **관찰 / 추론 / 미지 세 가지 구분**: 각 결론이 어느 범주인지 표시한다. 정적 분석에서 보이는 것은 **사실 후보**이지 실행 사실이 아니다; 「정적 차이」를 「동작 차이」로 쓰면 안 되며, 런타임 확인은 `rea-app-behavior-analysis`로 간다.
3. **요약 우선, 세부는 페이지 단위로**: 대형 바이너리는 먼저 파일 헤더/섹션 테이블/임포트·익스포트 요약을 얻고,
   필요에 따라 함수/문자열/바이트 범위에 집중한다; 전체 디스어셈블리를 한 번에 펼치지 않는다.

## 워크플로

### 1. 샘플 고정 및 형식 라우팅 (Triage)

```bash
sha256sum target.bin          # 먼저 해시 → save_evidence
file target.bin               # magic 식별, 확장자만 보지 말 것
xxd target.bin | head -4      # magic 직접 확인: \x7fELF / MZ / CF FA ED FE(Mach-O) / 0xE9(ESP)
```

| 형식 | 라우팅 |
|---|---|
| ELF | readelf/objdump; `.so` 중점: 익스포트 테이블, PLT/GOT, init_array |
| PE | pefile 스크립트 또는 `objdump -x`; 중점: 임포트 테이블, TLS 콜백, 오버레이, Authenticode |
| Mach-O / 유니버설 바이너리 | `lipo -thin` 후 `otool -l`; 중점: `__text`/`__objc`, LC_* |
| 펌웨어/ESP | binwalk/uextract 계층적 언패킹; ESP는 `0xE9` 헤더 확인; 풀어낸 뒤 계층별 재귀 |
| Go 바이너리 | `go version -m target.bin` 또는 readelf로 `go.buildinfo` 찾기; 심볼 테이블로 함수명 복원 |
| Rust | cargo-auditable 섹션 (`readelf -S`로 `.dep-v0` 찾기) |
| .NET NativeAOT | 네이티브 PE/ELF로 진행; 메타데이터 복원은 `references/native-and-artifacts.zh.md` 참고 |
| PyInstaller/Bun/Deno 단일 파일 | 먼저 컨테이너로 분해(pyinstxtractor / bun 모듈 그래프 / deno vfs) 후 내부 계층 분석 |
| IL2CPP | `global-metadata.dat`와 바이너리 매칭, 클래스/메서드명 복원(il2cppdumper 방식) |
| 크래시 덤프/core | gdb로 로드해 스택 재생; Apple `.ips`는 심볼화 도구 사용 |

### 2. 하드닝 및 메타데이터 검사 (표면 스캔 먼저)

```bash
checksec --file=target.bin            # PIE/NX/RELRO/canary 요약
readelf -hW target.bin                # 헤더와 타입
readelf -SW target.bin | grep -E '\.(text|rodata|data|bss|init_array)'   # 섹션 레이아웃
objdump -T target.bin | grep -iE 'exec|system|socket|crypt|mmap'          # 위험 임포트
readelf -Ws target.bin | grep -iE 'key|secret|pass|token|sign|verify|decrypt'  # 민감 심볼
strings -n8 target.bin | grep -iE 'https?://|api[_-]?key|secret|BEGIN |password' 
```

산출물: **하드닝 표면 목록**(어떤 완화 기법이 켜져/꺼져 있는지), **위험한 가져오기(import) 테이블**, **민감 심볼 및 문자열 집합**.
모두 fact로 기록하고, URL/키는 전문을 유지한다(보고서에서는 마스킹).

### 3. 디스어셈블리 / 디컴파일(문제에 집중하고, 전체 패키지를 펼치지 않음)

- **현재 질문에만 답한다**: 함수 목록을 얻음 → 진입점/콜백 위치 파악 → xrefs → 의사 코드 순으로 계층별로 집중한다;
  「전면적」을 위해 모든 함수를 디컴파일하지는 않는다.
- 호스트 도구 체인(필요 시 설치): `radare2`(`r2 -A target.bin` → `afl`/`axt`/`pdf @ main`),
  `ghidra`(headless: `analyzeHeadless <proj> <name> -import target.bin -postScript ...`),
  `objdump -d -M intel`(도구가 없을 때의 폴백).
- 대상 함수 유형 빠른 참조: 암호학 함수(AES 확장 라운드 상수), 서명/검증 분기(`verify` 바로 앞에 붙는
  `strcmp`/`memcmp`), 프로토콜 패킷화(`send`/`recv` 앞의 길이 필드), 안티 디버깅(`ptrace`/`IsDebuggerPresent`).

### 4. 결론과 증거

- 각 결론에는 **관찰(바이트/어셈블리 사실) → 추론(의미) → 미지(무엇이 더 필요한지)**를 명확히 쓴다;
- 키/알고리즘/의심 경로 → `record_fact` + `rea-vuln-verification`의 검증 큐에 넣는다;
- 하드닝 결함(예: NX 꺼짐, 서명 검증 없음) → `report_finding`(checksec/readelf 원시 출력 증거 포함);
- 정적 결론에서 「런타임 확인 필요」를 발견하면 → `rea-app-behavior-analysis`로 파견/전환하고, 추측하지 않는다.

## 도구 체인 매핑(rea bridge → 플랫폼 기존 역량)

| rea 기능(bridge/MCP 도구) | 플랫폼 구현 방식 | 결정 |
|---|---|---|
| `inspect_binary_hardening` | Bash `checksec` / `readelf -lW` | 직접 매핑, 래핑 없음 |
| `inspect_pe_imports/certificates/load_config` | `objdump -x` / pefile Python 한 줄 스크립트 | 직접 매핑 |
| `inspect_native_exports` / `inspect_elf_*` | `readelf` / `objdump -T` | 직접 매핑 |
| `inspect_go_binary` / `inspect_rust_binary` | `go version -m` / readelf 섹션 파싱 | 직접 매핑 |
| `open_binary` + Ghidra/IDA/Cutter provider | 호스트 도구(r2/ghidra headless/objdump), `hosttools` 필요 시 설치 | 호스트를 재사용하고 Go 래핑은 하지 않음(이유는 docs/rea-skill-integration.md 참고) |
| `inspect_il2cpp_metadata` / `inspect_python_pyc` / 각 패키징 형식 | Bash + 기존 오픈소스 소도구(il2cppdumper/pycdc 등, 호스트에 필요 시 설치) | 호스트 재사용 |
| `extract_firmware`（binwalk/unblob） | Bash `binwalk -e` / `unblob` | 직접 매핑 |
| `inspect_yara_matches` | Bash `yara`(호스트) | 직접 매핑 |

## 출력 규격

- fact 필수 포함: 샘플 sha256, 출처 파일, 바이트/심볼 증거 원문, 신뢰도(관찰/추론/미상);
- finding 필수 포함: checksec/readelf/objdump 원시 출력(evidence에 저장), 영향 범위(누구에게 악용 가능한지);
- 정적 분석이 런타임 동작을 보았다고 주장하지 않는다; 불확실하면 「런타임 미확인, 동적 관찰 필요」라고 쓴다;
- 마무리: `references/native-and-artifacts.zh.md`에 각 형식별 심층 분석 빠른 참조가 있으니 필요에 따라 펼쳐 본다.
