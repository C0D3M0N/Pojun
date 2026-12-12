# 네이티브 및 패키징 산출물 심층 분석 빠른 참조(rea 번역판)

> morluto/rea(MIT License) `reverse-engineer-anything` 스킬의
> `references/native-and-artifacts.md`(업스트림 커밋 eac728f39d5daa45654ba29363b13fe45a383973)를
> 번역·압축한 것. rea MCP 도구 이름을 플랫폼에서 사용 가능한 Bash/호스트 도구로 매핑했다.
> 원문 미러는 `references/upstream/` 참고.

## 0. 일반 원칙

- 각 샘플은 먼저 **SHA-256 아이덴티티**를 정한다(`sha256sum` → `save_evidence`); 이후 모든 결론은 이 아이덴티티에 연결하며,
  파일을 바꾸거나 다시 패키징하면 아이덴티티가 바뀌므로 이전 결론을 혼용해서는 안 된다.
- **요약 우선**: 큰 바이너리는 먼저 「파일 헤더 + 섹션 테이블 + 임포트/익스포트 요약」을 얻고, 집중할 때 단일 함수/바이트 구간을 취한다;
  전체 디스어셈블리를 한 번에 펼치지 않는다.
- 정적 결론 ≠ 런타임 사실: 이 문서는 전부 정적 기법이다; 「런타임에 실제로 도달하는지」는
  `rea-app-behavior-analysis`의 책임이며, 정적 측면에서는 후보만 적는다.

## 1. 형식별 라우팅(빠른 표)

| 목표 | 우선 도구 체인 | 요점 |
|---|---|---|
| ELF(Linux 바이너리/.so) | `readelf -hW/-SW/-lW`, `objdump -d -M intel` | `init_array`(main 이전에 무엇이 실행되는지), PLT/GOT, `-z` 섹션 권한 확인 |
| PE(Windows exe/dll) | `objdump -x` 또는 pefile 스크립트 | 임포트 테이블, TLS 콜백, 오버레이(overlay: `certutil -dump` 또는 섹션 테이블 끝 기준으로 오프셋 계산), Authenticode |
| Mach-O | `lipo -thin` 후 `otool -l/-tv` | 유니버설 바이너리는 먼저 thin; LC_*와 `__objc` 섹션 |
| 펌웨어/ESP | `binwalk -e`, `unblob` | ESP는 `0xE9` magic 확인; 파일 시스템을 풀어낸 뒤 계층별 재귀 |
| Go 바이너리 | `go version -m target.bin`; readelf로 `go.buildinfo` 찾기 | 심볼 테이블에 함수명 내장(strip되지 않은 경우); 문자열은 `(ptr,len)`이며 NUL 없음 |
| Rust | `readelf -S`로 `.dep-v0` 섹션 찾기(cargo-auditable) | 의존성 목록을 CVE 매칭에 사용 가능(→ `search_vulns`) |
| .NET NativeAOT | 네이티브 PE/ELF로 진행, 메타데이터는 별도 확인 | 의사코드 사용 가능성 있음; 메타데이터 복구 제한, 업스트림 원문 NativeAOT 절 참고 |
| PyInstaller | pyinstxtractor 방식으로 CArchive 풀기 | bootloader는 껍데기일 뿐, 애플리케이션 계층은 CArchive 안에 있음 |
| Bun 단일 파일 | 모듈 그래프가 애플리케이션 계층 | 내장 JS를 추출한 뒤 js_audit 진행 |
| Deno 단일 파일 | 내장 vfs가 애플리케이션 계층 | 파일과 호환 JS를 추출해 다시 분석; env 값과 CA 바이트는 카운트/길이로 기록하고 프로그램은 실행하지 않음 |
| IL2CPP | `global-metadata.dat` + 짝이 맞는 바이너리 | 클래스/메서드 이름 복구 후 디스어셈블리로 진입 |
| 커널 모듈(.ko) | `modinfo`, `readelf` | 버전과 `CONFIG_*`를 함께 기록 |
| 크래시 덤프 core | gdb `-batch -ex bt`로 로드해 재생 | 과거 PID는 활성 프로세스로 선택하지 않음; `.ips`는 심볼화 도구 사용 |
| 인증서/서명류 | `osslsigncode`/`codesign`/`apksigner` | 아이덴티티와 무결성 사실만 취하고 「신뢰」 결론은 내리지 않음 |

## 2. 강화 검사 (`inspect_binary_hardening` 동등)

```bash
checksec --file=target.bin
readelf -lW target.bin | grep -E 'GNU_STACK|GNU_RELRO'   # NX / RELRO
readelf -hW target.bin | grep Type                        # PIE
```

「완화 켜기/끄기 목록」 산출 → 약한 완화(예: 스택 실행 가능, RELRO 없음)는 finding 소재(원시 출력 증거 포함).

## 3. 메타데이터 및 심볼 복구

- **Go**: `go version -m`(컴파일 버전, 모듈 버전, 빌드 설정); `include_string_literals` 아이디어 =
  read-only 세그먼트에서 워드 정렬된 `(ptr,len)` UTF-8 문자열 찾기(`strings -n8 -el` 또는 `r2 /az`).
- **Rust**: cargo-auditable 의존성 목록 → CycloneDX 생성 아이디어 → 바로 `search_vulns`.
- **Maven/Gradle 메타데이터**: pom.xml / .module 내 의존성 버전 → CVE 매칭.
- **PE 인증서/가져오기/로드 구성**: 각각 기록, 「서명=신뢰」로 추론하지 않음.
- **내보내기 테이블**: `objdump -T`(ELF) / `dumpbin /exports` 아이디어(PE) — API 표면 목록.

## 4. 집중 디스어셈블리(현재 질문에만 답변)

1. 함수 목록: `r2 -A target.bin -c 'afl'` 또는 `nm`;
2. 진입점/콜백 찾기: main, init_array, 내보내기 함수, 이벤트 콜백(GUI 메시지 테이블);
3. 교차 참조: `axt <addr>`(r2) 또는 Ghidra references;
4. 의사 코드: ghidra headless `analyzeHeadless` + 디컴파일 스크립트(호스트에 필요 시 설치), 또는 어셈블리 직접 읽기;
5. 암호학 식별: AES 라운드 상수, SHA 초기 벡터, Base64 테이블; 서명 검증 전에 `memcmp/strcmp` 찾기.

Ghidra의 프로세스 간 편집 가능한 분석(업스트림의 checkpoint 워크플로)에 대한 플랫폼 측 등가 방식:
프로젝트 디렉터리를 작업 runDir에 고정하고, `save_evidence`로 분석 데이터베이스 경로를 등록하며, 후속 인텐트에서 재사용하고,
콜드 임포트를 반복하지 않는다.

## 5. 패키지와 추출(Packages and extraction)

- 먼저 컨테이너 정체성(ZIP/APK/IPA/MSIX/DMG/PyInstaller)을 확인한 뒤 해당 언패커를 사용한다;
- 언패킹 산출물의 각 파일에 해시를 등록하고(`save_evidence`), 「원본 파일 범위」를 추적 가능하게 유지한다;
- 일부 언패킹 실패 ≠ 해당 파일이 존재하지 않음(coverage 선언에 명확히 기재).

## 6. 버전 비교(native function matching 등가)

- 두 버전에서 각각 함수 목록 + 매칭된 함수의 바이트/의사 코드를 가져와, 먼저 고유 이름으로 페어링한 뒤 바이트를 비교한다;
- 「매칭」만을 위해 모든 함수를 디컴파일하는 것 = 낭비; 선택된 함수에만 수행한다;
- 차이 = 「정적 차이(행동 후보)」이며, 행동 차이는 `rea-app-behavior-analysis` 실행 대조로 확인해야 한다.
