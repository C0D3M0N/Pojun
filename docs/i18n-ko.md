# 한국어 로컬라이제이션 (v0.4.133 기반, ko-0.4.135)

이 브랜치는 upstream `v0.4.133`을 기반으로 Pojun의 운영자 노출 문자열과
에이전트 컨텍스트를 한국어로 옮긴다. 런타임 DOM 번역(`/i18n/runtime.js`,
`/i18n/dynamic.js`)은 기존 데이터·외부 출력의 호환 fallback으로 유지한다.

## 완료 범위

- 웹 콘솔: 주요 페이지의 정적/동적 라벨, 대화 제목, 로그 표시는 한국어.
- 에이전트 프롬프트: 활성 DB 프롬프트(v3/v4)와 코드 소유 tail
  (`scanner_first`, `coverage_matrix`, `artifact_spec`, wrap-up, idle-stop,
  finding workflow, verification guidance 등)을 한국어로 번역.
- 도구: 114개 내장 도구의 설명과 JSON Schema description을 한국어로 갱신.
  `agent/tools_*.go`, `db/toolcatalog` 계열 seed도 동일하게 번역.
- 스킬: `skills/**/*.md` 133개 문서의 본문·frontmatter description을 한국어로
  번역. 코드 블록과 명령/URL/도구 이름은 원형 유지. `打穿短表.md`는
  `breakthrough-shortlist.md`로 이름 변경.
- 지식베이스: `kb_entries` 151건의 제목/설명/상세를 한국어로 갱신.
- 작업 템플릿: `task_templates` 16건의 이름/설명/goal 번역.
- 에이전트 메타데이터: 이름/설명/프롬프트 변수 설명 번역.
- 취약점 분류: `findings.vulnclass`를 한국어 표준값으로 마이그레이션하고
  `db/vulnclass.go`의 표준 목록/별칭을 한국어 표준값으로 정리.
- findings: `findings.json`의 기존 한국어 번역을 사용해 name/summary/evidence/report를
  DB에 반영.
- 차단 규칙: `intercept_rules` 34건의 이름/메시지 번역.
- 빌드: `CGO_ENABLED=0 go build -tags embedui`로 이미지 `pojun-runtime:ko-0.4.135` 생성.

## 언어 규칙

- 사용자에게 보이는 산출물은 한국어.
- 도구 이름, JSON 키, 코드, URL, IP, 명령, CVE/CWE ID, 식별자는 원형 유지.
- 기존 중국어 데이터/로그가 남아 있어도 런타임 i18n이 한국어로 표시한다.
- LLM provider의 중국어 오류 문구(예: `余额不足`)는 quota 판별에서 계속 인식한다.

## 빌드

```bash
cd web
npm run build:static
cd ..
rsync -a --delete web/out/ server/webui/dist/
CGO_ENABLED=0 go build -tags embedui -trimpath -ldflags="-s -w" \
  -o dist/amd64/pojun ./cmd/pojun

docker build -f /tmp/Dockerfile.ko -t pojun-runtime:ko-0.4.135 .
```

`/tmp/Dockerfile.ko`:

```dockerfile
FROM pojun-runtime:ko-0.4.133
COPY dist/amd64/pojun /app/pojun
RUN chmod +x /app/pojun
```

## 롤백

- 이미지: `POJUN_TAG=ko-0.4.134` 또는 `ko-0.4.133`.
- DB: `/home/pojun/i18n/backups/pojun-db-*.sql.gz` 복원.
- 스킬: `/home/pojun/i18n/backups/skills-*.tgz` 복원.

## 남은 원본

- upstream README/CHANGELOG와 일부 Go 주석은 중국어 원문을 유지한다.
- 모델이 새로 만드는 finding/evidence 안의 인용문·대상 응답은 원문 언어를 유지한다.
