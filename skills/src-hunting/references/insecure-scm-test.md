# insecure-scm

# Insecure Source Code Management

## 0. QUICK START

High-value paths to probe first (GET or HEAD, respect rate limits):

```http
/.git/HEAD
/.git/config
/.svn/entries
/.svn/wc.db
/.hg/requires
/.bzr/README
/.DS_Store
/.env
```

**Routing note**: quickly probe these paths first; for full recon workflow, load methodology from `recon-methodology.md` before deeper testing.

---

## 1. GIT EXPOSURE

### Detection

- **`/.git/HEAD`** — valid repo often returns plain text like:

```text
ref: refs/heads/main
```

- **`/.git/config`** — may expose `remote.origin.url`, user identity, or embedded credentials.
- **`/.git/index`**, **`/.git/objects/`** — partial object store access enables reconstruction with the right tools.

### 403 vs 404

- **`404`** — path likely absent or fully blocked at the edge.
- **`403` on `/.git/`** — directory may **exist** but listing is denied; still try direct file URLs:

```http
/.git/HEAD
/.git/config
/.git/logs/HEAD
/.git/refs/heads/main
```

A **403 on the directory** plus **200 on `HEAD`** strongly indicates exposure.

### Recovery tools (open source)

- **`arthaud/git-dumper`** — dumps reachable `.git` tree when individual files are fetchable.
- **`internetwache/GitTools`** — Dumper, Extractor, Finder modules for partial/corrupt dumps.
- **`WangYihang/GitHacker`** — alternative recovery when standard dumpers miss edge cases.

### Key files to prioritize

| Path | Why it matters |
|------|----------------|
| `.git/config` | Remotes, credentials, hooks paths |
| `.git/logs/HEAD` | Commit history, reflog-style leakage |
| `.git/refs/heads/*` | Branch tips, commit SHAs |
| `.git/packed-refs` | Packed branch/tag refs |
| `.git/objects/**` | Object blobs for reconstruction |

---

## 2. SVN EXPOSURE

### Detection

- **SVN before 1.7**: **`/.svn/entries`** — XML or text metadata listing paths and revisions.
- **SVN ≥ 1.7**: **`/.svn/wc.db`** — SQLite working copy database (`PRAGMA table_info` after download).

Example probe:

```http
GET /.svn/entries HTTP/1.1
GET /.svn/wc.db HTTP/1.1
```

### Recovery

- **`anantshri/svn-extractor`** — automated extraction from exposed `.svn`.
- **Manual**: download `wc.db`, query with `sqlite3` for file paths and checksums, then request **`/.svn/pristine/`** blobs if exposed.

---

## 3. MERCURIAL EXPOSURE

### Detection

- **`/.hg/requires`** — small text file listing repository features; confirms Mercurial metadata.

```http
GET /.hg/requires HTTP/1.1
GET /.hg/store/ HTTP/1.1
```

### Recovery

- **`sahildhar/mercurial_source_code_dumper`** — dumps repository when store paths are reachable.

---

## 4. OTHER LEAKS

### Bazaar (Bzr)

- Probe **`/.bzr/README`** and **`/.bzr/branch-format`** for Bazaar metadata.

### macOS `.DS_Store`

- **`/.DS_Store`** can encode directory and filename listings.
- Tools: **`gehaxelt/ds-store`**, **`lijiejie/ds_store_exp`** — parse `.DS_Store` offline.

### Backup and config artifacts

Probe (adjust for app root and naming conventions):

```text
/.env
/backup.zip
/backup.tar.gz
/wwwroot.rar
/backup.sql
/config.php.bak
/.config.php.swp
```

### Web server misconfiguration signal (example: NGINX)

- **`location /.git { deny all; }`** — may return **403** for `/.git/` while still allowing or denying specific subpaths depending on rules.
- **403 on a protected location** can **confirm the route exists**; always distinguish from **404** on non-existent paths.

---

## 5. DECISION TREE

1. **`/.git/HEAD` 프로브** → `ref: refs/heads/` 패턴? → **git-dumper / GitTools / GitHacker** 실행; `config`와 `logs/HEAD`에서 시크릿 검토.
2. **아니면 `/.svn/wc.db` 또는 `entries` 프로브** → 성공? → **svn-extractor** 또는 수동 `wc.db` + pristine 복구.
3. **아니면 `/.hg/requires` 프로브** → 성공? → **mercurial dumper**.
4. **아니면 `/.bzr/README` 프로브** → Bazaar 도구 또는 수동 경로 탐색.
5. **병렬**: 앱 루트와 상위 경로에서 **`/.DS_Store`**, **`/.env`**, 흔한 **백업 확장자**를 가져오기.
6. **상태 코드 해석**: **디렉터리에 403** + **특정 파일에 200** → 파일별 추출 **우선순위 높음**으로 처리.
7. **이미 Git 제품 웹 페이지에 진입한 상태**(`/.git` 스캔 단계가 아님): README / 이슈를 HTML로 렌더링, 팀원은 숫자 ID만 입력, 클론 목록 미격리 → `xss-test.md` §8 권한 컨텍스트로 이어짐, 위의 경로 유출 프로브를 **대체하지 않음**.

---

## 6. 살아 있는 Git 제품(§1 경로 유출과 나란히 다루며, 서로를 대체하지 않음)

`/.git/HEAD`는 저장소 파일이 공용 인터넷으로 유출된 것입니다. Gongfeng / GitLab / 자체 개발 Git 웹 페이지에 들어간 뒤에도 공격 표면은 여전히 비즈니스 로직 안에 있습니다:

- README, Wiki, 이슈, 댓글: 저장형 XSS로 공격; 데스크톱 클라이언트가 있으면 같은 HTML 조각을 권한 페이지로 렌더링하는지도 확인(`xss-test.md` §8)
- 팀원 추가 / 초대: 순차 `user_id` + 일괄 쓰기(`idor-test.md` §4 / §8), 새로운 취약점 유형은 아님
- 클론 / 저장소 목록이 사용자별로 격리되지 않음: 당신의 저장소가 상대 클라이언트에 나타나는 것은 위의 XSS를 전달하는 것일 뿐

프런트엔드가 없고 날것의 `.git`만 닿은 경우 → 여전히 §1～§5를 진행하고, 클라이언트 때문에 헛되이 기다리지 말 것.
