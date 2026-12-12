---
name: scopesentry-mcp
description: "ScopeSentry MCP를 통해 보안 스캔 플랫폼(프로젝트, 작업, 템플릿, 자산, 노드)을 관리합니다. 사용자가 ScopeSentry, MCP, API Key, 스캔 작업, 자산 조회를 언급할 때 사용하세요."
tags:
  class: [platform-integration, helper]
---

# ScopeSentry MCP 사용 가이드

**ScopeSentry 인스턴스가 이미 배포된** 사용자를 대상으로 합니다. Cursor(또는 다른 MCP 클라이언트)를 통해 플랫폼에 연결하며, 로컬 소스 코드가 필요하지 않습니다.

## 1. 준비 작업

### 1.1 서비스 접근 가능 여부 확인

- 기본 웹 인터페이스: `http://<호스트>`
- MCP 엔드포인트: `http://<호스트>/mcp`(앞에 리버스 프록시 또는 프런트엔드 프록시가 있는 경우 실제 `/mcp` 주소를 기준으로 합니다)

### 1.2 API Key 생성

1. 브라우저에서 ScopeSentry Web 인터페이스에 로그인
2. **API Key** 관리 페이지로 이동하여 키 생성(또는 관리자가 제공한 인터페이스를 통해 생성)
3. 반환된 `ssk_...` 문자열 저장(**한 번만 표시됨**)

### 1.3 Cursor MCP 구성

Cursor → Settings → MCP → 서버 추가:

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<호스트>:8082/mcp",
      "headers": {
        "X-API-Key": "ssk_키"
      }
    }
  }
}
```

다음도 사용할 수 있습니다: `Authorization: Bearer ssk_당신의키`

구성이 완료되면 MCP를 재시작하거나 Cursor를 다시 로드한 뒤, 도구 목록에 `list_projects`, `list_assets` 등이 나타나는지 확인합니다.

---

## 2. 도구 개요


| 도구                     | 용도                |
| ---------------------- | ----------------- |
| `list_projects`        | 태그별로 그룹화된 프로젝트 트리(프로젝트 ID 포함) |
| `list_projects_data`   | 페이지네이션된 프로젝트 목록, 이름으로 검색 가능     |
| `get_project`          | 프로젝트 상세              |
| `create_project`       | 새 프로젝트 생성              |
| `list_tasks`           | 스캔 작업 목록            |
| `get_task`             | 작업 상세              |
| `list_scan_templates`  | 스캔 템플릿 목록            |
| `get_scan_template`    | 템플릿 상세              |
| `list_plugin_modules`  | 스캔 파이프라인 모듈 이름          |
| `list_plugins`         | 사용 가능한 플러그인(hash, 기본 매개변수 포함) |
| `create_scan_template` | 스캔 템플릿 생성            |
| `create_scan_task`     | 스캔 작업 생성            |
| `list_assets`          | 각종 자산 조회(페이지네이션 목록)       |
| `count_assets`         | 자산 수 통계(`/api/assets/common/total`) |
| `get_asset_detail`     | 자산 또는 취약점 상세           |
| `add_asset_tag`        | 자산에 태그 추가           |
| `list_nodes`           | 스캔 노드 목록            |


각 도구의 매개변수는 MCP 도구 설명(schema)을 기준으로 합니다; `list_assets` / `count_assets`의 search, filter 문법은 동일하며, 자산을 조회하기 전에 `list_assets` description을 먼저 읽을 수 있습니다.

「총 몇 개인지」 알아야 할 때는 `count_assets`를 사용하세요(Web 페이지네이션 총 개수 API에 대응). 총개수를 세기 위해 `list_assets`를 반복해서 넘길 필요는 없습니다.

---

## 3. 자주 사용하는 워크플로

### 3.1 프로젝트별 자산 조회

사용자나 컨텍스트에 **프로젝트 조건이 이미 있는 경우**에는 `filter.project`를 우선 포함해 범위를 좁혀, 프로젝트 간 데이터가 많아 응답이 느려지는 것을 피하세요. 명확한 프로젝트가 없으면 프로젝트 필터를 강제로 추가하지 않아도 됩니다.

1. `list_projects` 또는 `list_projects_data`로 대상 프로젝트의 **ObjectID**를 가져옵니다(`id` / `children[].value`).
2. `list_assets`에 `filter.project`를 전달합니다(**반드시 ID여야 하며, 프로젝트의 중국어 이름을 입력할 수 없습니다**).

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<프로젝트ObjectID>"]
  }
}
```

### 3.2 스캔 작업 생성

1. `list_nodes`로 온라인 노드 이름을 가져옵니다.
2. `list_scan_templates` 또는 `create_scan_template`로 템플릿 **ObjectID**를 가져옵니다.
3. `create_scan_task`: `name`, `node`는 필수이며, `template`에는 템플릿 ID를 입력합니다(템플릿 이름은 입력할 수 없습니다).

**대상 소스 `targetSource`(Web 화면과 동일):**

| targetSource | 설명 | 필수 매개변수 |
| --- | --- | --- |
| `general` | 대상 직접 입력 | `target` |
| `project` | 프로젝트에서 대상 읽기 | `project`(프로젝트 ObjectID 배열) |
| `asset` | Web 자산 라이브러리에서 검색 | `search`; 선택 사항 `project`, `filter`, `targetNumber` |
| `RootDomain` | 루트 도메인 라이브러리에서 검색 | `search`; 선택 사항 `project`, `filter`, `targetNumber` |
| `subdomain` | 서브도메인 라이브러리에서 검색 | `search`; 선택 사항 `project`, `filter`, `targetNumber` |
| `UrlScan` | URL 스캔 결과에서 검색 | `search`; 선택 사항 `project`, `filter`, `targetNumber` |
| `*Source`(예: `subdomainSource`) | 자산 페이지에서 「선택/검색」으로 생성 | `targetTp=search`일 때 `search` 사용; `targetTp=select`일 때 `targetIds` 사용 |

**예시 — 루트 도메인 직접 스캔:**

```json
{
  "name": "example-서브도메인 수집",
  "node": ["node-1"],
  "template": "<템플릿ObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<프로젝트ObjectID>"]
}
```

**예시 — 서브도메인 라이브러리에서 이어서 스캔(이전 작업 이름으로 필터링):**

```json
{
  "name": "example-포트 및 취약점",
  "node": ["node-1"],
  "template": "<후속 모듈 템플릿ObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-서브도메인 수집\"",
  "project": ["<프로젝트ObjectID>"]
}
```

### 3.3 루트 도메인 전체 정보 수집(두 단계 권장)

입력이 **루트 도메인**이고 **전체 정보 수집**을 수행해야 할 때는 한 번에 전체 파이프라인을 실행하지 말고 두 번에 나누어 스캔할 것을 권장합니다.

**이유:** 분산 작업은 **단일 대상** 단위로 배포됩니다. 루트 도메인을 대상으로 할 때 어떤 노드가 해당 루트 도메인을 할당받으면, 그 노드에서 스캔된 서브도메인도 해당 노드에서 계속 후속 모듈을 실행하게 되어 부하 불균형, 속도 저하, 오류 발생이 쉬워집니다.

**모범 사례:**

1. **1단계 — 서브도메인 수집만**
   - `targetSource`: `general`
   - `target`: 모든 루트 도메인(여러 줄)
   - 템플릿: `SubdomainScan`, `SubdomainSecurity`만 활성화(서브도메인 스캔 + 서브도메인 테이크오버)
   - `get_task`로 작업 완료 대기

2. **2단계 — 후속 모듈**
   - `targetSource`: `subdomain`
   - `search`: `task=="<1단계 작업명>"`(작업 이름과 정확히 일치)
   - 선택적으로 `project`로 범위 축소
   - 템플릿: 포트 스캔, 자산 매핑, 취약점 스캔 등(SubdomainScan은 포함하지 않아도 됨)
   - 서브도메인을 독립 대상으로 각 노드에 분배하면 병렬 효율이 더 높음

Web 인터페이스의 「서브도메인」 자산 페이지에서 작업 이름으로 필터링한 후 「서브도메인에서 작업 생성」을 사용해도 효과는 같습니다.

```mermaid
flowchart LR
  A[루트 도메인 목록] --> B[1단계: general + SubdomainScan]
  B --> C[서브도메인 저장]
  C --> D[2단계: subdomain + task==1단계 작업명]
  D --> E[포트/자산/취약점 등 모듈]
```

### 3.4 스캔 템플릿 생성

1. `list_plugin_modules` → 모듈 이름 목록
2. `list_plugins`(`module`로 필터링 가능) → 각 플러그인의 `hash`와 기본 `parameter`
3. `create_scan_template`: `modules`로 「모듈 → 플러그인 hash 배열」을 지정

---

## 4. 자산 조회(`list_assets` / `count_assets`)

`count_assets`는 `list_assets`와 동일한 `asset_type`, `search`, `filter`를 사용하며 `{ "total": N }`를 반환하고, Web 측 `/api/assets/common/total`에 대응합니다.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"특정 작업명\"",
  "filter": {"project": ["<프로젝트ObjectID>"]}
}
```

**성능 제안(`list_assets` / `count_assets` 공통):** 프로젝트 조건이 있으면 `filter.project`로 범위를 좁히는 것을 우선하십시오. `search`에서는 인덱스가 생성된 필드에 가능한 한 `==` 완전 일치 또는 `^` 접두사 일치([4.3](#43-search-검색-표현식) 참조)를 사용해 대규모 `=` 퍼지 조회로 응답이 느려지는 것을 피하십시오. 프로젝트 컨텍스트가 없을 때는 프로젝트 필터를 강제로 추가하지 마십시오.

`filter.project`를 지원하는 유형은 [4.4](#44-filter-정확한-필터) 표를 참조하십시오.

### 4.1 자산 유형 `asset_type`

`asset`、`RootDomain`、`subdomain`、`app`、`mp`、`UrlScan`、`SensitiveResult`、`DirScanResult`、`crawler`、`vulnerability`、`PageMonitoring`、`IPAsset`、`SubdomainTakerResult`

별칭 예: `web`→asset, `vuln`→vulnerability, `ip`→IPAsset, `url`→UrlScan

### 4.2 매개변수 설명


| 매개변수                       | 설명                                      |
| ------------------------ | --------------------------------------- |
| `pageIndex` / `pageSize` | 페이지네이션, 기본값 1 / 20                            |
| `search`                 | 검색 표현식(다음 절 참조)                              |
| `filter`                 | 정확 필터 JSON(다음 절 참조)                          |
| `sort`                   | UrlScan, DirScanResult만 `length` 기준 정렬 지원 |
| `sid`                    | SensitiveResult만: 민감 규칙 이름                |


`search`와 `filter`는 **동시에 사용할 수 있습니다**.

### 4.3 search 검색 표현식

사용자 정의 DSL(**SQL이 아님**):


| 연산자  | 의미   | 인덱스 | 예시                          |
| ---- | ---- | ---- | --------------------------- |
| `=`  | 퍼지 매칭(regex) | 인덱스 사용 안 함 | `domain=example`            |
| `==` | 정확 일치(완전 일치) | **인덱스 사용** | `port==443`                 |
| `!=` | 제외   | — | `port!="80"`                |
| `&&` | 그리고    | — | `domain==example.com && port==443` |
| `||` | 또는    | — | `title=admin || body=login` |


**인덱스와 연산자:** `domain`, `ip`, `port`, `title` 등의 필드에는 인덱스가 생성되어 있지만, **`==` 완전 일치** 또는 **값이 `^`로 시작하는 접두사 매칭**(예: `domain=^example.com`)만 인덱스를 사용할 수 있습니다. **`=`는 regex 퍼지 매칭으로 변환되어 인덱스를 사용할 수 없으며**, 데이터 양이 많을 때 느려지기 쉽습니다.

**모든 유형에 공통인 search 필드:** `tag`, `task`(작업 이름), `rootDomain`

**project는 search 안에 작성할 수 없습니다** (`&&`와 결합하면 무효이거나 오류가 발생합니다). 프로젝트를 필터링하려면 `filter.project`를 사용하세요.

**각 유형별 자주 사용하는 search 필드:**


| asset_type           | 필드                                                                                  |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search 예시:**

- `domain==www.example.com && port==443` (완전 일치, 인덱스 사용)
- `domain=^example.com` (접두사 일치, 인덱스 사용)
- `ip==192.168.1.1`
- `task=="특정 작업명"`
- `level==high` (vulnerability)
- `statuscode==200` (DirScanResult)

부분 포함 검색이 필요할 때만 `=`를 사용하세요. 예: `title=admin` (인덱스를 사용하지 않으므로 프로젝트 등 조건과 함께 범위를 좁히는 것이 좋습니다).

### 4.4 filter 정밀 필터링

JSON 객체: 같은 key에 여러 값이 있으면 **OR**, 서로 다른 key면 **AND**입니다.

**프로젝트 조건이 있을 때는 `project`를 우선 사용:** 사용자 또는 컨텍스트에서 프로젝트가 이미 명확하고 asset_type이 `project`를 지원하면 범위를 좁히기 위해 포함해야 하며, 프로젝트 정보가 없을 때는 강제하지 않습니다.


| filter key   | 의미       | 값 설명                                                     |
| ------------ | -------- | -------------------------------------------------------- |
| `project`    | 소속 프로젝트     | **ObjectID**, `list_projects` / `list_projects_data`로 가져옴 |
| `task`       | 출처 작업     | **작업 이름**, `list_tasks`의 `name` 사용                         |
| `port`       | 포트       | 예: `"443"`                                                |
| `service`    | 서비스/프로토콜    | 예: `"https"`                                              |
| `app`        | 애플리케이션 지문     | 예: `"Nginx"`                                              |
| `icon`       | 아이콘 hash  |                                                          |
| `statuscode` | HTTP 상태 코드 | 주로 asset에 사용                                               |
| `status`     | 상태       | UrlScan/DirScan HTTP 코드; 취약점/민감 정보 처리 상태                       |
| `level`      | 취약점 등급     | critical / high / medium / low / info                    |
| `type`       | 유형       | 예: 서브도메인 레코드 유형 A, CNAME                                         |
| `color`      | 민감 규칙 색상   | SensitiveResult                                          |
| `sname`      | 민감 규칙 이름    | SensitiveResult                                          |
| `tags`       | 태그       |                                                          |


**각 유형별 사용 가능한 filter key:**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter 예시:**

```json
{"project": ["<프로젝트ObjectID>"], "port": ["443"]}
```

**복합 쿼리 예시:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<프로젝트ObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**주의:**

- 프로젝트 조건이 있을 때는 (지원되는 경우) `filter.project`를 우선 포함하세요. 프로젝트 컨텍스트가 없으면 필수는 아닙니다
- `filter.project`에 프로젝트 표시 이름을 입력하지 마세요
- 알려진 값에는 `==`를 사용하고, 접두사에는 `^`를 사용하세요. 큰 테이블에 `=` 퍼지 매칭을 남용하지 마세요
- UrlScan의 HTTP 상태에는 `filter.status`를 사용하세요. DirScanResult는 search에서 `statuscode==200`을 사용할 수 있습니다
- SensitiveResult는 규칙명 기준: `search`에서는 `sname=규칙명`을 사용하거나 `filter.sname`을 사용하세요

### 4.5 정렬 sort

**UrlScan**, **DirScanResult**만 지원합니다:

```json
{"length": "ascending"}
```

다른 유형은 `sort`를 무시하고 기본적으로 시간순으로 정렬합니다.

---

## 5. 템플릿 모듈명 스캔

`TargetHandler`、`SubdomainScan`、`SubdomainSecurity`、`PortScanPreparation`、`PortScan`、`PortFingerprint`、`AssetMapping`、`AssetHandle`、`URLScan`、`WebCrawler`、`URLSecurity`、`DirScan`、`VulnerabilityScan`、`PassiveScan`

---

## 6. 문제 해결


| 증상        | 조치                                                 |
| --------- | -------------------------------------------------- |
| MCP 도구 없음   | URL, API Key, ScopeSentry 실행 여부 확인                    |
| 401 / 403 | API Key 재생성 또는 교체                                    |
| 자산을 찾을 수 없음     | `filter.project`가 ObjectID인지 확인; search에 project를 작성하지 마세요 |
| 템플릿/작업 생성 실패 | `template`은 반드시 템플릿 ObjectID여야 함; `node`에는 온라인 노드명 입력            |
| 조회가 매우 느림/멈춤   | 프로젝트가 있으면 `filter.project` 추가; search에서 이미 인덱싱된 필드는 `==` 또는 `^` 접두사 사용, `=`는 적게; `pageSize` 줄이기 |


---

