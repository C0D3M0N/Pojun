# 04 · 클라우드 개발(CloudBase) 보안

## 공격 표면

1. **envId 누출**: `wx.cloud.init({env:"xxx"})`; envId는 키가 아니지만 환경을 특정할 수 있다.
2. **클라우드 함수 이름 열거**: `wx.cloud.callFunction({name})` 전부 추출; 함수 이름이 비즈니스 로직을 노출한다(`adminDeleteUser`, `getAllOrders`).
3. **클라우드 함수 인증 누락**: 기본 규칙 `{"*":{"invoke":"auth != null"}}`은 로그인만 요구; 함수 내에서 역할/소유권을 검증하지 않으면 미인가/월권. 보안 규칙은 로그인/익명 판단만 지원하므로 세밀한 권한은 함수 내에서 구현해야 한다.
4. **클라우드 함수 IDOR**: 매개변수에 `openid/userId/orderId`를 직접 결합; 신뢰할 수 있는 신원은 `getWXContext().OPENID`이다.
5. **클라우드 함수 인젝션/SSRF/RCE**: 사용자 제어 URL → SSRF(`http://metadata.tencentyun.com/latest/meta-data/`, 내부망); `child_process.exec`/`eval`/`new Function`/`fs.readFile` 문자열 결합 → 명령 실행/임의 파일 읽기·쓰기; NoSQL 인젝션(`$ne/$gt/$where`).
6. **데이터베이스 규칙**:
   - `read:true` → 모든 로그인 사용자가 전체 테이블 읽기 가능; `write:true` → 전체 테이블 쓰기 가능.
   - `auth.openid != null` → 로그인만 검증하고 소유권은 검증하지 않음.
   - 규칙은 조회 조건이 규칙의 부분집합일 것을 요구; `doc.get()`에 `_id`만 전달하면 종종 충족하지 못함; `where({_id,_openid:'{openid}'})`가 필요.
   - `get()` 교차 문서 참조로 순회 가능.
   - `aggregate/watch/count`도 규칙 제약을 테스트해야 함.
7. **클라우드 스토리지 규칙**: `read:true`이면 임의의 fileID 다운로드 가능; `write:true`이면 임의 업로드/덮어쓰기 가능; 서버/콘솔은 항상 전체 권한; fileID는 예측 및 열거 가능.
8. **HTTP API**: `tcb/invokecloudfunction`은 access_token 필요; AppSecret 누출 시 호출 가능; 클라우드 함수 HTTP 트리거는 공용 인터넷에 노출될 수 있음.
9. **환경 공유/다중 미니프로그램**: A 사용자가 B 앱 데이터에 접근할 수 있음; 앱 간 appid 경계를 테스트.
10. **비로그인 모드/단일 페이지 모드**: `auth == null`; 규칙이 `read:true`이면 익명 읽기 가능.

## 테스트 단계

1. 디컴파일 → `wx.cloud.init`/`env`/`callFunction name`/`collection(...)`/`uploadFile` 경로 추출.
2. 본인 계정으로 정상 비즈니스 흐름을 수행하며 각 함수 호출과 매개변수 기록.
3. 각 함수 매개변수 최소화/비우기/타입 혼동/ID 교체/openid 추가; 오류가 함수명/컬렉션명/스택을 누출하는지 관찰.
4. 데이터베이스: 클라이언트 SDK로 `db.collection('x').get()` 직접 조회; 전체 조회 → `read:true`; 이어서 `where({_openid})`/`doc(id).get()`/`update/remove`/`count/aggregate/watch` 테스트.
5. 스토리지: `downloadFile({fileID})`; 타인 fileID, 예측 가능 경로, 임의 업로드, 덮어쓰기, 삭제.
6. 클라우드 함수 내부: SSRF(collaborator 도메인), 명령 인젝션(무해한 echo), 경로 순회, NoSQL 인젝션(`$ne`).
7. AppSecret/AK/SK 획득: 먼저 최소한의 읽기 전용 검증 수행.
8. 증거: envId, 함수명, 컬렉션명, 요청/응답, A/B 데이터 비교, 규칙 설정 스크린샷.

## 클라우드 데이터베이스 규칙 요약

| 규칙 | 위험 |
|---|---|
| `"read": true` | 모든 로그인 사용자가 전체 테이블 읽기 가능 |
| `"write": true` | 모든 로그인 사용자가 전체 테이블 쓰기 가능 |
| `"read": "auth != null"` | 로그인만 검증하고 소유권은 검증하지 않음 |
| `"read": "doc._openid == auth.openid"` | 조회 시 반드시 `_openid` 조건을 포함해야 하며, 그렇지 않으면 우회/오류가 발생할 수 있음 |
| `"read": "auth.openid in get('database.collection.roles').where({...}).get().data.map(...)"` | 복잡한 규칙은 `get()` 순회와 성능을 테스트해야 함 |

## 클라우드 함수 보안 체크리스트

- [ ] `getWXContext().OPENID`가 입력 매개변수 `openid`가 아니라 신원 식별에 사용되는지.
- [ ] 역할/소속이 함수 내에서 검증되는지.
- [ ] 관리자 함수는 관리자만 호출할 수 있는지.
- [ ] 입력 인자가 SQL/NoSQL/명령/URL/파일 경로에 들어가는지.
- [ ] 오류가 스택/컬렉션 이름/내부 네트워크 주소를 그대로 반환하는지.
- [ ] 환경 변수/로그가 키를 유출하는지.
- [ ] HTTP 트리거를 공인망에서 직접 호출할 수 있는지.
- [ ] 사용하지 않는 테스트 함수/디버그 함수가 있는지.

## 클라우드 스토리지 체크리스트

- [ ] `read/write` 규칙.
- [ ] fileID가 열거 가능한지(타임스탬프/자동 증가/사용자 ID).
- [ ] 임시 URL 유효 기간.
- [ ] 업로드 유형/크기/확장자 제한.
- [ ] 덮어쓰기/삭제 권한.
- [ ] HTML/SVG/JS를 업로드할 수 있고 CDN이 실행 가능한 유형으로 반환하는지.

## 증거 기준

- 권한 없는 클라우드 함수: envId + 함수 이름 + 요청 파라미터 + 반환 데이터(다른 사용자의 필드).
- 개방된 데이터베이스: 컬렉션 이름 + 쿼리 + A/B 데이터 비교.
- 개방된 스토리지: fileID + 다운로드 내용 + 업로드 결과.
- 규칙 오류: 규칙 설정 스크린샷(권한이 있는 경우) + 재현 요청.