package db

import "testing"

// tool_scope는 create 뒤에 추가된 새 컬럼이라, 이미 배포된 DB는 schema.sql 끝의 멱등 처리에만 기댈 수 있습니다.
// ALTER로 보완합니다. 여기서 테이블을 컬럼 없는 형태로 되돌리고 실제 schema를 다시 실행하여 컬럼 추가와 반복 실행을 검증합니다.
// 전 과정은 트랜잭션 내에서 진행되며(PG는 트랜잭션 DDL 지원), 테스트가 끝나면 즉시 롤백되어 흔적을 남기지 않습니다.
func TestSchemaMigrateAddsInterceptToolScope(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	tx, err := d.Begin()
	if err != nil {
		t.Fatalf("begin: %v", err)
	}
	defer tx.Rollback() //nolint:errcheck // 测试永不提交

	// 열 추가 전 형태로 되돌립니다.
	if _, err := tx.Exec(`ALTER TABLE intercept_rules DROP COLUMN IF EXISTS tool_scope`); err != nil {
		t.Fatalf("simulate pre-upgrade table: %v", err)
	}

	// 실제 schema 실행(프로덕션은 매번 시작 시 전체 실행).
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema: %v", err)
	}

	var (
		n          int
		isNullable string
		def        string
	)
	if err := tx.QueryRow(`
SELECT count(*), COALESCE(MAX(is_nullable),''), COALESCE(MAX(column_default),'')
  FROM information_schema.columns
 WHERE table_name='intercept_rules' AND column_name='tool_scope'`).Scan(&n, &isNullable, &def); err != nil {
		t.Fatalf("inspect: %v", err)
	}
	if n != 1 {
		t.Fatal("tool_scope 列未补上")
	}
	if isNullable != "NO" {
		t.Fatalf("tool_scope 应为 NOT NULL，实际 is_nullable=%s", isNullable)
	}
	if def != "'[]'::jsonb" {
		t.Fatalf("tool_scope 默认值应为 '[]'::jsonb，实际 %q", def)
	}

	// 다시 실행한다: 멱등적이다(프로덕션에서는 시작할 때마다 전체 schema를 반복 실행한다).
	if _, err := tx.Exec(schemaSQL); err != nil {
		t.Fatalf("schema 第二次执行应幂等: %v", err)
	}
}
