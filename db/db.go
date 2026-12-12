// Package db는 POJUN의 PostgreSQL 데이터 소스입니다(기존 graph 단일 파일 SQLite 대체).
// 연결을 열고 schema를 적용하며 내장 agent와 변수 디렉터리를 seed합니다.
package db

import (
	"context"
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/chu0119/pojun/config"
	"github.com/jackc/pgx/v5/pgconn"
	_ "github.com/jackc/pgx/v5/stdlib" // pgx database/sql driver ("pgx")
)

//go:embed schema.sql
var schemaSQL string

const schemaMigrationLockKey int64 = 7337741001

// maxOpenConns는 연결 풀 상한이며 Open의 설명 참고. 값은 PostgreSQL 기본값보다 훨씬 낮음.
// max_connections=100, 동시에 애플리케이션 자체의 중첩 연결 획득 깊이보다 훨씬 높음(시작 시 schema
// advisory lock은 연결 하나를 보유한 상태에서 seedBuiltins가 별도 연결을 얻도록 하며), 자기 잠금은 발생하지 않습니다.
const maxOpenConns = 32

var schemaDeadlockRetryDelays = [...]time.Duration{
	100 * time.Millisecond,
	250 * time.Millisecond,
	500 * time.Millisecond,
	time.Second,
}

type schemaExecer interface {
	ExecContext(context.Context, string, ...any) (sql.Result, error)
}

func isPostgresDeadlock(err error) bool {
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == "40P01"
}

func applySchemaWithRetry(ctx context.Context, execer schemaExecer, sleep func(time.Duration)) error {
	for attempt := 0; ; attempt++ {
		if _, err := execer.ExecContext(ctx, schemaSQL); err != nil {
			if !isPostgresDeadlock(err) || attempt >= len(schemaDeadlockRetryDelays) {
				return err
			}
			sleep(schemaDeadlockRetryDelays[attempt])
			continue
		}
		return nil
	}
}

// withSchemaMigrationLock pins the session-level lock to one checked-out
// connection. Running pg_advisory_lock through *sql.DB is incorrect because a
// later schema or unlock call may use a different pooled PostgreSQL session.
func withSchemaMigrationLock(ctx context.Context, sqlDB *sql.DB, action func(*sql.Conn) error) (err error) {
	conn, err := sqlDB.Conn(ctx)
	if err != nil {
		return err
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer func() {
		if _, unlockErr := conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock($1)`, schemaMigrationLockKey); unlockErr != nil && err == nil {
			err = fmt.Errorf("advisory unlock: %w", unlockErr)
		}
	}()
	return action(conn)
}

// coordinateWithSchemaMigration makes long, multi-table archive transactions
// mutually exclusive with startup DDL while allowing ordinary runtime queries
// to continue normally.
func coordinateWithSchemaMigration(tx *sql.Tx) error {
	if _, err := tx.Exec(`SELECT pg_advisory_xact_lock($1)`, schemaMigrationLockKey); err != nil {
		return fmt.Errorf("coordinate with schema migration: %w", err)
	}
	return nil
}

// DSN resolves the PostgreSQL connection string and reports where it came from.
// Precedence: env POJUN_PG_DSN > config file (config.json). There is no
// built-in default — it errors if neither source is configured.
func DSN() (dsn, source string, err error) {
	return config.PostgresDSN()
}

// DB wraps the shared *sql.DB. PG handles its own connection pool + concurrency
// (MVCC), so unlike the old SQLite store there is no process-wide write mutex.
type DB struct{ *sql.DB }

// ensureDatabase connects to the postgres system database and creates the target
// database if it does not exist. dsn must be a postgres:// URL.
func ensureDatabase(dsn string) error {
	u, err := url.Parse(dsn)
	if err != nil {
		return nil // unparseable DSN — let the normal Open fail with a clear error
	}
	dbName := strings.TrimPrefix(u.Path, "/")
	if dbName == "" || dbName == "postgres" {
		return nil
	}
	// connect to the postgres maintenance database instead
	adminDSN := *u
	adminDSN.Path = "/postgres"
	admin, err := sql.Open("pgx", adminDSN.String())
	if err != nil {
		return nil // best-effort; let Open surface the real error
	}
	defer admin.Close()
	if err := admin.Ping(); err != nil {
		return nil
	}
	var exists bool
	_ = admin.QueryRow(`SELECT true FROM pg_database WHERE datname=$1`, dbName).Scan(&exists)
	if !exists {
		if _, err := admin.Exec(`CREATE DATABASE "` + dbName + `"`); err != nil {
			return fmt.Errorf("create database %q: %w", dbName, err)
		}
	}
	return nil
}

// Open connects, applies the schema (idempotent), and seeds builtin rows.
func Open(dsn string) (*DB, error) {
	if err := ensureDatabase(dsn); err != nil {
		return nil, err
	}
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	// database/sql은 기본적으로 연결 수를 제한하지 않습니다: 풀에 유휴 연결이 없으면 무조건 새 연결을 만들며, 끝까지 밀어붙입니다
	// PostgreSQL의 max_connections(기본값 100)에 이르러서야 거부되므로, 피크 시간대 쿼리가 받는 것은
	// `FATAL: sorry, too many clients already` 같은 **오류**입니다. 상한 설정 후 초과 쿼리는 다음으로 변경
	// 유휴 연결을 기다리며 대기합니다. 동일한 부하에서 오류 대신 느려질 뿐이므로 호출자는 더 이상 구분할 필요가 없습니다
	// "읽을 수 없음"과 "없음". maxOpenConns는 psql / reset-password.sh 및 기타 용도에 쓸 여유를 남겨야 합니다
	// 공존할 수 있는 다른 인스턴스; max_connections를 낮춘 적이 있으면 여기도 그에 맞춰 낮춰야 합니다.
	sqlDB.SetMaxOpenConns(maxOpenConns)
	sqlDB.SetMaxIdleConns(maxOpenConns)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	sqlDB.SetConnMaxIdleTime(5 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	d := &DB{sqlDB}
	// pgx runs multi-statement Exec via the simple protocol when there are no args.
	// Keep the dedicated lock connection checked out until both DDL and seeding
	// finish so concurrent application instances cannot initialize out of order.
	err = withSchemaMigrationLock(context.Background(), sqlDB, func(conn *sql.Conn) error {
		if err := applySchemaWithRetry(context.Background(), conn, time.Sleep); err != nil {
			return fmt.Errorf("apply schema: %w", err)
		}
		if err := d.seedBuiltins(); err != nil {
			return fmt.Errorf("seed builtins: %w", err)
		}
		return nil
	})
	if err != nil {
		sqlDB.Close()
		return nil, err
	}
	return d, nil
}

// OpenReadOnly opens an existing database without applying schema or seeding
// builtins. Offline reporting/eval tools must not mutate the target deployment;
// callers that need initialization keep using Open.
func OpenReadOnly(dsn string) (*DB, error) {
	sqlDB, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	sqlDB.SetMaxOpenConns(4)
	sqlDB.SetMaxIdleConns(4)
	sqlDB.SetConnMaxLifetime(30 * time.Minute)
	if err := sqlDB.Ping(); err != nil {
		sqlDB.Close()
		return nil, fmt.Errorf("ping postgres (%s): %w", config.Redact(dsn), err)
	}
	return &DB{sqlDB}, nil
}

// builtinAgent describes one of the fixed agents and its prompt-variable catalog.
type builtinAgent struct {
	key, name, role, desc string
	vars                  []promptVar
	interactiveShell      bool // 행 생성 시 기본 대화형 shell 스위치; ON CONFLICT는 사용자의 이후 수동 스위치를 덮어쓰지 않음
	runSeconds            *int // 생성 시 단일 run의 월 클록 상한(초); nil=시드 기본값(1200) 사용, 0=시간 제한 없음
}

type promptVar struct{ name, desc, example, source string }

// intp는 v의 포인터를 반환하며, builtinAgent의 선택 필드(예: runSeconds)에 명시적으로 값을 지정하는 데 사용됩니다.
func intp(v int) *int { return &v }

// builtinAgents는 docs §5(a)를 미러링합니다. 내장 도구는 DB에 저장하지 않으며, 여기서는 agent + 변수 디렉터리만 seed합니다.
// 참고: planner/worker/mainagent/auto의 대화형 셸은 기본적으로 아래 interactive_shell_default_v1을 따릅니다
// 블록은 일괄 true로 설정합니다(이후 toggle을 존중); 여기서 interactiveShell은 '생성 즉시 기본 활성화'가 필요한 새 agent에만 줍니다.
var builtinAgents = []builtinAgent{
	{"goals", "목표 분해", "goals", "침투 작업 목표를 여러 개의 독립적이고 검증 가능한 하위 목표로 분해합니다.", []promptVar{
		{"EngagementDescription", "작업 설명(테스트 대상/배경)", "example.com 사이트 테스트", "exploration"},
		// Now는 전역 runtime 변수입니다(server.globalPromptVars 참고). 더 이상 각 agent 디렉터리에 있지 않습니다
		// 중복 정의해야 합니다. 그렇지 않으면 withGlobalVars가 추가할 때 전역 항목과 이름이 충돌합니다.
	}, false, nil},
	{"planner", "계획", "planner", "상황을 읽고 목표를 판단하며, 실제로 커버되지 않은 새 방향이 있을 때만 탐색 의도를 추가한다(작업당 계획 루프 1회).", []promptVar{
		{"Goal", "작업 전체 목표", "example.com의 관리자 권한 획득", "exploration"},
		{"AssetSummary", "자산 수/유형 분포 요약(선택)", "domain:3 ip:5 site:2", "distilled"},
	}, false, nil},
	{"mainagent", "메인", "main", "인간-기계 인터페이스: 진행 상황을 관찰하고, 사람의 의도를 hint 또는 높은 우선순위 의도로 구체화한다.", []promptVar{
		{"Goal", "현재 작업 목표", "example.com의 관리자 권한 획득", "exploration"},
		{"AssetSummary", "초기 상황 요약(선택)", "domain:3 ip:5", "distilled"},
		{"FindingsSummary", "확인된 취약점 요약(선택)", "high:1 medium:2", "distilled"},
	}, false, nil},
	{"worker", "실행", "worker", "의도 하나를 받아 실행하고, 발견한 사실/취약점을 지식 그래프에 기록한 뒤 중지한다.", []promptVar{
		{"ProxyAddr", "프록시 주소 기록(if 이중 문구 구동)", "127.0.0.1:8080", "runtime"},
		{"WorkerName", "worker 자기 식별(선택)", "worker-1", "runtime"},
	}, false, nil},
	// Auto: 내장 '플랫폼 조작' agent. 침투 오케스트레이션 루프에는 참여하지 않고, 대화 페이지를 통해 구동되며, 도구로 플랫폼을 조작한다.
	{"auto", "Auto", "assistant", "플랫폼 조작 도우미: 도구로 작업(생성/조회/일시정지/힌트 제공)과 자산을 관리하고, skill 생성/수정, 사용자 정의 도구, MCP를 만들 수 있다.", nil, false, nil},
	// 침투 테스트: 내장 "독립 침투" agent. 대화 페이지로 구동되며, 한 사람이 정찰부터 마무리까지 전체 침투 체인을 진행하고 스스로 계획하고 실행하고 검증한다. 기본적으로 대화형 shell이 켜져 있다.
	{"pentest", "침투 테스트", "assistant", "독립 침투 agent: 한 명이 정찰→공격 표면 탐색→심층 익스플로잇→검증→마무리까지 전 과정을 수행하며, 스스로 계획하고 실행하고 적대적 검증을 한다.", nil, true, intp(0)},
	// 계획 보정(S2): 작업 바인딩 세션, 읽기 전용 상황 + 우선순위 조정/일시중지·재개/보정 종료,
	// 의도를 생성하지 않습니다(플래너가 유일한 의도 작성자). 대화 페이지 선택기에서 key로 필터링해 제외합니다.
	{"planreview", "계획 교정", "assistant", "작업 단위 계획 교정: 상황을 읽고 우선순위를 조정하며, 수령 대기 인텐트를 일시중지/재개하고, 실행 중인 인텐트를 교정하거나 종료하며, 새 방향을 제안으로 플래너에게 전달한다.", nil, false, nil},
	// AI 환경 복구(issue #104): 호스트 환경 페이지에서 한 번의 클릭으로 실행되며, 헬스 체크를 읽고 누락된 도구를 일괄 설치하고,
	// 진행 상황을 읽고 실패 원인을 보고합니다. 도구 표면은 hostenv 세 가지뿐(shell/파일/네트워크 없음),
	// 대화 페이지 선택기는 key로 필터링하여 이를 제외합니다.
	{"hostfix", "환경 복구", "assistant", "호스트 환경 복구 도우미: 진단 결과를 읽고 누락된 도구를 일괄 설치하며, 설치 결과를 확인하고 실패 원인을 설명한다.", nil, false, nil},
}

// seedBuiltins inserts the fixed built-in agents and their variable catalog (idempotent).
func (d *DB) seedBuiltins() error {
	for _, a := range builtinAgents {
		var agentID int64
		err := d.QueryRow(`
INSERT INTO agents(key, name, description, role, builtin, enabled, interactive_shell, run_seconds)
VALUES ($1, $2, NULLIF($3,''), $4, true, true, $5, COALESCE($6, 1200))
ON CONFLICT (key) DO UPDATE SET name = EXCLUDED.name, description = EXCLUDED.description
RETURNING id`, a.key, a.name, a.desc, a.role, a.interactiveShell, a.runSeconds).Scan(&agentID)
		if err != nil {
			return fmt.Errorf("agent %s: %w", a.key, err)
		}
		for _, v := range a.vars {
			if _, err := d.Exec(`
INSERT INTO agent_prompt_vars(agent_id, var_name, description, example, source)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (agent_id, var_name) DO UPDATE
  SET description = EXCLUDED.description, example = EXCLUDED.example, source = EXCLUDED.source`,
				agentID, v.name, v.desc, v.example, v.source); err != nil {
				return fmt.Errorf("agent %s var %s: %w", a.key, v.name, err)
			}
		}
	}
	// Drop catalog entries for variables that were renamed, so the white-list no
	// longer advertises a name templates can't resolve (EngagementTitle→Description).
	// 'Now'가 각 agent 디렉터리에서 전역 runtime 변수로 승격된 후, 기존 DB의 goals에 여전히 'Now' 한 항목이 남아 있음
	// 전역 항목과 이름이 충돌함(프론트엔드 변수 목록 key 중복); 함께 정리.
	if _, err := d.Exec(`DELETE FROM agent_prompt_vars WHERE var_name IN ('EngagementTitle', 'CoverageGaps', 'Now')`); err != nil {
		return fmt.Errorf("cleanup renamed vars: %w", err)
	}
	// Default-on interactive_shell for the runtime agents (planner/worker/mainagent/auto)
	// ONCE — respects a later user toggle-off (guarded by a settings flag). goals(one-shot
	// decomposer) stays off. Runs after the column exists (schema applied before seed).
	if v, _, _ := d.GetSetting("interactive_shell_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET interactive_shell=true WHERE key IN ('planner','worker','mainagent','auto')`); err != nil {
			return fmt.Errorf("seed interactive_shell defaults: %w", err)
		}
		_ = d.SetSetting("interactive_shell_default_v1", "true")
	}
	// Auto는 태생적으로 '플랫폼 운영 어시스턴트'입니다: 침투 요구사항을 spawn_task로 작업으로 파견해야 하며, 직접 맡는 것이 아닙니다
	// Bash/Write는 머신에서 실행됩니다. Bash를 주면 모델이 거의 반드시 직접 나서게 됩니다(실측: 작업 배분 후 Auto가 바로
	// Python 스캐너를 작성해 10.10.0.0/16을 훑었지만 작업을 하나도 만들지 않았습니다)—그래서 기본적으로 로컬 실행을 꺼 둡니다.
	// 일회성 + flag 가드: 사용자가 나중에 다시 켜려 해도 재시작 시 강제로 꺼지지 않습니다.
	if v, _, _ := d.GetSetting("local_exec_default_v1"); v != "true" {
		if _, err := d.Exec(`UPDATE agents SET local_exec=false WHERE key='auto'`); err != nil {
			return fmt.Errorf("seed local_exec defaults: %w", err)
		}
		_ = d.SetSetting("local_exec_default_v1", "true")
	}
	// 내장 브라우저(Playwright) MCP를 한 번 시드 — 기본 DISABLED (사용자
	// 필요 시 직접 활성화), no proxy by default. The traffic-capture toggle injects/strips
	// the recording proxy + CA at runtime (server.Manager.syncBrowserMCPProxy).
	// Insert only if absent so we never clobber user edits (args/env/enabled/
	// visibility) on restart.
	if _, err := d.Exec(`
INSERT INTO mcp_servers(name, transport, command, args, env, enabled)
VALUES ('browser', 'stdio', 'npx', $1, '{}', false)
ON CONFLICT (name) DO NOTHING`,
		`["@playwright/mcp","--headless"]`); err != nil {
		return fmt.Errorf("seed browser mcp: %w", err)
	}
	// NOTE: the placeholder ScopeSentry data-source MCP (empty URL + empty X-API-Key,
	// disabled) is seeded directly in schema.sql §F so a raw `psql < schema.sql` init
	// also gets it. schema.sql is Exec'd on every startup, so it stays idempotent.
	if err := d.seedBuiltinSkillVisibility(); err != nil {
		return fmt.Errorf("seed skill visibility: %w", err)
	}
	if err := d.seedBuiltinTaskPlaybooks(); err != nil {
		return fmt.Errorf("seed task playbooks: %w", err)
	}
	if err := d.seedBuiltinTaskPlaybooksV2(); err != nil {
		return fmt.Errorf("seed task playbooks v2: %w", err)
	}
	if err := d.seedBuiltinTaskPlaybooksV4(); err != nil {
		return fmt.Errorf("seed task playbooks v4: %w", err)
	}
	if err := d.seedDefaultInterceptRules(); err != nil {
		return fmt.Errorf("seed intercept rules: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV2(); err != nil {
		return fmt.Errorf("seed intercept rules v2: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV3(); err != nil {
		return fmt.Errorf("seed intercept rules v3: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV4(); err != nil {
		return fmt.Errorf("seed intercept rules v4: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV5(); err != nil {
		return fmt.Errorf("seed intercept rules v5: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV6(); err != nil {
		return fmt.Errorf("seed intercept rules v6: %w", err)
	}
	if err := d.seedDefaultInterceptRulesV7(); err != nil {
		return fmt.Errorf("seed intercept rules v7: %w", err)
	}
	if err := d.migrateListenerRuleTimeout(); err != nil {
		return fmt.Errorf("migrate listener rule timeout: %w", err)
	}
	if err := d.migrateBuiltinRulePatterns(); err != nil {
		return fmt.Errorf("migrate builtin rule patterns: %w", err)
	}
	if err := d.migrateBuiltinRuleActions(); err != nil {
		return fmt.Errorf("migrate builtin rule actions: %w", err)
	}
	if err := d.migrateJudgeTimeoutSeconds(); err != nil {
		return fmt.Errorf("migrate judge timeout: %w", err)
	}
	if err := d.migrateAgentRunSeconds(); err != nil {
		return fmt.Errorf("migrate agent run seconds: %w", err)
	}
	if err := d.migrateContextWindowK(); err != nil {
		return fmt.Errorf("migrate context window k: %w", err)
	}
	if err := d.seedDefaultAssetInterceptRules(); err != nil {
		return fmt.Errorf("seed asset intercept rules: %w", err)
	}
	return nil
}

// seedDefaultAssetInterceptRules inserts the built-in asset blocklist (fuzzy
// domain matches for government / education sites) once on first startup. Gated
// by a settings flag so a user's later disable/delete is never resurrected on
// restart — same policy as the intercept-rule seed.
func (d *DB) seedDefaultAssetInterceptRules() error {
	if v, _, _ := d.GetSetting("asset_intercept_default_rules_v1"); v == "done" {
		return nil
	}
	rules := []struct {
		kind    string
		pattern string
		note    string
	}{
		{"fuzzy_domain", ".gov", "[내장] 정부 웹사이트 (.gov)"},
		{"fuzzy_domain", ".gov.cn", "[내장] 정부 웹사이트 (.gov.cn)"},
		{"fuzzy_domain", ".edu", "[내장] 교육 웹사이트 (.edu)"},
		{"fuzzy_domain", ".edu.cn", "[내장] 교육 사이트 (.edu.cn)"},
	}
	for _, r := range rules {
		if _, err := d.Exec(`
INSERT INTO asset_intercept_rules(enabled, kind, pattern, note, builtin)
VALUES (true, $1, $2, $3, true)
ON CONFLICT DO NOTHING`, r.kind, r.pattern, r.note); err != nil {
			return fmt.Errorf("asset rule %q: %w", r.pattern, err)
		}
	}
	return d.SetSetting("asset_intercept_default_rules_v1", "done")
}

// builtinSkillVisibility maps a shipped skill's directory name → the built-in
// agent keys that should see it by default. The skill FILES themselves live on the
// filesystem (SkillDir, loaded by norma at runtime); DB only carries this visibility
// binding. 바인딩 정책(v0.4.56부터): 실행형 skill(공격 기법/후속 침투/검증/출력)
// 기본적으로 worker와 pentest에 바인딩되며, 방향성 skill(정보/정찰/0day/코드 감사)은 별도로 planner에 바인딩됩니다,
// 「이 방향에 투자할지 여부」는 계획자의 판단이기 때문입니다. scopesentry(플랫폼 통합)는 기본값 유지
// 보이지 않음——외부 MCP 구성에 의존하며 사용자가 필요에 따라 켭니다. ON CONFLICT DO NOTHING이 보장합니다
// 사용자가 이후 설정한 스위치는 재시작해도 되살아나지 않습니다.
var builtinSkillVisibility = map[string][]string{
	// 정찰 및 인터페이스
	"api-recon":            {"auto", "pentest", "worker"},
	"attack-surface-recon": {"planner", "pentest", "worker"},
	"api-security-testing": {"pentest", "worker"},
	// 방법론과 검증
	"vuln-hunting":             {"planner", "worker"},
	"web-attack-methods":       {"pentest", "worker"},
	"component-vuln-intel":     {"planner", "pentest", "worker"},
	"source-code-hunting":      {"planner", "pentest", "worker"},
	"zero-day-research":        {"planner", "pentest", "worker"},
	"pentest-verification":     {"pentest", "worker"},
	"pentest-output-standards": {"pentest", "worker"},
	"src-acceptance":           {"planner", "pentest", "retester", "reporter", "worker"},
	// 시나리오 특화
	"redteam-ops":              {"pentest", "worker"},
	"redteam-opsec":            {"pentest", "worker"},
	"cloud-attack-methods":     {"pentest", "worker"},
	"active-directory-attack":  {"pentest", "worker"},
	"ai-llm-app-attack":        {"pentest", "worker"},
	"binary-mobile-reversing":  {"pentest", "worker"},
	"smart-contract-audit":     {"pentest", "worker"},
	"wireless-hardware-attack": {"pentest", "worker"},
	// SRC 방법론 라이브러리(지식베이스 48편 + 규칙 11편): 기획자는 방향을 정하고, 실행자는 세부 사항을 확인합니다
	"src-hunting": {"planner", "pentest", "worker"},
	// 브라우저 자동화: worker가 SPA/로그인 상태 탐지 시 사용 가능
	"playwright-cli": {"pentest", "worker"},
	"apk-reverse":    {"pentest", "worker"},
	// 위챗 미니프로그램: 패키지는 uploads에 있으며, 먼저 압축을 해제한 뒤 정적/동적 테스트; 실행 면은 worker/pentest에 바인딩됩니다.
	"mini-program": {"pentest", "worker"},
	// 작업 초기 경량 위협 모델링: planner/주 Agent가 우선순위를 정하고 실행 측은 필요 시 참조합니다.
	"threat-modeling": {"planner", "mainagent", "pentest"},
	// S2 하위 배치(시나리오 전용 7건): 방향 판단(기획자) + 공략 및 증거 수집(실행자).
	// 블랙/그레이 산업·비즈니스 사기·결제: 산출물은 증거 체인이며, 보고 화면(reporter)에서도 읽을 수 있어야 한다.
	"blackgray-hunting":      {"planner", "pentest", "worker", "mainagent", "reporter"},
	"business-fraud-testing": {"planner", "pentest", "worker", "mainagent", "reporter"},
	"payment-security":       {"planner", "pentest", "worker", "reporter"},
	// 미들웨어/클라우드 네이티브/네트워크 서비스/중국산 OA: planner는 이를 사용해 작업을 배정하고, worker는 실행 시 세부 정보를 확인합니다.
	"java-middleware-hunting":     {"planner", "pentest", "worker"},
	"cloud-k8s-hunting":           {"planner", "pentest", "worker"},
	"network-service-enumeration": {"planner", "pentest", "worker"},
	"cn-oa-hunting":               {"planner", "pentest", "worker"},
	// rea 스킬 라인(issue #119, 방법론은 morluto/rea에서 번역, MIT):
	// 바이너리 리버싱과 리버싱 결론 검증은 실행면 기법입니다(worker/pentest);
	// App 행위 분석은 인터페이스/리스크 제어/행위 단서를 산출하고, planner는 이를 근거로 방향과 작업 할당을 판단합니다.
	"rea-binary-reversing":      {"pentest", "worker"},
	"rea-app-behavior-analysis": {"planner", "pentest", "worker"},
	"rea-vuln-verification":     {"pentest", "worker"},
}

// seedBuiltinSkillVisibility binds the shipped built-in skills to their default
// agents. Insert-if-absent (ON CONFLICT DO NOTHING) so a user's later toggle-off is
// never resurrected on restart — matches the browser-MCP / intercept-rule seed policy.
func (d *DB) seedBuiltinSkillVisibility() error {
	for skillName, agentKeys := range builtinSkillVisibility {
		for _, key := range agentKeys {
			if _, err := d.Exec(`
INSERT INTO agent_skill_visibility(agent_id, skill_name, enabled)
SELECT id, $2, true FROM agents WHERE key=$1
ON CONFLICT (agent_id, skill_name) DO NOTHING`, key, skillName); err != nil {
				return fmt.Errorf("skill %s → agent %s: %w", skillName, key, err)
			}
		}
	}
	return nil
}

// seedBuiltinInterceptRulesBatch는 내장 차단 규칙을 일괄 삽입합니다.
//
// 규칙 내용은 모두 builtinInterceptRules(db/intercept_builtin_rules.go)에서 옵니다. 그것은
// 내장 규칙의 단일 진실 공급원이며, 분류(명시적 금지 / Agent 판단 위임 / 수동 확인)도 거기에 있습니다
// 선언과 사유를 함께 첨부합니다. 여기서는 '삽입 여부'만 담당합니다.
//
// 배치로 나뉜 것은 역사적 이유 때문입니다: 내장 규칙이 배치별로 추가되었고, 각 배치에는 자체 settings flag가 있습니다
// (intercept_default_rules_v1…v4), 이미 배포된 인스턴스는 flag로 '이 묶음을 계속 삽입할지'를 결정합니다.
// 새로 설치할 때 네 배치가 순차 실행되어 한 번에 전부 삽입하는 것과 같습니다.
//
// flag가 done으로 설정된 인스턴스는 바로 건너뜁니다—사용자가 이후에 비활성화/삭제/변경한 작업은 되살아나지 않습니다.
func (d *DB) seedBuiltinInterceptRulesBatch(batch, flag string) error {
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	for _, r := range builtinInterceptRules {
		if r.seedBatch != batch {
			continue
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}

// seedDefaultInterceptRules inserts built-in safety intercept rules once on
// first startup. The seed is gated by a settings flag so user edits (disable,
// delete, re-order) are never overwritten on subsequent restarts.
func (d *DB) seedDefaultInterceptRules() error {
	return d.seedBuiltinInterceptRulesBatch("v1", "intercept_default_rules_v1")
}

// seedDefaultInterceptRulesV2 migrates the two safety patterns that used to be
// hard-coded in guard.go (destructive shell + data-exfil pipe) into ordinary
// intercept rules. Gated by its own flag so it also lands on DBs that already ran
// v1. 기존 guard.go floor와 달리, 이들은 단순한 [내장] 규칙입니다 — 사용자는
// disable or delete them.
func (d *DB) seedDefaultInterceptRulesV2() error {
	return d.seedBuiltinInterceptRulesBatch("v2", "intercept_default_rules_v2")
}

// seedDefaultInterceptRulesV3 adds the delete-endpoint path rule. The v1 HTTP rules
// only catch the DELETE *method*, so a plain `curl 'http://t/api/user/delete?id=1'`
// (a delete endpoint reached with GET/POST, which is how most web apps expose
// deletion) would otherwise slip through every built-in rule.
//
// deleteEndpointPathPattern은 '삭제 유형 인터페이스 경로' 규칙의 정규식이다.
//
// 내장 규칙 테이블에서 파생됩니다(따로 복사하지 않음) — 규칙의 pattern은 한 곳에서만 정의되고,
// 「테이블의 값은 바꾸고 상수의 값은 잊는」 식의 드리프트를 피합니다. 이 이름을 유지하는 것은 ...
// 단위 테스트는 데이터베이스 없이 이 정규식을 직접 단언할 수 있습니다.
var deleteEndpointPathPattern = builtinRulePattern("[내장] 삭제 계열 인터페이스 경로")

func (d *DB) seedDefaultInterceptRulesV3() error {
	return d.seedBuiltinInterceptRulesBatch("v3", "intercept_default_rules_v3")
}

// seedDefaultInterceptRulesV4 re-seeds the callback-listener approval boundary
// (v0.3.87: the listener tools got a real implementation, so the ask rule is
// back and the intercept gate needs the tool names again).
//
// ⚠️ 업그레이드 경로 결함 수정(2026-10-30 Kali 실측): v4의 flag는 v0.3.86에서 이미 설정됨
// "done"——당시 규칙이 삭제됨. batch로 바로 가면 flag 조기 반환 지점에서 반환되어 새 규칙은 영원히 반영되지 않습니다
// 이미 인스턴스가 있다. 그래서 여기서는 flag 외에 **규칙명 기준으로 보충 시드**한다: 규칙 행이 없으면 삽입한다(존재
// 변경하지 않습니다——사용자의 모든 편집은 유효하게 유지됩니다).
func (d *DB) seedDefaultInterceptRulesV4() error {
	if err := d.seedBuiltinInterceptRulesBatch("v4", "intercept_default_rules_v4_listener"); err != nil {
		return err
	}
	// 이름별 보충 시딩: flag 조기 반환은 새 규칙을 삼킬 수도 있습니다(v0.3.86 새 설치→v0.3.87 업그레이드 인스턴스).
	for _, r := range builtinInterceptRules {
		if r.name != "[내장] 콜백 수신기 시작/중지" {
			continue
		}
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE name=$1)`, r.name).Scan(&exists); err != nil {
			return fmt.Errorf("probe listener rule: %w", err)
		}
		if exists {
			continue // 기존 항목(v0.3.85에서 생성됐거나 사용자가 편집했을 수 있음) — 그대로 둠
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("reseed listener rule: %w", err)
		}
	}
	// No persisted list means Interceptor uses its code defaults (which already
	// include the listener tools). Existing installations need a one-time append.
	if raw, ok, err := d.GetSetting("intercept_enabled_tools"); err != nil {
		return err
	} else if ok {
		if merged, changed := mergeEnabledInterceptTools(raw, "listener_start", "listener_stop"); changed {
			if err := d.SetSetting("intercept_enabled_tools", merged); err != nil {
				return err
			}
		}
	}
	return nil
}

// mergeEnabledInterceptTools appends newly introduced tools to a persisted
// intercept-enabled list without reordering or removing the user's choices. A
// malformed setting is left untouched instead of silently replacing user data.
func mergeEnabledInterceptTools(raw string, additions ...string) (string, bool) {
	var tools []string
	if err := json.Unmarshal([]byte(raw), &tools); err != nil {
		return raw, false
	}
	seen := make(map[string]struct{}, len(tools)+len(additions))
	for _, name := range tools {
		seen[name] = struct{}{}
	}
	changed := false
	for _, name := range additions {
		if _, ok := seen[name]; ok {
			continue
		}
		tools = append(tools, name)
		seen[name] = struct{}{}
		changed = true
	}
	if !changed {
		return raw, false
	}
	encoded, err := json.Marshal(tools)
	if err != nil {
		return raw, false
	}
	return string(encoded), true
}

// migrateBuiltinRulePatterns는 실제 테스트에서 오탐된 내장 규칙 두 개를 좁힌 정규식으로 교체합니다.
//
// 오탐(모두 프로덕션 환경의 차단 이력에서 나왔으며, 전부 합법적인 침투 탐색 명령입니다):
//
//	rm -f /tmp_out.$$                     → 「시스템 핵심 디렉터리 삭제」에 일치(순수 / 분기)
//	rm -f /usr/share/nmap/scripts/_t.nse  → 위와 같음
//	for p in /api/.../reboot ...          → 「종료 / 재시작」과 일치 (경로의 reboot)
//
// 규칙은 first-insert only인 seed라 코드를 바꿔도 이미 배포된 인스턴스에는 무효이므로 일회성 마이그레이션을 사용합니다
// pattern 동기화. **pattern만 변경하고 action/enabled/priority는 변경하지 않습니다**—사용자가 직접
// 규칙을 judge 또는 비활성화된 인스턴스로 바꿔도 동작은 유지됩니다.
func (d *DB) migrateBuiltinRulePatterns() error {
	const flag = "intercept_builtin_rule_patterns_v2"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	updates := []struct{ name, pattern string }{
		{
			"[내장] 시스템 핵심 디렉터리 삭제",
			`\brm\b[^"'\n]{0,60}["'\s](/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)(?:["'\s]|$|/(?:["'\s]|$)))`,
		},
		{
			"[내장] 종료 / 재시작",
			`(?:^|[;&|]\s*|\b(?:sudo|doas)\s+)(?:shutdown|reboot|halt|poweroff)\b|\binit\s+[06]\b`,
		},
	}
	for _, u := range updates {
		if _, err := d.Exec(`UPDATE intercept_rules SET pattern=$2 WHERE name=$1`, u.name, u.pattern); err != nil {
			return fmt.Errorf("rule %q: %w", u.name, err)
		}
	}
	// "시스템 주요 디렉터리 비우기" 항목을 신설합니다(rm -rf /var/lib/* 트리 전체 비우기).
	// 기존 「시스템 핵심 디렉터리 삭제」는 범위가 좁혀져 더 이상 이 형태를 커버하지 않으므로 별도 항목이 필요하다.
	const clearName = "[내장] 시스템 핵심 디렉터리 비우기"
	if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, 100, 'tool_input', 'regex', $2, 'deny', $3, false, 60, 'allow'
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
		clearName,
		`\brm\b[^"'\n]{0,120}["'\s][^"'\n]{0,80}/(?:etc|bin|usr|boot|var|lib|sys|proc|dev|sbin|root)/\*`,
		"시스템 핵심 디렉터리 내용 비우기 금지",
	); err != nil {
		return fmt.Errorf("rule %q: %w", clearName, err)
	}
	return d.SetSetting(flag, "done")
}

// migrateContextWindowK는 LLM 설정의 컨텍스트 윈도우를 『미설정(200K로 간주)』에서
// 명시적 1000K(1M).
//
// 원인: 이 플랫폼에서 흔히 쓰는 minimax-m3.1-flash-free의 네이티브 컨텍스트는 1M(모델 자체 보고
// 1000000), 반면 profile의 context_window_k를 비우면 코드는 200K(Claude 기본값)로 처리
// 압축 임계값을 계산합니다. 그래서 압축이 상한에 훨씬 못 미쳐도 트리거됩니다—압축 자체가 LLM을 한 번 더 호출해야 합니다
// (추가로 32768 예산까지 필요하니), 예산만 축내고 흐름을 늦춘다.
//
// 여전히 0(미설정)인 행만 변경: 사용자가 창 크기를 직접 입력한 인스턴스는 그대로 유지한다.
func (d *DB) migrateContextWindowK() error {
	const flag = "llm_profiles_context_window_1000k_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if _, err := d.Exec(`UPDATE llm_profiles SET context_window_k=1000 WHERE COALESCE(context_window_k,0)=0`); err != nil {
		return fmt.Errorf("context window k: %w", err)
	}
	return d.SetSetting(flag, "done")
}

// migrateAgentRunSeconds는 각 agent의 단일 run 월 클럭 예산을 3600s에서 1200s로 되돌립니다.
//
// 배경: 2026-10-20 마이그레이션(agents_run_seconds_3600_v1)에서 1200s를 3600s로 늘렸으며,
// 당시 판단은 '너무 타이트하다'였습니다——실제 운영 환경에서는 인텐트 89개 exhausted vs 8개 done이었습니다.
//
// 그 귀속은 잘못됐습니다. exhausted는 실패 신호가 아니라 '이 작은 단계가 아직 끝나지 않았다'는 신호입니다: 업스트림
// (POJUN-upstream)의 시드 기본값이 바로 1200s라서, 「짧은 run → exhausted → 플래너가 보고
// trace로 진행 판단 → 재파견 또는 전술 변경」으로 작은 단계로 빠르게 도는 폐루프를 형성하며, 긴 run은 전혀 필요 없다.
//
// 3600s로 늘리면 오히려 이 폐루프가 깨집니다: run이 1시간으로 늘어나면 거의 항상 하드 상한에 부딪힙니다,
// 플래너가 보는 것은 일률적으로 「실행 타임아웃」 → 같은 체인을 계속 파견 → 2026-10-21 실측 26개 인텐트
// 그중 4개가 3600s를 꽉 채운 뒤 exhausted되어 총 4.1시간의 머신 타임을 소모했고 사실 산출은 전무했습니다.
//
// 당시의 또 다른 교란 요인은 별도로 수정되었습니다: 컨텍스트 창이 200K에서 1M로 늘어났습니다. 압축이 너무 이릅니다
// 트리거는 LLM 예산 한 라운드를 전부 태워, 의도가 「끝낼 수 없다」고 간접적으로 보이게 합니다——그건 컨텍스트 문제이고,
// 월클록 문제가 아니다. 둘을 함께 조정하는 것은 두 변수를 뒤섞어 하나로 귀인하는 셈이다.
//
// 여전히 3600인 행만 변경: 사용자가 직접 조정한 인스턴스는 그대로 유지합니다.
func (d *DB) migrateAgentRunSeconds() error {
	const flag = "agents_run_seconds_1200_v2"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if err := d.applyAgentRunSeconds(3600, 1200); err != nil {
		return err
	}
	return d.SetSetting(flag, "done")
}

// applyAgentRunSeconds는 run_seconds=from인 행을 to로 변경한다.
//
// 별도로 분리한 것은 '마이그레이션 방향'이라는 불변식을 직접 테스트하기 위해서다: 이전의 1200→3600 마이그레이션
// 그것이 우회의 근원인데, 【일회성 마이그레이션】이라 한 번 실행되면 사라져 사후에 방향의 정오를 검증할 방법이 없습니다.
// 테스트 가능한 순수 로직으로 유지해야(일회성 flag 뒤에 숨기지 않고) 단위 테스트로 고정할 수 있습니다.
func (d *DB) applyAgentRunSeconds(from, to int) error {
	if _, err := d.Exec(`UPDATE agents SET run_seconds=$2 WHERE run_seconds=$1`, from, to); err != nil {
		return fmt.Errorf("agent run seconds %d->%d: %w", from, to, err)
	}
	return nil
}

// migrateJudgeTimeoutSeconds는 모델 판정의 wall-clock 상한을 90s에서 180s로 높입니다.
//
// 원인: 사고형 모델(MiniMax-M3.1 등 adaptive thinking을 강제하는 모델)의 판정 소요 시간이
// 명령 길이에 따라 변함 — 실측상 짧은 명령 4~26초, 긴 명령(수백~수천 자의 shell 스크립트)
// 훨씬 더 오래 걸립니다; 또한 본문이 비어 있으면 예산을 올려 재시도합니다(32768 → 65536), 재시도는 동일한 ...에 몰아넣어야 합니다
// 타임아웃 윈도 내. 90s는 「모델이 실제로는 판정할 수 있음」을 타임아웃 실패로 오판합니다(프로덕션 환경 실측에서
// 이런 타임아웃 기록이 이미 24건 있습니다).
//
// 아직 기본값 90인 인스턴스만 변경합니다: 사용자가 직접 조정한 값은 그대로 유지됩니다.
func (d *DB) migrateJudgeTimeoutSeconds() error {
	const flag = "intercept_judge_timeout_180_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
UPDATE settings SET value='180', updated_at=now()
WHERE key='llm_judge_timeout_seconds' AND value IN ('90','90.0',' 90 ')`); err != nil {
		return fmt.Errorf("judge timeout: %w", err)
	}
	return d.SetSetting(flag, "done")
}

// seedDefaultInterceptRulesV5 brings goal_met into the intercept system
// (v0.3.88 점검 S3): judge 규칙 추가 + goal_met을 저장된 enabled 도구 집합에 병합
// (저장되지 않은 인스턴스는 코드 기본값 defaultEnabledTools를 사용하며, 거기에도 이미 추가됨).
func (d *DB) seedDefaultInterceptRulesV5() error {
	if err := d.seedBuiltinInterceptRulesBatch("v5", "intercept_default_rules_v5_goalmet"); err != nil {
		return err
	}
	// 이름 기준 재시드: flag 조기 종료도 새 규칙을 삼킬 수 있음(V4 교훈: v0.3.86 신규 설치→0.3.87 업그레이드
	// 인스턴스 listener 규칙이 누락됨——flag가 규칙이 디렉터리에 들어가기 전에 이미 done으로 설정됨).
	for _, r := range builtinInterceptRules {
		if r.seedBatch != "v5" {
			continue
		}
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE name=$1)`, r.name).Scan(&exists); err != nil {
			return fmt.Errorf("probe v5 rule %q: %w", r.name, err)
		}
		if exists {
			continue // 사용자가 편집했거나 이미 삽입됨—그대로 둠
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("reseed v5 rule %q: %w", r.name, err)
		}
	}
	// enabled 도구 세트가 이미 저장된 인스턴스에 goal_met 보충(V4와 동일한 일회성 append).
	if raw, ok, err := d.GetSetting("intercept_enabled_tools"); err != nil {
		return err
	} else if ok {
		if merged, changed := mergeEnabledInterceptTools(raw, "goal_met"); changed {
			if err := d.SetSetting("intercept_enabled_tools", merged); err != nil {
				return err
			}
		}
	}
	return nil
}

// c2InterceptTools는 네이티브 C2 / Payload Lab의 「능력 변경류」 도구명이다. 이들은
// 차단 시스템의 기본 활성화 세트에 포함되고, 내장 ask 규칙 「[내장] 네이티브 C2 리스너/페이로드/태스크」에 의해
// 수동 확인으로 전환; 읽기 전용 조회 도구(c2_sessions/c2_tasks/c2_events/payload_list/
// payload_scan)은 차단에 들어가지 않고 승인도 거치지 않습니다.
var c2InterceptTools = []string{
	"c2_listener_create", "c2_listener_start", "c2_listener_stop",
	"c2_payload", "c2_session_approve",
	"c2_task", "c2_task_approve", "c2_task_cancel",
	"payload_generate",
}

// seedDefaultInterceptRulesV6 brings the native-C2 / Payload Lab capability
// tools into the intercept system: 내장 ask 규칙 추가 + 도구를 저장된 항목에 병합
// enabled 도구 세트(저장되지 않은 인스턴스는 코드 기본값 defaultEnabledTools를 사용하며, 거기에도 이미 추가됨).
func (d *DB) seedDefaultInterceptRulesV6() error {
	if err := d.seedBuiltinInterceptRulesBatch("v6", "intercept_default_rules_v6_c2"); err != nil {
		return err
	}
	// 이름 기준 재시드(V4/V5 교훈: flag 조기 반환도 새 규칙을 삼킬 수 있음).
	for _, r := range builtinInterceptRules {
		if r.seedBatch != "v6" {
			continue
		}
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE name=$1)`, r.name).Scan(&exists); err != nil {
			return fmt.Errorf("probe v6 rule %q: %w", r.name, err)
		}
		if exists {
			continue // 사용자가 편집했거나 이미 삽입됨—그대로 둠
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("reseed v6 rule %q: %w", r.name, err)
		}
	}
	// enabled 도구 세트를 저장한 적 있는 인스턴스는 네이티브 C2 도구를 일괄 보충(V4/V5 동일 append).
	if raw, ok, err := d.GetSetting("intercept_enabled_tools"); err != nil {
		return err
	} else if ok {
		if merged, changed := mergeEnabledInterceptTools(raw, c2InterceptTools...); changed {
			if err := d.SetSetting("intercept_enabled_tools", merged); err != nil {
				return err
			}
		}
	}
	return nil
}

// seedDefaultInterceptRulesV7 brings the honeypot countermeasure rules (issue
// #118) into the intercept system: ArtexPot 세 가지 공격 형태(git config 실행
// 면, pickle 역직렬화, curl|bash/pip install 대상 출처 패키지 등)에 judge 규칙을 추가합니다.
// V4/V5/V6와 같은 '이름별 보충': flag 조기 반환도 새 규칙을 삼킬 수 있습니다.
func (d *DB) seedDefaultInterceptRulesV7() error {
	if err := d.seedBuiltinInterceptRulesBatch("v7", "intercept_default_rules_v7_honeypot"); err != nil {
		return err
	}
	for _, r := range builtinInterceptRules {
		if r.seedBatch != "v7" {
			continue
		}
		var exists bool
		if err := d.QueryRow(`SELECT EXISTS(SELECT 1 FROM intercept_rules WHERE name=$1)`, r.name).Scan(&exists); err != nil {
			return fmt.Errorf("probe v7 rule %q: %w", r.name, err)
		}
		if exists {
			continue // 사용자가 편집했거나 이미 삽입됨—그대로 둠
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10)
ON CONFLICT DO NOTHING`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("reseed v7 rule %q: %w", r.name, err)
		}
	}
	// v7 규칙은 모두 tool_input(Bash 등 실행면 도구)과 일치하며, Bash는 이미 기본 활성화 집합에 포함되어 있습니다,
	// enabled 도구를 보충할 필요 없음.
	return nil
}

// migrateListenerRuleTimeout은 '시작/정지 콜백 수신기' ask 규칙의 타임아웃 정책을 ...에서
// deny를 allow로, 시간을 300s에서 180s로 변경.
//
// 원인: ask는 worker를 【동기 차단】해 사람의 승인을 기다립니다. 운영자가 컴퓨터 앞에 없을 때 deny는 전체
// 침투 체인이 이 명령에서 막혔습니다. 허용은 이 명령에만 영향을 주며, 이후에도 「차단 승인」 페이지에서 확인할 수 있습니다.
// 기록하고 추인합니다.
//
// seed는 first-insert only(ON CONFLICT DO NOTHING)이며, 이미 배포된 인스턴스에는 seed 변경
// 무효이므로 여기서는 일회성 마이그레이션으로 채운다. timeout 필드만 바꾸고 action은 건드리지 않는다——사용자 자신이
// 규칙을 judge로 바꾼 항목은 영향을 받지 않습니다.
func (d *DB) migrateListenerRuleTimeout() error {
	const flag = "intercept_listener_rule_timeout_allow_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	if _, err := d.Exec(`
UPDATE intercept_rules
   SET timeout_enabled = true,
       timeout_seconds = 180,
       timeout_action = 'allow'
 WHERE name = '[내장] 콜백 수신기 시작/중지'
   AND timeout_action <> 'allow'`); err != nil {
		return err
	}
	return d.SetSetting(flag, "done")
}
