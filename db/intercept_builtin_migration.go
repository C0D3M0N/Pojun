package db

import "fmt"

// 내장 규칙 동작의 일회성 마이그레이션: 「무조건 deny」를 「명시적 금지 / Agent 판단에 위임 /
// 수동 확인」 세 갈래로 분류.
//
// 배경(2026-10-22 정비): 내장 규칙은 이전에 **전부** deny였고, 규칙 계층에서 각 유형을
// 호출이 모두 결정됨——「명시적 금지」와 「Agent에게 판단 위임」이 규칙 계층에서 전혀 분리되지 않았고, 모델
// 이 명령들을 볼 기회가 전혀 없었다. 결과는 두 가지 측면이 있다:
//   - 막을 것은 막았지만, 매번 호출하지 않아도 될 모델 왕복을 한 번씩 낭비합니다;
//   - 막지 말아야 할 것을 바로 막아버림(자기가 만든 테스트 테이블 삭제 같은 정당한 작업이 파괴로 간주됨).
//
// 새로운 구분(판단 기준은 db/intercept_builtin_rules.go 참고): 어떤 문맥에서도 비가역적이며 합법적이지 않음
// 용도 → 여전히 deny; 적용 대상이 컨텍스트에 따라 달라짐 → judge로 변경; 플랫폼 자체 상태만 변경 → ask.
//
// ## 사용자가 직접 수정한 규칙을 덮어쓰지 않도록 어떻게 보장할까
//
// 내장 규칙은 first-insert only인 seed이고, 코드를 수정해도 배포된 인스턴스에는 적용되지 않으므로 여기서는
// 일회성 마이그레이션. 「이 행이 아직 내장 기본값인지」 판정에는 **이전 기본 지문**을 사용합니다: 오직 해당 행의 ...
// action / pattern / timeout 조합이 여전히 이전 기본값과 같을 때만 갱신한다. 사용자가 자신의 규칙을
// judge로 변경하거나, 비활성화하거나, pattern을 변경하거나, 타임아웃 정책을 변경해도 동작은 일관되게 유지됩니다.

// 이전 기본 지문: v1/v2/v3의 이전 기본값은 모두 deny + timeout(false, 60, deny)입니다;
// v4의 listener 기존 기본값은 ask + timeout(true, 180, allow)입니다.
const (
	oldDenyAction   = "deny"
	oldDenyTimeoutE = false
	oldDenyTimeoutS = 60
	oldDenyTimeoutA = "deny"

	oldListenerAction = "ask"
	oldListenerTE     = true
	oldListenerTS     = 180
	oldListenerTA     = "allow"
)

// oldRuleNames는 각 신규 규칙의 구 DB 내 이름을 기록.
//
// v1의 DROP 규칙은 DATABASE/TABLE/SCHEMA/INDEX/VIEW/...를 포괄하는 **하나의** 병합입니다
// 규칙; 개선 후 두 개로 분할:
//   - DROP DATABASE / SCHEMA → 명시적으로 금지
//   - DROP TABLE / INDEX / VIEW 등 → Agent에게 판단 맡김
//
// 분할 시 기존 항목은 **이름을 변경**해 판단 항목으로 만들어야 합니다("사용자가 건드리지 않음" 판별 가능성 유지),
// 반면 하드 금지 항목은 새 이름입니다——이것은 **삽입**되어야 합니다(이름 변경이 아니며, 그렇지 않으면 하드 금지 항목이 하나 줄어듭니다).
// 따라서 여기서는 '이전 이름 → 새 이름'으로 이름 변경을 나타내고, renameTargets로 변경 대상 항목을 표시한다.
var oldRuleNames = map[string]string{
	"[내장] SQL DROP DATABASE / SCHEMA":    "[내장] SQL DROP DATABASE / TABLE / SCHEMA",
	"[내장] SQL DROP TABLE / INDEX / VIEW": "[내장] SQL DROP DATABASE / TABLE / SCHEMA",
}

// oldRulePatterns는 일부 규칙의 구 DB 내 pattern을 기록합니다.
//
// **새 정의와 다른** 것만 등록—나머지 규칙의 pattern은 원래 그대로이므로 마이그레이션은 불필요
// 그것을 건드린다(또한 '사용자가 건드리지 않음'의 판단 근거로 삼을 필요도 없다).
//
// 용도는 두 가지:
//  1. 「사용자가 pattern을 건드리지 않음」의 판단 기준으로 사용 — 사용자가 pattern을 수정한 규칙은 덮어쓸 수 없습니다;
//  2. 마이그레이션 시 이전 pattern을 새 것으로 교체한다(데이터 유출 규칙의 pattern 교체는 이번 개선의 일부이다).
var oldRulePatterns = map[string]string{
	"[내장] SQL DROP DATABASE / TABLE / SCHEMA": `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`,
	"[내장] 데이터 유출 파이프라인":                       `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`,
}

// migrationSQL은 migrateBuiltinRuleActions가 실제 실행하는 두 UPDATE의 형태.
//
// 이를 테스트 가능한 순수 함수로 분리한 이유: 마이그레이션 함수 자체는 DB가 있어야 실행되며, SQL의 정확성은
// (플레이스홀더 번호가 연속이고 매개변수 개수가 일치하며 지문이 모두 갖춰진 것)은 순수 문자열 문제——그것을 DB에서
// 의존성에서 분리해 내야 CI에서 실제로 테스트할 수 있다.
type migrationSQL struct {
	sql   string
	args  []any
	stage string
}

// buildMigrationSQL은 마이그레이션에서 실행할 모든 UPDATE를 구성합니다(migrateBuiltinRuleActions와
// 동형성을 유지한다). 실제 구현이 이를 호출하고 테스트도 이를 단언한다—두 곳은 어긋나지 않는다.
func buildMigrationSQL() []migrationSQL {
	var out []migrationSQL

	// 1) 이름 변경: 이전 병합 DROP 규칙 → 판단 항목의 새 이름.
	oldDropName := "[내장] SQL DROP DATABASE / TABLE / SCHEMA"
	newDropJudgeName := "[내장] SQL DROP TABLE / INDEX / VIEW"
	out = append(out, migrationSQL{
		stage: "rename-drop",
		sql: `
UPDATE intercept_rules SET name=$2
 WHERE name=$1
   AND action=$3 AND timeout_enabled=$4 AND timeout_seconds=$5 AND timeout_action=$6
   AND pattern=$7`,
		args: []any{oldDropName, newDropJudgeName,
			oldDenyAction, oldDenyTimeoutE, oldDenyTimeoutS, oldDenyTimeoutA,
			oldRulePatterns[oldDropName]},
	})

	// 2) 하나씩 갱신합니다.
	for _, r := range builtinInterceptRules {
		oldName := r.name
		if old, ok := oldRuleNames[r.name]; ok {
			oldName = old
		}
		oldPat, hasOldPat := oldRulePatterns[oldName]
		patChanged := hasOldPat && oldPat != r.pattern

		cond := `action=$2 AND timeout_enabled=$3 AND timeout_seconds=$4 AND timeout_action=$5`
		args := []any{r.name, oldDenyAction, oldDenyTimeoutE, oldDenyTimeoutS, oldDenyTimeoutA}
		if r.class == classAsk {
			args = []any{r.name, oldListenerAction, oldListenerTE, oldListenerTS, oldListenerTA}
		}
		if hasOldPat {
			cond += fmt.Sprintf(" AND pattern=$%d", len(args)+1)
			args = append(args, oldPat)
		}
		// 새 값은 판정 기준 매개변수 뒤에 이어지며 번호는 반드시 연속이어야 합니다.
		//
		// 파라미터 append 순서는 SQL의 플레이스홀더 순서와 **완전히 일치**해야 합니다:
		//   $1        name(판정 기준)
		//   $2..$5    이전 기본 지문(action / timeout 삼중항)
		//   $6        이전 pattern(해당 규칙에 알려진 이전 pattern이 있을 때만)
		//   $7..$11   새 값(action / message / timeout_enabled / timeout_seconds /
		//              timeout_action）
		//   $12       새 pattern(pattern을 실제로 바꿔야 할 때만)
		//
		// 이전에는 pattern을 먼저 append하고 새 값을 나중에 append해 SQL의 번호 순서와 반대입니다—전체 구간
		// 파라미터 정렬 오류로 CI에서 바로 "encode false into int4"가 보고됨 (timeout_seconds 그
		// 위치에는 bool이 들어온다). 이런 종류의 불일치는 실제로 PG를 한 번 실행해야만 드러나므로, 그것은
		// 동시에 '매개변수 순서는 플레이스홀더 순서와 일치해야 한다'는 단언의 유래입니다.
		setSQL := fmt.Sprintf(`
UPDATE intercept_rules
   SET action=$%d, message=$%d, timeout_enabled=$%d, timeout_seconds=$%d, timeout_action=$%d`,
			len(args)+1, len(args)+2, len(args)+3, len(args)+4, len(args)+5)
		args = append(args, r.action, r.message, r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction)
		if patChanged {
			setSQL += fmt.Sprintf(", pattern=$%d", len(args)+1)
			args = append(args, r.pattern)
		}
		out = append(out, migrationSQL{
			stage: "update:" + r.name,
			sql:   setSQL + "\n WHERE name=$1 AND " + cond,
			args:  args,
		})
	}
	return out
}

// migrateBuiltinRuleActions는 내장 규칙의 액션을 새로운 3분류로 바꾸고, 분리되어 나온
// 새 규칙, 교체가 필요한 pattern을 교체.
//
// 마이그레이션은 세 단계로 나뉘며, 순서는 바꿀 수 없다:
//  1. 이름 변경: 기존 병합 DROP 규칙을 판단 항목의 새 이름으로 변경(이름 변경 전에는 기존 기본 지문 기준
//     '사용자가 건드리지 않음'을 판정).
//  2. 업데이트: 새 정의에 따라 action / message / timeout / pattern을 업데이트합니다.
//  3. 삽입: 분리된 새 규칙(강제 금지된 DROP DATABASE/SCHEMA)을 삽입합니다.
func (d *DB) migrateBuiltinRuleActions() error {
	const flag = "intercept_builtin_rule_actions_v1"
	if v, _, _ := d.GetSetting(flag); v == "done" {
		return nil
	}
	for _, m := range buildMigrationSQL() {
		if _, err := d.Exec(m.sql, m.args...); err != nil {
			return fmt.Errorf("migrate builtin rule actions (%s): %w", m.stage, err)
		}
	}
	// 3) 삽입: 분리된 새 규칙(강제 금지된 DROP DATABASE / SCHEMA).
	//
	// INSERT ... WHERE NOT EXISTS 사용: 사용자가 이미 같은 이름의 규칙을 만들었다면 덮어쓰지 않습니다.
	for _, r := range builtinInterceptRules {
		if _, ok := oldRuleNames[r.name]; !ok {
			continue // 기존 라이브러리에 이미 이 항목이 있음; 이름 변경 또는 업데이트는 처리됨
		}
		if _, err := d.Exec(`
INSERT INTO intercept_rules(name, enabled, priority, match_target, match_type, pattern, action, message, timeout_enabled, timeout_seconds, timeout_action)
SELECT $1, true, $2, $3, $4, $5, $6, $7, $8, $9, $10
WHERE NOT EXISTS (SELECT 1 FROM intercept_rules WHERE name = $1)`,
			r.name, r.priority, r.target, r.typ, r.pattern, r.action, r.message,
			r.timeoutEnabled, r.timeoutSeconds, r.timeoutAction,
		); err != nil {
			return fmt.Errorf("insert split rule %q: %w", r.name, err)
		}
	}
	return d.SetSetting(flag, "done")
}
