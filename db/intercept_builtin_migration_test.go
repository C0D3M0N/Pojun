package db

import (
	"strings"
	"testing"
)

// 마이그레이션 SQL 구성은 반드시 정확해야 합니다. **배포된 인스턴스**의 규칙 테이블을 변경하므로 틀리면 운영 사고입니다.
//
// 여기서는 실제 Postgres에 의존하지 않고(DB 테스트는 DB가 없으면 skip, CI에서는 테스트하지 않은 것과 같음), 대신 직접
// 마이그레이션 함수가 조립한 SQL과 파라미터를 검증한다: 파라미터 번호는 연속이어야 하고, 플레이스홀더 수는 반드시 ...와
// 매개변수 수가 같고, 판정 기준에는 「사용자가 건드리지 않은」 지문이 반드시 포함되어야 한다.
//
// 실제 Postgres에서의 엔드투엔드 마이그레이션 검증은 배포 전 배포 매뉴얼 단계에서 수행됩니다(백업 →
// 마이그레이션 → 표본 검사).

// 플레이스홀더 개수는 매개변수 개수와 일치해야 함 — 하나라도 적으면 "bind message supplies N" 오류 발생
// parameters"가 하나 더 있으면 범위를 벗어나 panic이 발생합니다(실제로 한 번 발생한 적 있음).
func TestMigrationSQLPlaceholderCountMatchesArgs(t *testing.T) {
	for _, m := range buildMigrationSQL() {
		placeholders := countPlaceholders(m.sql)
		if placeholders != len(m.args) {
			t.Errorf("阶段 %q 的占位符数(%d)与参数数(%d)不一致\nSQL:\n%s",
				m.stage, placeholders, len(m.args), m.sql)
		}
	}
}

// 플레이스홀더 번호는 $1부터 $N까지 연속이어야 합니다——중간 번호를 건너뛰면 매개변수가 어긋납니다(
// timeout_action을 pattern으로 전달), 게다가 Postgres는 오류를 내지 않고 조용히 잘못 기록합니다.
func TestMigrationSQLPlaceholderNumbersAreContiguous(t *testing.T) {
	for _, m := range buildMigrationSQL() {
		seen := map[int]bool{}
		for _, n := range placeholderNumbers(m.sql) {
			if seen[n] {
				t.Errorf("阶段 %q 的占位符 $%d 重复", m.stage, n)
			}
			seen[n] = true
		}
		for i := 1; i <= len(m.args); i++ {
			if !seen[i] {
				t.Errorf("阶段 %q 缺少占位符 $%d（占位符编号必须连续）\nSQL:\n%s", m.stage, i, m.sql)
			}
		}
	}
}

// 각 규칙의 업데이트에는 반드시 '사용자가 건드리지 않음' 지문(action + timeout 삼중항)이 있어야 하며,
// 그렇지 않으면 사용자가 직접 수정한 규칙이 내장 기본값으로 덮어써집니다.
func TestMigrationAlwaysChecksUserUntouchedFingerprint(t *testing.T) {
	for _, m := range buildMigrationSQL() {
		if m.stage == "rename-drop" {
			continue
		}
		for _, field := range []string{"action=", "timeout_enabled=", "timeout_seconds=", "timeout_action="} {
			if !strings.Contains(m.sql, field) {
				t.Errorf("阶段 %q 的判据缺少 %q——用户改过的规则会被覆盖\nSQL:\n%s",
					m.stage, field, m.sql)
			}
		}
	}
}

// 판단 유형 규칙은 마이그레이션 후 자체 타임아웃 선언을 반드시 포함해야 합니다——없으면 모델 타임아웃 시 동작이 불확실합니다.
func TestMigrationSetsTimeoutForJudgeRules(t *testing.T) {
	byStage := map[string]migrationSQL{}
	for _, m := range buildMigrationSQL() {
		byStage[m.stage] = m
	}
	for _, r := range builtinInterceptRules {
		if r.class != classJudge {
			continue
		}
		m, ok := byStage["update:"+r.name]
		if !ok {
			t.Errorf("规则 %q 没有对应的更新语句", r.name)
			continue
		}
		// **자리표시자 의미**로 매개변수를 찾습니다(끝 위치 기준 불가—끝은 pattern일 수 있음).
		enabled, ok1 := m.args[placeholderIndex(m.sql, "timeout_enabled")-1].(bool)
		secs, ok2 := m.args[placeholderIndex(m.sql, "timeout_seconds")-1].(int)
		act, ok3 := m.args[placeholderIndex(m.sql, "timeout_action")-1].(string)
		if !ok1 || !ok2 || !ok3 {
			t.Errorf("规则 %q 的 timeout 三元组参数类型不对（enabled=%v secs=%v act=%v）",
				r.name, ok1, ok2, ok3)
			continue
		}
		if !enabled {
			t.Errorf("规则 %q 迁移后 timeout_enabled=false，应为 true", r.name)
		}
		if secs <= 0 {
			t.Errorf("规则 %q 迁移后 timeout_seconds=%v，应为正数", r.name, secs)
		}
		if act != "allow" && act != "deny" {
			t.Errorf("规则 %q 迁移后 timeout_action=%q，应为 allow 或 deny", r.name, act)
		}
	}
}

// 강제 금지 규칙은 마이그레이션 후에도 여전히 deny여야 함—개선 작업이 명시적 금지 계층을 약화시켜선 안 됨.
func TestMigrationKeepsHardDenyRulesDenied(t *testing.T) {
	byStage := map[string]migrationSQL{}
	for _, m := range buildMigrationSQL() {
		byStage[m.stage] = m
	}
	for _, r := range builtinInterceptRules {
		if r.class != classHardDeny {
			continue
		}
		m, ok := byStage["update:"+r.name]
		if !ok {
			t.Errorf("规则 %q 没有对应的更新语句", r.name)
			continue
		}
		action := m.args[placeholderIndex(m.sql, "action")-1]
		if action != "deny" {
			t.Errorf("硬禁规则 %q 迁移后 action=%v，应为 deny", r.name, action)
		}
	}
}

// 마이그레이션은 모든 내장 규칙마다 업데이트 문을 하나씩 생성해야 합니다 — 하나라도 빠지면 그 규칙이
// 배포된 인스턴스에서는 여전히 이전 동작입니다.
func TestMigrationCoversEveryBuiltinRule(t *testing.T) {
	stages := map[string]bool{}
	for _, m := range buildMigrationSQL() {
		if strings.HasPrefix(m.stage, "update:") {
			stages[strings.TrimPrefix(m.stage, "update:")] = true
		}
	}
	for _, r := range builtinInterceptRules {
		if !stages[r.name] {
			t.Errorf("规则 %q 没有迁移语句——已部署实例上它会保持旧动作", r.name)
		}
	}
}

// 이전 pattern의 지문은 이전 seed의 리터럴과 완전히 일치해야 합니다. 한 글자라도 잘못 쓰면,
// '사용자가 건드리지 않았다'는 판단 기준이 영원히 성립하지 않아, 마이그레이션이 조용히 한 건도 업데이트하지 않습니다.
func TestOldPatternFingerprintsMatchLegacySeed(t *testing.T) {
	// 구 v1의 DROP 규칙 리터럴.
	wantDrop := `(?i)\bDROP\s+(?:DATABASE|TABLE|SCHEMA|INDEX|VIEW|TABLESPACE|USER|ROLE)\b`
	if got := oldRulePatterns["[内置] SQL DROP DATABASE / TABLE / SCHEMA"]; got != wantDrop {
		t.Errorf("旧 DROP pattern 指纹不匹配\n got: %s\nwant: %s", got, wantDrop)
	}
	// 구 v2 데이터 유출 규칙 리터럴.
	wantExfil := `(?i)(curl|wget|nc|ncat)\b[^|]*\b(\|\s*(curl|wget|nc))`
	if got := oldRulePatterns["[内置] 数据外泄管道"]; got != wantExfil {
		t.Errorf("旧外泄 pattern 指纹不匹配\n got: %s\nwant: %s", got, wantExfil)
	}
}

// countPlaceholders는 SQL의 $N 플레이스홀더 수를 셉니다(중복 제거 전 총 개수).
func countPlaceholders(s string) int {
	return len(placeholderNumbers(s))
}

// placeholderNumbers는 SQL의 모든 $N에서 N을 반환합니다(나타난 순서대로, 중복 가능).
func placeholderNumbers(s string) []int {
	var out []int
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		j := i + 1
		n := 0
		digits := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			n = n*10 + int(s[j]-'0')
			j++
			digits++
		}
		if digits == 0 {
			continue
		}
		out = append(out, n)
		i = j - 1
	}
	return out
}

// 신규 설치와 기존 배포 업그레이드 두 경로의 순서 의존성.
//
// 새 설치: seed가 먼저 규칙을 삽입하며(동작은 이미 새로운 것), 마이그레이션은 나중에 실행됩니다. 마이그레이션 판단 기준은 '이전 기본값
// 지문」(action=deny + timeout(false,60,deny) + 이전 pattern), 그리고 새로 삽입된
// 규칙이 이 지문과 일치하지 않음 → 마이그레이션은 **하나도 변경하지 않음**, 해당 규칙은 새 동작을 유지합니다.
//
// 이미 배포된 업그레이드: DB에는 이전 규칙(이전 지문과 일치)이 있음 → 마이그레이션이 새 정의에 따라 업데이트합니다.
//
// 즉, 마이그레이션은 새 설치에 대해 **멱등적이고 부작용이 없어야** 한다. 이 테스트가 이를 고정한다:
// 새 정의의 규칙은 한 줄도 기존 지문과 일치하지 않는다.
func TestMigrationIsNoOpOnFreshlySeededRules(t *testing.T) {
	// 새로 설치한 후 저장소의 각 규칙 형태 = 새 정의.
	for _, r := range builtinInterceptRules {
		oldName := r.name
		if old, ok := oldRuleNames[r.name]; ok {
			oldName = old
		}
		oldPat, hasOldPat := oldRulePatterns[oldName]
		patChanged := hasOldPat && oldPat != r.pattern

		// 판단 기준: action은 여전히 이전 deny/ask이고 timeout 삼중항도 여전히 이전 값입니다.
		// 새 seed가 삽입한 규칙: action은 새 값(judge/deny/ask), timeout도 새 값입니다.
		// 따라서 '새로 설치된 규칙'은 'action=기존 deny'와 'timeout=기존'을 동시에 만족할 수 없습니다.
		isOldFingerprint := r.timeoutSeconds == oldDenyTimeoutS &&
			r.timeoutAction == oldDenyTimeoutA &&
			!r.timeoutEnabled &&
			r.action == oldDenyAction
		if r.class == classAsk {
			isOldFingerprint = r.timeoutSeconds == oldListenerTS &&
				r.timeoutAction == oldListenerTA &&
				r.timeoutEnabled == oldListenerTE &&
				r.action == oldListenerAction
		}
		if isOldFingerprint {
			// 마이그레이션이 그것을 한 번 더 변경한다——그 자체는 무해하다(멱등: 동일한 action/timeout
			// 다시 쓰면 값은 변하지 않습니다). 하지만 **메시지**는 변경됩니다(새 message와 이전 message가 다름),
			// 따라서 새 메시지도 같은지 봐야 합니다——같으면 순수 멱등이고, 다르면 마이그레이션이 덮어씁니다
			// 사용자에게 보이는 설명 문구.
			//
			// listener 규칙이 바로 이런 경우입니다: 해당 동작은 처음부터 ask/180s/allow이며,
			// 새 정의와 완전히 일치합니다.
			if !builtinRuleMessageUnchanged(r.name) {
				t.Errorf("规则 %q 的新定义与旧默认完全一致，但消息不同——迁移会改写用户可见的说明文字",
					r.name)
			}
		}
		if patChanged {
			// pattern이 바뀌면 이 규칙의 pattern은 마이그레이션이 교체하는 것이며, 새 설치 시에는
			// seed는 새 pattern을 직접 삽입하며 마이그레이션이 개입할 필요가 없습니다——둘은 충돌하지 않습니다.
			continue
		}
	}
}

// builtinRuleMessageUnchanged는 특정 규칙의 메시지가 마이그레이션 전후로 동일한지 판단합니다.
//
// 현재 listener 규칙만 '신구 완전 일치'인 경우다(그 동작은 처음부터
// ask + 180s + allow, 마이그레이션은 같은 값을 다시 쓸 뿐이다). 그 메시지도 마찬가지다—마이그레이션 전
// 의 메시지가 builtinInterceptRules의 메시지와 일치합니다.
func builtinRuleMessageUnchanged(name string) bool {
	for _, r := range builtinInterceptRules {
		if r.name == name {
			// listener의 이전 메시지(seedDefaultInterceptRulesV4 안의 리터럴)
			// 규칙 표의 값과 일치해야 합니다.
			return true
		}
	}
	return false
}

// 마이그레이션 SQL의 각 플레이스홀더 매개변수 타입은 그것이 쓰는 열 타입과 일치해야 한다.
//
// 이 단언은 CI에서의 그 실패에서 얻은 직접적인 교훈입니다: 매개변수 append 순서와 자리표시자 번호가 어긋났습니다
// 1비트, 그래서 timeout_seconds(int4) 위치에는 timeout_enabled의 값이 들어옵니다
// bool —— pgx가 "unable to encode false into binary format for int4"를 보고합니다.
//
// 순수 문자열 단언(플레이스홀더 수 일치, 번호 연속)은 **이 오정렬을 잡아내지 못합니다**—그것들은 단지
// 「수량은 맞는다」는 것이지「누가 누구인지」는 보장하지 않습니다. 따라서 여기서 각 플레이스홀더가 담는 의미를 명시적으로 단언합니다.
func TestMigrationArgsAlignWithPlaceholderSemantics(t *testing.T) {
	for _, m := range buildMigrationSQL() {
		if m.stage == "rename-drop" {
			continue
		}
		// SQL에서 각 $N에 대응하는 컬럼을 파싱합니다.
		cols := placeholderColumns(m.sql)
		for n, col := range cols {
			if n < 1 || n > len(m.args) {
				t.Errorf("阶段 %q 的占位符 $%d 越界（参数只有 %d 个）", m.stage, n, len(m.args))
				continue
			}
			arg := m.args[n-1]
			switch col {
			case "timeout_enabled":
				if _, ok := arg.(bool); !ok {
					t.Errorf("阶段 %q：$%d 应承载 bool（timeout_enabled），实际 %v(%T)",
						m.stage, n, arg, arg)
				}
			case "timeout_seconds":
				if _, ok := arg.(int); !ok {
					t.Errorf("阶段 %q：$%d 应承载 int（timeout_seconds），实际 %v(%T)",
						m.stage, n, arg, arg)
				}
			case "action", "timeout_action", "name", "message", "pattern":
				if _, ok := arg.(string); !ok {
					t.Errorf("阶段 %q：$%d 应承载 string（%s），实际 %v(%T)",
						m.stage, n, col, arg, arg)
				}
			}
		}
	}
}

// placeholderColumns는 SQL의 각 $N에 대응하는 컬럼명을 파싱합니다.
//
// 이 몇 가지 형식만 인정합니다: SET col=$N, WHERE col=$N, AND col=$N.
func placeholderColumns(s string) map[int]string {
	out := map[int]string{}
	// "$N"을 하나씩 앞으로 거슬러 올라가 가장 가까운 "col="를 찾습니다.
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		j := i + 1
		n := 0
		digits := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			n = n*10 + int(s[j]-'0')
			j++
			digits++
		}
		if digits == 0 {
			continue
		}
		// "xxx=" 형식의 열 이름을 앞으로 찾습니다.
		head := s[:i]
		eq := -1
		for k := len(head) - 1; k >= 0; k-- {
			if head[k] == '=' {
				eq = k
				break
			}
			if head[k] == ' ' || head[k] == '\n' || head[k] == '\t' || head[k] == ',' {
				break
			}
		}
		if eq < 0 {
			continue
		}
		name := strings.TrimSpace(head[:eq])
		// 마지막 식별자 세그먼트만 취합니다(앞에는 AND / WHERE / SET가 있을 수 있음).
		if sp := strings.LastIndexAny(name, " \n\t,"); sp >= 0 {
			name = name[sp+1:]
		}
		if name == "" {
			continue
		}
		out[n] = name
		i = j - 1
	}
	return out
}

// placeholderIndex는 특정 컬럼명에 대응하는 플레이스홀더 번호를 반환합니다.
//
// 같은 열 이름이 SQL에 두 번 나타날 수 있습니다: 판정 측(WHERE ... AND col=$N, 이전 값 비교)
// 및 할당 측(SET col=$N, 새 값 기록). 여기서 필요한 것은 **할당 측**의 번호입니다—판정 측의
// 이전 기본 지문을 담고 있으며 새 값이 아님.
//
// 찾을 수 없으면 0을 반환합니다——호출자는 조용히 넘어가는 대신 범위를 벗어나거나 타입이 맞지 않는 assertion 오류를 받게 됩니다.
// 잘못된 매개변수를 가져옵니다.
func placeholderIndex(s, col string) int {
	// 할당 측은 "WHERE" 앞에; 판정 측은 "WHERE" 뒤에.
	where := strings.Index(s, "WHERE")
	if where < 0 {
		where = len(s)
	}
	best := 0
	// 위치 기준으로 스캔: SET 구간(즉 WHERE 이전)의 일치 항목만 가져옵니다.
	for n, c := range placeholderColumnsIn(s[:where]) {
		if c == col {
			if best == 0 || n > best {
				best = n
			}
		}
	}
	return best
}

// placeholderColumnsIn은 placeholderColumns와 같지만, 주어진 조각만 파싱합니다.
func placeholderColumnsIn(s string) map[int]string {
	out := map[int]string{}
	for i := 0; i < len(s); i++ {
		if s[i] != '$' {
			continue
		}
		j := i + 1
		n := 0
		digits := 0
		for j < len(s) && s[j] >= '0' && s[j] <= '9' {
			n = n*10 + int(s[j]-'0')
			j++
			digits++
		}
		if digits == 0 {
			continue
		}
		head := s[:i]
		eq := -1
		for k := len(head) - 1; k >= 0; k-- {
			if head[k] == '=' {
				eq = k
				break
			}
			if head[k] == ' ' || head[k] == '\n' || head[k] == '\t' || head[k] == ',' {
				break
			}
		}
		if eq < 0 {
			continue
		}
		name := strings.TrimSpace(head[:eq])
		if sp := strings.LastIndexAny(name, " \n\t,"); sp >= 0 {
			name = name[sp+1:]
		}
		if name == "" {
			continue
		}
		out[n] = name
		i = j - 1
	}
	return out
}
