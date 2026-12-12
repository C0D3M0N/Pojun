package eval

import (
	"embed"
	"encoding/json"
	"fmt"
	"sort"
	"strings"
)

// 내장 시나리오는 바이너리와 함께 배포됩니다. release zip에는 실행 파일과 skills만 포함되며, 저장소에 있는
// eval/scenarios 디렉터리; embed 후 `pojun-maint bench score --scenario dvwa-sqli-xss`
// 모든 배포 환경에서 바로 사용할 수 있으며, 더 이상 수동 manifest 업로드에 의존하지 않습니다.
//
//go:embed scenarios/*.json
var builtinScenarios embed.FS

// BuiltinScenarioIDs는 내장 시나리오 ID를 (정렬 후) 반환하며, CLI 힌트에 사용됩니다.
func BuiltinScenarioIDs() []string {
	entries, err := builtinScenarios.ReadDir("scenarios")
	if err != nil {
		return nil
	}
	ids := make([]string, 0, len(entries))
	for _, e := range entries {
		name := strings.TrimSuffix(e.Name(), ".json")
		if name != e.Name() {
			ids = append(ids, name)
		}
	}
	sort.Strings(ids)
	return ids
}

// BuiltinScenario은 ID로 내장 시나리오를 읽습니다.
func BuiltinScenario(id string) (*Scenario, error) {
	id = strings.TrimSuffix(strings.TrimSpace(id), ".json")
	if id == "" || strings.ContainsAny(id, `/\`) {
		return nil, fmt.Errorf("내장 시나리오 ID가 유효하지 않습니다: %q", id)
	}
	b, err := builtinScenarios.ReadFile("scenarios/" + id + ".json")
	if err != nil {
		return nil, fmt.Errorf("내장 시나리오 %q가 존재하지 않습니다 (사용 가능: %s)", id, strings.Join(BuiltinScenarioIDs(), ", "))
	}
	var sc Scenario
	if err := json.Unmarshal(b, &sc); err != nil {
		return nil, fmt.Errorf("내장 시나리오 %s: %w", id, err)
	}
	if err := sc.Validate(); err != nil {
		return nil, fmt.Errorf("내장 시나리오 %s: %w", id, err)
	}
	return &sc, nil
}

// BuiltinScenarios는 모든 내장 시나리오를 읽고 검증한다(ID 고유).
func BuiltinScenarios() ([]*Scenario, error) {
	ids := BuiltinScenarioIDs()
	out := make([]*Scenario, 0, len(ids))
	for _, id := range ids {
		sc, err := BuiltinScenario(id)
		if err != nil {
			return nil, err
		}
		out = append(out, sc)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("내장된 시나리오가 없습니다")
	}
	return out, nil
}
