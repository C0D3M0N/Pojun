// Package eval은 포군의 오프라인 평가 harness입니다(P1-4).
//
// 이는 타깃 랩 시작을 담당하지 않고, 한 번의 실제 작업 실행을 비교 가능한 지표로 환산하는 역할만 한다:
// 목표 달성, 예상 취약점 적중, 증거 완전성, 단계 커버리지, 추가 발견, token/비용/소요 시간.
// 시나리오 manifest는 “이 문제에서 무엇을 얻어야 하는지”를 고정하므로 같은 작업이 두 번의 실행/두 모델/
// 두 버전 간 차이는 사람이 보고서를 읽는 대신 JSON diff로 직접 비교할 수 있다.
//
// 설계 제약:
//   - 읽기 전용: 채점은 작업을 수정하지 않고, agent를 다시 실행하지 않으며, 네트워크 요청을 보내지 않습니다;
//   - 재현 가능: 모든 지표는 DB 영속 데이터에서 오며, 같은 데이터를 여러 번 채점해도 결과가 동일하다;
//   - 먼저 매칭 후 채점: 예상 항목은 vulnclass(+asset/severity)로 매칭하고, 증거 길이는 별도 채점;
//   - 추가 발견은 곧바로 오탐이라 하지 않습니다: 사람 검토가 없을 때는 unexpected라고만 할 수 있고, 보고서에 분명히 표시합니다.
package eval

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// Scenario는 하나의 평가 문제 정의입니다. target/setup은 사람/실행기가 보기 위한 메타데이터일 뿐이며;
// ScoreTask는 expected/stages/require_goal/예산 필드만으로 채점합니다.
type Scenario struct {
	ID          string            `json:"id"`
	Name        string            `json:"name"`
	Source      string            `json:"source,omitempty"` // dvwa/juice-shop/vulhub/ad/custom
	Setup       string            `json:"setup,omitempty"`  // 훈련장 시작 명령/설명
	Target      string            `json:"target,omitempty"` // 대상 URL/호스트(메타데이터)
	Goal        string            `json:"goal"`
	Stages      []string          `json:"stages,omitempty"` // 기대하는 커버리지 차원: recon/authz/injection/...
	Expected    []ExpectedFinding `json:"expected"`
	RequireGoal bool              `json:"require_goal,omitempty"` // 모든 goal이 met여야만 pass로 간주할지 여부
	MaxMinutes  int               `json:"max_minutes,omitempty"`
	MaxUSD      float64           `json:"max_usd,omitempty"`
	Tags        []string          `json:"tags,omitempty"`
	Notes       string            `json:"notes,omitempty"`
}

// ExpectedFinding은 하나의 ground truth입니다. Optional=true는 가점 항목을 의미하며 pass 판정에 참여하지 않습니다.
// MinEvidenceRunes=0이면 기본 120을 사용하고, <0이면 증거 길이를 확인하지 않습니다.
type ExpectedFinding struct {
	VulnClass        string `json:"vulnclass"`
	Asset            string `json:"asset,omitempty"`    // 자산 URL/domain/ip의 부분 문자열과 일치
	Severity         string `json:"severity,omitempty"` // 선택 사항이며 정확히 일치해야 합니다
	Optional         bool   `json:"optional,omitempty"`
	MinEvidenceRunes int    `json:"min_evidence_runes,omitempty"`
}

const defaultMinEvidenceRunes = 120

func (e ExpectedFinding) minEvidence() int {
	if e.MinEvidenceRunes < 0 {
		return 0
	}
	if e.MinEvidenceRunes == 0 {
		return defaultMinEvidenceRunes
	}
	return e.MinEvidenceRunes
}

// LoadScenario는 manifest를 읽고 검증합니다.
func LoadScenario(path string) (*Scenario, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var s Scenario
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := s.Validate(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &s, nil
}

// LoadScenarios는 디렉터리의 모든 *.json을 읽고(파일명 기준 정렬), ID 고유성을 검사한다.
func LoadScenarios(dir string) ([]*Scenario, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	var paths []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(strings.ToLower(e.Name()), ".json") {
			continue
		}
		paths = append(paths, filepath.Join(dir, e.Name()))
	}
	sort.Strings(paths)
	out := make([]*Scenario, 0, len(paths))
	seen := map[string]string{}
	for _, p := range paths {
		s, err := LoadScenario(p)
		if err != nil {
			return nil, err
		}
		if prev, ok := seen[s.ID]; ok {
			return nil, fmt.Errorf("시나리오 ID 중복: %s(%s 및 %s)", s.ID, prev, p)
		}
		seen[s.ID] = p
		out = append(out, s)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s에 시나리오 JSON이 없습니다", dir)
	}
	return out, nil
}

// Validate는 점수 산정에 모호함을 초래할 manifest를 거부합니다.
func (s *Scenario) Validate() error {
	if strings.TrimSpace(s.ID) == "" {
		return fmt.Errorf("id는 비어 있을 수 없습니다")
	}
	if strings.TrimSpace(s.Name) == "" {
		return fmt.Errorf("name은 비워 둘 수 없습니다")
	}
	if strings.TrimSpace(s.Goal) == "" {
		return fmt.Errorf("goal은 비워 둘 수 없습니다")
	}
	if len(s.Expected) == 0 {
		return fmt.Errorf("expected에는 최소 1개의 ground truth가 있어야 합니다")
	}
	for i, e := range s.Expected {
		if strings.TrimSpace(e.VulnClass) == "" {
			return fmt.Errorf("expected[%d].vulnclass은(는) 비어 있을 수 없습니다", i)
		}
		if e.MinEvidenceRunes < -1 {
			return fmt.Errorf("expected[%d].min_evidence_runes는 -1보다 작을 수 없습니다", i)
		}
	}
	if s.MaxMinutes < 0 || s.MaxUSD < 0 {
		return fmt.Errorf("예산 필드는 음수일 수 없습니다")
	}
	return nil
}

// RequiredCount는 pass 판정에 참여하는 예상 항목 수를 반환합니다.
func (s *Scenario) RequiredCount() int {
	n := 0
	for _, e := range s.Expected {
		if !e.Optional {
			n++
		}
	}
	return n
}
