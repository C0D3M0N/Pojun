package db

import (
	"testing"
)

// agent의 단일 run wall-clock 예산의 **시드 기본값**은 반드시 1200s(20분)여야 합니다.
//
// 이 값을 고정한 이유(2026-10-21 수정):
//
// 업스트림 POJUN-upstream의 시드는 기본이 1200s이며, 짧은 run → exhausted →
// 기획자가 trace를 보고 진행 상황을 판단 → 추가 파견하거나 전술을 바꿈」으로 작은 단계로 빠르게 반복하는 폐루프를 형성합니다.
//
// 우리는 2026-10-20에 이를 3600s로 이전했으며, 이유는 「89개 의도 exhausted vs 8개
// done → 너무 타이트함'. 그 원인 귀속은 틀렸습니다: exhausted는 실패 신호가 아니라 '이 작은 단계가
// 「완료」 신호. 3600s로 늘리면 오히려 폐루프가 깨짐—run이 1시간으로 늘어나면 부딪히는 거의
// 모두 하드 상한이며, 기획자가 보는 것은 전부 '실행 시간 초과' → 같은 체인 계속 할당 → 실측 4.1시간
// 기계 시간 대비 사실 산출은 0이다.
//
// 당시의 또 다른 교란 요인(컨텍스트 창 200K → 1M)은 별도로 수정했다. 두 변수가 섞여
// 여러 개를 하나로 함께 귀인한 것이 이번 우회의 근원입니다. 이 테스트는 그것이 세 번째로 변경되는 걸 막습니다.
func TestBuiltinAgentsUseSeedRunSeconds(t *testing.T) {
	// 내장 agent는 모두 run_seconds를 명시적으로 지정하지 않습니다(nil → 시드 기본값 사용).
	// pentest는 유일한 예외입니다. 명시적으로 0 = 시간 제한 없음(한 사람이 전체 침투 체인을 수행,
	// 단일 run의 벽시계 시간에 끊기지 않아야 합니다).
	for _, a := range builtinAgents {
		if a.key == "pentest" {
			if a.runSeconds == nil {
				t.Error("pentest 应显式设 run_seconds=0（不限时），实际是 nil")
			} else if *a.runSeconds != 0 {
				t.Errorf("pentest 的 run_seconds = %d, want 0", *a.runSeconds)
			}
			continue
		}
		if a.runSeconds != nil {
			t.Errorf("内置 agent %q 显式指定了 run_seconds=%d —— 应留 nil 走种子默认（1200），"+
				"否则调种子默认值时它不会跟着变", a.key, *a.runSeconds)
		}
	}
}

// 마이그레이션 방향은 반드시 3600→1200(run을 짧게)이어야 하며, 반대가 아닙니다.
//
// 이 항목이 고정하는 것은 【방향】입니다. 이전의 1200→3600 마이그레이션이 바로 우회로의 근원이었고, 그것은 한 번의
// 일회성 마이그레이션: 실행하면 사라져서 사후에 방향의 정오를 검증할 수 없다. 재작성 로직을 applyAgentRunSeconds로 추출한다
// 그래야 단위 테스트에서 직접 검증할 수 있습니다.
func TestApplyAgentRunSecondsDirection(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	// key는 CHECK (key ~ '^[a-z][a-z0-9_]*$')와 일치해야 한다.
	const key = "runsec_migrate_test"
	if _, err := d.Exec(`DELETE FROM agents WHERE key=$1`, key); err != nil {
		t.Fatal(err)
	}
	if _, err := d.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled,run_seconds)
VALUES ($1,'t','t','assistant',false,true,3600)`, key); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { d.Exec(`DELETE FROM agents WHERE key=$1`, key) })

	// 마이그레이션 방향: 3600 → 1200.
	if err := d.applyAgentRunSeconds(3600, 1200); err != nil {
		t.Fatalf("applyAgentRunSeconds: %v", err)
	}

	var got int
	if err := d.QueryRow(`SELECT run_seconds FROM agents WHERE key=$1`, key).Scan(&got); err != nil {
		t.Fatal(err)
	}
	if got != 1200 {
		t.Errorf("run_seconds = %d, want 1200（迁移方向必须是 3600→1200）", got)
	}
}

// 「여전히 이전 값」인 행만 변경: 사용자가 직접 조정한 인스턴스는 그대로 유지.
func TestApplyAgentRunSecondsOnlyTouchesMatchingRows(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()

	rows := []struct {
		key  string
		secs int
	}{
		{"runsec_keep_a", 900},  // 사용자 자체 조정 → 변경 없음
		{"runsec_move_b", 3600}, // 기존 기본값 → 1200으로 변경
	}
	for _, r := range rows {
		if _, err := d.Exec(`DELETE FROM agents WHERE key=$1`, r.key); err != nil {
			t.Fatal(err)
		}
		if _, err := d.Exec(`INSERT INTO agents(key,name,description,role,builtin,enabled,run_seconds)
VALUES ($1,'t','t','assistant',false,true,$2)`, r.key, r.secs); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, r := range rows {
			d.Exec(`DELETE FROM agents WHERE key=$1`, r.key)
		}
	})

	if err := d.applyAgentRunSeconds(3600, 1200); err != nil {
		t.Fatalf("applyAgentRunSeconds: %v", err)
	}

	for _, r := range rows {
		var got int
		if err := d.QueryRow(`SELECT run_seconds FROM agents WHERE key=$1`, r.key).Scan(&got); err != nil {
			t.Fatal(err)
		}
		want := r.secs
		if r.secs == 3600 {
			want = 1200
		}
		if got != want {
			t.Errorf("%s: run_seconds = %d, want %d", r.key, got, want)
		}
	}
}
