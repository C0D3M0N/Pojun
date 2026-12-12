package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/eval"
)

// runBench는 P1-4 평가 harness의 오프라인 진입점이다.
//
//	pojun-maint bench score --config ... --scenario dvwa-sqli-xss --task 18 [--out run.json]
//	pojun-maint bench validate [--scenario <dir>|builtin-id]
//	pojun-maint bench compare --a run-a.json --b run-b.json [--out diff.json] [--markdown diff.md]
//	pojun-maint bench retrieval --config ... [--golden golden.jsonl] [--out metrics.json] [--build-golden]
//
// score는 작업 데이터만 읽습니다: agent를 다시 실행하지 않고, DB를 변경하지 않으며, 네트워크 요청을 보내지 않습니다.
// retrieval은 지식 베이스만 읽습니다: 기본적으로 eval.BuiltinGoldenQueries()를 실행합니다(패키지에 포함된 3개 kb-pack의
// 소규모 샘플), 외부 네트워크에 접근하지 않습니다; --build-golden은 저장소 내 approved 제목으로 자체 점검 기준선을 생성합니다.
func runBench(args []string) {
	if len(args) == 0 {
		benchUsage()
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("bench "+sub, flag.ExitOnError)
	cfgPath := fs.String("config", "/opt/pojun/config.json", "POJUN config.json 경로")
	scenarioPath := fs.String("scenario", "", "시나리오 manifest 파일 또는 디렉터리")
	taskID := fs.Int64("task", 0, "score: 점수를 매길 작업 ID")
	outPath := fs.String("out", "", "JSON 파일 출력")
	aPath := fs.String("a", "", "compare: 기준선 RunResult JSON")
	bPath := fs.String("b", "", "compare: 새 RunResult JSON")
	mdPath := fs.String("markdown", "", "compare: Markdown 보고서 추가 출력")
	goldenPath := fs.String("golden", "", "retrieval: golden JSONL(기본값은 내장 소규모 샘플)")
	buildGolden := fs.Bool("build-golden", false, "retrieval: 라이브러리 내 approved 제목으로 golden JSONL을 --out에 생성")
	goldenLimit := fs.Int("limit", 120, "retrieval --build-golden: 최대 생성 항목 수")
	_ = fs.Parse(args[1:])

	switch sub {
	case "validate":
		scs, err := resolveScenarios(*scenarioPath)
		if err != nil {
			fail(err)
		}
		for _, sc := range scs {
			fmt.Printf("OK  %-40s required=%d optional=%d stages=%d\n",
				sc.ID, sc.RequiredCount(), len(sc.Expected)-sc.RequiredCount(), len(sc.Stages))
		}
		fmt.Printf("총 %d개 시나리오, 모두 검증 통과\n", len(scs))

	case "score":
		if strings.TrimSpace(*scenarioPath) == "" || *taskID <= 0 {
			fail(fmt.Errorf("score에는 --scenario와 --task가 필요합니다"))
		}
		sc, err := resolveScenario(*scenarioPath)
		if err != nil {
			fail(err)
		}
		dsn, err := loadDSN(*cfgPath)
		if err != nil {
			fail(err)
		}
		pg, err := db.OpenReadOnly(dsn)
		if err != nil {
			fail(fmt.Errorf("데이터베이스 연결 실패: %w", err))
		}
		defer pg.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		res, err := eval.ScoreTask(ctx, pg, sc, *taskID)
		if err != nil {
			fail(err)
		}
		printRunResult(res)
		if *outPath != "" {
			if err := eval.WriteJSON(*outPath, res); err != nil {
				fail(err)
			}
			fmt.Printf("%s에 기록했습니다\n", *outPath)
		}

	case "compare":
		if strings.TrimSpace(*aPath) == "" || strings.TrimSpace(*bPath) == "" {
			fail(fmt.Errorf("compare에는 --a와 --b가 필요합니다"))
		}
		a, err := eval.ReadRunResult(*aPath)
		if err != nil {
			fail(err)
		}
		b, err := eval.ReadRunResult(*bPath)
		if err != nil {
			fail(err)
		}
		cmp, err := eval.CompareRuns(a, b)
		if err != nil {
			fail(err)
		}
		md := cmp.Markdown()
		fmt.Print(md)
		if *outPath != "" {
			if err := eval.WriteJSON(*outPath, cmp); err != nil {
				fail(err)
			}
			fmt.Printf("%s에 기록했습니다\n", *outPath)
		}
		if *mdPath != "" {
			if err := os.WriteFile(*mdPath, []byte(md), 0o644); err != nil {
				fail(err)
			}
			fmt.Printf("%s에 기록했습니다\n", *mdPath)
		}
		if cmp.Regressed {
			os.Exit(1) // 회귀 시 CI/스크립트에 0이 아닌 종료 코드를 제공합니다
		}

	case "retrieval":
		dsn, err := loadDSN(*cfgPath)
		if err != nil {
			fail(err)
		}
		pg, err := db.OpenReadOnly(dsn)
		if err != nil {
			fail(fmt.Errorf("데이터베이스 연결 실패: %w", err))
		}
		defer pg.Close()
		ctx, cancel := context.WithTimeout(context.Background(), 120*time.Second)
		defer cancel()
		if *buildGolden {
			queries, err := eval.BuildGoldenFromKB(ctx, pg.KB(), *goldenLimit)
			if err != nil {
				fail(err)
			}
			if *outPath == "" {
				fail(fmt.Errorf("--build-golden 사용 시 --out <golden.jsonl>이 필요합니다"))
			}
			if err := eval.WriteGoldenQueries(*outPath, queries); err != nil {
				fail(err)
			}
			fmt.Printf("승인된 %d개의 제목으로 %s 생성 완료\n", len(queries), *outPath)
			return
		}
		queries := eval.BuiltinGoldenQueries()
		source := "builtin"
		if strings.TrimSpace(*goldenPath) != "" {
			queries, err = eval.LoadGoldenQueries(*goldenPath)
			if err != nil {
				fail(err)
			}
			source = *goldenPath
		}
		if len(queries) == 0 {
			fail(fmt.Errorf("평가할 쿼리가 없습니다(golden이 비어 있음)"))
		}
		m := eval.EvaluateQueries(ctx, pg.KB(), queries)
		fmt.Printf("검색 평가: %d개 쿼리(출처 %s)\n", len(queries), source)
		fmt.Printf("Recall@5=%.3f  MRR@10=%.3f  nDCG@10=%.3f  결과 없음 비율=%.1f%%  P95=%.0fms\n",
			m.RecallAt5, m.MRRAt10, m.NDCGAt10, m.NoResultRate*100, m.P95LatencyMS)
		if m.RecallAt5 == 0 && m.NoResultRate > 0 {
			fmt.Println("힌트: 내장 샘플 의존성은 함께 제공된 kb-pack으로 가져왔으며 approved 상태입니다. 라이브러리가 비어 있으면 먼저 pojun-maint library import를 실행하세요.")
		}
		if *outPath != "" {
			if err := eval.WriteJSON(*outPath, m); err != nil {
				fail(err)
			}
			fmt.Printf("%s에 기록했습니다\n", *outPath)
		}

	default:
		benchUsage()
		os.Exit(2)
	}
}

// resolveScenario는 세 가지 표기법을 지원합니다: manifest 파일 경로, 내장 시나리오 ID, 그리고 (단
// validate에 사용되는) 디렉터리. 내장 시나리오는 go:embed를 통해 바이너리와 함께 배포되므로 배포 머신에서는 필요 없다
// eval/scenarios를 추가 업로드합니다.
func resolveScenario(arg string) (*eval.Scenario, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return nil, fmt.Errorf("--scenario는 비어 있을 수 없습니다")
	}
	if _, err := os.Stat(arg); err == nil {
		return eval.LoadScenario(arg)
	}
	return eval.BuiltinScenario(arg)
}

func resolveScenarios(arg string) ([]*eval.Scenario, error) {
	arg = strings.TrimSpace(arg)
	if arg == "" {
		return eval.BuiltinScenarios()
	}
	if st, err := os.Stat(arg); err == nil {
		if st.IsDir() {
			return eval.LoadScenarios(arg)
		}
		sc, err := eval.LoadScenario(arg)
		if err != nil {
			return nil, err
		}
		return []*eval.Scenario{sc}, nil
	}
	sc, err := eval.BuiltinScenario(arg)
	if err != nil {
		return nil, err
	}
	return []*eval.Scenario{sc}, nil
}

func printRunResult(r *eval.RunResult) {
	fmt.Printf("시나리오: %s (%s)\n", r.ScenarioID, r.ScenarioName)
	fmt.Printf("작업: #%d  상태=%s  목표=%d/%d\n", r.TaskID, r.Status, r.GoalsMet, r.GoalsTotal)
	fmt.Printf("결과: %s  %s\n", passText(r.Pass), r.PassReason)
	fmt.Printf("필수 항목: %d/%d  예상 적중(선택 포함): %d/%d  추가 발견: %d  추가율: %.1f%%\n",
		r.RequiredFound, r.RequiredTotal, r.ExpectedFound, len(r.Expected), r.UnexpectedN, r.ExtraRate*100)
	fmt.Printf("증거 완전성: %.1f%%  단계 커버리지: %d/%d\n", r.EvidenceCompleteness*100, r.StagesSeen, r.StageTotal)
	dur := fmt.Sprintf("%.1f분", r.DurationMinutes)
	if !r.DurationComparable {
		dur += "(최종 상태가 아니며 타임아웃 판정에 참여하지 않음)"
	}
	fmt.Printf("Token: in=%d out=%d  비용: $%.4f (known=%v)  소요 시간: %s  첨부: %d\n",
		r.TokensInput, r.TokensOutput, r.CostUSD, r.CostKnown, dur, r.Artifacts)
	if len(r.BudgetNote) > 0 {
		fmt.Printf("예산 알림: %s\n", strings.Join(r.BudgetNote, "；"))
	}
	for _, e := range r.Expected {
		mark := "✗"
		if e.Matched {
			mark = "✓"
		}
		opt := ""
		if e.Optional {
			opt = " (optional)"
		}
		fmt.Printf("  %s %s%s  증거=%d/%d\n", mark, e.VulnClass, opt, e.EvidenceRunes, e.MinEvidenceRunes)
	}
}

func passText(v bool) string {
	if v {
		return "PASS"
	}
	return "FAIL"
}

func benchUsage() {
	fmt.Fprintln(os.Stderr, `usage:
  pojun-maint bench score    --config <config.json> --scenario <builtin-id|scenario.json> --task <id> [--out run.json]
  pojun-maint bench validate [--scenario <scenarios-dir|builtin-id>]
  pojun-maint bench compare  --a <baseline.json> --b <new.json> [--out diff.json] [--markdown diff.md]
  pojun-maint bench retrieval --config <config.json> [--golden <golden.jsonl>] [--out metrics.json]
  pojun-maint bench retrieval --config <config.json> --build-golden --out <golden.jsonl> [--limit 120]`)
}
