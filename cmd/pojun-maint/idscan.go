package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"sort"
	"strings"

	"github.com/chu0119/pojun/traffic"
)

// runIDScan implements the offline identity scanner (issue #40). It is
// deliberately dispatched before the shared pojun-maint FlagSet: the scanner
// needs no PostgreSQL, and the shared FlagSet would reject its own flags with
// exit 2 before any work began.
func runIDScan(args []string) {
	fs := flag.NewFlagSet("idscan", flag.ExitOnError)
	cfgPath := fs.String("config", "/opt/pojun/config.json", "config.json 경로(기본 data 디렉터리 추론에만 사용)")
	dataDir := fs.String("data", "", "데이터 디렉터리(config 디렉터리 아래의 data가 기본)")
	dbPath := fs.String("db", "", "index.sqlite 직접 지정(--data보다 우선)")
	wordlist := fs.String("wordlist", "", "단어 목록 JSON(기본 내장; 같은 id는 덮어쓰고 새 id는 추가)")
	allowlist := fs.String("allowlist", "", "허용 목록 JSON(term_id/host + reason)")
	taskMapPath := fs.String("task-map", "", "host→task 매핑 JSON(선택 사항, 작업별 요약용)")
	tiers := fs.String("tiers", "A,B", "활성화 목록: A,B 또는 A,B,C")
	hosts := fs.String("host", "", "이 host만 스캔(쉼표로 구분)")
	since := fs.Int64("since", 0, "ts >= 해당 Unix 초만 스캔")
	until := fs.Int64("until", 0, "ts < 해당 Unix 초만 스캔")
	limit := fs.Int("limit", 0, "최대 스캔할 exchange 수(0=무제한)")
	batch := fs.Int("batch", 200, "배치당 행 수(최대 1000)")
	maxBody := fs.Int64("max-body-bytes", traffic.IdentityDefaultMaxBodyBytes, "단일 본문 최대 읽기 바이트(기본 5 MiB, 녹화 임계값 내 전체 본문 포함)")
	outPath := fs.String("out", "", "전체 보고서를 JSON(0600)으로 작성")
	failOnFindings := fs.Bool("fail-on-findings", false, "finding이 있으면 종료 코드 3 (회귀 게이트로 사용 가능)")
	_ = fs.Parse(args)

	if *dataDir == "" && *dbPath == "" {
		*dataDir = filepath.Join(filepath.Dir(*cfgPath), "data")
	}
	opt := traffic.IdentityScanOptions{
		DBPath:       *dbPath,
		DataDir:      *dataDir,
		Tiers:        splitCSV(*tiers),
		Hosts:        splitCSV(*hosts),
		Since:        *since,
		Until:        *until,
		Limit:        *limit,
		Batch:        *batch,
		MaxBodyBytes: *maxBody,
	}
	if *wordlist != "" {
		lex, err := traffic.LoadLexicon(*wordlist)
		if err != nil {
			fail(err)
		}
		opt.Lexicon = lex
	}
	if *allowlist != "" {
		allow, err := traffic.LoadAllowlist(*allowlist)
		if err != nil {
			fail(err)
		}
		opt.Allowlist = allow
	}
	if *taskMapPath != "" {
		m, err := loadIDScanTaskMap(*taskMapPath)
		if err != nil {
			fail(err)
		}
		opt.TaskMap = m
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	rep, err := traffic.ScanIdentity(ctx, opt)
	if err != nil {
		fail(err)
	}
	printIDScanSummary(rep)
	if *outPath != "" {
		raw, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(*outPath, raw, 0o600); err != nil {
			fail(err)
		}
		// WriteFile only applies the mode when creating; chmod so an existing
		// file cannot keep a wider mode.
		_ = os.Chmod(*outPath, 0o600)
		fmt.Printf("\n전체 보고서가 %s에 기록되었습니다(0600)\n", *outPath)
	}
	if *failOnFindings && rep.FindingsTotal > 0 {
		os.Exit(3)
	}
}

func splitCSV(s string) []string {
	var out []string
	for _, part := range strings.Split(s, ",") {
		if p := strings.TrimSpace(part); p != "" {
			out = append(out, p)
		}
	}
	return out
}

type idscanTaskMapFile struct {
	Hosts map[string][]int64 `json:"hosts"`
}

func loadIDScanTaskMap(path string) (map[string][]int64, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("작업 매핑 읽기 실패: %w", err)
	}
	var f idscanTaskMapFile
	if err := json.Unmarshal(raw, &f); err != nil {
		return nil, fmt.Errorf("작업 매핑 파싱 실패: %w", err)
	}
	if len(f.Hosts) == 0 {
		return nil, fmt.Errorf("작업 매핑 파일에 hosts가 없습니다")
	}
	return f.Hosts, nil
}

func printIDScanSummary(rep *traffic.IdentityReport) {
	fmt.Println("오프라인 ID 스캔(읽기 전용)")
	fmt.Printf("  라이브러리: %s(mode=%s)\n", rep.DB.Path, rep.DB.Mode)
	fmt.Printf("  단어 목록: %s(%s)  A=%d B=%d C=%d\n", rep.Lexicon.Version, rep.Lexicon.Source,
		rep.Lexicon.Counts["A"], rep.Lexicon.Counts["B"], rep.Lexicon.Counts["C"])
	fmt.Printf("  스캔: %d 행 / %d 배치 / 잘림=%s / 소요 시간 %dms\n", rep.Scan.Scanned, rep.Scan.Batches,
		boolText(rep.Scan.Truncated), rep.Scan.DurationMillis)
	cov := rep.Coverage
	fmt.Printf("  커버리지: 본문 있음 %d/%d(%.1f%%)  요청 %d  응답 %d\n", cov.WithBody, cov.Eligible,
		cov.CaptureCoverage*100, cov.RequestCapture, cov.ResponseCapture)
	fmt.Printf("  스캔 커버리지: %.1f%%  본문 읽기 %d 바이트  잘림 %d  바이너리 건너뜀 %d  blob 누락 %d\n",
		cov.ScanCoverage*100, cov.BodyBytesRead, cov.BodyTruncated, rep.Scan.BinarySkipped, rep.Scan.BlobMissing)
	fmt.Printf("  제외: HEAD=%d 1xx=%d 204/205=%d 304=%d status0=%d legacy=%d\n",
		cov.Excluded.HEAD, cov.Excluded.Informational1xx, cov.Excluded.NoContent,
		cov.Excluded.NotModified304, cov.Excluded.FailedStatus0, cov.LegacyRows)
	fmt.Printf("  A: %d 적중 / %d exchange   B: %d / %d   C: %d / %d\n",
		rep.Lists["A"].Hits, rep.Lists["A"].Exchanges,
		rep.Lists["B"].Hits, rep.Lists["B"].Exchanges,
		rep.Lists["C"].Hits, rep.Lists["C"].Exchanges)
	fmt.Printf("  findings: %d (보고서 내 %d건 나열)  화이트리스트 억제 %d\n",
		rep.FindingsTotal, len(rep.Findings), rep.Suppressed.ByAllowlist)

	hosts := append([]traffic.IdentityHostStat(nil), rep.Hosts...)
	sort.Slice(hosts, func(i, j int) bool {
		hi, hj := hosts[i], hosts[j]
		ti := hi.Hits["A"] + hi.Hits["B"] + hi.Hits["C"] + hi.Findings
		tj := hj.Hits["A"] + hj.Hits["B"] + hj.Hits["C"] + hj.Findings
		if ti != tj {
			return ti > tj
		}
		return hi.Host < hj.Host
	})
	if len(hosts) > 0 {
		fmt.Println("\nTop hosts（적중 총수 기준）:")
		fmt.Printf("  %-42s %8s %8s %8s %6s %6s %6s %8s\n", "host", "exch", "eligible", "withBody", "A", "B", "C", "findings")
		for i, h := range hosts {
			if i >= 50 {
				break
			}
			fmt.Printf("  %-42s %8d %8d %8d %6d %6d %6d %8d\n", h.Host, h.Exchanges, h.Eligible, h.WithBody,
				h.Hits["A"], h.Hits["B"], h.Hits["C"], h.Findings)
		}
	}
	if len(rep.Samples) > 0 {
		fmt.Println("\n샘플(익명 처리, 최대 10개):")
		for i, s := range rep.Samples {
			if i >= 10 {
				break
			}
			fmt.Printf("  [%s] %s %s %s @%d %s\n", s.List, s.Host, s.TermID, s.Where, s.Offset, s.Snippet)
		}
	}
	if len(rep.Warnings) > 0 {
		fmt.Println("\n경고:")
		for _, w := range rep.Warnings {
			fmt.Printf("  - %s\n", w)
		}
	}
}

func boolText(b bool) string {
	if b {
		return "예"
	}
	return "아니요"
}
