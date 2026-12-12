package main

// 지식 베이스 콘텐츠 패키지의 오프라인 검증 및 가져오기.
//
//	pojun-maint library lint   --pack skills/web-attack-methods/kb-packs/kb-web-api
//	pojun-maint library import --pack <dir> --config /opt/pojun/config.json [--status approved]
//
// lint는 DB에 연결하지 않으므로 CI에 넣을 수 있고, import는 시작 시 시딩과 동일한 SeedKBEntriesBatch를 사용합니다,
// 동일 id+version은 한 번만 재생되며 사용자의 기존 항목을 덮어쓰지 않습니다.
//
// 외부 가져오기의 기본값은 draft입니다: manifest의 review_status는 업스트림이 자체 기입했을 수 있으므로 신뢰 기준으로 사용할 수 없습니다
// ‘수동 검토 완료’ 증거. 명시적 --status approved일 때만 기본 검색에 바로 들어갑니다.

import (
	"flag"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/chu0119/pojun/db"
)

var (
	dangerousCommandRE = regexp.MustCompile(`(?i)(rm\s+-[a-z]*r[a-z]*f?\s+/(\s|$)|mkfs(\.|\s)|dd\s+if=.*of=/dev/|:\(\)\s*\{\s*:\|:&\s*\};:)`)
	secretRE           = regexp.MustCompile(`(AKIA[0-9A-Z]{16}|sk_live_[0-9A-Za-z]{16,}|ghp_[0-9A-Za-z]{20,}|-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----)`)
	ipv4RE             = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
)

// publicIPs는 응답 본문의 문서/내부망이 아닌 IPv4를 반환한다. Go RE2는 부정 lookahead를 지원하지 않으므로 먼저 매칭한 뒤 필터링한다.
func publicIPs(s string) []string {
	var out []string
	for _, ip := range ipv4RE.FindAllString(s, -1) {
		switch {
		case strings.HasPrefix(ip, "10."),
			strings.HasPrefix(ip, "127."),
			strings.HasPrefix(ip, "169.254."),
			strings.HasPrefix(ip, "192.168."),
			strings.HasPrefix(ip, "192.0.2."),
			strings.HasPrefix(ip, "198.51.100."),
			strings.HasPrefix(ip, "203.0.113."):
			continue
		}
		if strings.HasPrefix(ip, "172.") {
			var b int
			if _, err := fmt.Sscanf(ip, "172.%d.", &b); err == nil && b >= 16 && b <= 31 {
				continue
			}
		}
		if strings.HasPrefix(ip, "100.") {
			var b int
			if _, err := fmt.Sscanf(ip, "100.%d.", &b); err == nil && b >= 64 && b <= 127 {
				continue // 100.64.0.0/10 통신사급 NAT / 클라우드 메타데이터
			}
		}
		out = append(out, ip)
	}
	return out
}

func runLibrary(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "usage: pojun-maint library <lint|import> --pack <dir> [--config path] [--status draft|approved]")
		os.Exit(2)
	}
	sub := args[0]
	fs := flag.NewFlagSet("library "+sub, flag.ExitOnError)
	packDir := fs.String("pack", "", "콘텐츠 팩 디렉터리(manifest.json 포함)")
	cfgPath := fs.String("config", "/opt/pojun/config.json", "import: POJUN config.json 경로")
	status := fs.String("status", "", "import: 초기 상태(기본값 draft; approved만 기본 검색에 포함)")
	_ = fs.Parse(args[1:])
	if strings.TrimSpace(*packDir) == "" {
		fail(fmt.Errorf("--pack을 지정해야 합니다"))
	}
	switch sub {
	case "lint":
		if err := lintKBPack(*packDir); err != nil {
			fail(err)
		}
	case "import":
		if err := importKBPack(*packDir, *cfgPath, *status); err != nil {
			fail(err)
		}
	default:
		fmt.Fprintln(os.Stderr, "unknown library subcommand:", sub)
		os.Exit(2)
	}
}

func lintKBPack(dir string) error {
	pack, err := db.LoadKBPack(dir)
	if err != nil {
		return err
	}
	errs := db.ValidateKBPack(pack)
	warnings := 0
	for _, e := range pack.Entries {
		prefix := "《" + e.Title + "》"
		for _, c := range e.Commands {
			if dangerousCommandRE.MatchString(c) {
				errs = append(errs, fmt.Errorf("%s에 파괴적 명령 포함: %s", prefix, clipForLint(c, 120)))
			}
			if secretRE.MatchString(c) {
				errs = append(errs, fmt.Errorf("%s 명령에 하드코딩된 키가 있는 것으로 보입니다", prefix))
			}
			if ips := publicIPs(c); len(ips) > 0 {
				fmt.Printf("경고: %s에 공인 IP %s 포함(콘텐츠 패키지는 문서 자리표시자 대역을 사용해야 함)\n", prefix, strings.Join(ips, ","))
				warnings++
			}
		}
		for _, text := range []string{e.Title, e.Description, e.Detail} {
			if secretRE.MatchString(text) {
				errs = append(errs, fmt.Errorf("%s 본문에 키가 포함된 것으로 보입니다", prefix))
				break
			}
			if ips := publicIPs(text); len(ips) > 0 {
				fmt.Printf("경고: %s 본문에 공인 IP %s가 포함되어 있습니다(콘텐츠 패키지는 문서 자리 표시자 네트워크 대역을 사용해야 합니다)\n", prefix, strings.Join(ips, ","))
				warnings++
				break
			}
		}
	}
	for _, e := range errs {
		fmt.Printf("오류: %v\n", e)
	}
	m := pack.Manifest
	fmt.Printf("패키지 %s@%s: %d건, 오류 %d, 경고 %d\n", m.ID, m.Version, len(pack.Entries), len(errs), warnings)
	if len(errs) > 0 {
		return fmt.Errorf("콘텐츠 패키지 검증 실패(%d개 오류)", len(errs))
	}
	return nil
}

func importKBPack(dir, cfgPath, status string) error {
	pack, err := db.LoadKBPack(dir)
	if err != nil {
		return err
	}
	// 외부 가져오기는 기본적으로 draft이며, manifest에 스스로 적힌 review_status를 신뢰하지 않습니다.
	target := db.KBStatusDraft
	if strings.TrimSpace(status) != "" {
		target = strings.TrimSpace(status)
	}
	if err := db.SetKBPackStatus(pack, target); err != nil {
		return fmt.Errorf("--status 는 draft/approved 만 가능합니다")
	}
	dsn, err := loadDSN(cfgPath)
	if err != nil {
		if env := strings.TrimSpace(os.Getenv("POJUN_PG_DSN")); env != "" {
			dsn, err = env, nil
		}
	}
	if err != nil {
		return err
	}
	pg, err := db.Open(dsn)
	if err != nil {
		return fmt.Errorf("데이터베이스 연결 실패: %w", err)
	}
	defer pg.Close()
	if err := pg.SeedKBPack(pack); err != nil {
		return err
	}
	fmt.Printf("패키지 %s@%s을(를) 가져왔습니다: %d개(상태 %s). 동일 버전을 중복으로 가져오면 flag에 의해 건너뜁니다.\n",
		pack.Manifest.ID, pack.Manifest.Version, len(pack.Entries), target)
	if target == db.KBStatusDraft {
		fmt.Println("안내: 초안은 기본 검색에 포함되지 않습니다. 지식 페이지에서 승인(approved)된 후에만 agent에 표시됩니다.")
	}
	return nil
}

func clipForLint(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
