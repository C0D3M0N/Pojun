// pojun-maint는 오프라인 유지보수 도구(v0.4.13)입니다: 기존 배포에 대해 일회성 데이터 패치를 수행하며,
// 웹 로그인을 거치지 않습니다. 두 가지 유형의 작업:
//
//	pojun-maint scan-artifacts  --config /opt/pojun/config.json
//	 모든 태스크 작업 디렉터리의 이전 이미지를 스캔하여 증거 첨부로 추가 등록합니다(v0.4.10의
//	 POST /api/tasks/{id}/artifacts/scan 동일 로직이며, 오래된 작업을 일괄 보완하는 데 사용).
//
//	pojun-maint reset-prompts --config /opt/pojun/config.json [--force]
//	 내장 agent 프롬프트를 현재 바이너리에 내장된 버전으로 업데이트합니다(구 라이브러리의 prompt는 최초 설치 시
//	 당시의 구버전이며, 새 버전은 자동으로 덮어쓰지 않습니다). 기본적으로는 차이만 보고합니다; --force일 때만 다시 기록합니다(덮어씁니다
//	 해당 agent의 사용자 정의 편집은 신중히 사용).
//
//	pojun-maint idscan --config /opt/pojun/config.json [--db FILE] [--out FILE]
//	 오프라인 읽기 전용으로 트래픽 인덱스를 스캔해 브랜드/기능/도구 기본값 적중과 녹화 커버리지를 집계합니다(issue #40).
//	 PostgreSQL에 연결하지 않고, 네트워크 요청을 보내지 않으며, 트래픽 저장소에 쓰지 않습니다.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/chu0119/pojun/agent"
	"github.com/chu0119/pojun/db"
	"github.com/chu0119/pojun/docpreview"
)

const (
	maxPerRun    = 60 // 단일 스캔당 최대 신규 추가하며, 한 번에 임시 파일을 모두 모으지 않도록 합니다
	artifactsDir = "artifacts"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: pojun-maint <scan-artifacts|previews|reset-prompts|fix-permissions|scope-audit|idscan|bench|library> --config <config.json> [--force] [--out file]")
		os.Exit(2)
	}
	cmd := os.Args[1]
	// idscan is offline and read-only: it needs neither PostgreSQL nor the shared
	// flag set (whose ExitOnError would reject --db/--tiers/--task-map with exit 2).
	if cmd == "idscan" {
		runIDScan(os.Args[2:])
		return
	}
	// library의 하위 명령은 각자 flag 집합을 가지며, lint에는 데이터베이스가 필요 없습니다.
	if cmd == "library" {
		runLibrary(os.Args[2:])
		return
	}
	// bench도 독립적인 flag 집합입니다: score/compare/validate는 각각 자체 파라미터를 가지며, 함께 사용할 수 없습니다.
	// scan-artifacts의 공유 flag가 섞여 있다.
	if cmd == "bench" {
		runBench(os.Args[2:])
		return
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fs.String("config", "/opt/pojun/config.json", "POJUN config.json 경로")
	dataDir := fs.String("data", "", "데이터 디렉터리(config 디렉터리 아래의 data가 기본)")
	force := fs.Bool("force", false, "reset-prompts: 사용자 지정 편집 덮어쓰기; previews: 이미 ready 상태인 미리보기 다시 생성")
	taskID := fs.Int64("task", 0, "previews: 지정된 작업 ID만 처리")
	all := fs.Bool("all", false, "previews: 모든 작업 처리")
	outPath := fs.String("out", "", "scope-audit: 줄별 결과를 JSON 파일로 작성합니다(읽기 전용, 데이터 삭제 없음).")
	_ = fs.Parse(os.Args[2:])

	dsn, err := loadDSN(*cfgPath)
	if err != nil {
		fail(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		fail(fmt.Errorf("데이터베이스 연결 실패: %w", err))
	}
	if *dataDir == "" {
		*dataDir = filepath.Join(filepath.Dir(*cfgPath), "data")
	}
	if err := pg.EnsureTaskArtifactsTable(); err != nil {
		fail(fmt.Errorf("테이블 생성 실패: %w", err))
	}

	switch cmd {
	case "scan-artifacts":
		scanArtifacts(pg, *dataDir)
	case "previews":
		generatePreviews(pg, *dataDir, *taskID, *all, *force)
	case "reset-prompts":
		resetPrompts(pg, *force)
	case "fix-permissions":
		fixArtifactPermissions(*dataDir)
	case "scope-audit":
		auditAutoScope(pg, *outPath)
	default:
		fmt.Fprintln(os.Stderr, "unknown command:", cmd)
		os.Exit(2)
	}
}

// auditAutoScope는 자동 범위 귀속 규칙에 따라 source=auto인 범위 행을 재생하고, 출력합니다
// "유지해야 함/정리 권장" 목록. 읽기 전용——삭제는 반드시 pg_dump 백업과 수동 확인 후 실행해야 한다.
func auditAutoScope(pg *db.DB, outPath string) {
	items, err := pg.Assets().AuditAutoScope()
	if err != nil {
		fail(fmt.Errorf("감사 실패: %w", err))
	}
	byReason := map[string]int{}
	tasks := map[int64]bool{}
	bad := 0
	for _, it := range items {
		byReason[it.Reason]++
		tasks[it.TaskID] = true
		if !it.Allowed {
			bad++
		}
	}
	fmt.Printf("auto 범위 줄 %d(작업 %d개): 유지해야 함 %d, 정리 권장 %d\n", len(items), len(tasks), len(items)-bad, bad)
	for _, reason := range []string{"ok", "no-baseline", "infra-blacklist", "outside-baseline"} {
		if n := byReason[reason]; n > 0 {
			fmt.Printf("  %-18s %d\n", reason, n)
		}
	}
	if bad > 0 {
		fmt.Println("\n정리 제안(앞 50개만 나열; --out으로 전체 JSON 획득 가능):")
		shown := 0
		for _, it := range items {
			if it.Allowed {
				continue
			}
			target := it.Domain
			if target == "" {
				target = it.Net
			}
			fmt.Printf("  task=%d kind=%s value=%s reason=%s\n", it.TaskID, it.Kind, target, it.Reason)
			shown++
			if shown >= 50 {
				break
			}
		}
	}
	if outPath != "" {
		raw, err := json.MarshalIndent(items, "", "  ")
		if err != nil {
			fail(err)
		}
		if err := os.WriteFile(outPath, raw, 0o600); err != nil {
			fail(err)
		}
		fmt.Printf("\n전체 목록이 %s에 기록되었습니다(0600)\n", outPath)
	}
	fmt.Println("\n주의: 이 명령은 읽기 전용이며 어떤 범위 행도 삭제하지 않습니다; 정리는 먼저 백업하고 수동 확인해야 합니다.")
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "[x] %v\n", err)
	os.Exit(1)
}

// loadDSN은 config.json의 database 섹션에서 DSN을 조립함(서버와 동일 소스).
func loadDSN(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("구성 읽기 실패: %w", err)
	}
	var c struct {
		Database struct {
			DSN      string `json:"dsn"`
			Host     string `json:"host"`
			Port     int    `json:"port"`
			User     string `json:"user"`
			Password string `json:"password"`
			DBName   string `json:"dbname"`
			SSLMode  string `json:"sslmode"`
		} `json:"database"`
	}
	if err := json.Unmarshal(raw, &c); err != nil {
		return "", err
	}
	d := c.Database
	// config.PostgresDSN과 일관되게: install.sh 외 배포 방식이 dsn을 직접 쓰도록 허용합니다.
	if strings.TrimSpace(d.DSN) != "" {
		return strings.TrimSpace(d.DSN), nil
	}
	if d.Host == "" || d.User == "" || d.DBName == "" {
		return "", fmt.Errorf("config.json에 database 구성이 없습니다")
	}
	if d.Port == 0 {
		d.Port = 5432
	}
	if d.SSLMode == "" {
		d.SSLMode = "disable"
	}
	return fmt.Sprintf("host=%s port=%d user=%s password=%s dbname=%s sslmode=%s",
		d.Host, d.Port, d.User, d.Password, d.DBName, d.SSLMode), nil
}

// scanArtifacts는 모든 작업 디렉터리를 스캔하고 이미지를 추가 등록합니다(중복 제거/개수 제한/artifacts 자체 무시).
func scanArtifacts(pg *db.DB, dataDir string) {
	tasks, err := pg.ListTasks()
	if err != nil {
		fail(fmt.Errorf("작업 읽기 실패: %w", err))
	}
	totalAdded, totalSkipped := 0, 0
	for _, t := range tasks {
		taskID := strconv.FormatInt(t.ID, 10)
		root := filepath.Join(dataDir, "tasks", taskID)
		artDir := filepath.Join(root, artifactsDir)
		if _, err := os.Stat(root); err != nil {
			continue
		}
		existing := map[string]bool{}
		if list, e := pg.ListTaskArtifacts(taskID); e == nil {
			for _, a := range list {
				existing[a.SHA256] = true
			}
		}
		count, bytesUsed, _ := pg.CountTaskArtifacts(taskID)
		// #50: 한도가 서버와 동일한 소스(settings로 재정의 가능, 더 이상 상수를 각각 복제하지 않음).
		maxCount, maxBytes := pg.ArtifactQuota()
		added, skipped := 0, 0
		_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return nil
			}
			if d.IsDir() {
				if path == artDir {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Type()&os.ModeSymlink != 0 {
				return nil
			}
			switch strings.ToLower(filepath.Ext(path)) {
			case ".png", ".jpg", ".jpeg", ".gif", ".webp",
				".pdf", ".doc", ".docx", ".odt", ".rtf",
				".xls", ".xlsx", ".ods", ".csv",
				".ppt", ".pptx", ".odp":
			default:
				return nil
			}
			info, e := d.Info()
			if e != nil || info.Size() <= 0 || info.Size() > db.ArtifactMaxFileBytesDefault {
				return nil
			}
			if added >= maxPerRun || count+added >= maxCount {
				return nil
			}
			if bytesUsed+info.Size() > maxBytes {
				return nil
			}
			sha, e := fileSHA(path)
			if e != nil {
				return nil
			}
			if existing[sha] {
				skipped++
				return nil
			}
			if e := register(pg, dataDir, taskID, path, root, sha, info.Size()); e != nil {
				fmt.Printf("  [warn] task %s %s: %v\n", taskID, filepath.Base(path), e)
				return nil
			}
			existing[sha] = true
			bytesUsed += info.Size()
			added++
			return nil
		})
		if added > 0 || skipped > 0 {
			fmt.Printf("[task %s] %d장 추가 등록, 중복 %d장 건너뜀\n", taskID, added, skipped)
		}
		totalAdded += added
		totalSkipped += skipped
	}
	fmt.Printf("\n완료: 총 %d장 보충 등록, %d장 건너뜀\n", totalAdded, totalSkipped)
}

// generatePreviews는 과거 Office/PDF 첨부 파일에 샘플 미리보기를 보완 생성합니다(v0.4.21).
// 사용법: --task <id> 또는 --all; --force는 이미 ready 상태인 것을 다시 생성합니다.
func generatePreviews(pg *db.DB, dataDir string, onlyTask int64, all, force bool) {
	fmt.Printf("[previews] LibreOffice/pdftoppm 사용 가능 여부: soffice=%v pdftoppm=%v\n", func() bool {
		s, _ := docpreview.Available()
		return s
	}(), func() bool {
		_, p := docpreview.Available()
		return p
	}())
	var taskIDs []string
	if onlyTask > 0 {
		taskIDs = []string{strconv.FormatInt(onlyTask, 10)}
	} else if all {
		ids, err := pg.ListArtifactTaskIDs()
		if err != nil {
			fail(err)
		}
		taskIDs = ids
	} else {
		fail(fmt.Errorf("previews에는 --task <id> 또는 --all이 필요합니다"))
	}
	totalReady, totalSkip, totalFail := 0, 0, 0
	for _, taskID := range taskIDs {
		list, err := pg.ListTaskArtifacts(taskID)
		if err != nil {
			fmt.Printf("[task %s] 첨부 파일 읽기 실패: %v\n", taskID, err)
			continue
		}
		for _, a := range list {
			if !docpreview.Supports(a.Name) {
				continue
			}
			if !force && a.PreviewState == "ready" && a.PreviewPages > 0 {
				totalSkip++
				continue
			}
			src := filepath.Join(dataDir, a.Storage)
			outDir := filepath.Join(dataDir, "tasks", taskID, "artifacts", "previews", strconv.FormatInt(a.ID, 10))
			pages, err := docpreview.Generate(context.Background(), src, outDir, docpreview.DefaultPages)
			if err != nil {
				state := "failed"
				if errors.Is(err, docpreview.ErrSofficeMissing) || errors.Is(err, docpreview.ErrPdftoppmMissing) {
					state = "skipped"
				}
				_ = pg.SetTaskArtifactPreview(a.ID, state, 0, err.Error())
				fmt.Printf("[task %s] #%d %s → %s：%v\n", taskID, a.ID, a.Name, state, err)
				totalFail++
				continue
			}
			_ = pg.SetTaskArtifactPreview(a.ID, "ready", pages, "")
			fmt.Printf("[task %s] #%d %s → ready(%d 페이지)\n", taskID, a.ID, a.Name, pages)
			totalReady++
		}
	}
	fmt.Printf("\n완료: 생성 %d, 건너뜀 %d, 실패 %d\n", totalReady, totalSkip, totalFail)
}

func fileSHA(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func register(pg *db.DB, dataDir, taskID, path, taskRoot, sha string, size int64) error {
	base := filepath.Base(path)
	name := base
	if decoded, err := url.QueryUnescape(base); err == nil && decoded != "" {
		name = decoded
	}
	rel, _ := filepath.Rel(taskRoot, path)
	dstRel := filepath.Join("tasks", taskID, artifactsDir,
		fmt.Sprintf("%d-%s", time.Now().UnixNano(), sanitize(name)))
	dst := filepath.Join(dataDir, dstRel)
	if err := os.MkdirAll(filepath.Dir(dst), 0o700); err != nil {
		return err
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	// 0644: pojun-maint가 root로 실행될 때, 0600은 서비스 프로세스(pojun 사용자)가
	// 읽을 수 없으면 http.ServeFile이 바로 403 '이미지를 열 수 없음'——v0.4.18에서 수정.
	// 디렉터리 자체는 700이고 pojun 소유이며, 파일 0644는 다른 사용자에게 노출되지 않습니다.
	if err := os.WriteFile(dst, data, 0o644); err != nil {
		return err
	}
	kind, mime := kindByExt(name)
	a := &db.TaskArtifact{
		TaskID: taskID, Name: name, Kind: kind, Mime: mime,
		SizeBytes: size, SHA256: sha, Note: "작업 디렉터리의 이전 파일:" + rel,
		Storage: dstRel,
	}
	if err := pg.InsertTaskArtifact(context.Background(), a); err != nil {
		_ = os.Remove(dst)
		return err
	}
	return nil
}

func sanitize(name string) string {
	name = strings.ReplaceAll(name, "/", "_")
	name = strings.ReplaceAll(name, "\\", "_")
	return name
}

func kindByExt(name string) (string, string) {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".png":
		return "image", "image/png"
	case ".jpg", ".jpeg":
		return "image", "image/jpeg"
	case ".gif":
		return "image", "image/gif"
	case ".webp":
		return "image", "image/webp"
	}
	return "other", "application/octet-stream"
}

// resetPrompts는 내장 agent 프롬프트를 현재 바이너리 버전과 비교하고 선택적으로 다시 씁니다.
func resetPrompts(pg *db.DB, force bool) {
	seeds := agent.BuiltinPromptSeeds()
	// reporter / retester는 BuiltinPromptSeeds에 없습니다(이들은 server가 ...에서
	// first-insert 시 seed 자신의 상수), 유지보수 시 함께 비교와 write-back에 포함.
	seeds["reporter"] = agent.KoreanPrompt("reporter", agent.ReporterDefaultPrompt)
	seeds["retester"] = agent.KoreanPrompt("retester", agent.RetesterDefaultPrompt)
	list, err := pg.ListAgents()
	if err != nil {
		fail(fmt.Errorf("agents 읽기 실패: %w", err))
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Key < list[j].Key })
	changed := 0
	for _, a := range list {
		tmpl, ok := seeds[a.Key]
		if !ok {
			continue
		}
		cur, err := pg.CurrentPrompt(a.ID)
		if err != nil {
			cur = ""
		}
		if cur == tmpl {
			fmt.Printf("[%s] 최신 상태입니다\n", a.Key)
			continue
		}
		changed++
		if !force {
			fmt.Printf("[%s] 내장 버전과 다름(현재 %d바이트, 내장 %d바이트); --force를 추가해 다시 쓰기\n",
				a.Key, len(cur), len(tmpl))
			continue
		}
		ver, err := pg.ResetPromptToDefault(a.ID, tmpl)
		if err != nil {
			fmt.Printf("[%s] 쓰기 실패: %v\n", a.Key, err)
			continue
		}
		fmt.Printf("[%s] 내장 버전 v%d로 업데이트되었습니다\n", a.Key, ver)
	}
	fmt.Printf("\n완료: %d개 agent에 차이가 있음\n", changed)
}

// fixArtifactPermissions는 기존 첨부 파일 권한을 수정합니다(v0.4.18): 초기 pojun-maint는 root로
// 0600으로 기록된 첨부 파일을 서비스 프로세스(pojun 사용자)가 읽지 못함 → 이미지 403. 일괄 변경
// 디렉터리 0750 / 파일 0644(artifacts 디렉터리는 작업 디렉터리 아래에 있으며 외부에 노출되지 않음).
func fixArtifactPermissions(dataDir string) {
	root := filepath.Join(dataDir, "tasks")
	fixed := 0
	_ = filepath.WalkDir(root, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.IsDir() {
			if d.Name() == artifactsDir {
				_ = os.Chmod(path, 0o750)
			}
			return nil
		}
		if filepath.Base(filepath.Dir(path)) != artifactsDir {
			return nil
		}
		if err := os.Chmod(path, 0o644); err == nil {
			fixed++
		}
		return nil
	})
	fmt.Printf("완료: 첨부 파일 %d개의 권한을 수정했습니다(디렉터리 0750 / 파일 0644)\n", fixed)
}
