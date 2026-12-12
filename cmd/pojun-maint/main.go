// pojun-maint 是离线维护工具（v0.4.13）：对已有部署做一次性数据修补，
// 不经过 Web 登录。两类操作：
//
//	pojun-maint scan-artifacts  --config /opt/pojun/config.json
//	 扫描所有任务工作目录里的历史图片，补登记为证据附件（与 v0.4.10 的
//	 POST /api/tasks/{id}/artifacts/scan 同逻辑，用于批量补齐老任务）。
//
//	pojun-maint reset-prompts --config /opt/pojun/config.json [--force]
//	 把内置 agent 提示词更新到当前二进制内置版本（老库的 prompt 是首次安装
//	 时的旧版，新版本不会自动覆盖）。默认只报告差异；--force 才写回（会覆盖
//	 该 agent 的自定义编辑，慎用）。
//
//	pojun-maint idscan --config /opt/pojun/config.json [--db FILE] [--out FILE]
//	 离线只读扫描流量索引，统计品牌/能力/工具默认值命中与录制覆盖率（issue #40）。
//	 不连 PostgreSQL、不发网络请求、不写流量库。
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
	maxPerRun    = 60 // 单次扫描最多新增，避免一次把临时文件全收进来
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
	// library 的子命令各有自己的 flag 集，且 lint 不需要数据库。
	if cmd == "library" {
		runLibrary(os.Args[2:])
		return
	}
	// bench 也是独立 flag 集：score/compare/validate 各有自己的参数，不能和
	// scan-artifacts 的共享 flag 混在一起。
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

// auditAutoScope 按自动范围归属规则回放 source=auto 的范围行，输出
// 「应保留/建议清理」清单。只读——删除必须先 pg_dump 备份、人工确认后执行。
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

// loadDSN 从 config.json 的 database 段拼 DSN（与服务端同源）。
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
	// 与 config.PostgresDSN 保持一致：允许 install.sh 之外的发行方式直接写 dsn。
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

// scanArtifacts 扫描所有任务目录并补登记图片（去重/限量/忽略 artifacts 自身）。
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
		// #50：限额与服务端同源（settings 可覆盖，不再各抄一份常量）。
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

// generatePreviews 为历史 Office/PDF 附件补生成取样预览（v0.4.21）。
// 用法：--task <id> 或 --all；--force 重新生成已 ready 的。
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
	// 0644：pojun-maint 以 root 运行时，0600 会让服务进程（pojun 用户）
	// 读不了，http.ServeFile 直接 403「图片打不开」——v0.4.18 修复。
	// 目录本身 700 属 pojun，文件 0644 不会向其他用户暴露。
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

// resetPrompts 把内置 agent 提示词与当前二进制版本比对，可选写回。
func resetPrompts(pg *db.DB, force bool) {
	seeds := agent.BuiltinPromptSeeds()
	// reporter / retester 不在 BuiltinPromptSeeds 里（它们由 server 在
	// first-insert 时 seed 自己的常量），维护时一并纳入比对与写回。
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

// fixArtifactPermissions 修复历史附件权限（v0.4.18）：早期 pojun-maint 以 root
// 写 0600 的附件，服务进程（pojun 用户）读不了 → 图片 403。统一改为
// 目录 0750 / 文件 0644（artifacts 目录本身在任务目录下，不对外）。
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
