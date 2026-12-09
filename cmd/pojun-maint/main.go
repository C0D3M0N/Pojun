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
	cfgPath := fs.String("config", "/opt/pojun/config.json", "POJUN config.json 路径")
	dataDir := fs.String("data", "", "数据目录（默认取 config 目录下的 data）")
	force := fs.Bool("force", false, "reset-prompts: 覆盖自定义编辑；previews: 重新生成已 ready 的预览")
	taskID := fs.Int64("task", 0, "previews: 只处理指定任务 ID")
	all := fs.Bool("all", false, "previews: 处理所有任务")
	outPath := fs.String("out", "", "scope-audit: 把逐行结果写成 JSON 文件（只读，不删除任何数据）")
	_ = fs.Parse(os.Args[2:])

	dsn, err := loadDSN(*cfgPath)
	if err != nil {
		fail(err)
	}
	pg, err := db.Open(dsn)
	if err != nil {
		fail(fmt.Errorf("连接数据库失败：%w", err))
	}
	if *dataDir == "" {
		*dataDir = filepath.Join(filepath.Dir(*cfgPath), "data")
	}
	if err := pg.EnsureTaskArtifactsTable(); err != nil {
		fail(fmt.Errorf("建表失败：%w", err))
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
		fail(fmt.Errorf("审计失败：%w", err))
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
	fmt.Printf("auto 范围行 %d（任务 %d 个）：应保留 %d，建议清理 %d\n", len(items), len(tasks), len(items)-bad, bad)
	for _, reason := range []string{"ok", "no-baseline", "infra-blacklist", "outside-baseline"} {
		if n := byReason[reason]; n > 0 {
			fmt.Printf("  %-18s %d\n", reason, n)
		}
	}
	if bad > 0 {
		fmt.Println("\n建议清理（仅列出前 50 条；--out 可拿全量 JSON）：")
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
		fmt.Printf("\n全量清单已写入 %s（0600）\n", outPath)
	}
	fmt.Println("\n注意：本命令只读，不删除任何范围行；清理需先备份并人工确认。")
}

func fail(err error) {
	fmt.Fprintf(os.Stderr, "[x] %v\n", err)
	os.Exit(1)
}

// loadDSN 从 config.json 的 database 段拼 DSN（与服务端同源）。
func loadDSN(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("读取配置失败：%w", err)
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
		return "", fmt.Errorf("config.json 缺少 database 配置")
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
		fail(fmt.Errorf("读取任务失败：%w", err))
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
			fmt.Printf("[task %s] 补登记 %d 张，跳过重复 %d 张\n", taskID, added, skipped)
		}
		totalAdded += added
		totalSkipped += skipped
	}
	fmt.Printf("\n完成：共补登记 %d 张，跳过 %d 张\n", totalAdded, totalSkipped)
}

// generatePreviews 为历史 Office/PDF 附件补生成取样预览（v0.4.21）。
// 用法：--task <id> 或 --all；--force 重新生成已 ready 的。
func generatePreviews(pg *db.DB, dataDir string, onlyTask int64, all, force bool) {
	fmt.Printf("[previews] LibreOffice/pdftoppm 可用性：soffice=%v pdftoppm=%v\n", func() bool {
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
		fail(fmt.Errorf("previews 需要 --task <id> 或 --all"))
	}
	totalReady, totalSkip, totalFail := 0, 0, 0
	for _, taskID := range taskIDs {
		list, err := pg.ListTaskArtifacts(taskID)
		if err != nil {
			fmt.Printf("[task %s] 读取附件失败：%v\n", taskID, err)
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
			fmt.Printf("[task %s] #%d %s → ready（%d 页）\n", taskID, a.ID, a.Name, pages)
			totalReady++
		}
	}
	fmt.Printf("\n完成：生成 %d，跳过 %d，失败 %d\n", totalReady, totalSkip, totalFail)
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
		SizeBytes: size, SHA256: sha, Note: "工作目录历史文件：" + rel,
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
		fail(fmt.Errorf("读取 agents 失败：%w", err))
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
			fmt.Printf("[%s] 已是最新\n", a.Key)
			continue
		}
		changed++
		if !force {
			fmt.Printf("[%s] 与内置版本不同（当前 %d 字节，内置 %d 字节）；加 --force 写回\n",
				a.Key, len(cur), len(tmpl))
			continue
		}
		ver, err := pg.ResetPromptToDefault(a.ID, tmpl)
		if err != nil {
			fmt.Printf("[%s] 写回失败：%v\n", a.Key, err)
			continue
		}
		fmt.Printf("[%s] 已更新到内置版本 v%d\n", a.Key, ver)
	}
	fmt.Printf("\n完成：%d 个 agent 有差异\n", changed)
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
	fmt.Printf("完成：已修复 %d 个附件文件权限（目录 0750 / 文件 0644）\n", fixed)
}
