package agent

// 任务级后台作业（v0.7.0）：job_start / job_status / job_output / job_stop。
//
// ## 为什么需要它
//
// 现场诊断里大量「跑到一半就没了」的深挖，根因之一是单意图墙钟：长扫描、爆破、
// 多步利用链必须在一个意图里跑完，超时即被判死；下一个意图从零开始重做。
// 平台已有 Bash 的后台能力，但它绑在单次 run 的会话里，run 结束进程就没人管，
// 也没有跨意图的「作业台账」。
//
// 本组工具把作业落到 tasks/<id>/shared/jobs/：
//   - <name>.sh    作业脚本（末尾回写退出码）
//   - <name>.log   stdout+stderr
//   - <name>.json  元数据（pid/命令/启动时间/发起意图）
//
// 于是：worker A 起一个长爆破 → run 结束也不影响进程 → 后续任意意图用 job_status/
// job_output 取结果；planner 也可以轮询作业而不是反复派新意图。
//
// ## 管控
//
// job_start 等价于 Bash（执行任意命令），已登记进 localExecToolNames；日志与脚本
// 都在任务目录内，受同一套审计留痕。

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/opsec"
	"github.com/chu0119/pojun/resource"
)

// jobLifecycleMu 串行化「作业启动+登记」与「暂停/删除清理」。
//
// job_start 从开始启动到元数据落盘必须持读锁；KillJobsForTaskDir 持写锁。
// 没有这把锁时，清理会扫描不到「进程已启动、JSON 还没写」的作业，暂停后它
// 继续在后台打目标（issue #18）。锁是进程内全局的：job 启停频率很低，没必要
// 为每个任务目录维护一张锁表。
var jobLifecycleMu sync.RWMutex

// jobStartAfterStartHook 仅测试使用：进程已启动（带 PID）、元数据尚未落盘。生产恒为 nil。
var jobStartAfterStartHook func(pid int)

type jobMeta struct {
	Name     string `json:"name"`
	Command  string `json:"command"`
	PID      int    `json:"pid"`
	Started  string `json:"started"`
	Script   string `json:"script"`
	Log      string `json:"log"`
	RCFile   string `json:"rc_file"`
	Intent   int64  `json:"intent_id,omitempty"`
	OwnerEnd string `json:"owner_end,omitempty"`
}

func (t *ToolSet) jobsDir() string {
	dir := t.sharedDir()
	if dir == "" {
		return ""
	}
	j := filepath.Join(dir, "jobs")
	if err := os.MkdirAll(j, 0o755); err != nil {
		return ""
	}
	return j
}

func sanitizeJobName(name string) string {
	clean := strings.Map(func(r rune) rune {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '-', r == '_':
			return r
		}
		return -1
	}, strings.TrimSpace(name))
	if clean == "" || len(clean) > 64 {
		return ""
	}
	return clean
}

func readJobMeta(dir, name string) (jobMeta, bool) {
	var m jobMeta
	b, err := os.ReadFile(filepath.Join(dir, name+".json"))
	if err != nil {
		return m, false
	}
	if json.Unmarshal(b, &m) != nil {
		return m, false
	}
	return m, true
}

// jobState 返回 (状态, 退出码)。状态：running|finished|failed|unknown。
// jobState 返回 (状态, 退出码)。状态：running|finished|failed|unknown。
func jobState(m jobMeta) (string, int) {
	if b, err := os.ReadFile(m.RCFile); err == nil {
		code := -1
		// echo > rc 是「先创建/截断再写入」：轮询可能正好读到空文件。解析不出数字
		// 时不能当成 failed（会把刚跑完的作业误报失败），退回进程存活判定。
		if n, _ := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &code); n == 1 {
			if code == 0 {
				return "finished", 0
			}
			return "failed", code
		}
	}
	if m.PID > 0 {
		// 刚启动的包装进程可能还没完成 exec，/proc cmdline 仍是父进程的；
		// 5s 启动窗口内不做归属校验，避免把新作业误判成 PID 复用。
		startedAt, startErr := time.Parse(time.RFC3339, m.Started)
		inStartup := startErr == nil && time.Since(startedAt) < 5*time.Second
		if !inStartup && !jobOwnsProcess(m) {
			// PID 已被系统复用：元数据是上一次运行的残留，不能当成 running，
			// 更不能在任务暂停/删除时按这个 PID 杀进程组。
			return "failed", -1
		}
		if alive, known := jobProcessAlive(m.PID); known && !alive {
			// Windows 上「进程退出」与「rc 文件可见」之间有短暂窗口：刚结束的
			// 作业不能立刻报 failed。启动 5s 内按 running 处理，之后才认定崩溃。
			if started, err := time.Parse(time.RFC3339, m.Started); err == nil && time.Since(started) < 5*time.Second {
				return "running", -1
			}
			return "failed", -1 // 进程已退出但没留下 rc（崩溃/被外部杀）
		}
		return "running", -1
	}
	return "unknown", -1
}

func (t *ToolSet) jobStart() actool.CoreTool {
	return writeTool(
		"job_start",
		"태스크 레벨 백그라운드에서 장기 작업(장시간 스캔/브루트포스/리스닝/다단계 익스플로잇)을 시작하며, run 종료 후에도 프로세스가 계속 실행됩니다,"+
			"이후 어떤 의도나 planner든 job_status/job_output으로 결과를 가져올 수 있습니다.\n"+
			"작업은 tasks/<id>/shared/jobs/에 남습니다: 스크립트, 로그, 종료 코드. 단일 의도 예산을 초과하는 작업에 적합합니다;"+
			"일회성 짧은 명령은 여전히 Bash를 사용합니다.\n"+
			"리소스 적응형이 켜져 있으면 전역/단일 작업 백그라운드 작업 상한에 의해 제약되며, 초과하면 대기열에 들어간다; 긴 작업을 여러 병렬 작업으로 나누지 마라.\n"+
			"주의: 시작 후 즉시 job_output을 반복적으로 공회전하지 마세요—먼저 다른 일을 하고, 일정 시간이 지난 후 또는 의도를 바꿔 다시 확인하세요.",
		obj(map[string]any{
			"name":    str("작업 이름(영숫자-_, 같은 이름이면 기존 작업을 덮어씀)"),
			"command": str("실행할 bash 명령(작업 디렉터리는 태스크의 shared 디렉터리)"),
			"env":     str("추가 환경 변수, 'K=V&K2=V2'(선택 사항)"),
		}, "name", "command"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name    string `json:"name"`
				Command string `json:"command"`
				Env     string `json:"env"`
			}
			_ = json.Unmarshal(in, &a)
			name := sanitizeJobName(a.Name)
			if name == "" || name != strings.TrimSpace(a.Name) {
				return actool.Errorf("name이 잘못됨: 영문자/숫자/-/_만 허용(경로 구분자나 점 포함 불가)"), nil
			}
			if strings.TrimSpace(a.Command) == "" {
				return actool.Errorf("command는 비어 있을 수 없습니다"), nil
			}
			dir := t.jobsDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			// 资源计划闸门（默认关闭）：超过全局/单任务后台作业上限时排队等待。
			// 槽位在作业进程退出后释放；计划未启用时立即返回空 release，行为与
			// 升级前完全一致。
			releaseJob, gateErr := resource.AcquireJob(ctx, t.taskID)
			if gateErr != nil {
				return actool.Errorf(fmt.Sprintf("리소스 자동 조정: 현재 백그라운드 작업이 한도에 도달해 대기 시간 초과(작업 동시성을 낮추거나 나중에 재시도): %v", gateErr)), nil
			}
			started := false
			defer func() {
				if !started {
					releaseJob()
				}
			}()
			// 暂停/删除清理（KillJobsForTaskDir）持写锁。这里把「启动 + 元数据落盘」
			// 整体放进写锁：①清理要么在启动前完成（随后 ctx 检查拒绝），要么等登记
			// 完成后再扫到并杀掉，不会漏掉中途启动的作业；②同名并发启动被串行化——
			// 读锁下两个同名 job_start 都可能读到「旧作业不存在」而各自启动，
			// 后写者覆盖 meta，先启动的进程成为清理扫不到的孤儿（审计 F3）。
			// job 启动频率很低，串行化无感知成本。
			jobLifecycleMu.Lock()
			defer jobLifecycleMu.Unlock()
			if err := ctx.Err(); err != nil {
				return actool.Errorf("작업이 일시 중지되었거나 실행이 취소되어 백그라운드 작업 시작을 거부합니다"), nil
			}
			script := filepath.Join(dir, name+".sh")
			logPath := filepath.Join(dir, name+".log")
			rcPath := filepath.Join(dir, name+".rc")
			metaPath := filepath.Join(dir, name+".json")
			_ = os.Remove(rcPath)
			// Git Bash（开发机）对反斜杠路径不友好；脚本内统一用正斜杠。
			scriptEnv := filepath.ToSlash(script)
			rcEnv := filepath.ToSlash(rcPath)
			workEnv := filepath.ToSlash(filepath.Dir(dir))
			body := "#!/usr/bin/env bash\nset -uo pipefail\ncd " + shellQuote(workEnv) + "\n" +
				a.Command + "\nrc=$?\necho $rc > " + shellQuote(rcEnv) + "\nexit $rc\n"
			if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
				return actool.Errorf("작업 스크립트 작성 실패: " + err.Error()), nil
			}
			logEnv := filepath.ToSlash(logPath)
			// 头部单独写；子进程用 shell 重定向写日志（不依赖父进程持有句柄，
			// Windows 上父进程关闭句柄会让子进程后续写入静默失败）。
			if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				fmt.Fprintf(lf, "\n=== job %s start %s ===\n", name, time.Now().Format(time.RFC3339))
				_ = lf.Close()
			}
			// 同名作业重跑：先停掉仍在跑的旧进程组，避免两份扫描同时打目标。
			if old, ok := readJobMeta(dir, name); ok {
				if st, _ := jobState(old); st == "running" {
					_ = jobKillGroup(old.PID)
					jobWaitGone(old.PID, 2*time.Second)
				}
			}
			// 资源计划启用时给作业内层套 timeout（墙钟）与 nice（降优先级）。
			// timeout 必须在内层，保证超时后这一层仍能写回 rc；未启用时两者都是
			// 空操作，命令行与升级前逐字节一致。
			inner := resource.PlanTimeoutPrefix() + `bash "$0" >> "$2" 2>&1`
			prog, pargs := resource.WrapJobCommand(resolveBash(), []string{"-c",
				inner + `; rc=$?; echo $rc > "$1"; exit $rc`,
				scriptEnv, rcEnv, logEnv})
			cmd := exec.Command(prog, pargs...)
			cmd.Dir = filepath.Dir(dir)
			// 独立进程组：job_stop 杀整组，内层脚本/子进程一起结束（不再只杀外层包装 shell）。
			cmd.SysProcAttr = jobSysProcAttr()
			// 后台作业与前台 Bash 必须同一出口：继承任务出口代理并覆盖父进程里
			// 可能残留的代理变量（否则长扫描从真实 IP 直连、MITM 也无流量）。
			// 凭据剥离（ScrubCredentials）+ 身份环境（CURL_HOME/SQLMAP_AGENT）兜底，
			// 用户自定义 env 不得覆盖身份键。
			env := mergeProxyEnv(opsec.ScrubCredentials(os.Environ()), t.egressProxy, t.egressCA)
			env = append(env, opsec.IdentityChildEnv()...)
			for _, kv := range strings.Split(a.Env, "&") {
				k, v, ok := strings.Cut(kv, "=")
				if ok && strings.TrimSpace(k) != "" && !opsec.IsIdentityEnvKey(k) {
					env = append(env, strings.TrimSpace(k)+"="+v)
				}
			}
			cmd.Env = env
			if err := ctx.Err(); err != nil {
				return actool.Errorf("작업이 일시 중지되었거나 실행이 취소되어 백그라운드 작업 시작을 거부합니다"), nil
			}
			if err := cmd.Start(); err != nil {
				return actool.Errorf("작업 시작 실패: " + err.Error()), nil
			}
			started = true
			if jobStartAfterStartHook != nil {
				jobStartAfterStartHook(cmd.Process.Pid)
			}
			pid := cmd.Process.Pid
			// 作业跨 run 存活：用后台 Wait 收尸，不能 Release——Release 不回收子进程，
			// 每个作业会留一个僵尸，长期运行把容器 pids limit 占满（此后所有 exec 都失败）。
			// 槽位在作业真正退出后释放（资源计划未启用时 releaseJob 是空操作）。
			go func() {
				_ = cmd.Wait()
				releaseJob()
			}()
			m := jobMeta{
				Name: name, Command: a.Command, PID: pid,
				Started: time.Now().Format(time.RFC3339),
				Script:  script, Log: logPath, RCFile: rcPath,
				Intent: t.ownerNode,
			}
			b, err := json.MarshalIndent(m, "", "  ")
			if err == nil {
				err = os.WriteFile(metaPath, b, 0o644)
			}
			if err != nil {
				// 元数据写不进去 = 这个进程永远不在作业台账里，暂停/删除都找不到它。
				// 立刻杀掉整组，不能留一个不可追踪的后台进程。
				_ = jobKillGroup(pid)
				jobWaitGone(pid, 2*time.Second)
				return actool.Errorf("작업 메타데이터 쓰기 실패 (프로세스 종료됨): " + err.Error()), nil
			}
			return jsonResult(map[string]any{
				"name":   name,
				"pid":    pid,
				"log":    logPath,
				"script": script,
				"note":   "작업이 백그라운드에서 실행 중입니다. job_status/job_output으로 확인하세요. 즉시 반복 폴링하지 말고 먼저 다른 작업을 하세요.",
			})
		},
	)
}

func shellQuote(s string) string { return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'" }

// resolveBash 选择可用的 bash。Windows 上 PATH 里常先命中 System32\bash.exe
// （WSL 启动器，看不到 C:/ 本地路径），优先用 Git for Windows 的 bash。
func resolveBash() string {
	if runtime.GOOS == "windows" {
		for _, p := range []string{
			`C:\Program Files\Git\bin\bash.exe`,
			`C:\Program Files\Git\usr\bin\bash.exe`,
			`C:\Program Files (x86)\Git\bin\bash.exe`,
		} {
			if st, err := os.Stat(p); err == nil && !st.IsDir() {
				return p
			}
		}
	}
	if p, err := exec.LookPath("bash"); err == nil {
		return p
	}
	return "bash"
}

func (t *ToolSet) jobStatus() actool.CoreTool {
	return readTool(
		"job_status",
		"백그라운드 작업 상태 확인(running/finished/failed + 종료 코드 + 로그 끝부분). name을 전달하지 않으면 모든 작업을 나열합니다;"+
			"name을 전달하면 단일 작업의 최근 출력을 볼 수 있습니다.",
		obj(map[string]any{
			"name":       str("작업 이름(선택 사항; 생략하면 전체 목록 표시)"),
			"tail_lines": intp("단일 작업 시 반환되는 로그 끝부분 행 수, 기본값 40, 최대 400"),
		}),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name      string `json:"name"`
				TailLines int    `json:"tail_lines"`
			}
			_ = json.Unmarshal(in, &a)
			dir := t.jobsDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			if strings.TrimSpace(a.Name) != "" {
				name := sanitizeJobName(a.Name)
				if name == "" {
					return actool.Errorf("name이 유효하지 않습니다"), nil
				}
				m, ok := readJobMeta(dir, name)
				if !ok {
					return actool.Errorf("작업이 존재하지 않음: " + name), nil
				}
				state, code := jobState(m)
				tail := a.TailLines
				if tail <= 0 {
					tail = 40
				}
				if tail > 400 {
					tail = 400
				}
				out := map[string]any{
					"name": name, "state": state, "exit_code": code,
					"pid": m.PID, "started": m.Started, "log": m.Log,
					"tail": tailLines(m.Log, tail),
				}
				if st, err := os.Stat(m.Log); err == nil {
					out["log_bytes"] = st.Size()
				}
				return jsonResult(out)
			}
			// 列全部
			entries, _ := os.ReadDir(dir)
			jobs := []map[string]any{}
			for _, e := range entries {
				if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
					continue
				}
				name := strings.TrimSuffix(e.Name(), ".json")
				m, ok := readJobMeta(dir, name)
				if !ok {
					continue
				}
				state, code := jobState(m)
				item := map[string]any{"name": name, "state": state, "exit_code": code, "started": m.Started}
				if st, err := os.Stat(m.Log); err == nil {
					item["log_bytes"] = st.Size()
					item["log_mtime"] = st.ModTime().Format(time.RFC3339)
				}
				jobs = append(jobs, item)
			}
			return jsonResult(map[string]any{"count": len(jobs), "jobs": jobs,
				"note": "running 작업은 의도를 넘어 유지됩니다. failed는 job_output에서 원인을 확인하세요."})
		},
	)
}

// jobLogLineMax 单行保留上限。长扫描可能吐出超长单行（进度条 / base64），
// 整行读进内存会把进程拖垮；超长部分截断并标记。
const jobLogLineMax = 4 << 10

// readLogLine 读一行，超过 jobLogLineMax 的尾部丢弃（IO 仍消费完，行号才不会错）。
func readLogLine(r *bufio.Reader) (string, bool, error) {
	var sb strings.Builder
	truncated := false
	for {
		frag, err := r.ReadSlice('\n')
		if sb.Len() < jobLogLineMax {
			room := jobLogLineMax - sb.Len()
			if len(frag) > room {
				sb.Write(frag[:room])
				truncated = true
			} else {
				sb.Write(frag)
			}
		} else if len(frag) > 0 {
			truncated = true
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		line := strings.TrimRight(sb.String(), "\r\n")
		if truncated {
			line += " …(줄이 너무 길어 잘림)"
		}
		if err == io.EOF {
			if line == "" {
				return "", false, io.EOF
			}
			return line, true, nil
		}
		if err != nil {
			return line, line != "", err
		}
		return line, true, nil
	}
}

// readJobLog 返回日志的 [offset, offset+limit) 行窗口与总行数。
//
// offset == 0 表示「读尾部 limit 行」：用环形缓冲只保留最后 limit 行，
// 内存不随日志大小增长（旧实现 os.ReadFile 整份读入，几 GB 的扫描日志会直接 OOM）。
func readJobLog(path string, offset, limit int) (window []string, total int, err error) {
	if limit <= 0 {
		limit = 1 // 环形缓冲要取模，0 会 panic
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, 0, err
	}
	defer f.Close()
	r := bufio.NewReaderSize(f, 64<<10)
	if offset <= 0 {
		ring := make([]string, limit)
		filled, pos := 0, 0
		for {
			line, ok, rerr := readLogLine(r)
			if ok {
				ring[pos] = line
				pos = (pos + 1) % limit
				if filled < limit {
					filled++
				}
				total++
			}
			if rerr == io.EOF {
				break
			}
			if rerr != nil {
				return nil, total, rerr
			}
		}
		out := make([]string, 0, filled)
		for i := 0; i < filled; i++ {
			out = append(out, ring[(pos-filled+i+limit)%limit])
		}
		return out, total, nil
	}
	for {
		line, ok, rerr := readLogLine(r)
		if ok {
			if total >= offset && len(window) < limit {
				window = append(window, line)
			}
			total++
		}
		if rerr == io.EOF {
			break
		}
		if rerr != nil {
			return window, total, rerr
		}
	}
	return window, total, nil
}

func tailLines(path string, n int) string {
	lines, _, err := readJobLog(path, 0, n)
	if err != nil {
		return ""
	}
	return strings.Join(lines, "\n")
}

func (t *ToolSet) jobOutput() actool.CoreTool {
	return readTool(
		"job_output",
		"백그라운드 작업 로그 읽기(기본 마지막 200줄). 로그가 클 때는 offset/lines로 페이징하세요. 전체 로그 자체는"+
			"tasks/<id>/shared/jobs/<name>.log, Bash grep 사용 가능.",
		obj(map[string]any{
			"name":   str("작업 이름"),
			"lines":  intp("반환 행 수, 기본값 200, 최대 1000"),
			"offset": intp("시작 행 번호(0 기반), 페이징용; 생략=끝부분 읽기"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name   string `json:"name"`
				Lines  int    `json:"lines"`
				Offset int    `json:"offset"`
			}
			_ = json.Unmarshal(in, &a)
			name := sanitizeJobName(a.Name)
			if name == "" {
				return actool.Errorf("name이 유효하지 않습니다"), nil
			}
			dir := t.jobsDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			m, ok := readJobMeta(dir, name)
			if !ok {
				return actool.Errorf("작업이 존재하지 않음: " + name), nil
			}
			lines := a.Lines
			if lines <= 0 {
				lines = 200
			}
			if lines > 1000 {
				lines = 1000
			}
			start := a.Offset
			if start < 0 {
				start = 0
			}
			window, total, err := readJobLog(m.Log, start, lines)
			if err != nil {
				return actool.Errorf("로그 읽기 실패: " + err.Error()), nil
			}
			from := start
			if start == 0 && len(window) < total {
				from = total - len(window) // offset=0 是「读尾部」，起始行按实际窗口回推
			}
			if from > total {
				from = total
			}
			end := from + len(window)
			state, code := jobState(m)
			res := map[string]any{
				"name": name, "state": state, "exit_code": code,
				"total_lines": total, "from_line": from, "to_line": end,
				"output": strings.Join(window, "\n"),
			}
			if end < total {
				res["next_offset"] = end
			}
			return jsonResult(res)
		})
}

func (t *ToolSet) jobStop() actool.CoreTool {
	return writeTool(
		"job_stop",
		"백그라운드 작업 하나를 중지(SIGKILL)하고 종료 코드를 다시 읽습니다. 작업이 이미 완료되었으면 no-op입니다.",
		obj(map[string]any{
			"name": str("작업 이름"),
		}, "name"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(in, &a)
			name := sanitizeJobName(a.Name)
			if name == "" {
				return actool.Errorf("name이 유효하지 않습니다"), nil
			}
			dir := t.jobsDir()
			if dir == "" {
				return actool.Errorf("태스크 공유 디렉터리 사용 불가(runDir 미주입)"), nil
			}
			m, ok := readJobMeta(dir, name)
			if !ok {
				return actool.Errorf("작업이 존재하지 않음: " + name), nil
			}
			state, code := jobState(m)
			stopped := false
			if state == "running" && m.PID > 0 {
				if err := jobKillGroup(m.PID); err == nil {
					stopped = true
					// SIGKILL 是异步的：等进程真正退出再返回，否则调用方（测试/暂停/删除
					// 清理）紧接着检查进程状态会看到残留而误判「没杀掉」。
					jobWaitGone(m.PID, 2*time.Second)
					// 外层包装进程一起被杀，rc 不会再写；补一个 137（SIGKILL）标记，
					// 否则 jobState 会因 PID>0 永远显示 running。
					_ = os.WriteFile(m.RCFile, []byte("137"), 0o644)
					code = 137
				}
			}
			return jsonResult(map[string]any{
				"name": name, "stopped": stopped, "state_before": state, "exit_code": code,
				"note": "중지되는 것은 전체 프로세스 그룹(스크립트 및 하위 프로세스)입니다.",
			})
		},
	)
}
