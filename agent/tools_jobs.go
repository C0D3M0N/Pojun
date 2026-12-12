package agent

// 작업 수준 백그라운드 작업(v0.7.0): job_start / job_status / job_output / job_stop.
//
// ## 왜 필요한가
//
// 현장 진단에서 다수 '중간에 사라짐' 심층 분석, 근본 원인 중 하나는 단일 의도 월클록: 긴 스캔, 브루트포스,
// 다단계 익스플로잇 체인은 하나의 인텐트 안에서 끝까지 실행되어야 하며, 시간 초과 시 실패로 판정됩니다; 다음 인텐트는 처음부터 다시 수행합니다.
// 플랫폼에 이미 Bash의 백그라운드 기능이 있지만, 단일 run의 세션에 묶여 있어 run이 끝나면 프로세스를 관리하는 사람이 없습니다,
// 의도 간 '작업 원장'도 없다.
//
// 이 그룹의 도구는 작업을 tasks/<id>/shared/jobs/에 둔다:
//   - <name>.sh    작업 스크립트(끝에 종료 코드 기록)
//   - <name>.log   stdout+stderr
//   - <name>.json  메타데이터(pid/명령/시작 시간/발생 의도)
//
// 그래서: worker A 가 긴 브루트포스를 시작 → run 이 끝나도 프로세스에 영향 없음 → 이후 임의의 의도는 job_status/
// job_output에서 결과를 가져옵니다. planner는 새 의도를 반복해서 보내는 대신 작업을 폴링할 수도 있습니다.
//
// ## 통제
//
// job_start는 Bash(임의 명령 실행)와 동일하며, localExecToolNames에 등록되었습니다. 로그와 스크립트
// 모두 작업 디렉터리 안에 있어 동일한 감사 기록 체계의 적용을 받습니다.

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

// jobLifecycleMu는 「작업 시작+등록」과 「일시정지/삭제 정리」를 직렬화합니다.
//
// job_start는 시작부터 메타데이터가 디스크에 기록될 때까지 읽기 잠금을 보유해야 합니다; KillJobsForTaskDir는 쓰기 잠금을 보유합니다.
// 이 잠금이 없으면 정리는 '프로세스는 시작됐지만 JSON은 아직 작성되지 않은' 작업을 찾지 못하며, 일시 중지 후 해당 작업은
// 계속 백그라운드에서 목표를 공략한다(issue #18). 락은 프로세스 내 전역이다: job 시작/중지 빈도가 매우 낮아 필요 없다
// 각 작업 디렉터리마다 잠금 테이블을 유지합니다.
var jobLifecycleMu sync.RWMutex

// jobStartAfterStartHook은 테스트 전용입니다: 프로세스는 시작됐지만(PID 포함), 메타데이터는 아직 디스크에 기록되지 않았습니다. 프로덕션에서는 항상 nil입니다.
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

// jobState는 (상태, 종료 코드)를 반환합니다. 상태: running|finished|failed|unknown.
// jobState는 (상태, 종료 코드)를 반환합니다. 상태: running|finished|failed|unknown.
func jobState(m jobMeta) (string, int) {
	if b, err := os.ReadFile(m.RCFile); err == nil {
		code := -1
		// echo > rc는 '먼저 생성/잘라낸 뒤 쓰기'입니다: 폴링이 정확히 빈 파일을 읽을 수 있습니다. 숫자를 파싱할 수 없으면
		// 때에는 failed로 처리하면 안 됩니다(방금 완료된 작업을 실패로 잘못 보고함). 프로세스 생존 판정으로 되돌립니다.
		if n, _ := fmt.Sscanf(strings.TrimSpace(string(b)), "%d", &code); n == 1 {
			if code == 0 {
				return "finished", 0
			}
			return "failed", code
		}
	}
	if m.PID > 0 {
		// 막 시작된 래퍼 프로세스는 아직 exec를 완료하지 못했을 수 있고, /proc cmdline은 여전히 부모 프로세스의 것이다;
		// 5s 시작 창 내에서는 소유권 검증을 하지 않아 새 작업이 PID 재사용으로 오판되지 않도록 합니다.
		startedAt, startErr := time.Parse(time.RFC3339, m.Started)
		inStartup := startErr == nil && time.Since(startedAt) < 5*time.Second
		if !inStartup && !jobOwnsProcess(m) {
			// PID가 이미 시스템에서 재사용됨: 메타데이터는 지난 실행의 잔재라 running으로 볼 수 없고,
			// 작업 일시 중지/삭제 시 이 PID로 프로세스 그룹을 종료해서는 더더욱 안 됩니다.
			return "failed", -1
		}
		if alive, known := jobProcessAlive(m.PID); known && !alive {
			// Windows에서 '프로세스 종료'와 'rc 파일 표시 가능' 사이에는 짧은 창이 있습니다: 방금 종료된
			// 작업은 즉시 failed로 보고하면 안 됩니다. 시작 후 5s 동안은 running으로 처리하고, 그 이후에만 크래시로 판정합니다.
			if started, err := time.Parse(time.RFC3339, m.Started); err == nil && time.Since(started) < 5*time.Second {
				return "running", -1
			}
			return "failed", -1 // 프로세스가 종료됐지만 rc를 남기지 않음(크래시/외부 종료)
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
			// 리소스 계획 게이트(기본 비활성): 전역/단일 작업 백그라운드 작업 상한을 초과하면 대기열에서 기다립니다.
			// 슬롯은 작업 프로세스 종료 후 해제됨; 계획이 활성화되지 않으면 즉시 빈 release를 반환하며, 동작은
			// 업그레이드 전과 완전히 동일합니다.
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
			// 일시정지/삭제 정리(KillJobsForTaskDir)는 쓰기 잠금을 보유합니다. 여기서는 「시작 + 메타데이터 디스크 기록」을
			// 전체를 쓰기 잠금에 넣습니다: ① 정리는 시작 전에 완료되거나(이후 ctx 검사에서 거부), 아니면 등록을 기다립니다
			// 완료 후 다시 스캔해 종료하므로 도중에 시작된 작업을 놓치지 않습니다; ② 같은 이름의 동시 시작은 직렬화됩니다—
			// 읽기 잠금 상태에서 같은 이름의 job_start 두 개가 모두 「이전 작업 없음」을 읽고 각자 시작할 수 있으며,
			// 나중 기록자가 meta를 덮어쓰고, 먼저 시작된 프로세스는 정리 스캔에서 발견되지 않는 고아가 된다(감사 F3).
			// job 시작 빈도가 매우 낮아 직렬화 비용이 체감되지 않습니다.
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
			// Git Bash(개발 머신)는 역슬래시 경로에 친화적이지 않음; 스크립트 내에서는 슬래시를 통일해 사용합니다.
			scriptEnv := filepath.ToSlash(script)
			rcEnv := filepath.ToSlash(rcPath)
			workEnv := filepath.ToSlash(filepath.Dir(dir))
			body := "#!/usr/bin/env bash\nset -uo pipefail\ncd " + shellQuote(workEnv) + "\n" +
				a.Command + "\nrc=$?\necho $rc > " + shellQuote(rcEnv) + "\nexit $rc\n"
			if err := os.WriteFile(script, []byte(body), 0o755); err != nil {
				return actool.Errorf("작업 스크립트 작성 실패: " + err.Error()), nil
			}
			logEnv := filepath.ToSlash(logPath)
			// 헤더는 별도로 기록하고; 자식 프로세스는 shell 리다이렉션으로 로그를 기록합니다(부모 프로세스가 핸들을 보유하는 데 의존하지 않고,
			// Windows에서 부모 프로세스가 핸들을 닫으면 자식 프로세스의 후속 쓰기가 조용히 실패합니다).
			if lf, err := os.OpenFile(logPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644); err == nil {
				fmt.Fprintf(lf, "\n=== job %s start %s ===\n", name, time.Now().Format(time.RFC3339))
				_ = lf.Close()
			}
			// 같은 이름 작업 재실행: 실행 중인 이전 프로세스 그룹을 먼저 중지하여 두 스캔이 동시에 대상에 부하를 주지 않도록 한다.
			if old, ok := readJobMeta(dir, name); ok {
				if st, _ := jobState(old); st == "running" {
					_ = jobKillGroup(old.PID)
					jobWaitGone(old.PID, 2*time.Second)
				}
			}
			// 리소스 계획이 활성화되면 작업 내부에 timeout(월클록)과 nice(우선순위 낮춤)를 적용한다.
			// timeout은 반드시 내부 계층에 있어야 하며, 시간 초과 후에도 이 계층이 rc를 다시 쓸 수 있도록 보장합니다; 활성화되지 않으면 둘 다
			// no-op이며, 명령줄은 업그레이드 전과 바이트 단위로 동일합니다.
			inner := resource.PlanTimeoutPrefix() + `bash "$0" >> "$2" 2>&1`
			prog, pargs := resource.WrapJobCommand(resolveBash(), []string{"-c",
				inner + `; rc=$?; echo $rc > "$1"; exit $rc`,
				scriptEnv, rcEnv, logEnv})
			cmd := exec.Command(prog, pargs...)
			cmd.Dir = filepath.Dir(dir)
			// 독립 프로세스 그룹: job_stop이 전체 그룹을 종료하여 내부 스크립트/자식 프로세스도 함께 끝납니다(더 이상 외부 래퍼 shell만 종료하지 않음).
			cmd.SysProcAttr = jobSysProcAttr()
			// 백그라운드 작업과 포그라운드 Bash는 반드시 같은 출구여야 한다: 작업 출구 프록시를 상속하고 부모 프로세스 내의 것을 덮어쓴다
			// 남아 있을 수 있는 프록시 변수(그렇지 않으면 장시간 스캔이 실제 IP로 직접 연결되고, MITM도 트래픽이 없음).
			// 자격 증명 제거(ScrubCredentials) + ID 환경(CURL_HOME/SQLMAP_AGENT) 폴백,
			// 사용자 정의 env는 ID 키를 덮어쓸 수 없습니다.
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
			// 작업이 run 간 생존: 백그라운드 Wait로 수거해야 하며, Release 불가—Release는 하위 프로세스를 회수하지 않음,
			// 각 작업은 좀비 프로세스를 하나씩 남기며, 장기 실행 시 컨테이너 pids limit을 가득 채웁니다(이후 모든 exec가 실패).
			// 슬롯은 작업이 실제로 종료된 후 해제됩니다(리소스 계획이 활성화되지 않으면 releaseJob은 아무 동작도 하지 않습니다).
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
				// 메타데이터 기록 불가 = 이 프로세스는 영원히 작업 원장에 없어 일시 중지/삭제 시 찾을 수 없습니다.
				// 즉시 그룹 전체를 종료하고, 추적할 수 없는 백그라운드 프로세스를 하나도 남기지 말아야 함.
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

// resolveBash는 사용 가능한 bash를 선택합니다. Windows에서는 PATH에서 흔히 System32\bash.exe가 먼저 일치합니다
// (WSL 런처, C:/ 로컬 경로를 볼 수 없음), Git for Windows의 bash를 우선 사용.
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
			// 모두 나열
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

// jobLogLineMax 한 줄 보존 상한. 긴 스캔은 초과 길이의 한 줄(진행 표시줄 / base64)을 뱉을 수 있음,
// 전체 줄을 메모리에 읽으면 프로세스가 죽을 수 있으니, 너무 긴 부분은 잘라내고 표시합니다.
const jobLogLineMax = 4 << 10

// readLogLine은 한 줄을 읽고, jobLogLineMax를 초과하는 뒷부분은 버림(IO는 끝까지 소비해야 줄 번호가 틀리지 않음).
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

// readJobLog는 로그의 [offset, offset+limit) 행 범위와 총 행 수를 반환합니다.
//
// offset == 0은 '끝부분 limit 행 읽기'를 의미: 링 버퍼로 마지막 limit 행만 유지한다,
// 메모리는 로그 크기에 따라 늘지 않습니다(이전 구현은 os.ReadFile로 전체를 읽어, 수 GB의 스캔 로그는 곧바로 OOM).
func readJobLog(path string, offset, limit int) (window []string, total int, err error) {
	if limit <= 0 {
		limit = 1 // 링 버퍼는 모듈로 연산이 필요하며, 0이면 panic이 발생합니다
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
				from = total - len(window) // offset=0은 '꼬리 읽기'이며, 시작 행은 실제 윈도우에 맞춰 역산한다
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
					// SIGKILL은 비동기입니다: 프로세스가 실제로 종료될 때까지 기다린 후 반환하세요. 그렇지 않으면 호출자(테스트/일시정지/삭제
					// 정리) 직후에 프로세스 상태를 검사하면 잔여물이 보여 「죽이지 못했다」고 오판하게 된다.
					jobWaitGone(m.PID, 2*time.Second)
					// 외부 래퍼 프로세스도 함께 죽으면 rc는 더 이상 기록되지 않음; 137(SIGKILL) 표시를 보완,
					// 그렇지 않으면 jobState가 PID>0 때문에 항상 running으로 표시됩니다.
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
