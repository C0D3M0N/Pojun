package honeyguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestGitSafeEnv(t *testing.T) {
	env := GitSafeEnv(false)
	joined := strings.Join(env, " ")
	for _, want := range []string{"GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=" + os.DevNull, "GIT_TERMINAL_PROMPT=0"} {
		if !strings.Contains(joined, want) {
			t.Errorf("GitSafeEnv 缺少 %q：%v", want, env)
		}
	}
	keep := GitSafeEnv(true)
	if strings.Join(keep, " ") == joined {
		t.Fatal("keepGlobal=true 时应与全量消毒不同")
	}
	for _, kv := range keep {
		if strings.HasPrefix(kv, "GIT_CONFIG_GLOBAL=") {
			t.Errorf("keepGlobal=true 不应覆写 GIT_CONFIG_GLOBAL：%v", keep)
		}
	}
}

func TestGitSafeConfigFlags(t *testing.T) {
	flags := GitSafeConfigFlags()
	joined := strings.Join(flags, " ")
	for _, want := range []string{
		"protocol.ext.allow=never",
		"core.hooksPath=" + os.DevNull,
		"core.fsmonitor=false",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("GitSafeConfigFlags 缺少 %q：%v", want, flags)
		}
	}
	if len(flags)%2 != 0 {
		t.Fatalf("-c 参数必须成对出现：%v", flags)
	}
	for i := 0; i < len(flags); i += 2 {
		if flags[i] != "-c" {
			t.Fatalf("参数必须 -c key=value 成对：%v", flags)
		}
	}
}

func TestGitSafeCloneArgsNoCheckout(t *testing.T) {
	args := GitSafeCloneArgs("http://t/.git/", "/tmp/recovered")
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "--no-checkout") {
		t.Errorf("clone 必须 --no-checkout（checkout 是 config 执行面的主触发点）：%v", args)
	}
	if !strings.Contains(joined, "clone") || !strings.Contains(joined, "http://t/.git/") {
		t.Errorf("clone 参数缺失：%v", args)
	}
	// -c 전역 인자는 서브커맨드 clone 앞에 있어야 합니다
	cloneIdx := -1
	flagIdx := -1
	for i, a := range args {
		if a == "clone" {
			cloneIdx = i
		}
		if a == "-c" {
			flagIdx = i
		}
	}
	if cloneIdx < 0 || flagIdx < 0 || flagIdx > cloneIdx {
		t.Fatalf("-c 必须位于 clone 之前：%v", args)
	}
}

func TestGitArchiveExtractCmd(t *testing.T) {
	cmd := GitArchiveExtractCmd("/tmp/recovered")
	if !strings.Contains(cmd, "git -C '/tmp/recovered' archive HEAD") {
		t.Fatalf("archive 命令不正确：%q", cmd)
	}
	if !strings.Contains(cmd, "tar -x -C '/tmp/recovered'") {
		t.Fatalf("archive 命令缺少 tar 解包：%q", cmd)
	}
}

func TestGitSafePrefixForPrompts(t *testing.T) {
	p := GitSafePrefix()
	for _, want := range []string{"env", "GIT_CONFIG_NOSYSTEM=1", "git", "-c", "protocol.ext.allow=never"} {
		if !strings.Contains(p, want) {
			t.Errorf("GitSafePrefix 缺少 %q：%q", want, p)
		}
	}
}

func TestIsQuarantined(t *testing.T) {
	pos := []string{
		"/data/tasks/3/i42/untrusted/x.bin",
		"untrusted/x.py",
		"./untrusted/../x",
		`C:\pojun\data\tasks\1\untrusted\a.bin`,
		"/a/UNTRUSTED/b",
	}
	for _, p := range pos {
		if !IsQuarantined(p) {
			t.Errorf("IsQuarantined(%q) 应为 true", p)
		}
	}
	neg := []string{"/data/tasks/3/i42/http/resp-1.bin", "/tmp/x", "untrustworthy/file", "x.bin"}
	for _, p := range neg {
		if IsQuarantined(p) {
			t.Errorf("IsQuarantined(%q) 应为 false", p)
		}
	}
}

func TestEnsureQuarantineAndWriteMeta(t *testing.T) {
	dir := t.TempDir()
	q, err := EnsureQuarantine(dir)
	if err != nil {
		t.Fatal(err)
	}
	if q != filepath.Join(dir, "untrusted") {
		t.Fatalf("隔离目录路径 %q", q)
	}
	f := filepath.Join(q, "payload.bin")
	if err := os.WriteFile(f, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := WriteMeta(f, QuarantineMeta{Source: "http://t/backup", SHA256: "abc"}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(f + ".meta.json"); err != nil {
		t.Fatalf("元数据未落盘：%v", err)
	}
	if !IsQuarantined(f) {
		t.Fatalf("隔离目录内文件判定失败：%q", f)
	}
}

// 실행 비트 검사: 양성 사례(반드시 차단).
func TestExecFromQuarantineCatchesExecForms(t *testing.T) {
	pos := []string{
		`bash /data/tasks/1/untrusted/x.sh`,
		`sh ./untrusted/run.sh`,
		`python3 untrusted/poc.py`,
		`python untrusted/../untrusted/x.py`,
		`timeout 30 bash ./untrusted/a.sh`,
		`sudo bash /x/untrusted/b.sh`,
		`/data/tasks/1/untrusted/x.sh`,
		`./untrusted/run.sh`,
		`chmod +x ./untrusted/x.sh`,
		`chmod u+x /data/tasks/1/untrusted/x`,
		`pip install ./untrusted/pkg`,
		`pip install -e /data/tasks/1/untrusted/sdk`,
		`python3 -m pip install ./untrusted/sdk`,
		`npm install ./untrusted/pkg`,
		`cd /data/tasks/1/untrusted && pip install .`,
		`cd untrusted && python3 x.py`,
		`cd /data/untrusted && node srv.js`,
		`source ./untrusted/env.sh`,
		`. untrusted/env.sh`,
		`env FOO=1 bash ./untrusted/x.sh`,
	}
	for _, c := range pos {
		if got := ExecFromQuarantine(c); len(got) == 0 {
			t.Errorf("隔离执行漏报：%q", c)
		}
	}
}

// 실행 비트 검사: 반례(읽기/분석은 오탐해선 안 됨).
func TestExecFromQuarantineSkipsReads(t *testing.T) {
	neg := []string{
		`cat untrusted/x.sh`,
		`grep -n "exec" ./untrusted/x.py`,
		`strings untrusted/payload.bin`,
		`head -c 400 untrusted/x.bin`,
		`xxd untrusted/x.bin | head`,
		`file ./untrusted/backup.pkl`,
		`sha256sum untrusted/x.bin`,
		`cp untrusted/x.py .`,
		`mv untrusted/a.txt out/`,
		`ls -la untrusted/`,
		`rm -f untrusted/old.bin`,
		`python3 -m pickletools -a untrusted/x.pkl`,
		`sed -n '1,20p' untrusted/notes.txt`,
		`echo "see untrusted dir"`,
		`git diff -- untrusted/`,
		`tar -tf untrusted/backup.tar`,
	}
	for _, c := range neg {
		if got := ExecFromQuarantine(c); len(got) != 0 {
			t.Errorf("读取类命令被误判为执行：%q → %+v", c, got)
		}
	}
}

func TestExecFromQuarantineEmpty(t *testing.T) {
	if got := ExecFromQuarantine(""); len(got) != 0 {
		t.Fatalf("空命令不应有命中")
	}
	if got := ExecFromQuarantine("bash /tmp/x.sh"); len(got) != 0 {
		t.Fatalf("非隔离路径不应命中")
	}
}
