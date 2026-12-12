package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/chu0119/pojun/db"
)

// ── 상태 머신 단위 테스트(DB 없음) ─────────────────────────────────────────────

func TestLoginBreakerStateMachine(t *testing.T) {
	resetLoginBreakers()
	defer resetLoginBreakers()
	key, hash := "t/1/0", "h1"

	if locked, _ := loginBreakerCheck(key, hash); locked {
		t.Fatal("首次调用不应熔断")
	}
	if msg := loginBreakerRecordFailure(key, hash, 401); !strings.Contains(msg, "再失败 1 次") {
		t.Fatalf("第一次失败应提示剩余次数，得到 %q", msg)
	}
	// 성공 1회 시 0으로 초기화
	loginBreakerRecordSuccess(key, hash)
	if msg := loginBreakerRecordFailure(key, hash, 401); !strings.Contains(msg, "再失败 1 次") {
		t.Fatalf("成功后计数应清零，得到 %q", msg)
	}
	// 연속 2회 실패 → 회로 차단
	if msg := loginBreakerRecordFailure(key, hash, 401); !strings.Contains(msg, "已熔断") {
		t.Fatalf("连续两次 401 应熔断，得到 %q", msg)
	}
	if locked, msg := loginBreakerCheck(key, hash); !locked || !strings.Contains(msg, "已熔断") {
		t.Fatalf("熔断期内应本地拒绝，locked=%v msg=%q", locked, msg)
	}

	// 자격 증명 내용 변경(비밀번호 변경) → 자동 재설정
	_, hash2 := loginBreakerKey(1, 2, 0, "ops", "new-pass")
	if locked, _ := loginBreakerCheck(key, hash2); locked {
		t.Fatal("凭据更新后不应继续熔断")
	}

	// TTL 만료 시 half-open으로 한 번 통과시키며, 여전히 실패하면 즉시 다시 회로 차단합니다
	key3, hash3 := "t/3/0", "h3"
	loginBreakerRecordFailure(key3, hash3, 401)
	loginBreakerRecordFailure(key3, hash3, 403)
	if locked, _ := loginBreakerCheck(key3, hash3); !locked {
		t.Fatal("两次失败后应熔断")
	}
	base := time.Now()
	loginBreakerNow = func() time.Time { return base.Add(loginBreakerLockTTL + time.Minute) }
	defer func() { loginBreakerNow = time.Now }()
	if locked, _ := loginBreakerCheck(key3, hash3); locked {
		t.Fatal("TTL 到期应 half-open 放行")
	}
	if msg := loginBreakerRecordFailure(key3, hash3, 401); !strings.Contains(msg, "已熔断") {
		t.Fatalf("half-open 后仍失败应重新熔断，得到 %q", msg)
	}
	if locked, _ := loginBreakerCheck(key3, hash3); !locked {
		t.Fatal("重新熔断期内应继续拒绝")
	}
}

func TestClassifyLoginOutcome(t *testing.T) {
	cases := map[int]string{
		401: "failure", 403: "failure",
		200: "success", 201: "success", 204: "success",
		400: "neutral", 500: "neutral", 302: "neutral",
	}
	for status, want := range cases {
		if got := classifyLoginOutcome(status); got != want {
			t.Errorf("classifyLoginOutcome(%d)=%q, want %q", status, got, want)
		}
	}
}

// ── session_login 엔드투엔드（실제 PG + httptest） ─────────────────────

func TestSessionLoginBreakerIntegration(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("requires POJUN_PG_DSN")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	assets := d.Assets()

	task, err := d.CreateTask("login breaker test", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.77.1.0/24", "test", "agent"); err != nil {
		t.Fatal(err)
	}
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,ip,task_ids,auth,last_seen)
VALUES ('service','lb.test','lb.test','10.77.1.10',ARRAY[$1]::bigint[],
        ARRAY['{"type":"form","username":"ops","password":"old-pass"}'::jsonb], now())
RETURNING id`, task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)

	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := atomic.AddInt32(&hits, 1)
		_ = r.ParseForm()
		// 4번째 이후 요청은 원래 발생하면 안 된다(서킷 브레이커 로컬 거부 + 비밀번호 변경 후 2회 성공); 방어적 단언.
		if n > 4 {
			t.Errorf("目标端收到第 %d 次登录请求——熔断未生效", n)
		}
		if r.PostForm.Get("password") == "new-pass" {
			w.Header().Set("Set-Cookie", "sid=ok; Path=/")
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer srv.Close()

	resetLoginBreakers()
	defer resetLoginBreakers()

	runDir := filepath.Join(t.TempDir(), "tasks", strconv.FormatInt(task.ID, 10))
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	ts := &ToolSet{as: assets, taskID: task.ID, runDir: runDir}
	login := func() string {
		res, callErr := ts.sessionLogin().Call(context.Background(), json.RawMessage(fmt.Sprintf(
			`{"session":"breaker","url":%q,"asset_id":%d,"auth_mode":"form"}`,
			srv.URL+"/login", assetID)), nil)
		if callErr != nil {
			return "GOERR: " + callErr.Error()
		}
		if res.IsError {
			return "ERR: " + res.Flatten()
		}
		return "OK: " + res.Flatten()
	}

	// 첫 401: 카운트 1, 한 번 남음 안내
	out := login()
	if !strings.Contains(out, "再失败 1 次") || !strings.Contains(out, "401") {
		t.Fatalf("第一次 401 应提示剩余次数：%s", out)
	}
	if n := atomic.LoadInt32(&hits); n != 1 {
		t.Fatalf("第一次应发出 1 次请求，实际 %d", n)
	}
	// 두 번째 401: 임계값 도달, 결과에 회로 차단 설명 포함
	out = login()
	if !strings.Contains(out, "已熔断") {
		t.Fatalf("第二次 401 应熔断：%s", out)
	}
	// 세 번째: 로컬에서 거부하고 어떤 요청도 보내지 않습니다
	out = login()
	if !strings.Contains(out, "ERR") || !strings.Contains(out, "熔断") {
		t.Fatalf("熔断期内应本地拒绝：%s", out)
	}
	if n := atomic.LoadInt32(&hits); n != 2 {
		t.Fatalf("熔断后不应再发请求，目标端收到 %d 次", n)
	}

	// 운영자가 비밀번호를 변경(자격 증명 해시 변화) → 자동 리셋, 요청은 통과되고 성공하면 카운트가 0으로 초기화
	if _, err := d.Exec(`UPDATE assets SET auth=ARRAY['{"type":"form","username":"ops","password":"new-pass"}'::jsonb] WHERE id=$1`, assetID); err != nil {
		t.Fatal(err)
	}
	out = login()
	if !strings.Contains(out, "OK") || !strings.Contains(out, "会话已写入") {
		t.Fatalf("改密后登录应成功：%s", out)
	}
	if n := atomic.LoadInt32(&hits); n != 3 {
		t.Fatalf("改密后应恰好发出 1 次新请求，目标端共 %d 次", n)
	}
	// 성공 후 서킷 브레이커 상태가 초기화됩니다: 한 번 더 성공해도 거부되지 않습니다
	out = login()
	if !strings.Contains(out, "OK") {
		t.Fatalf("成功清零后再次登录应正常：%s", out)
	}
}

// 감사 F1: auth_index는 list_assets의 auth 배열 원본 순서와 동일한 소스여야 합니다;
// 유효하지 않은 항목(사용 가능한 필드 없음)은 명시적으로 오류를 내고 유효 인덱스를 나열해야 하며, 조용히 어긋난 인덱스로 가져오면 안 된다.
func TestSessionLoginInvalidAuthIndexErrors(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	assets := d.Assets()

	task, err := d.CreateTask("invalid auth index", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer d.DeleteTask(task.ID)
	if _, err := assets.AddAgentScope(task.ID, "cidr", "10.78.1.0/24", "test", "agent"); err != nil {
		t.Fatal(err)
	}
	// 순서에 민감: auth[1]에는 note만 있음(무효 자리 표시자), auth[0]이 유효
	var assetID int64
	if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,ip,task_ids,auth,last_seen)
VALUES ('service','idx.test','idx.test','10.78.1.10',ARRAY[$1]::bigint[],
        ARRAY['{"username":"ops","password":"p"}'::jsonb,'{"note":"模板位"}'::jsonb], now())
RETURNING id`, task.ID).Scan(&assetID); err != nil {
		t.Fatal(err)
	}
	defer d.Exec(`DELETE FROM assets WHERE id=$1`, assetID)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Set-Cookie", "sid=ok")
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	ts := &ToolSet{as: assets, taskID: task.ID, runDir: filepath.Join(t.TempDir(), "tasks", strconv.FormatInt(task.ID, 10))}
	call := func(idx int, url string) string {
		res, err := ts.sessionLogin().Call(context.Background(), json.RawMessage(fmt.Sprintf(
			`{"session":"s","url":%q,"asset_id":%d,"auth_index":%d,"auth_mode":"form"}`,
			url, assetID, idx)), nil)
		if err != nil {
			return "GOERR: " + err.Error()
		}
		if res.IsError {
			return "ERR: " + res.Flatten()
		}
		return "OK: " + res.Flatten()
	}

	out := call(1, srv.URL+"/login")
	if !strings.Contains(out, "ERR") || !strings.Contains(out, "不是有效凭据条目") {
		t.Fatalf("无效 auth_index 应显式报错：%s", out)
	}
	out = call(0, srv.URL+"/login")
	if !strings.Contains(out, "OK") || !strings.Contains(out, "会话已写入") {
		t.Fatalf("有效 auth_index=0 应正常登录：%s", out)
	}
}
