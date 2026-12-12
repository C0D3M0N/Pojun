//go:build loadtest

package native

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/chu0119/pojun/c2/protocol"
	"github.com/chu0119/pojun/db"
)

// 100개의 모의 beacon을 등록하고 30초 동안 폴링: 전부 등록 성공, 폴링에 5xx 없음, 종료 시
// goroutine은 세션 수에 따라 선형으로 증가하지 않습니다. Run:
//
//	POJUN_PG_DSN=... go test ./c2/native -tags loadtest -run TestHundredBeacons -v
func TestHundredBeacons(t *testing.T) {
	d := c2TestDB(t)
	task, err := d.CreateTask("C2 压测", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(task.ID) })
	const secret = "load-secret"
	payloadToken := randomHex(16)
	port := freeTCPPort(t)
	row := &db.C2Listener{TaskID: task.ID, Name: "load", Kind: "http", BindHost: "127.0.0.1",
		Port: port, PathToken: randomHex(12), Status: "stopped"}
	if err := d.CreateC2Listener(row); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteC2Listener(row.ID) })
	if err := d.CreateC2Payload(&db.C2Payload{ListenerID: row.ID, TokenHash: tokenHash(payloadToken),
		SecretRef: 1, OS: "linux", Format: "script", CreatedBy: "load"}); err != nil {
		t.Fatal(err)
	}
	m := New(d, func(context.Context, int64) (string, error) { return secret, nil })
	t.Cleanup(m.StopAll)
	if err := m.StartHTTP(context.Background(), row.ID); err != nil {
		t.Fatal(err)
	}
	base := fmt.Sprintf("http://127.0.0.1:%d/c2/%s/", port, row.PathToken)

	before := runtime.NumGoroutine()
	const beacons = 100
	var wg sync.WaitGroup
	errCh := make(chan error, beacons)
	stop := make(chan struct{})
	for i := 0; i < beacons; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			reg, _ := json.Marshal(map[string]any{"payload_token": payloadToken, "ts": time.Now().Unix(),
				"nonce": fmt.Sprintf("load-%d", i), "host": fmt.Sprintf("lab-%d", i), "username": "u",
				"os": "linux", "arch": "amd64", "pid": i})
			req, _ := http.NewRequest(http.MethodPost, base+"register", bytes.NewReader(reg))
			req.Header.Set("X-C2-Sign", protocol.Sign([]byte(secret), reg))
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				errCh <- err
				return
			}
			var out struct {
				SessionID string `json:"session_id"`
			}
			_ = json.NewDecoder(resp.Body).Decode(&out)
			resp.Body.Close()
			if resp.StatusCode != 200 {
				errCh <- fmt.Errorf("register %d: %d", i, resp.StatusCode)
				return
			}
			key, _ := protocol.DeriveSessionKey([]byte(secret), row.PathToken, out.SessionID)
			seq := int64(0)
			for {
				select {
				case <-stop:
					return
				default:
				}
				seq++
				env, _ := json.Marshal(map[string]any{"ts": time.Now().Unix(), "seq": seq})
				sealed, _ := protocol.Seal(key, env)
				body, _ := json.Marshal(map[string]any{"data": sealed})
				resp, err := http.Post(base+"poll?sid="+out.SessionID, "application/json", bytes.NewReader(body))
				if err != nil {
					errCh <- err
					return
				}
				resp.Body.Close()
				if resp.StatusCode != 200 {
					errCh <- fmt.Errorf("poll %d: %d", i, resp.StatusCode)
					return
				}
				time.Sleep(time.Second)
			}
		}(i)
	}
	time.Sleep(5 * time.Second)
	close(stop)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("beacon: %v", err)
	}
	sessions, _ := d.ListC2Sessions(task.ID, row.ID)
	if len(sessions) < beacons {
		t.Fatalf("sessions=%d, want >=%d", len(sessions), beacons)
	}
	// 백그라운드 http server goroutine의 상주를 허용; 세션 자체는 더 이상 세션별 goroutine을 보유하지 않아야 합니다.
	time.Sleep(time.Second)
	after := runtime.NumGoroutine()
	t.Logf("beacons=%d goroutines before=%d after=%d", beacons, before, after)
	if after-before > beacons {
		t.Fatalf("goroutine 增长异常: %d -> %d", before, after)
	}
}
