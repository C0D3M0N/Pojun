package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/chu0119/pojun/db"
)

// 감사 B2: 공인망 배포 후 관리자가 /setup을 완료하기 전까지 미인증자가 /api/auth/init를 선점할 수 있음
// 인스턴스 인수. 수정 후 init은 서버에서 생성한 setup token을 반드시 포함해야 합니다.
func TestAuthInitRequiresSetupToken(t *testing.T) {
	dsn, _, err := db.DSN()
	if err != nil || dsn == "" {
		t.Skip("no test database configured")
	}
	d, err := db.Open(dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.Close() })
	dataDir := t.TempDir()
	s := &Server{m: &Manager{pg: d}, dataDir: dataDir}
	tokenPath := filepath.Join(dataDir, setupTokenFilename)
	tokenFile := func() string {
		b, err := os.ReadFile(tokenPath)
		if err != nil {
			return ""
		}
		return strings.TrimSpace(string(b))
	}
	initReq := func(password, tokHdr string) *httptest.ResponseRecorder {
		body, _ := json.Marshal(map[string]string{"password": password})
		req := httptest.NewRequest(http.MethodPost, "/api/auth/init", bytes.NewReader(body))
		if tokHdr != "" {
			req.Header.Set("X-Setup-Token", tokHdr)
		}
		w := httptest.NewRecorder()
		s.authInit(w, req)
		return w
	}

	const strongPassword = "Str0ng-Passw0rd!"

	// 1) token 없음: token 파일을 생성하고 거부(403에 token 위치 안내)
	w := initReq(strongPassword, "")
	if w.Code != http.StatusForbidden {
		t.Fatalf("无 token init: status=%d body=%s，期望 403", w.Code, w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "setup token") {
		t.Fatalf("提示缺少 token 说明：%s", w.Body.String())
	}
	if _, err := os.Stat(tokenPath); err != nil {
		t.Fatalf("token 文件未生成: %v", err)
	}

	// 2) 잘못된 token: 거부
	w = initReq(strongPassword, "wrong-token")
	if w.Code != http.StatusForbidden {
		t.Fatalf("错误 token: status=%d，期望 403", w.Code)
	}

	// 3) 올바른 token: 성공, token 파일 삭제
	tok := tokenFile()
	w = initReq(strongPassword, tok)
	if w.Code != http.StatusOK {
		t.Fatalf("正确 token init: status=%d body=%s，期望 200", w.Code, w.Body.String())
	}
	if _, err := os.Stat(tokenPath); !os.IsNotExist(err) {
		t.Fatal("init 成功后 setup token 文件应删除")
	}

	// 4) 비밀번호 설정됨: 모든 init은 403 비밀번호 설정됨
	w = initReq(strongPassword, tok)
	if w.Code != http.StatusForbidden || !strings.Contains(w.Body.String(), "密码已设置") {
		t.Fatalf("已设置后 init: status=%d body=%s", w.Code, w.Body.String())
	}
}
