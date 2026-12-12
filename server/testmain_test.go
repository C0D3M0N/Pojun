package server

import (
	"database/sql"
	"os"
	"testing"

	"github.com/chu0119/pojun/db"
	_ "github.com/jackc/pgx/v5/stdlib"
)

// TestMain acquires a PostgreSQL advisory lock (7337741002) for the entire
// server test suite so cross-package DELETE cleanup races with db/agent
// packages are avoided when running `go test ./...`.
func TestMain(m *testing.M) {
	// 테스트 프로세스는 취약점 정보 동기화 / nuclei 템플릿 트리를 시작하지 않는다: 그렇지 않으면 모든 NewManager가
	// 임시 디렉터리에 1.4만 파일의 템플릿 트리를 복제하는데, 정리가 늦으면 GB급 쓰레기가 쌓입니다.
	vulnSyncDisabled = true
	// 테스트 프로세스는 시각 능력을 자동으로 탐지하지 않습니다: 설정 저장은 원래 백그라운드에서 실제 이미지 요청을 보내야 하지만, 테스트에서는 너무 느리고
	// 또 외부 네트워크에 의존합니다. 의미 탐지가 필요한 테스트 케이스는 순수 함수(visionProbeNeeded 등)를 직접 호출합니다.
	_ = os.Setenv("POJUN_VISION_AUTOPROBE", "0")
	dsn, _, err := db.DSN()
	if err != nil {
		os.Exit(m.Run())
	}
	conn, err := sql.Open("pgx", dsn)
	if err != nil || conn.Ping() != nil {
		os.Exit(m.Run())
	}
	defer conn.Close()
	if _, err := conn.Exec(`SELECT pg_advisory_lock(7337741002)`); err != nil {
		os.Exit(m.Run())
	}
	defer conn.Exec(`SELECT pg_advisory_unlock(7337741002)`) //nolint:errcheck
	os.Exit(m.Run())
}
