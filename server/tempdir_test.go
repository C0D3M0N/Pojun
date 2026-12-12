package server

// Windows 친화적인 테스트 임시 디렉터리.
//
// t.TempDir()의 정리는 동기식 os.RemoveAll입니다: 백그라운드 기록자(SQLite WAL 디스크 플러시, mitmproxy
// 마무리, 아카이브 코루틴)이 열거와 삭제 사이에 디렉터리를 한 번만 건드려도 Windows가 보고한다
// "The directory is not empty"라며 전체 테스트 케이스를 실패 처리합니다—어설션은 사실 이미 통과했는데도요.
//
// tempDir은 정리 시 백오프 재시도를 한다: 대부분의 경우 50–200ms 내에 핸들이 해제된다; 재시도를 다 소진하면
// 여전히 실패할 때만 t.Errorf를 호출합니다(오류를 삼키지 않으며, 실제 누출은 그대로 빨간색).

import (
	"os"
	"testing"
	"time"
)

func tempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pojun-test-")
	if err != nil {
		t.Fatalf("create temp dir: %v", err)
	}
	t.Cleanup(func() {
		var last error
		// 1초가 아닌 30초: nuclei 템플릿 트리 하나에 1.4만 개 파일이 있고, Windows에서는
		// RemoveAll 자체도 수 초가 걸리고, 비동기 writer도 퇴장할 시간이 필요함.
		for i := 0; i < 120; i++ {
			if last = os.RemoveAll(dir); last == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		if last != nil {
			t.Errorf("cleanup temp dir %s: %v", dir, last)
		}
	})
	return dir
}
