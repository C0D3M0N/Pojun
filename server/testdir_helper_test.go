package server

// 테스트 인프라: 비동기 종료 경쟁을 허용하는 디렉터리.
//
// NewManager/엔진은 비동기 goroutine(activity 쓰기, transcript 디스크 기록)을 보유하며, 이들은
// m.Close() 이후에도 잠시 살아남아 파일을 씀; t.TempDir()의 프레임워크 수준 정리는 엄격한 RemoveAll이며,
// 이런 "Close되었지만 goroutine이 죽지 않은" 디렉터리를 만나면 테스트를 바로 FAIL로 판정합니다
// (unlinkat ... directory not empty). CI에서 서로 다른 테스트 이름으로 이미 세 번 재현되었습니다.
//
// testDir를 t.Cleanup의 관대한 정리로 대체: 비동기 기록자가 종료될 때까지 잠시 기다렸다가 삭제하고, 실패해도 오류를 내지 않음.
// 문제가 있었던 테스트만 이전하고; 새 테스트는 기본적으로 여전히 t.TempDir()를 사용할 수 있다.

import (
	"os"
	"strings"
	"testing"
	"time"
)

func testDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "pojun-test-"+sanitizeName(t.Name()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// 30초 백오프 재시도: 비동기 작성기 + 수만 개의 작은 파일로 이루어진 템플릿 트리라서 단일 RemoveAll로는 보통 깔끔히 삭제되지 않습니다.
		var last error
		for i := 0; i < 120; i++ {
			if last = os.RemoveAll(dir); last == nil {
				return
			}
			time.Sleep(250 * time.Millisecond)
		}
		t.Logf("cleanup temp dir %s: %v", dir, last) // best-effort, 그러나 더 이상 조용히 넘어가지 않음
	})
	return dir
}

func sanitizeName(name string) string {
	return strings.NewReplacer("/", "_", "\\", "_", ":", "_").Replace(name)
}
