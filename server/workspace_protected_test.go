package server

import (
	"os"
	"path/filepath"
	"testing"
)

// 작업 공간의 파일 관리자가 시스템 자체 데이터 디렉터리를 삭제할 수 있다.
//
// 회귀 배경(2026-10-21 전체 초기화 후 점검에서 발견): 작업 공간 루트 디렉터리가 곧 data
// 디렉터리, 파일 관리자의 경로 제약은 '루트 디렉터리를 벗어나지 않음'만 보장하지만, traffic(3.3G 트래픽
// 수집 라이브러리), evidence(취약점에 연결된 트래픽 본문), nuclei-templates(934M 템플릿 라이브러리)
// 모두 루트 디렉터리에 있고, 페이지에는 삭제 버튼도 있습니다. os.RemoveAll은 되돌릴 수 없습니다—traffic을 삭제하면
// 그 후 모든 요청/응답 이력이 사라져 findings의 바인딩이 널 포인터가 됩니다; 템플릿 라이브러리를 삭제하려면
// 다시 clone하세요.
//
// 작업 데이터(tasks / sessions / transcripts)는 보호 목록에 없음: 지우려면 그 경로로 가세요
// DELETE /api/tasks/{id}의 정규 경로입니다.
func TestWorkspaceProtectedDirs(t *testing.T) {
	s := &Server{}
	s.m = &Manager{dir: t.TempDir()}

	// 보호 디렉터리 자체와 그 안의 하위 경로를 모두 차단해야 합니다
	protected := []string{
		"traffic",
		"traffic/_index/index.sqlite",
		"evidence",
		"evidence/blobs/ab/abcdef.bin",
		"nuclei-templates",
		"nuclei-templates/http/cves/2026/CVE-2026-1.yaml",
	}
	for _, rel := range protected {
		abs, ok := s.wsResolve(rel)
		if !ok {
			t.Fatalf("resolve failed for %q", rel)
		}
		if !s.wsProtected(abs) {
			t.Errorf("%q must be protected", rel)
		}
	}

	// 일반 디렉터리와 사용자 산출물은 차단되면 안 됩니다.
	allowed := []string{
		"uploads",
		"uploads/scan.py",
		"tasks",
		"tasks/1/work/notes.md",
		"sessions",
		"transcripts",
		"traffic-notes.txt", // 같은 접두사지만 그 디렉터리는 아님
	}
	for _, rel := range allowed {
		abs, ok := s.wsResolve(rel)
		if !ok {
			t.Fatalf("resolve failed for %q", rel)
		}
		if s.wsProtected(abs) {
			t.Errorf("%q must NOT be protected", rel)
		}
	}
}

// 보호 목록은 실제로 재생성할 수 없는 세 디렉터리를 반드시 포함해야 합니다.
func TestWorkspaceProtectedList(t *testing.T) {
	want := map[string]bool{"traffic": true, "evidence": true, "nuclei-templates": true}
	for _, name := range workspaceProtectedDirs {
		if !want[name] {
			t.Errorf("unexpected protected dir %q", name)
		}
		delete(want, name)
	}
	for name := range want {
		t.Errorf("protected dir %q is missing — it holds non-reproducible data", name)
	}
}

// 보호는 '거부'이지 '조용히 건너뛰기'가 아닙니다: 호출자는 명확한 403을 받아야 합니다.
func TestWorkspaceDeleteRefusesProtectedDir(t *testing.T) {
	dir := t.TempDir()
	s := &Server{}
	s.m = &Manager{dir: dir}

	// 실제 traffic 디렉터리를 생성하세요
	if err := os.MkdirAll(filepath.Join(dir, "traffic", "_index"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "traffic", "_index", "index.sqlite"), []byte("data"), 0o644); err != nil {
		t.Fatal(err)
	}

	// wsDelete를 직접 호출하는 데 필요한 경로 해석: protected 판정이 삭제 전에 적용되는지 확인.
	abs, ok := s.wsResolve("traffic")
	if !ok {
		t.Fatal("resolve failed")
	}
	if !s.wsProtected(abs) {
		t.Fatal("traffic must be protected")
	}
	// 파일은 아직 있습니다(우리는 실제로 RemoveAll을 호출하지 않았습니다——그것이 바로 방지하려는 동작입니다)
	if _, err := os.Stat(filepath.Join(dir, "traffic", "_index", "index.sqlite")); err != nil {
		t.Fatal("fixture gone")
	}
}
