package server

import (
	"os"
	"path/filepath"
	"testing"
)

// 플랫폼 키 파일은 워크스페이스 파일 관리자로 삭제할 수 없습니다(내부 477af504의 이식 가능한 부분 이식):
// jwt.key는 로그인 token을 자체 서명할 수 있고, vault.key는 자격 증명 보관소의 마스터 키이며, data/tls 아래의
// key.pem/ca.key로 사이트 인증서를 위장할 수 있다. DELETE는 반드시 키 기준으로 차단해야 한다.
func TestWorkspaceSecretDeleteBlocked(t *testing.T) {
	s := &Server{}
	s.m = &Manager{dir: t.TempDir()}

	// 미리 배치된 키 파일과 tls 디렉터리(wsSecret는 존재하지 않는 경로를 404 기준으로 상위 계층에 넘기며,
	// 여기서 실제 파일을 만들어 delete와 동일한 판정을 거친다).
	for _, rel := range []string{"jwt.key", "vault.key", "tls/key.pem", "tls/ca.key"} {
		abs := filepath.Join(s.m.dir, rel)
		if err := mkdirAndWrite(abs); err != nil {
			t.Fatal(err)
		}
	}
	secrets := []string{"jwt.key", "vault.key", "tls", "tls/key.pem", "tls/ca.key"}
	for _, rel := range secrets {
		abs, ok := s.wsResolve(rel)
		if !ok {
			t.Fatalf("resolve failed for %q", rel)
		}
		if !s.wsSecret(abs) {
			t.Errorf("%q must be treated as a platform secret", rel)
		}
	}
	// 일반 파일은 영향을 받지 않습니다.
	normal := filepath.Join(s.m.dir, "uploads", "notes.md")
	if err := mkdirAndWrite(normal); err != nil {
		t.Fatal(err)
	}
	abs, _ := s.wsResolve("uploads/notes.md")
	if s.wsSecret(abs) {
		t.Error("uploads/notes.md must NOT be treated as a secret")
	}
	// 이름이 같아도 디렉터리가 다르면 건드리지 않음(사용자 notes가 vault.key일 때 이름으로 차단하는 것이 예상 기준;
	// 여기서는 하위 디렉터리의 일반 파일명이 tls 디렉터리의 영향을 받지 않는지만 검증합니다).
	sub := filepath.Join(s.m.dir, "uploads", "key.pem")
	if err := mkdirAndWrite(sub); err != nil {
		t.Fatal(err)
	}
	abs2, _ := s.wsResolve("uploads/key.pem")
	if s.wsSecret(abs2) {
		t.Error("uploads/key.pem is user data, not a platform secret")
	}
}

func mkdirAndWrite(path string) error {
	// 간이 테스트 도구: 디렉터리 생성 + 자리표시자 내용 작성.
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, []byte("test"), 0o600)
}
