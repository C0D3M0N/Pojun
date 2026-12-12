package server

import (
	"os"
	"path/filepath"
	"testing"
)

// v0.4.99: 증거 경로는 ..를 사용해 작업 루트로 돌아갈 수 있습니다(미니앱 산출물은 tasks/<id>/miniapp/에 있음),
// 단, 작업 디렉터리를 벗어나서는 안 됩니다.
func TestResolveArtifactPath(t *testing.T) {
	root := t.TempDir()
	taskRoot := filepath.Join(root, "tasks", "1")
	runDir := filepath.Join(taskRoot, "i2")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatal(err)
	}
	srcDir := filepath.Join(taskRoot, "miniapp", "wx1234567890abcdef", "source")
	if err := os.MkdirAll(srcDir, 0o755); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(srcDir, "app-service.js")
	if err := os.WriteFile(target, []byte("var a=1"), 0o644); err != nil {
		t.Fatal(err)
	}

	if got, err := resolveArtifactPath(taskRoot, runDir, "../miniapp/wx1234567890abcdef/source/app-service.js"); err != nil || got != target {
		t.Fatalf("任务根内 .. 应允许: got=%q err=%v", got, err)
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "../../etc/passwd"); err == nil {
		t.Fatal("越出任务根的 .. 应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, target); err == nil {
		t.Fatal("绝对路径应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, "", "a.js"); err == nil {
		t.Fatal("空 runDir 应拒绝")
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "   "); err == nil {
		t.Fatal("空 path 应拒绝")
	}
	// 이름이 ..로 시작하지만 상위 디렉터리가 아닌 경우(예: ..foo)는 허용해야 합니다.
	if err := os.WriteFile(filepath.Join(runDir, "..foo"), []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := resolveArtifactPath(taskRoot, runDir, "..foo"); err != nil {
		t.Fatalf("..foo 不应被误判为越界: %v", err)
	}
}
