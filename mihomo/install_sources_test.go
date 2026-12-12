package mihomo

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func gzBytes(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(b); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestPayloadFromArchive(t *testing.T) {
	raw := []byte("binary-bytes")
	got, err := payloadFromArchive("mihomo-linux-amd64-v1.gz", gzBytes(t, raw))
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("gz unpack: %v %q", err, got)
	}
	// 원시 바이너리는 그대로 반환됩니다(사용자 정의 소스에서 흔함).
	got, err = payloadFromArchive("mihomo", raw)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("raw unpack: %v %q", err, got)
	}
}

func TestInstallFromFile(t *testing.T) {
	dir := t.TempDir()
	m := New(dir)
	payload := []byte("#!/bin/sh\necho vtest\n")
	src := filepath.Join(t.TempDir(), "mihomo-test.gz")
	if err := os.WriteFile(src, gzBytes(t, payload), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err := m.InstallFromFile(src)
	if err != nil {
		t.Fatalf("install: %v", err)
	}
	got, err := os.ReadFile(res.Path)
	if err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("installed payload mismatch: %v", err)
	}
	if res.ChecksumVerified {
		t.Fatalf("file install without sha must not claim verified")
	}
	if runtime.GOOS != "windows" {
		if st, err := os.Stat(res.Path); err != nil || st.Mode().Perm()&0o111 == 0 {
			t.Fatalf("binary not executable: %v", st)
		}
	}
}

func TestInstallFromURLVerifiesSHA(t *testing.T) {
	payload := []byte("mihomo-binary")
	body := gzBytes(t, payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	sum := sha256.Sum256(payload)
	sha := hex.EncodeToString(sum[:])
	m := New(t.TempDir())
	res, err := m.InstallFromURL(context.Background(), srv.URL+"/mihomo-linux-amd64-v1.gz", sha, "")
	if err != nil {
		t.Fatalf("install url: %v", err)
	}
	if !res.ChecksumVerified {
		t.Fatalf("expected verified checksum")
	}
	got, _ := os.ReadFile(res.Path)
	if !bytes.Equal(got, payload) {
		t.Fatalf("payload mismatch")
	}

	// 잘못된 sha는 반드시 설치를 거부해야 하며, 실행 파일을 남기지 않아야 한다.
	m2 := New(t.TempDir())
	if _, err := m2.InstallFromURL(context.Background(), srv.URL+"/mihomo-linux-amd64-v1.gz", "deadbeef", ""); err == nil {
		t.Fatalf("expected checksum failure")
	}
	if _, err := os.Stat(filepath.Join(m2.Dir(), "mihomo")); !os.IsNotExist(err) {
		t.Fatalf("checksum failure must not leave binary behind")
	}
	// 사용 가능한 바이너리가 이미 있을 때 업그레이드 패키지 검증이 실패해도 이를 삭제하면 안 됩니다.
	first, err := m2.InstallFromURL(context.Background(), srv.URL+"/mihomo-linux-amd64-v1.gz", sha, "")
	if err != nil {
		t.Fatalf("initial install: %v", err)
	}
	before, _ := os.ReadFile(first.Path)
	if _, err := m2.InstallFromURL(context.Background(), srv.URL+"/mihomo-linux-amd64-v1.gz", "deadbeef", ""); err == nil {
		t.Fatalf("expected checksum failure on upgrade")
	}
	after, err := os.ReadFile(first.Path)
	if err != nil || !bytes.Equal(before, after) {
		t.Fatalf("failed upgrade must keep previous binary: %v", err)
	}
}

// 감사 B8: 원격 URL 설치 시 sha256 누락은 반드시 즉시 거부(공급망 오염 방어선),
// 더 이상 '먼저 설치한 뒤 수동으로 비교'하지 않습니다.
func TestInstallFromURLRequiresSHA(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write(gzBytes(t, []byte("mihomo-binary")))
	}))
	defer srv.Close()
	m := New(t.TempDir())
	if _, err := m.InstallFromURL(context.Background(), srv.URL+"/mihomo-linux-amd64-v1.gz", "  ", ""); err == nil {
		t.Fatalf("URL 安装缺 sha256 应被拒绝")
	}
	if _, err := os.Stat(filepath.Join(m.Dir(), "mihomo")); !os.IsNotExist(err) {
		t.Fatalf("拒绝后不应留下二进制")
	}
}

// 서버가 Range를 무시할 때(200 반환)는 처음부터 써야 하며, 두 데이터 조각을 잘못 이어 붙이면 안 됩니다.
func TestDownloadResumableIgnoresRange(t *testing.T) {
	payload := bytes.Repeat([]byte("A"), 4096)
	body := gzBytes(t, payload)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Range") != "" {
			w.WriteHeader(http.StatusOK) // Range를 무시하고 전체 패키지를 반환합니다
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()

	dst := filepath.Join(t.TempDir(), "dl")
	if err := os.WriteFile(dst, []byte("PARTIAL"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := downloadResumable(context.Background(), srv.Client(), srv.URL, dst)
	if err != nil {
		t.Fatalf("download: %v", err)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("resume with ignored range corrupted data: %d vs %d", len(got), len(body))
	}
}

func TestApplyMirrorPrefix(t *testing.T) {
	raw := "https://github.com/o/r/releases/download/v1/x.gz"
	if got := applyMirrorPrefix("https://ghproxy.net/", raw); got != "https://ghproxy.net/"+raw {
		t.Fatalf("concat mirror: %q", got)
	}
	if got := applyMirrorPrefix("https://m.example/fetch?url={url}", raw); got != "https://m.example/fetch?url="+raw {
		t.Fatalf("placeholder mirror: %q", got)
	}
	if got := applyMirrorPrefix("", raw); got != "" {
		t.Fatalf("empty prefix must yield empty: %q", got)
	}
}

func TestParseMirrors(t *testing.T) {
	got := ParseMirrors("https://a/, https://b/\nhttps://c/  ")
	if len(got) != 3 || got[0] != "https://a/" || got[2] != "https://c/" {
		t.Fatalf("parse mirrors: %v", got)
	}
	if len(ParseMirrors("")) != 0 {
		t.Fatalf("empty input must yield none")
	}
}
