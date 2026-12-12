package tlsmgr

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// atomicWrite writes data to path through a temp file + fsync + rename, so a
// crash can never leave a half-written certificate or key.
func atomicWrite(path string, data []byte, mode os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	var suffix [8]byte
	_, _ = rand.Read(suffix[:])
	tmp := path + ".tmp-" + hex.EncodeToString(suffix[:])
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return err
	}
	_, werr := f.Write(data)
	if werr == nil {
		werr = f.Sync()
	}
	cerr := f.Close()
	if werr != nil {
		_ = os.Remove(tmp)
		return werr
	}
	if cerr != nil {
		_ = os.Remove(tmp)
		return cerr
	}
	if err := os.Chmod(tmp, mode); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// backupFile copies an existing file to <path>.bak (best effort).
func backupFile(path string) {
	src, err := os.Open(path)
	if err != nil {
		return
	}
	defer src.Close()
	dst, err := os.OpenFile(path+".bak", os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	_, _ = io.Copy(dst, src)
	_ = dst.Sync()
	_ = dst.Close()
}

// installPair atomically stores a certificate/key pair and reloads it.
func (m *Manager) installPair(certPEM, keyPEM []byte, source string) (CertInfo, error) {
	m.installMu.Lock()
	defer m.installMu.Unlock()
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return CertInfo{}, fmt.Errorf("인증서 또는 개인 키가 비어 있습니다")
	}
	// 설치 전 출처를 기록합니다: 새 인증서 로드가 실패하면 롤백해야 하며, meta도 함께 롤백해야 합니다(rollbackPair 참조).
	prevSource := ""
	if info := m.CertInfo(); info != nil {
		prevSource = info.Source
	}
	backupFile(m.path("cert.pem"))
	backupFile(m.path("key.pem"))
	// Write the key first: a crash between the two leaves the old cert with the
	// new key, which Load rejects, rather than a new cert with a missing key.
	if err := atomicWrite(m.path("key.pem"), keyPEM, 0o600); err != nil {
		return CertInfo{}, fmt.Errorf("개인 키 쓰기: %w", err)
	}
	if err := atomicWrite(m.path("cert.pem"), certPEM, 0o644); err != nil {
		return CertInfo{}, fmt.Errorf("인증서 쓰기: %w", err)
	}
	// 먼저 meta를 쓴 뒤 Load: Load는 meta에 따라 출처를 복원합니다(selfsigned/import/acme).
	m.writeMeta(source, "")
	if err := m.Load(); err != nil {
		// 새 인증서 로드 실패: .bak로 롤백하여 서비스가 이전 인증서로 계속 실행되도록 보장.
		return CertInfo{}, m.rollbackPair(prevSource, err)
	}
	m.setLastErr("")
	info := m.CertInfo()
	if info == nil {
		return CertInfo{}, fmt.Errorf("인증서를 로드한 후 사용할 수 없습니다")
	}
	return *info, nil
}

// rollbackPair는 cert/key를 .bak로 복원하고, meta의 출처를 설치 전 값으로 되돌립니다.
// meta는 installPair에서 이미 새 출처로 먼저 기록된다; 파일만 복원하고 meta는 복원하지 않으면 이전 자체 서명/
// 가져온 인증서를 ACME로 표시하면 planACMEStart는 이후 '유효한 ACME 인증서가 이미 있음'으로 판단합니다,
// 실패 후 다시는 재시도하지 않는다(계속 자체 서명 인증서를 서비스하면서 ACME로 표시).
// nil 반환은 롤백 후 인증서를 사용할 수 있음을 의미하며, 그렇지 않으면 원래 오류를 반환합니다.
func (m *Manager) rollbackPair(prevSource string, cause error) error {
	restoreBackup(m.path("key.pem"))
	restoreBackup(m.path("cert.pem"))
	m.writeMeta(prevSource, cause.Error())
	if rerr := m.Load(); rerr != nil {
		return cause
	}
	return fmt.Errorf("%w(이전 인증서로 롤백됨)", cause)
}

func (m *Manager) saveCA(certPEM, keyPEM []byte) error {
	backupFile(m.path("ca.key"))
	backupFile(m.path("ca.pem"))
	if err := atomicWrite(m.path("ca.key"), keyPEM, 0o600); err != nil {
		return err
	}
	if err := atomicWrite(m.path("ca.pem"), certPEM, 0o644); err != nil {
		restoreBackup(m.path("ca.key"))
		return err
	}
	m.mu.Lock()
	m.caPEM = append([]byte(nil), certPEM...)
	m.mu.Unlock()
	return nil
}

// restoreBackup은 <path>.bak을 <path>로 다시 복사합니다(존재 시).
func restoreBackup(path string) {
	b, err := os.ReadFile(path + ".bak")
	if err != nil {
		return
	}
	_ = atomicWrite(path, b, 0o600)
}
