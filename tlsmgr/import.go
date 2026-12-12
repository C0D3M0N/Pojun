package tlsmgr

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

const maxImportBytes = 1 << 20 // 1 MiB per file

// Import validates and stores an unencrypted PEM certificate chain + key.
func (m *Manager) Import(certPEM, keyPEM []byte) (CertInfo, error) {
	if len(certPEM) == 0 || len(keyPEM) == 0 {
		return CertInfo{}, fmt.Errorf("인증서와 개인 키는 모두 비어 있을 수 없습니다")
	}
	if len(certPEM) > maxImportBytes || len(keyPEM) > maxImportBytes {
		return CertInfo{}, fmt.Errorf("인증서 또는 개인 키가 1 MiB 상한을 초과했습니다")
	}
	if block, _ := pem.Decode(keyPEM); block == nil {
		return CertInfo{}, fmt.Errorf("개인 키가 PEM 형식이 아닙니다")
	} else if strings.Contains(strings.ToUpper(block.Type), "ENCRYPTED") {
		return CertInfo{}, fmt.Errorf("암호화된 개인 키는 지원되지 않습니다. 암호화되지 않은 PEM 개인 키를 업로드하세요.")
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return CertInfo{}, fmt.Errorf("인증서와 개인 키가 일치하지 않거나 형식이 잘못됨: %w", err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		return CertInfo{}, fmt.Errorf("인증서 파싱: %w", err)
	}
	now := time.Now()
	if leaf.NotAfter.Before(now) {
		return CertInfo{}, fmt.Errorf("인증서가 만료되었습니다(NotAfter=%s)", leaf.NotAfter.Format(time.RFC3339))
	}
	if leaf.NotBefore.After(now.Add(5 * time.Minute)) {
		return CertInfo{}, fmt.Errorf("인증서가 아직 유효 기간에 들어가지 않았습니다（NotBefore=%s）. 시스템 시간을 확인하세요", leaf.NotBefore.Format(time.RFC3339))
	}
	// 常见误传：把 CA/根证书当站点证书导入。浏览器只接受叶子证书，
	// 这样的“导入成功”现场表现为“证书应用不上”。
	if leaf.IsCA {
		return CertInfo{}, fmt.Errorf("이는 CA 인증서(IsCA=true)이므로 사이트 리프 인증서(중간 인증서가 포함된 fullchain도 가능)를 가져오세요")
	}
	if len(leaf.ExtKeyUsage) > 0 {
		serverAuth := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageServerAuth || u == x509.ExtKeyUsageAny {
				serverAuth = true
				break
			}
		}
		if !serverAuth {
			return CertInfo{}, fmt.Errorf("인증서 용도에 TLS 서버 인증(ExtKeyUsage)이 포함되지 않아 HTTPS 리스닝에 사용할 수 없습니다")
		}
	}
	// 只给叶子、缺中间证书：不是硬错误（自建 CA 的客户端已信任根时可接受），
	// 但要在状态里留痕，否则用户只会看到浏览器“无法验证第一张证书”。
	missingIntermediate := len(cert.Certificate) == 1 && leaf.Issuer.String() != leaf.Subject.String()
	cert.Leaf = leaf
	info, err := m.installPair(certPEM, keyPEM, "import")
	if err != nil {
		return CertInfo{}, err
	}
	if missingIntermediate {
		m.setLastErr("가져온 인증서에 리프 인증서만 있고 중간 인증서가 없습니다. 브라우저에서 '첫 번째 인증서를 확인할 수 없음'이 표시되면 중간 인증서가 포함된 전체 체인을 붙여넣으세요")
	}
	return info, nil
}
