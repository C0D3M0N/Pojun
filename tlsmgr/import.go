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
	// 흔한 오해: CA/루트 인증서를 사이트 인증서로 가져옵니다. 브라우저는 리프 인증서만 허용하며,
	// 이런 “가져오기 성공”은 실제로는 “인증서를 적용할 수 없음”으로 나타남.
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
	// 리프만 제공되고 중간 인증서가 누락됨: 치명적 오류는 아님(자체 CA 클라이언트가 루트를 이미 신뢰하는 경우 허용 가능),
	// 하지만 상태에 흔적을 남겨야 합니다. 그렇지 않으면 사용자는 브라우저의 “첫 번째 인증서를 검증할 수 없음”만 보게 됩니다.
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
