package notify

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

// emailDialTimeout / emailSessionTimeout은 각각 연결 수립과 전체 SMTP 세션을 제한합니다.
// net/smtp 자체에는 아무런 타임아웃 메커니즘이 없으므로, 이 두 가지를 설정하지 않으면 막힌 상대방이
// 전달 goroutine이 영구히 거기에 걸려 있고——dispatcher는 단일 goroutine으로 직렬 처리합니다,
// 전체 알림 시스템이 멈추는 것과 같다.
const (
	emailDialTimeout    = 10 * time.Second
	emailSessionTimeout = 45 * time.Second
)

// emailChannel은 SMTP 메일 전송을 구현합니다.
type emailChannel struct{}

func (emailChannel) Kind() string { return KindEmail }

// 이메일에는 플랫폼 속도 제한이 없지만, 도배하면 안 됩니다; 넉넉한 기본값을 두세요.
func (emailChannel) DefaultRatePerMin() int { return 60 }

// 비밀번호만 마스킹하세요. SMTP 호스트, 계정, 수신자는 비밀이 아니며, 이를 마스킹하면 편집만 번거로워집니다.
func (emailChannel) SecretKeys() []string { return []string{"password"} }

// host/port는 비밀번호를 어느 서버에 넘길지 결정하고, tls는 암호화 전송 여부를 결정합니다. 세 가지 중 하나라도 바뀌면 모두
// 비밀번호 재입력을 요구하여, 'TLS 끄기' 단계에서 자격 증명을 반드시 명시하도록 하고 즉석 수정으로 처리되지 않게 합니다.
func (emailChannel) DestinationKeys() []string { return []string{"host", "port", "tls"} }

func (emailChannel) Validate(cfg map[string]any) error {
	if cfgString(cfg, "host") == "" {
		return errors.New("SMTP 서버 주소 누락")
	}
	port := cfgInt(cfg, "port")
	if port <= 0 || port > 65535 {
		return errors.New("SMTP 포트가 유효하지 않음(1-65535여야 함)")
	}
	if cfgString(cfg, "from") == "" {
		return errors.New("발신자 주소가 없습니다")
	}
	if len(cfgStrings(cfg, "to")) == 0 {
		return errors.New("수신자 주소가 하나 이상 필요합니다")
	}
	return nil
}

func (c emailChannel) Send(ctx context.Context, cfg map[string]any, m Message) (int, error) {
	if err := c.Validate(cfg); err != nil {
		return 0, Permanent(err)
	}
	host := cfgString(cfg, "host")
	port := cfgInt(cfg, "port")
	from := cfgString(cfg, "from")
	to := cfgStrings(cfg, "to")
	username := cfgString(cfg, "username")
	password := cfgString(cfg, "password")
	implicitTLS := cfgBool(cfg, "tls")

	msg, err := buildEmailMessage(from, to, m)
	if err != nil {
		return 0, Permanent(err)
	}

	addr := net.JoinHostPort(host, strconv.Itoa(port))
	client, err := emailDial(ctx, addr, host, implicitTLS)
	if err != nil {
		return 0, err
	}
	defer client.Close()

	// STARTTLS: 상대가 지원하면 업그레이드합니다. 평문 세션에서는 자격 증명을 보낼 수 없습니다(아래 auth 설명 참고).
	if !implicitTLS {
		if ok, _ := client.Extension("STARTTLS"); ok {
			if err := client.StartTLS(&tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}); err != nil {
				return 0, fmt.Errorf("STARTTLS 실패: %w", err)
			}
		}
	}
	if username != "" {
		if err := client.Auth(smtp.PlainAuth("", username, password, host)); err != nil {
			// smtp.PlainAuth는 암호화되지 않은 연결에서 자격 증명 전송을 거부합니다(대상이 localhost인 경우 제외).
			// 이것은 **올바른** 보안 동작이며 우회할 수 없지만, 그 이유를 명확히 전달해야 합니다—
			// 그렇지 않으면 사용자는 'unencrypted connection'만 보게 되고 어떻게 해야 할지 모릅니다.
			if strings.Contains(err.Error(), "unencrypted connection") {
				return 0, Permanent(fmt.Errorf("자격 증명 전송 거부: 연결이 암호화되지 않았습니다. TLS를 활성화하거나 465 포트(암시적 TLS)를 사용하거나 'TLS 활성화'를 선택하세요 (%w)", err))
			}
			return 0, Permanent(fmt.Errorf("SMTP 인증 실패: %w", err))
		}
	}
	if err := client.Mail(from); err != nil {
		return 0, smtpStageError(fmt.Sprintf("발신자 %s 거부됨", from), err)
	}
	for _, rcpt := range to {
		if err := client.Rcpt(rcpt); err != nil {
			return 0, smtpStageError(fmt.Sprintf("수신자 %s 거부됨", rcpt), err)
		}
	}
	w, err := client.Data()
	if err != nil {
		return 0, fmt.Errorf("SMTP DATA 실패: %w", err)
	}
	if _, err := w.Write([]byte(msg)); err != nil {
		return 0, fmt.Errorf("메일 본문 쓰기 실패: %w", err)
	}
	if err := w.Close(); err != nil {
		return 0, fmt.Errorf("메일 제출 실패: %w", err)
	}
	// Quit 실패는 '메일이 서버에 수신됨'이라는 사실에 영향을 주지 않으므로 해당 오류를 무시합니다.
	_ = client.Quit()
	// 메일은 길이 절단 없이(HTML 본문 전체 전송) 전송되어 전체 배치가 전달 완료로 간주됩니다.
	return len(m.Items), nil
}

// emailDial은 SMTP 연결을 설정합니다.
//
// implicitTLS=true는 465 같은 「연결 즉시 TLS」 방식을 사용합니다; false는 25/587에서 평문으로 연결한 뒤
// STARTTLS. 둘을 혼용할 수 없습니다: 465 포트로 평문 greeting을 보내면 바로 연결이 끊깁니다.
//
// 세션 만료는 **연결 수립 지점**에서 설정해야 합니다(사후 설정이 아니라), net/smtp의 Client가 하위
// 연결은 내보내지 않은 필드에 숨어 있어 외부에서 얻을 수 없습니다. 연결을 한 번 넘기면 미리 설정한 deadline에만 의존할 수 있습니다.
// 안전장치입니다. 이는 핸드셰이크 단계의 차단도 함께 커버합니다.
// Control에 blockInternalDial을 걸면 HTTP 계열 채널과 동일한 가드를 공유한다. 걸지 않으면 SMTP
// 이는 전체 SSRF 방어의 허점입니다: host에 169.254.169.254 또는 127.0.0.1을 채우면 바로 연결할 수 있습니다,
// 반면 smtp.NewClient 핸드셰이크 실패 시 상대가 반환한 그 한 줄을 오류에 감싸 last_error로
// 전달 이력 API에서 에코되어 반맹목 읽기 프리미티브를 구성합니다; 「연결 거부 vs 타임아웃」의 지연 차이도
// 포트 탐지에 사용됩니다. 다이얼 단계가 최종 적용 지점이며 DNS 리바인딩도 커버합니다.
func emailDial(ctx context.Context, addr, host string, implicitTLS bool) (*smtp.Client, error) {
	d := &net.Dialer{Timeout: emailDialTimeout, Control: blockInternalDial}
	var conn net.Conn
	var err error
	if implicitTLS {
		conn, err = tls.DialWithDialer(d, "tcp", addr, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	} else {
		conn, err = d.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return nil, fmt.Errorf("SMTP 서버 연결 실패: %w", err)
	}
	_ = conn.SetDeadline(time.Now().Add(emailSessionTimeout))
	client, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("SMTP 핸드셰이크 실패: %w", err)
	}
	return client, nil
}

// smtpStageError는 SMTP 응답 코드에 따라 특정 단계의 실패를 「재시도 가능」과 「영구 실패」로 나눕니다.
//
// 왜 반드시 구분해야 하나: SMTP의 4xx와 5xx는 의미가 완전히 다르다—
//   - 4xx(450 그레이리스트, 451 로컬 오류, 452 저장 공간 부족)는 **임시** 거부,
//     올바른 방법은 나중에 재시도하는 것입니다. 특히 그레이리스트는 거의 매번 첫 전송에서 발생합니다.
//   - 5xx(550 사용자 없음, 553 주소 잘못됨)는 영구 거부이므로 재시도는 의미가 없습니다.
//
// 모두 영구 실패로 판정하면, 그레이리스트가 활성화된 메일 서버는 **모든** 푸시가 첫 번째에 실패하게 만듭니다.
// 시도 후 failed로 전환——이런 실패야말로 자동 재시도가 가장 필요한 상황이다.
// 응답 코드는 오류 텍스트 앞 세 자리 숫자에서 가져옵니다; 코드를 얻을 수 없으면 재시도 가능으로 처리합니다(한 번 더 시도하는 편이 낫습니다,
// 또한 파싱되지 않는다고 해서 가능한 일시적 장애라고 단정하지도 마세요).
func smtpStageError(what string, err error) error {
	code := smtpReplyCode(err.Error())
	if code >= 500 && code < 600 {
		return Permanent(fmt.Errorf("%s: %w", what, err))
	}
	return fmt.Errorf("%s: %w", what, err)
}

// smtpReplyCode는 SMTP 오류 텍스트에서 앞의 세 자리 응답 코드를 가져오며, 가져오지 못하면 0을 반환합니다.
// net/smtp는 오류 코드 필드를 내보내지 않으므로 텍스트에서만 추출할 수 있습니다. 형식은 「450 4.7.1 ...」입니다.
func smtpReplyCode(text string) int {
	if len(text) < 3 {
		return 0
	}
	n, err := strconv.Atoi(text[:3])
	if err != nil {
		return 0
	}
	return n
}

// buildEmailMessage는 완전한 RFC 5322 이메일을 조립합니다.
//
// 본문을 base64로 인코딩하는 데는 두 가지 이유가 있습니다. 첫째, SMTP는 한 줄이 1000바이트를 넘지 않도록 규정하는데, HTML은
// 본문(특히 요약 메일)에는 초장문 행이 쉽게 생김; 둘째, base64는 자연히 "."로 시작하지 않음
// 해당 행은 SMTP 점 이스케이프 번거로움을 생략합니다.
func buildEmailMessage(from string, to []string, m Message) (string, error) {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	// 중국어 제목은 반드시 RFC 2047 인코딩을 해야 하며, 그렇지 않으면 클라이언트에서 깨져 보입니다.
	fmt.Fprintf(&b, "Subject: %s\r\n", mime.QEncoding.Encode("utf-8", htmlTitle(m)))
	b.WriteString("MIME-Version: 1.0\r\n")
	b.WriteString("Content-Type: text/html; charset=\"UTF-8\"\r\n")
	b.WriteString("Content-Transfer-Encoding: base64\r\n")
	// 메일에는 길이 하드 상한이 없으므로 본문을 자르지 않습니다.
	b.WriteString("\r\n")
	encoded := base64.StdEncoding.EncodeToString([]byte(htmlBody(m, 0)))
	// base64는 76자마다 줄바꿈하며 RFC 2045를 따릅니다.
	for len(encoded) > 76 {
		b.WriteString(encoded[:76] + "\r\n")
		encoded = encoded[76:]
	}
	b.WriteString(encoded + "\r\n")
	return b.String(), nil
}
