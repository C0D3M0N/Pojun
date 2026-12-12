package notify

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"syscall"
	"time"
)

// allowLocalTargets는 메시지를 루프백 / 링크 로컬 주소로 전달할지 여부를 결정한다.
//
// 기본 거부. 이 주소 범위들은 IM 봇이나 공인 메일 서버에 나타날 곳이 아니며, 그것들은
// 적중 대상은 매우 민감합니다: 동일 호스트의 다른 서비스 관리 포트, 그리고 클라우드 환경의 메타데이터 엔드포인트
// (169.254.169.254, 인스턴스 자격 증명을 읽을 수 있음). 전송 주소는 관리자가 구성하지만, XSS/CSRF에 의해
// 빌린 관리 세션 또는 동일한 JWT를 공유하는 두 번째 사람 모두 설정을 바꿔 응답 내용을 다시 읽을 수 있습니다
// ——doJSON은 4xx/5xx 응답 본문 앞 200바이트를 last_error에 기록하지만, 전송 이력 API는
// 그것을 그대로 출력하므로, 이는 준맹목 읽기 프리미티브입니다.
//
// 하지만 '로컬 SMTP 릴레이'(127.0.0.1:25의 postfix)는 자체 메일 구성의 흔한 설정이며,
// 일괄 적용은 사람을 막아버립니다. 그래서 하드코딩된 허용 대신 명시적 탈출구를 남깁니다:
// POJUN_NOTIFY_ALLOW_LOCAL=1을 설정하면 허용됩니다.
//
// AllowLocalTargetsEnv로 내보내는 것은 테스트가 이를 명확히 켤 수 있게 하기 위함입니다——이 패키지와 server 패키지의
// 테스트 케이스는 127.0.0.1의 httptest 가짜 수신 엔드포인트를 많이 사용하므로, 열지 않으면 전부 가드에 막힙니다.
const AllowLocalTargetsEnv = "POJUN_NOTIFY_ALLOW_LOCAL"

func allowLocalTargets() bool {
	v := strings.TrimSpace(os.Getenv(AllowLocalTargetsEnv))
	return v == "1" || strings.EqualFold(v, "true")
}

// isBlockedDialIP는 대상 IP가 '기본적으로 전송이 허용되지 않는' 주소 대역에 속하는지 보고합니다.
//
// 루프백, 링크 로컬(클라우드 메타데이터 169.254.169.254 포함), 미지정 및 멀티캐스트만 거부합니다.
// **거부하지 않음** RFC1918 사설망: 내부망에 자체 구축한 Mattermost / SMTP 릴레이는 매우 흔한 합법적 사용법이며,
// 이것들을 함께 막으면 실제 환경에서 기능이 바로 사용 불가능해짐. 이 절충은 의도적임—
// 보호는 진짜 민감한 대상은 막아야 하면서, 정상 배포까지 함께 망가뜨려서는 안 됩니다.
func isBlockedDialIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	// IPv4-mapped IPv6(::ffff:127.0.0.1)는 IPv4로 복원한 뒤 판단해야 하며, 그렇지 않으면 검사를 우회합니다.
	if v4 := ip.To4(); v4 != nil {
		ip = v4
	}
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast()
}

// blockInternalDial은 http.Transport 다이얼러의 Control 훅으로, **연결이 설정될 때**
// 대상 주소를 확인합니다.
//
// 왜 저장 구성 시에만 검증하지 않고 다이얼 단계에 두는가: 여기가 최종 적용 지점이기 때문입니다.
// 이는 설정 검증 우회의 두 가지 경우를 동시에 다룹니다—DNS 리바인딩(검증 시 공인 IP로 해석되고,
// 실제 연결 시 내부망으로 해석됨) 및 리디렉션(우리는 교차 호스트 점프를 이미 거부했지만, 동일 호스트 점프
// 여전히 경로를 다른 곳으로 지정할 수 있음).
func blockInternalDial(_, address string, _ syscall.RawConn) error {
	if allowLocalTargets() {
		return nil
	}
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return fmt.Errorf("대상 주소 %q를 해석할 수 없습니다", host)
	}
	if isBlockedDialIP(ip) {
		return fmt.Errorf("로컬/링크 로컬 주소 %s로의 전송을 거부합니다(로컬 서비스로 꼭 전송해야 하는 경우 %s=1로 설정하세요)", ip, AllowLocalTargetsEnv)
	}
	return nil
}

// notifyTransport는 기본 Transport에 다이얼 가드 하나만 추가한다.
// Clone을 사용해 기본 튜닝(연결 풀, HTTP/2, 타임아웃 등)을 전부 보존하고, 하나를 추가하려고
// 검사하면서 다른 동작을 변경합니다.
//
// Proxy는 반드시 명시적으로 지워야 한다: http.DefaultTransport는 환경 변수 HTTP_PROXY /를 읽는다
// HTTPS_PROXY, 그리고 서비스 프로세스가 이 변수들을 가진 채 시작되면, 복제된 transport도 여전히 이를 지닙니다
// 프록시——그래서 ‘IM 푸시 직결’ 주석은 거짓이 되고, 알림은 대상 네트워크의
// 터널 안에서. agent/provider.go의 quotaAwareHTTPClient는 원래 이렇게 처리합니다.
var notifyTransport = func() *http.Transport {
	t, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return &http.Transport{Proxy: nil}
	}
	clone := t.Clone()
	clone.Proxy = nil
	clone.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: blockInternalDial}).DialContext
	return clone
}()

// httpClient는 모든 채널 전송에서 공유하는 클라이언트입니다.
//
// 의도적으로 프로젝트의 전역 이그레스 프록시(server 측 GlobalProxy)를 **재사용하지 않음**: 그 프록시는 침투용
// 대상 트래픽용은 대개 불안정한 터널이라, 알림 가용성이 대상 네트워크 지터에 좌우되면 안 됩니다.
// IM 푸시는 직접 연결하면 됩니다. 타임아웃은 15초로 설정하세요 — 이보다 느린 상대는 사실상 이미 장애 상태입니다.
//
// 교차 호스트 리다이렉트 거부: 이 기능의 전달 주소는 모두 '하나의 고정 endpoint' 형태이므로 정상적으로는
// 다른 호스트로 리디렉션됩니다; 이들 서비스의 자격 증명(DingTalk의 access_token, WeCom의 key, Telegram의
// bot token)**이 URL 안에 있음**, 교차 호스트 리다이렉트를 따르면 자격 증명을 리다이렉트 대상에 넘기는 것과 같음. 동일 호스트
// 의 리다이렉트(예: 끝에 슬래시 추가)는 여전히 허용됩니다.
var httpClient = &http.Client{
	Timeout:   15 * time.Second,
	Transport: notifyTransport,
	CheckRedirect: func(req *http.Request, via []*http.Request) error {
		if len(via) >= 5 {
			return errors.New("리디렉션이 너무 많음")
		}
		if len(via) > 0 && req.URL.Host != via[0].URL.Host {
			return fmt.Errorf("호스트 간 리디렉션 거부(%s → %s)", via[0].URL.Host, req.URL.Host)
		}
		return nil
	},
}

// respBodyLimit은 응답 본문 읽기 크기를 제한합니다. 상대가 비정상일 때 거대한 내용을 반환할 수 있지만 우리에게 필요한 것은
// 오류 코드와 짧은 오류 설명은 전달 이력에 표시하는 데 사용됩니다.
const respBodyLimit = 8 << 10

// doJSON은 요청을 한 번 전송하고 응답 본문을 반환합니다(길이 제한됨).
//
// payload가 nil일 때 빈 body를 전송합니다(GET 또는 플랫폼이 body를 요구하지 않는 상황용).
// headers의 키-값을 그대로 추가하며, 범용 Webhook의 사용자 지정 헤더로 사용합니다.
//
// 오류 분류는 이 함수의 핵심 역할입니다: 네트워크 계층 실패와 5xx/408/429는 '재시도 가능'으로 분류됩니다,
// 나머지 4xx는 '영구 실패'로 분류 — 403을 재시도하는 것은 같은 오류를 로그에 3번 찍는 것뿐이다.
func doJSON(ctx context.Context, method, url string, headers map[string]string, payload any) ([]byte, error) {
	var body io.Reader
	if payload != nil {
		raw, err := json.Marshal(payload)
		if err != nil {
			// 직렬화 실패는 로컬 버그(설정 필드 타입 불일치)이며, 재시도해도 나아지지 않는다.
			return nil, Permanent(fmt.Errorf("요청 본문 생성 실패: %w", err))
		}
		body = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, url, body)
	if err != nil {
		// URL이 잘못되었습니다—대부분 사용자가 주소를 잘못 입력한 경우이며, 영구 실패에 해당합니다.
		// 여기서도 err를 그대로 전달하면 안 됩니다: url.Parse 오류 텍스트에 전체 주소가 포함됩니다.
		return nil, Permanent(fmt.Errorf("요청 주소가 유효하지 않습니다: %s", redactRequestTarget(url)))
	}
	if payload != nil {
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		// 연결 거부, DNS 실패, 시간 초과—대부분 일시적 장애이므로 백오프 재시도에 맡긴다.
		//
		// 오류 텍스트는 반드시 마스킹 후 외부로 전달해야 합니다. 이유: http.Client.Do가 반환하는 것은 *url.Error이고,
		// 그 Error()는 `Op "전체URL": 하위 오류`이며, 이 기능에서 이들 몇몇 업체의 자격 증명은 **바로 URL 안에** 있습니다
		// (DingTalk access_token, WeCom key, Feishu hook id, Telegram /bot<token>/).
		// 마스킹하지 않으면 자격 증명이 이 오류 문자열을 따라 네 곳으로 흘러간다: notification_deliveries
		// 의 last_error(평문 DB 저장), 전달 기록 인터페이스 응답(**채널 설정 마스크 우회**),
		// 서버 로그, 그리고 테스트 전송 API가 프런트엔드로 반환하는 502 텍스트.
		return nil, fmt.Errorf("요청 실패: %s", redactTransportError(err))
	}
	defer resp.Body.Close()
	raw, readErr := io.ReadAll(io.LimitReader(resp.Body, respBodyLimit))
	if readErr != nil {
		return nil, fmt.Errorf("응답 읽기 실패: %w", readErr)
	}
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		return raw, nil
	}
	// 429(속도 제한)와 408(시간 초과)는 재시도할 가치가 있습니다. 나머지 4xx는 설정 또는 권한 문제라 재시도가 무의미합니다.
	if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode == http.StatusRequestTimeout {
		return nil, fmt.Errorf("상대방 속도 제한 또는 시간 초과 (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	if resp.StatusCode >= 500 {
		return nil, fmt.Errorf("상대 서비스 오류 (HTTP %d): %s", resp.StatusCode, snippet(raw))
	}
	return nil, Permanent(fmt.Errorf("상대방 요청 거부 (HTTP %d): %s", resp.StatusCode, snippet(raw)))
}

// snippet은 응답 본문을 한 줄의 짧은 텍스트로 압축하여 오류 메시지에 사용합니다. 응답에는 줄바꿈과 많은 공백이 포함될 수 있습니다.
// last_error에 그대로 넣으면 전달 기록 페이지 레이아웃이 깨집니다.
func snippet(raw []byte) string {
	return OneLine(string(raw), 200)
}

// redactRequestTarget은 전달 주소를 'scheme://host/…'로 압축하여 오류 메시지에 사용합니다.
//
// 이것은 이 패키지의 유일한 주소 마스킹 기준이며, 의도적으로 **충분히 거칠게** 만들었습니다: scheme과 host 외에는,
// 나머지는 모두 버림. 이유는 URL의 어느 구간이 자격 증명인지 판단하는 「범용적이고 안전한」 방법이 없기 때문:
//
//	딩톡    자격 증명은 query에 있음      /robot/send?access_token=xxx
//	기업위챗    자격 증명은 query      /cgi-bin/webhook/send?key=xxx
//	Feishu 자격 증명은 **경로 마지막 구간** /open-apis/bot/v2/hook/<hook_id>에 있습니다
//	Telegram 자격 증명은 **경로 중간**에 있는 /bot<token>/sendMessage
//
// ‘유용한 부분만 유지’하려면 채널별로 패치해야 하며, 한 곳이라도 빠뜨리면 자격 증명 유출이다.
// host를 유지하는 것만으로도 트러블슈팅에 충분합니다(DNS 조회 실패, 연결 실패, 인증서 오류 모두 파악 가능),
// 구체적으로 어떤 봇인지는 채널 설정의 마스킹된 끝자리 힌트로 식별함.
//
// 파싱 실패 시 고정된 플레이스홀더를 반환합니다. 원본 문자열을 절대 그대로 출력하지 않습니다.
func redactRequestTarget(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return "(주소 해석 불가)"
	}
	return u.Scheme + "://" + u.Host + "/…"
}

// redactTransportError는 전송 계층 오류에서 주소를 제거하고 근본 원인만 유지합니다.
//
// *url.Error의 구조는 {Op, URL, Err}이며, Error()는 URL도 함께 출력합니다.
// 여기서는 Err 필드를 명시적으로 가져와 Error()를 우회한다 ——사후 문자열 치환보다 더 신뢰할 수 있다,
// 교체가 URL 인코딩/이스케이프 후의 다양한 변형을 올바르게 처리해야 하므로 누락되기 쉽습니다.
func redactTransportError(err error) string {
	var uerr *url.Error
	if errors.As(err, &uerr) {
		host := ""
		if u, parseErr := url.Parse(uerr.URL); parseErr == nil {
			host = u.Host
		}
		if uerr.Err != nil {
			return fmt.Sprintf("%s %s: %s", uerr.Op, host, uerr.Err)
		}
		return fmt.Sprintf("%s %s: 알 수 없는 오류", uerr.Op, host)
	}
	// *url.Error가 아닌 경우(예: 리디렉션 정책이 반환한 오류)에도 주소가 포함될 수 있으므로 일괄 마스킹합니다.
	return redactURLsInText(err.Error())
}

// redactURLsInText는 텍스트에 나타나는 http(s) 주소를 마스킹된 형태로 바꿉니다.
//
// 구조화된 필드를 얻을 수 없는 오류(리다이렉트 정책 오류, 서드파티 라이브러리의 사용자 정의 오류)를 위한 폴백.
// http/https 접두사만 인식하고 공백과 따옴표로 분리합니다—주소에는 이 두 종류의 문자가 포함되지 않습니다.
func redactURLsInText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		rest := s[i:]
		if strings.HasPrefix(rest, "http://") || strings.HasPrefix(rest, "https://") {
			end := len(rest)
			if j := strings.IndexAny(rest, " \t\n\"'"); j >= 0 {
				end = j
			}
			b.WriteString(redactRequestTarget(rest[:end]))
			i += end
			continue
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}
