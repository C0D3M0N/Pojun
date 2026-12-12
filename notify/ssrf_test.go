package notify

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
)

// 이 파일은 관련된 두 가지 강화 사항을 다룹니다:
//   ① 전달 주소는 서버를 발판으로 삼아 내부망 / 클라우드 메타데이터를 공격해서는 안 됩니다(SSRF)
//   ② 주소 검증 오류 메시지에 주소의 자격 증명이 포함되어서는 안 됩니다
//
// 테스트 환경 관련: 이 패키지의 많은 테스트 케이스는 127.0.0.1의 httptest 가짜 수신 엔드포인트를 사용하며, 가드는 기본적으로 차단합니다.
// 그것들. 그래서 TestMain에서는 AllowLocalTargetsEnv를 일괄로 켜고, 아래의 각 SSRF 케이스는 모두
// 명시적으로 이를 지워 **기본 거부** 동작을 검증합니다.

func TestMain(m *testing.M) {
	// 일반 테스트 케이스가 로컬의 가짜 수신 엔드포인트에 연결되게 한다; SSRF 테스트 케이스는 스스로 일시적으로 비운다.
	_ = os.Setenv(AllowLocalTargetsEnv, "1")
	os.Exit(m.Run())
}

// TestDialGuardRejectsLoopbackByDefault는 SSRF 방어의 핵심 단언입니다:
// 기본 설정에서는 루프백 주소로의 전달이 **연결 계층**에서 거부되어야 합니다.
func TestDialGuardRejectsLoopbackByDefault(t *testing.T) {
	var hit bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hit = true
		_, _ = io.WriteString(w, `{"errcode":0}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "") // 탈출구 끄기 = 기본 동작
	_, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}})
	if err == nil {
		t.Fatal("默认不应允许投递到环回地址")
	}
	if hit {
		t.Fatal("请求已经打到了本机服务——守卫没生效")
	}
	// 오류 메시지는 사용자가 어떻게 허용해야 하는지 안내할 수 있어야 합니다(로컬 SMTP 릴레이는 정당한 구성입니다).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("拒绝信息应说明如何显式放开: %v", err)
	}
}

// TestDialGuardAllowsLoopbackWhenOptedIn 역방향 테스트: 명시적으로 켠 후에는 반드시 사용할 수 있어야 합니다,
// 그렇지 않으면 로컬 postfix / 내부망 릴레이 같은 정상 배포가 일괄적으로 무력화됩니다.
func TestDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{"errcode":0,"errmsg":"ok"}`)
	}))
	defer srv.Close()

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (dingTalkChannel{}).Send(context.Background(),
		map[string]any{"webhook": srv.URL + "/robot/send"}, Message{Items: []Item{{Severity: "high"}}}); err != nil {
		t.Fatalf("显式放开后应可投递: %v", err)
	}
}

func TestIsBlockedDialIP(t *testing.T) {
	blocked := []string{
		"127.0.0.1", "127.1.2.3", "::1",
		"169.254.169.254", // 클라우드 메타데이터 엔드포인트 — 이 함수가 존재하는 주된 이유
		"169.254.1.1", "fe80::1",
		"0.0.0.0", "::",
		"224.0.0.1", "ff02::1",
		"::ffff:127.0.0.1", // IPv4-mapped 형식은 반드시 복원한 뒤 판단해야 하며, 그렇지 않으면 우회 구멍이다
		"",
	}
	for _, s := range blocked {
		if !isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s 应被拒绝", s)
		}
	}
	// RFC1918 사설망은 **의도적으로 허용**합니다: 내부망에 자체 구축한 Mattermost / SMTP 릴레이는 흔한 합법적 사용법입니다.
	// 이 단언은 이 선택을 고정합니다——나중에 누군가 편의상 사설망 판단을 추가하면 여기서 실패합니다,
	// 그렇게 해서 의식적인 결정을 이끌어냅니다(배포 묶음을 조용히 폐기하는 대신).
	allowed := []string{"10.0.0.5", "172.16.3.4", "192.168.1.10", "8.8.8.8", "2606:4700::1111"}
	for _, s := range allowed {
		if isBlockedDialIP(net.ParseIP(s)) {
			t.Errorf("%s 应被放行（私网是常见的合法投递目标）", s)
		}
	}
}

// TestValidateHTTPURLRejectsLiteralPrivateTargets는 구성 단계의 사전 안내를 다룹니다:
// 리터럴 IP는 저장 시 거부되어야 하며, 첫 전송 실패를 기다려서는 안 됩니다.
func TestValidateHTTPURLRejectsLiteralPrivateTargets(t *testing.T) {
	t.Setenv(AllowLocalTargetsEnv, "")
	for _, raw := range []string{
		"http://127.0.0.1:8080/hook",
		"http://169.254.169.254/latest/meta-data/",
		"http://[::1]:8080/hook",
	} {
		if err := validateHTTPURL(raw); err == nil {
			t.Errorf("%s 应在配置阶段被拒绝", raw)
		}
	}
	// 공인 주소와 사설 주소는 평소처럼 통과합니다(사설 주소는 다이얼 단계에 남겨 두며, 거기서는 막지 않습니다).
	for _, raw := range []string{"https://oapi.dingtalk.com/robot/send", "http://10.0.0.9/hook"} {
		if err := validateHTTPURL(raw); err != nil {
			t.Errorf("%s 应通过校验: %v", raw, err)
		}
	}
}

// TestValidateHTTPURLErrorNeverLeaksCredentials는 감사에서 지난 라운드에 누락했다고 지적한 분기입니다.
//
// url.Parse가 **실패**하면 *url.Error를 반환하며, 그 Error()에는 전체 원본 주소가 포함됩니다. 지난 라운드에서는 저는 단지
// http.Client.Do의 반환 오류는 마스킹했지만 여기는 누락했다; 당시 보강한 「영구 실패 경로」 테스트 케이스는
// (file://, gopher://, ftp://)는 실제로 모두 url.Parse에서 성공적으로 파싱되며 scheme 분기를 탑니다,
// 따라서 모두 초록색이어도 이 경로가 안전하다는 것을 증명할 수 없습니다—가짜 보장입니다.
func TestValidateHTTPURLErrorNeverLeaksCredentials(t *testing.T) {
	cases := []string{
		"http://127.0.0.1/%zz?access_token=" + leakProbeToken,         // 잘못된 퍼센트 이스케이프
		"https://a.example.com:port/x?access_token=" + leakProbeToken, // 포트가 숫자가 아님
		"http://[::1?access_token=" + leakProbeToken,                  // 괄호 짝이 맞지 않음
	}
	for _, raw := range cases {
		// 이 입력이 **실제로** url.Parse를 실패시키는지 먼저 확인. 이 단계를 하지 않으면 테스트 케이스가 ...할 수 있음
		// 전혀 눈치채지 못한 채 다른 분기로 빠집니다(지난 라운드의 거짓 보장이 그렇게 생겼습니다).
		if _, err := url.Parse(raw); err == nil {
			t.Errorf("%q 本应解析失败，否则这条用例没有覆盖到目标分支", raw)
			continue
		}
		err := validateHTTPURL(raw)
		if err == nil {
			t.Errorf("%q 应校验失败", raw)
			continue
		}
		assertNoSecret(t, err.Error(), leakProbeToken)
	}
	// 채널 계층 래퍼도 주소를 외부로 노출하지 않았는지 확인한다.
	t.Setenv(AllowLocalTargetsEnv, "")
	err := (dingTalkChannel{}).Validate(map[string]any{"webhook": cases[0]})
	if err == nil {
		t.Fatal("非法地址应校验失败")
	}
	assertNoSecret(t, err.Error(), leakProbeToken)
}

// TestEmailDialGuardRejectsLoopbackByDefault는 SMTP 채널의 다이얼 가드를 검증합니다.
//
// 메일 채널은 예전에 net.Dialer를 그대로 사용했고, 전체 SSRF 보호에서 유일한 허점이었습니다: host를
// 169.254.169.254 또는 127.0.0.1은 직접 연결되지만, smtp.NewClient 핸드셰이크가 실패하면
// 상대 측이 반환한 그 한 줄을 오류로 감싸 last_error를 통해 전달 이력 API에서 다시 표시합니다——바로 다른 채널
// 이미 꺼진 반맹목 읽기 프리미티브; '연결 거부 vs 타임아웃'의 소요 시간 차이로 아직 포트를 탐지할 수 있다.
//
// 이 패키지의 TestMain은 AllowLocalTargetsEnv를 전역으로 켰습니다(많은 테스트 케이스가 127.0.0.1 상의
// 가짜 수신기), 따라서 이 테스트 케이스는 직접 이를 정리해야 합니다——그렇지 않으면 가드가 있든 없든 통과하고,
// 이것이 바로 갭이 당초 어떤 테스트에서도 발견되지 않았던 이유임.
func TestEmailDialGuardRejectsLoopbackByDefault(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "") // 탈출구 끄기 = 기본 동작
	_, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil {
		t.Fatal("默认不应允许把邮件投递到环回地址")
	}
	// 연결은 애초에 수립하면 안 됩니다: 가드가 Control 훅에서 차단하여 EHLO는 절대 전송되지 않습니다.
	if f.sawCommand("EHLO") || f.sawCommand("HELO") {
		t.Fatal("SMTP 会话已经建立——守卫没生效")
	}
	// 오류 메시지는 사용자가 어떻게 열어줘야 하는지 안내할 수 있어야 합니다(로컬 postfix 릴레이는 합법적인 구성입니다).
	if !strings.Contains(err.Error(), AllowLocalTargetsEnv) {
		t.Errorf("拒绝信息应说明如何显式放开: %v", err)
	}
}

// TestEmailDialGuardAllowsLoopbackWhenOptedIn은 짝을 이루는 반대 사례다: 명시적으로 켠 뒤
// 정상적으로 전달되어야 합니다. 사내 자체 구축 SMTP / 로컬 릴레이는 매우 흔한 배포 방식이므로 가드가 일률적으로 처리해서는 안 됩니다.
func TestEmailDialGuardAllowsLoopbackWhenOptedIn(t *testing.T) {
	f := newFakeSMTP(t)
	cfg := emailCfg(t, f, nil)

	t.Setenv(AllowLocalTargetsEnv, "1")
	if _, err := (emailChannel{}).Send(context.Background(), cfg, singleMsg()); err != nil {
		t.Fatalf("显式放开后本机 SMTP 应可投递: %v", err)
	}
	if !f.sawCommand("EHLO") {
		t.Fatal("未看到 EHLO——会话没真正建立")
	}
}
