package server

// 내장 HTTPS 및 인증서 관리.
//
// 모드: off / selfsigned / import / acme. 인증서 파일은 <data>/tls 아래에 있으며, 개인 키는 절대 API로 나가지 않습니다.
// HTTP→HTTPS 리다이렉트는 tlsmgr.SniffListener가 동일 포트(기본 8787)에서 처리하며 80을 점유하지 않는다.
// ACME는 lego를 사용(HTTP-01 / TLS-ALPN-01), IP 인증서는 자동으로 shortlived profile을 사용;
// 신청/갱신 중에는 필요 시 방화벽 80/443을 임시 허용하고, 사용 후 철회(hostd/firewall.go 참고).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/chu0119/pojun/tlsmgr"
)

const (
	settingTLSMode         = "tls_mode"
	settingTLSAddr         = "tls_https_addr"
	settingTLSHSTS         = "tls_hsts"
	settingTLSSANs         = "tls_self_signed_sans"
	settingTLSFirewallAuto = "tls_firewall_auto"
	settingTLSACME         = "tls_acme"

	defaultTLSAddr = ":8787"
)

// tlsHSTS는 설정 페이지에서 제어합니다; securityHeaders는 TLS 연결에서 이에 따라 HSTS를 내려보낼지 결정합니다.
// 자체 서명 인증서는 기본 비활성화: HSTS가 내려가면 브라우저는 사용자가 인증서 경고를 통과하도록 허용하지 않습니다.
var tlsHSTS atomic.Bool

func init() { tlsHSTS.Store(true) }

// hostdFirewall은 권한 있는 도우미를 통해 포트를 임시로 허용합니다. 도우미를 사용할 수 없으면 “관리 가능한 방화벽 없음”으로 처리합니다.
// 처리(ACME를 차단하지 않음, 포트는 원래 열려 있을 수 있음), 신청 결과로 실제 문제를 드러냄.
type hostdFirewall struct{}

func (hostdFirewall) Open(ctx context.Context, port int, ttl time.Duration) (string, bool, error) {
	body := map[string]any{"port": port, "ttl_seconds": int(ttl.Seconds())}
	var out struct {
		LeaseID string `json:"lease_id"`
		Changed bool   `json:"changed"`
		Error   string `json:"error"`
	}
	code, err := hostdPost(ctx, "/firewall/lease", body, &out)
	if err != nil {
		if isHostdUnavailable(err) {
			log.Printf("[tls] 호스트 도우미를 사용할 수 없어 방화벽 임시 허용(%d/tcp)을 건너뜁니다: %v", port, err)
			return "", false, nil
		}
		return "", false, err
	}
	if code == http.StatusNotFound {
		// 구버전 hostd에는 방화벽 인터페이스가 없습니다: 허용을 건너뛰고 평소처럼 신청을 시도합니다(포트가 원래 열려 있을 수 있음).
		log.Printf("[tls] 호스트 도우미 버전이 너무 오래됨(/firewall 인터페이스 없음), 임시 허용 건너뜀; install.sh 재실행하여 도우미 업그레이드 권장")
		return "", false, nil
	}
	if code != http.StatusOK {
		if out.Error == "" {
			out.Error = fmt.Sprintf("호스트 도우미가 HTTP %d를 반환했습니다", code)
		}
		return "", false, fmt.Errorf("%s", out.Error)
	}
	return out.LeaseID, out.Changed, nil
}

func (hostdFirewall) Close(ctx context.Context, leaseID string) error {
	_, err := hostdPost(ctx, "/firewall/release", map[string]any{"lease_id": leaseID}, nil)
	return err
}

// initTLS는 인증서 관리자를 생성하고 영구 설정을 불러옵니다. 실패해도 시작을 차단하지 않습니다(페이지에 원인이 표시됩니다).
func (s *Server) initTLS() {
	tm, err := tlsmgr.New(s.dataDir)
	if err != nil {
		log.Printf("[tls] 인증서 관리자 초기화 실패: %v", err)
		return
	}
	tm.SetFirewall(hostdFirewall{})
	s.tlsMgr = tm
	s.loadTLSSettings()
}

// loadTLSSettings는 PG에서 설정을 읽습니다. HTTPS는 명시적 opt-in입니다: tls_mode가 없으면 유지
// off(순수 HTTP), 설정 페이지/API에서 명시적으로 저장한 경우에만 활성화됩니다. 이렇게 하면 신규 설치와 기존 업그레이드 모두
// 301/인증서 신뢰가 기존 배포(Windows Docker Desktop, 다른 머신의 리버스 프록시 등)를 중단시키기 때문이다.
func (s *Server) loadTLSSettings() {
	tm := s.tlsMgr
	if tm == nil {
		return
	}
	set := tlsmgr.Settings{Mode: tlsmgr.ModeOff, HTTPSAddr: defaultTLSAddr, FirewallAuto: true}
	if s.m != nil && s.m.pg != nil {
		pg := s.m.pg
		mode, ok, _ := pg.GetSetting(settingTLSMode)
		if !ok || strings.TrimSpace(mode) == "" {
			mode = string(tlsmgr.ModeOff)
		}
		set.Mode = tlsmgr.Mode(strings.TrimSpace(mode))
		if v, ok, _ := pg.GetSetting(settingTLSAddr); ok && strings.TrimSpace(v) != "" {
			set.HTTPSAddr = strings.TrimSpace(v)
			s.tlsAddrSaved.Store(true)
		}
		if v, ok, _ := pg.GetSetting(settingTLSHSTS); ok {
			set.HSTS = v == "1"
		} else {
			// 기본 비활성: off 모드에는 TLS가 없음; 자체 서명 HSTS를 내려보내면 브라우저가 엄격 검증을 건너뛸 수 없음
			// 인증서 경고. 가져오기/ACME(공인 인증서)는 기존 기본값대로 켜 둡니다.
			set.HSTS = set.Mode == tlsmgr.ModeImport || set.Mode == tlsmgr.ModeACME
		}
		if v, ok, _ := pg.GetSetting(settingTLSFirewallAuto); ok {
			set.FirewallAuto = v == "1"
		}
		if v, ok, _ := pg.GetSetting(settingTLSSANs); ok && strings.TrimSpace(v) != "" {
			_ = json.Unmarshal([]byte(v), &set.SelfSignedSANs)
		}
		if v, ok, _ := pg.GetSetting(settingTLSACME); ok && strings.TrimSpace(v) != "" {
			_ = json.Unmarshal([]byte(v), &set.ACME)
		}
	}
	if err := tm.ApplySettings(set); err != nil {
		// 설정이 유효하지 않다고 해서 바로 HTTPS를 끄지 말 것: 디스크에 아직 사용 가능한 인증서가 있을 수 있다.
		// 인증서가 있으면 가져오기 모드로 TLS를 계속 제공하고, 페이지에 last_error를 표시해 관리자가 수정하게 합니다.
		if tm.CertInfo() != nil {
			log.Printf("[tls] 설정이 유효하지 않으므로 기존 인증서를 유지하고 가져오기 모드로 시작합니다: %v", err)
			set.Mode = tlsmgr.ModeImport
		} else {
			log.Printf("[tls] 설정이 유효하지 않아 off로 폴백: %v", err)
			set.Mode = tlsmgr.ModeOff
		}
		_ = tm.ApplySettings(set)
	}
	tlsHSTS.Store(set.HSTS)
}

// saveTLSSettings는 TLS 설정을 영속화함. writeAddr=false일 때 리스닝 주소를 쓰지 않음——
// 그렇지 않으면 사용자 지정 `-addr`로 시작한 인스턴스가 HSTS만 변경할 때 기본값으로 덮어써집니다.
func (s *Server) saveTLSSettings(set tlsmgr.Settings, writeAddr bool) error {
	if s.m == nil || s.m.pg == nil {
		return fmt.Errorf("데이터베이스가 준비되지 않았습니다")
	}
	pg := s.m.pg
	sans, _ := json.Marshal(set.SelfSignedSANs)
	acme, _ := json.Marshal(set.ACME)
	pairs := [][2]string{
		{settingTLSMode, string(set.Mode)},
		{settingTLSHSTS, boolStr(set.HSTS)},
		{settingTLSSANs, string(sans)},
		{settingTLSFirewallAuto, boolStr(set.FirewallAuto)},
		{settingTLSACME, string(acme)},
	}
	if writeAddr {
		pairs = append(pairs, [2]string{settingTLSAddr, set.HTTPSAddr})
	}
	for _, p := range pairs {
		if err := pg.SetSetting(p[0], p[1]); err != nil {
			return err
		}
	}
	return nil
}

func boolStr(v bool) string {
	if v {
		return "1"
	}
	return "0"
}

// TLSManager가 main에 노출되어 리스닝을 시작하는 데 사용됩니다.
func (s *Server) TLSManager() *tlsmgr.Manager { return s.tlsMgr }

// TLSSettings는 현재 TLS 설정 사본을 반환한다(main이 리스닝 방식과 갱신 루프를 결정하기 위함).
func (s *Server) TLSSettings() tlsmgr.Settings {
	if s.tlsMgr == nil {
		return tlsmgr.Settings{Mode: tlsmgr.ModeOff, HTTPSAddr: defaultTLSAddr}
	}
	return s.tlsMgr.Settings()
}

// OverrideTLSMode는 main의 -tls 명령줄 비상 탈출구입니다: 이번 프로세스의 메모리 설정만 덮어씁니다,
// DB에 쓰지 않음. 리버스 프록시/컨테이너 환경에서 업그레이드 후 301로 중단되어 설정 페이지에 접근할 수 없을 때 임시로 사용할 수 있음.
// 평문으로 복구(-tls=off), 문제 해결 후 페이지에서 다시 전환.
func (s *Server) OverrideTLSMode(mode string) error {
	if s.tlsMgr == nil {
		return fmt.Errorf("인증서 관리자가 초기화되지 않음")
	}
	set := s.tlsMgr.Settings()
	set.Mode = tlsmgr.Mode(strings.ToLower(strings.TrimSpace(mode)))
	if err := s.tlsMgr.ApplySettings(set); err != nil {
		return err
	}
	if set.Mode == tlsmgr.ModeOff {
		s.tlsActive.Store(false)
	}
	log.Printf("[tls] 명령줄이 인증서 모드를 재정의합니다: %s (설정 테이블에 기록하지 않음)", set.Mode)
	return nil
}

// EnsureTLS는 수신 대기 전에 인증서를 준비합니다(자체 서명 생성 / 가져오기 검증 / ACME 최초 신청).
func (s *Server) EnsureTLS(ctx context.Context) {
	if s.tlsMgr == nil {
		return
	}
	if err := s.tlsMgr.Ensure(ctx); err != nil {
		log.Printf("[tls] 인증서 준비 실패: %v", err)
		// 시작 단계 실패는 반드시 기록해야 합니다: main은 평문으로 폴백하고 active=false가 되며, 그렇지 않으면 상태 페이지에는 ...만 표시됩니다
		// "재시작 후 적용"이라 사용자는 "가져온 인증서 만료/개인 키 불일치" 같은 실제 원인을 볼 수 없다.
		s.tlsMgr.SetLastError("시작 시 인증서 준비 실패: " + err.Error())
	}
}

// SetTLSActive는 main이 TLS 리슨에 성공한 뒤 호출하며, 상태 페이지는 이를 기준으로 "설정됨"과 "적용 중"을 구분합니다.
func (s *Server) SetTLSActive(v bool) { s.tlsActive.Store(v) }

// SetTLSRuntime은 현재 프로세스가 실제로 수신 대기 중인 주소를 기록하여, 상태 페이지에서 “설정은 바꿨지만 아직 재시작하지 않음”을 판단할 수 있게 합니다.
func (s *Server) SetTLSRuntime(addr string) {
	s.tlsRuntimeAddr.Store(addr)
	s.tlsActive.Store(true)
}

// SetPlainRuntime은 평문 HTTP 실제 리스닝 주소를 기록한다(mode=off 또는 인증서 사용 불가 시 폴백).
// SetTLSRuntime과 분리: active가 여전히 false이므로 상태 페이지에 https://를 표시할 수 없습니다.
func (s *Server) SetPlainRuntime(addr string) {
	s.tlsRuntimeAddr.Store(addr)
	s.tlsActive.Store(false)
}

func (s *Server) tlsRuntime() (string, bool) {
	v := s.tlsRuntimeAddr.Load()
	if v == nil {
		return "", false
	}
	addr, _ := v.(string)
	return addr, s.tlsActive.Load()
}

// TLSEffectiveAddr는 실제로 수신 대기해야 할 주소를 반환합니다.
//
// 우선순위: 설정 페이지에 tls_https_addr 저장 이력 있음 → 설정값 사용; 없으면 시작 인수 -addr 사용.
// 이렇게 하면 systemd 유닛의 -addr는 기본값일 뿐이며, 관리자가 포트를 변경한 뒤 재시작하면 바로 적용됩니다;
// Docker/수동 실행에 설정이 없으면 여전히 -addr을 기준으로 합니다.
func (s *Server) TLSEffectiveAddr(fallback string) string {
	if s.tlsMgr == nil {
		return fallback
	}
	set := s.tlsMgr.Settings()
	if set.Mode == tlsmgr.ModeOff {
		return fallback
	}
	if !s.tlsAddrSaved.Load() || strings.TrimSpace(set.HTTPSAddr) == "" {
		return fallback
	}
	return set.HTTPSAddr
}

func (s *Server) tlsStatus(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	st := s.tlsMgr.Status()
	set := s.tlsMgr.Settings()
	activeAddr, active := s.tlsRuntime()
	addrSaved := s.tlsAddrSaved.Load()
	listenAddr := set.HTTPSAddr
	if activeAddr != "" {
		// 실제 리스닝 주소가 우선입니다: mode=off일 때 TLSEffectiveAddr는 -addr를 사용하므로 설정 페이지와
		// 저장된 tls_https_addr과 다름; 상태 페이지는 실제 리스닝을 표시해야 한다.
		listenAddr = activeAddr
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":      st,
		"settings":    set,
		"active":      active,
		"active_addr": activeAddr,
		"addr_saved":  addrSaved,
		"listen_addr": listenAddr,
		"urls":        tlsURLsWithScheme(listenAddr, schemeForTLS(set.Mode, active)),
		"firewall":    s.firewallStatus(r.Context()),
	})
}

func (s *Server) tlsSaveSettings(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	var in tlsmgr.Settings
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 본문이 유효한 JSON이 아닙니다")
		return
	}
	prev := s.tlsMgr.Settings()
	// 부분 업데이트 의미론: 제출되지 않은 필드는 이전 값을 그대로 사용해, API 호출자가 모드만 바꿀 때 비워지는 것을 방지
	// 수신 주소/ACME/SAN. 프런트엔드는 현재 전체를 보내지만, API는 호출자에 의존해서는 안 됩니다.
	if strings.TrimSpace(string(in.Mode)) == "" {
		in.Mode = prev.Mode
	}
	if strings.TrimSpace(in.HTTPSAddr) == "" {
		in.HTTPSAddr = prev.HTTPSAddr
	}
	if in.SelfSignedSANs == nil {
		in.SelfSignedSANs = prev.SelfSignedSANs
	}
	if len(in.ACME.Identifiers) == 0 && in.ACME.Email == "" {
		in.ACME = prev.ACME
	}
	if err := s.tlsMgr.ApplySettings(in); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	next := s.tlsMgr.Settings()
	writeAddr := prev.HTTPSAddr != next.HTTPSAddr
	if writeAddr && next.Mode != tlsmgr.ModeOff {
		// 저장 전에 한 번 시험 바인딩하여, 포트 충돌/권한 없는 주소를 설정에 써 넣은 뒤 재시작이 안 되는 일을 피한다.
		// 하지만 현재 프로세스가 수신 중인 주소는 필연적으로 EADDRINUSE가 발생합니다: 상태 페이지에는 실행 주소가 표시되며,
		// 사용자가 주소를 바꾸지 않고 바로 저장해도(HSTS 등만 변경) 해당 주소를 전체 제출하므로 테스트 바인딩은 반드시 실패합니다.
		// 실행 주소와 같을 때는 시험 바인딩을 건너뛴다——재시작하면 같은 주소를 다시 리슨하므로 원래부터 통하는 것이다.
		curAddr, curActive := s.tlsRuntime()
		if !curActive || curAddr != next.HTTPSAddr {
			ln, err := net.Listen("tcp", next.HTTPSAddr)
			if err != nil {
				_ = s.tlsMgr.ApplySettings(prev)
				writeErr(w, http.StatusBadRequest, "수신 대기할 수 없음 "+next.HTTPSAddr+": "+err.Error())
				return
			}
			_ = ln.Close()
		}
	}
	if err := s.saveTLSSettings(next, writeAddr); err != nil {
		// 메모리 설정을 롤백하여 "페이지에는 저장됨으로 표시되지만 재시작 후 되돌아감"을 방지합니다.
		_ = s.tlsMgr.ApplySettings(prev)
		writeErr(w, http.StatusInternalServerError, "설정 저장 실패: "+err.Error())
		return
	}
	tlsHSTS.Store(next.HSTS)
	if writeAddr {
		s.tlsAddrSaved.Store(true)
	}
	needsRestart := prev.Mode != next.Mode
	if writeAddr {
		if activeAddr, active := s.tlsRuntime(); active && activeAddr != next.HTTPSAddr {
			needsRestart = true
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "needs_restart": needsRestart, "settings": next})
}

func (s *Server) tlsImport(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	var in struct {
		CertPEM string `json:"cert_pem"`
		KeyPEM  string `json:"key_pem"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 본문이 유효한 JSON이 아닙니다")
		return
	}
	info, err := s.tlsMgr.Import([]byte(in.CertPEM), []byte(in.KeyPEM))
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	set := s.tlsMgr.Settings()
	set.Mode = tlsmgr.ModeImport
	_ = s.tlsMgr.ApplySettings(set)
	if err := s.saveTLSSettings(set, false); err != nil {
		writeErr(w, http.StatusInternalServerError, "인증서를 가져왔지만 저장 모드 실패: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": info, "needs_restart": !s.tlsActive.Load()})
}

func (s *Server) tlsSelfSigned(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	var in struct {
		SANs []string `json:"sans"`
	}
	_ = json.NewDecoder(r.Body).Decode(&in)
	info, err := s.tlsMgr.GenerateSelfSigned(in.SANs)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	set := s.tlsMgr.Settings()
	set.Mode = tlsmgr.ModeSelfSigned
	set.SelfSignedSANs = in.SANs
	_ = s.tlsMgr.ApplySettings(set)
	if err := s.saveTLSSettings(set, false); err != nil {
		writeErr(w, http.StatusInternalServerError, "인증서가 생성되었지만 설정 저장에 실패했습니다: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cert": info, "needs_restart": !s.tlsActive.Load()})
}

func (s *Server) tlsACMECreate(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 3<<20)
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	var cfg tlsmgr.ACMEConfig
	if err := json.NewDecoder(r.Body).Decode(&cfg); err != nil {
		writeErr(w, http.StatusBadRequest, "요청 본문이 유효한 JSON이 아닙니다")
		return
	}
	cfg = tlsmgr.NormalizeACME(cfg)
	// 챌린지 포트가 패널 수신 포트와 같으면 충돌로 바인딩 실패하므로 사전에 명확히 안내.
	challengePort := "80"
	if cfg.Challenge == "tls-alpn-01" {
		challengePort = "443"
	}
	checkAddr := s.tlsMgr.Settings().HTTPSAddr
	if activeAddr, _ := s.tlsRuntime(); activeAddr != "" {
		checkAddr = activeAddr
	}
	if _, port, err := net.SplitHostPort(checkAddr); err == nil && port == challengePort {
		writeErr(w, http.StatusBadRequest, "패널이 이미 수신 대기 중 "+challengePort+", ACME 챌린지는 더 이상 같은 포트에 바인딩할 수 없습니다. 챌린지 방식을 변경하거나 패널을 다른 포트로 옮기세요.")
		return
	}
	// 먼저 single-flight 잠금을 획득한 후 설정을 변경합니다: 동시에 들어온 두 번째 요청은 사용 중인 구성을 덮어쓰지 않습니다.
	s.tlsMu.Lock()
	if s.tlsCancel != nil || s.tlsMgr.Status().ACME.Running {
		s.tlsMu.Unlock()
		writeErr(w, http.StatusConflict, "이미 진행 중인 ACME 신청이 있습니다.")
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	s.tlsCancel = cancel
	s.tlsMu.Unlock()
	abort := func(code int, msg string) {
		cancel()
		s.tlsMu.Lock()
		s.tlsCancel = nil
		s.tlsMu.Unlock()
		writeErr(w, code, msg)
	}

	set := s.tlsMgr.Settings()
	set.Mode = tlsmgr.ModeACME
	set.ACME = cfg
	if err := s.tlsMgr.ApplySettings(set); err != nil {
		abort(http.StatusBadRequest, err.Error())
		return
	}
	if err := s.saveTLSSettings(set, false); err != nil {
		abort(http.StatusInternalServerError, "ACME 구성 저장 실패: "+err.Error())
		return
	}
	go func() {
		defer func() {
			cancel()
			s.tlsMu.Lock()
			s.tlsCancel = nil
			s.tlsMu.Unlock()
		}()
		if _, err := s.tlsMgr.IssueACME(ctx, cfg); err != nil {
			log.Printf("[tls] ACME 신청 실패: %v", err)
		}
	}()
	writeJSON(w, http.StatusAccepted, map[string]any{
		"ok": true, "running": true, "needs_restart": !s.tlsActive.Load(),
	})
}

func (s *Server) tlsACMECancel(w http.ResponseWriter, r *http.Request) {
	// 시작 시 Ensure와 6시간 갱신 루프는 tlsCancel을 거치지 않고, manager의 취소 핸들로 일괄 처리합니다,
	// 그렇지 않으면 UI에서 running=true를 보고 취소를 누를 때 반드시 409가 납니다.
	if s.tlsMgr != nil && s.tlsMgr.CancelACME() {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	s.tlsMu.Lock()
	cancel := s.tlsCancel
	s.tlsMu.Unlock()
	if cancel == nil {
		writeErr(w, http.StatusConflict, "진행 중인 ACME 신청이 없습니다")
		return
	}
	cancel()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) tlsCA(w http.ResponseWriter, r *http.Request) {
	if s.tlsMgr == nil {
		writeErr(w, http.StatusServiceUnavailable, "인증서 관리자가 초기화되지 않음")
		return
	}
	if s.tlsMgr.Settings().Mode != tlsmgr.ModeSelfSigned {
		writeErr(w, http.StatusNotFound, "현재 자체 서명 모드가 아니어서 다운로드할 수 있는 로컬 CA가 없습니다")
		return
	}
	ca := s.tlsMgr.CA()
	if len(ca) == 0 {
		writeErr(w, http.StatusNotFound, "현재 로컬 CA가 없습니다(자체 서명 모드에서만 생성됨)")
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.Header().Set("Content-Disposition", `attachment; filename="pojun-ca.pem"`)
	_, _ = w.Write(ca)
}

// tlsRestart는 프로세스를 75로 종료시키고 start.sh/systemd가 다시 시작하게 하여 수신 주소/모드를 적용합니다.
func (s *Server) tlsRestart(w http.ResponseWriter, r *http.Request) {
	// 신청 진행 중 재시작하면 ACME goroutine이 바로 cancel되어, 사용자에게는 “신청 실패”로 보인다.
	if s.tlsMgr != nil && s.tlsMgr.Status().ACME.Running {
		writeErr(w, http.StatusConflict, "ACME 신청 진행 중, 완료 또는 취소 후 다시 시작하세요")
		return
	}
	writeJSON(w, http.StatusAccepted, map[string]any{"ok": true, "restarting": true})
	go func() {
		time.Sleep(300 * time.Millisecond)
		requestRestart()
	}()
}

// firewallStatus는 호스트 도우미 상태를 읽고, 도우미를 사용할 수 없으면 available=false와 이유를 반환합니다.
func (s *Server) firewallStatus(ctx context.Context) map[string]any {
	c, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(c, http.MethodGet, "http://hostd/firewall/status", nil)
	if err != nil {
		return map[string]any{"available": false, "error": err.Error()}
	}
	resp, err := hostdClient().Do(req)
	if err != nil {
		return map[string]any{"available": false, "error": "호스트 도우미를 사용할 수 없습니다(pojun-hostd 미설치 또는 Docker 배포)"}
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return map[string]any{"available": false, "error": "호스트 어시스턴트 버전이 너무 오래되었습니다(/firewall 인터페이스 없음). install.sh를 다시 실행하여 업그레이드하세요"}
	}
	var out map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&out); err != nil {
		return map[string]any{"available": false, "error": "호스트 도우미 응답 이상"}
	}
	return out
}

func schemeForTLS(mode tlsmgr.Mode, active bool) string {
	if mode == tlsmgr.ModeOff || !active {
		return "http"
	}
	return "https"
}

func tlsURLs(addr string) []string {
	return tlsURLsWithScheme(addr, "https")
}

func tlsURLsWithScheme(addr, scheme string) []string {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	add := func(host string) {
		if host == "" || seen[host] {
			return
		}
		seen[host] = true
		h := host
		if strings.Contains(h, ":") && !strings.HasPrefix(h, "[") {
			h = "[" + h + "]"
		}
		out = append(out, scheme+"://"+h+":"+port)
	}
	if host, err := os.Hostname(); err == nil {
		add(host)
	}
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && ipnet.IP != nil && !ipnet.IP.IsLoopback() && !ipnet.IP.IsLinkLocalUnicast() {
				add(ipnet.IP.String())
			}
		}
	}
	return out
}

func isHostdUnavailable(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "connect: no such file or directory") ||
		strings.Contains(msg, "connect: connection refused") ||
		strings.Contains(msg, "dial unix")
}

// hostdPost는 호스트 도우미에게 JSON POST를 보냅니다(Unix socket).
func hostdPost(ctx context.Context, path string, in any, out any) (int, error) {
	b, err := json.Marshal(in)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://hostd"+path, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hostdClient().Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if out != nil {
		_ = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out)
	}
	return resp.StatusCode, nil
}
