package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// 사전 설정된 자격 증명 로그인 회로 차단(issue #24).
//
// ## 왜 필요한가
//
// 작업에 미리 설정된 테스트 자격 증<|place_holder_mm_span_0198|> 비밀번호가 만료되거나 대상 관리자가 비밀번호를 변경한 후, 서로 다른 의도의 여러 worker가 각자
// session_login을 호출해 반복 시도——대상 시스템의 연속 실패 잠금 정책이 고객의 테스트 계정조차
// 프로덕션 계정 잠김. 이는 권한/컴플라이언스 차원의 사고: 계정 잠금 후에는 작업이 진행되지 않을 뿐 아니라 고객 관계도
// 손상됨. 모델 측 프롬프트로는 이런 폭주를 막을 수 없습니다(각 worker는 자신의 그 한 번의 401만 봅니다),
// 따라서 Go 실행 계층에서 결정적 회로 차단을 구현해야 한다.
//
// ## 의미
//
//   - 오직 【프리셋 자격 증명】(자산에 등록되어 asset_id+auth_index로 참조됨)만 다룹니다: 명시적으로 전달
//     username/password는 모델이 일회성으로 직접 입력한 것이며, '동일 자격 증명이 반복 시도되는' 형태는 없고,
//     서킷 브레이커 대상에서 제외한다.
//   - 실패 판정은 401/403(명확한 인증 거부)만 인정; 2xx는 성공으로 간주해 카운트를 0으로 초기화; 그 외 상태 코드
//     (5xx, 기타 4xx, 3xx)는 중립 결과 — 실패로 계산되지도, 0으로 초기화되지도 않아, 대상의 간헐적 장애를 피함
//     또는 모델 파라미터를 잘못 작성해 카운트가 폭증하는 경우.
//   - 연속 loginBreakerThreshold회 401/403 → loginBreakerLockTTL 회로 차단:
//     그동안 session_login은 해당 자격 증명에 대해 【로컬에서 즉시 거부하고 네트워크 요청을 전혀 보내지 않습니다】.
//     TTL 만료 시 한 번 허용(half-open): 성공하면 초기화되고, 여전히 401/403이면 다시 차단됩니다 —
//     대상 측 계정이 잠겼다가 나중에 관리자가 잠금 해제하는 시나리오를 커버하며, 자격 증명이 변하지 않아도 복구할 수 있다.
//   - 자격 증명 내용 변경(운영자가 자산에서 비밀번호 변경/token 교체) 시 자동 재설정: 상태는 자격 증명 해시 기준
//     귀속, 해시가 다르면 새 자격 증명으로 간주.
//   - 전송 오류(연결 실패/프록시 장애)는 실패로 세지 않습니다—출구 문제이지 자격 증명 문제가 아닙니다.
//
// ## 영속화하지 않는 이유
//
// 서킷 브레이커 상태는 메모리에 있음: 프로세스 재시작 시 초기화되어 다시 카운트합니다. 사전 설정된 자격 증명의 연속 실패 폭풍 윈도는
// 작업 실행 중에는 재시작 창이 충분히 작으므로, 영속화는 오히려 '재시작 후 새 작업을 잘못 건드리는' 복잡성을 해결해야 합니다.
const (
	loginBreakerThreshold = 2
	loginBreakerLockTTL   = 30 * time.Minute
)

// loginBreakerState는 사전 설정된 자격 증명의 서킷 브레이커 상태입니다.
type loginBreakerState struct {
	SecretHash  string    // 현재 자격 증명 내용의 해시: 바뀜 = 운영자가 자격 증명을 변경함, 자동 초기화
	Failures    int       // 연속 인증 실패 횟수(성공 시 0으로 초기화)
	LockedUntil time.Time // 0이 아니면 = 회로 차단 중, 시간이 되면 한 번 허용(half-open)
	LastStatus  int       // 최근 실패한 HTTP 상태 코드
	UpdatedAt   time.Time
}

var (
	loginBreakerMu     sync.Mutex
	loginBreakerStates = map[string]*loginBreakerState{}
	loginBreakerNow    = time.Now // 테스트 주입용
)

// loginBreakerKey는 미리 설정된 자격 증명 하나의 서킷 브레이커 상태 키와 그 내용 해시를 반환합니다. 키는 작업별로 격리됩니다
// (서로 다른 작업이 동일 자산에 대한 시도는 서로 영향 없음), 해시에 자격 증명 내용이 포함됨—비밀번호를 바꾸면 신원이 바뀜.
func loginBreakerKey(taskID, assetID, authIndex int64, username, secret string) (key, secretHash string) {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%d|%d|%s|%s", taskID, assetID, authIndex, username, secret)))
	return fmt.Sprintf("%d/%d/%d", taskID, assetID, authIndex), hex.EncodeToString(h[:12])
}

// loginBreakerCheck는 로그인 요청을 보내기 전에 호출됩니다. 반환값은 (locked, message)입니다:
// locked=true이면 호출자는 로컬에서 거부해야 하며, 어떤 네트워크 요청도 보내면 안 된다.
func loginBreakerCheck(key, secretHash string) (bool, string) {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	st, ok := loginBreakerStates[key]
	if !ok {
		return false, ""
	}
	if st.SecretHash != secretHash {
		// 자격 증명이 운영자에 의해 갱신됨: 이전 서킷 브레이커 상태는 무효이며 새 자격 증명으로 간주됩니다.
		delete(loginBreakerStates, key)
		return false, ""
	}
	now := loginBreakerNow()
	if !st.LockedUntil.IsZero() {
		if now.Before(st.LockedUntil) {
			remain := st.LockedUntil.Sub(now).Round(time.Second)
			return true, fmt.Sprintf(
				"이 사전 설정된 자격 증명은 연속 %d회 인증에 실패했습니다(최근 HTTP %d). 약 %s 동안 서킷 브레이커가 작동하여 로컬에서 즉시 거부하고 더 이상 대상에 로그인 요청을 보내지 않아 대상 계정 잠금 정책으로 고객 계정이 잠기는 것을 방지합니다. 인증되지 않은 영역을 테스트하거나 운영자에게 자산에서 해당 자격 증명을 업데이트/재설정하도록 알리세요(업데이트 후 자동 복구).",
				st.Failures, st.LastStatus, remain)
		}
		// TTL 경과: half-open 1회 허용. 누적 상태를 유지하며, 이번에도 실패하면 즉시 다시 회로를 차단합니다.
		st.LockedUntil = time.Time{}
	}
	return false, ""
}

// loginBreakerRecordFailure는 인증 실패를 한 번 기록한다. 비어 있지 않은 message를 반환하면 임계값에 도달했음을 의미하며,
// 이미 서킷 브레이커에 진입했으며, 호출자는 이를 도구 반환에 붙여 모델에 알려야 합니다.
func loginBreakerRecordFailure(key, secretHash string, status int) string {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	now := loginBreakerNow()
	st, ok := loginBreakerStates[key]
	if !ok || st.SecretHash != secretHash {
		st = &loginBreakerState{SecretHash: secretHash}
		loginBreakerStates[key] = st
	}
	// half-open에서 통과된 후 다시 실패하면: 누적 카운트를 유지(이미 >= 임계값)하고 즉시 다시 회로를 차단한다.
	st.Failures++
	st.LastStatus = status
	st.UpdatedAt = now
	if st.Failures >= loginBreakerThreshold {
		st.LockedUntil = now.Add(loginBreakerLockTTL)
		return fmt.Sprintf(
			"⚠️ 이 프리셋 자격 증명이 연속 %d회 인증에 실패했으며(HTTP %d), %s로 서킷 브레이커가 작동했습니다: 이후 session_login에서 이 자격 증명을 참조하면 로컬에서 거부되고 더 이상 요청을 보내지 않아, 대상 계정 잠금 정책이 고객 계정을 잠그는 것을 방지합니다. 자산의 다른 자격 증명(auth_index)으로 바꾸거나, 미인증 영역을 대신 테스트하거나, 운영자에게 이 자격 증명을 업데이트/재설정하도록 알리세요.",
			st.Failures, status, loginBreakerLockTTL)
	}
	return fmt.Sprintf("이 사전 설정 자격 증명이 연속 %d회 인증 실패했습니다(HTTP %d). %d회 더 실패하면 서킷 브레이커가 작동하여 더 이상 대상에 로그인을 시도하지 않습니다. auth_index를 교체하거나 비인가 영역 테스트로 전환하는 것을 우선 권장합니다.",
		st.Failures, status, loginBreakerThreshold-st.Failures)
}

// loginBreakerRecordSuccess는 로그인 성공을 한 번 기록합니다: 카운트 초기화, 서킷 브레이커 해제.
func loginBreakerRecordSuccess(key, secretHash string) {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	st, ok := loginBreakerStates[key]
	if !ok || st.SecretHash != secretHash {
		return
	}
	delete(loginBreakerStates, key)
}

// resetLoginBreakers는 모든 서킷 브레이커 상태를 초기화합니다(테스트 전용).
func resetLoginBreakers() {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	loginBreakerStates = map[string]*loginBreakerState{}
}

// classifyLoginOutcome은 로그인 응답 하나를 success / failure / neutral로 분류합니다.
// 401/403은 명확한 인증 거부입니다; 2xx는 성공으로 간주합니다; 나머지(5xx, 4xx 기타, 3xx)는 중립입니다.
func classifyLoginOutcome(status int) string {
	switch {
	case status == 401 || status == 403:
		return "failure"
	case status >= 200 && status < 300:
		return "success"
	}
	return "neutral"
}
