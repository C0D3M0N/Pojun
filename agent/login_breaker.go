package agent

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sync"
	"time"
)

// 预置凭据登录熔断（issue #24）。
//
// ## 为什么需要它
//
// 任务预置的测试凭据密码过期/被目标管理员改密后，不同意图的多个 worker 会各自
// 调 session_login 反复尝试——目标系统的连续失败锁定策略会把客户的测试账号甚至
// 生产账号锁死。这是授权/合规层面的事故：锁号之后不仅任务做不下去，客户关系也
// 受损。模型侧提示词拦不住这种风暴（每个 worker 只看到自己那一次 401），
// 所以必须在 Go 执行层做确定性熔断。
//
// ## 语义
//
//   - 只管【预置凭据】（资产上登记、经 asset_id+auth_index 引用的）：显式传
//     username/password 的是模型一次性手输，没有「同一凭据被反复打」的形态，
//     不纳入熔断。
//   - 判失败只认 401/403（明确的鉴权拒绝）；2xx 视为成功清零计数；其余状态码
//     （5xx、4xx 其他、3xx）是中性结果——既不算失败也不清零，避免目标偶发故障
//     或模型参数写错把计数刷爆。
//   - 连续 loginBreakerThreshold 次 401/403 → 熔断 loginBreakerLockTTL：
//     期间 session_login 对该凭据【本地直接拒绝，不发任何网络请求】。
//     TTL 到期放行一次（half-open）：成功则复位，仍 401/403 则重新熔断——
//     覆盖「目标侧被锁账号后来被管理员解锁」的场景，凭据没变也能恢复。
//   - 凭据内容变化（操作员在资产上改密/换 token）自动复位：状态按凭据哈希
//     归属，哈希不同视为新凭据。
//   - 传输错误（连接失败/代理故障）不计失败——那是出口问题，不是凭据问题。
//
// ## 为什么不做持久化
//
// 熔断状态在内存：进程重启清零，重新开始计数。预置凭据连续失败风暴的窗口是
// 任务运行期，重启窗口足够小；持久化反而要解决「重启后误伤新任务」的复杂度。
const (
	loginBreakerThreshold = 2
	loginBreakerLockTTL   = 30 * time.Minute
)

// loginBreakerState 是一条预置凭据的熔断状态。
type loginBreakerState struct {
	SecretHash  string    // 当前凭据内容的哈希：变了 = 操作员改了凭据，自动复位
	Failures    int       // 连续鉴权失败次数（成功清零）
	LockedUntil time.Time // 非零 = 熔断中，到点后放行一次（half-open）
	LastStatus  int       // 最近一次失败的 HTTP 状态码
	UpdatedAt   time.Time
}

var (
	loginBreakerMu     sync.Mutex
	loginBreakerStates = map[string]*loginBreakerState{}
	loginBreakerNow    = time.Now // 测试注入用
)

// loginBreakerKey 返回一条预置凭据的熔断状态键与其内容哈希。键按任务隔离
// （不同任务对同一资产的尝试互不影响），哈希含凭据内容——改密即换身份。
func loginBreakerKey(taskID, assetID, authIndex int64, username, secret string) (key, secretHash string) {
	h := sha256.Sum256([]byte(fmt.Sprintf("%d|%d|%d|%s|%s", taskID, assetID, authIndex, username, secret)))
	return fmt.Sprintf("%d/%d/%d", taskID, assetID, authIndex), hex.EncodeToString(h[:12])
}

// loginBreakerCheck 在发起登录请求前调用。返回 (locked, message)：
// locked=true 时调用方必须本地拒绝，不得发出任何网络请求。
func loginBreakerCheck(key, secretHash string) (bool, string) {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	st, ok := loginBreakerStates[key]
	if !ok {
		return false, ""
	}
	if st.SecretHash != secretHash {
		// 凭据被操作员更新过：旧熔断状态作废，视为新凭据。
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
		// TTL 已过：half-open 放行一次。保留累计状态，若这次仍失败会立即重新熔断。
		st.LockedUntil = time.Time{}
	}
	return false, ""
}

// loginBreakerRecordFailure 记一次鉴权失败。返回非空 message 表示达到阈值、
// 已进入熔断，调用方应把它附在工具返回里告知模型。
func loginBreakerRecordFailure(key, secretHash string, status int) string {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	now := loginBreakerNow()
	st, ok := loginBreakerStates[key]
	if !ok || st.SecretHash != secretHash {
		st = &loginBreakerState{SecretHash: secretHash}
		loginBreakerStates[key] = st
	}
	// half-open 放行后再次失败：保持累计计数（已 >= 阈值），直接重新熔断。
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

// loginBreakerRecordSuccess 记一次登录成功：清零计数、解除熔断。
func loginBreakerRecordSuccess(key, secretHash string) {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	st, ok := loginBreakerStates[key]
	if !ok || st.SecretHash != secretHash {
		return
	}
	delete(loginBreakerStates, key)
}

// resetLoginBreakers 清空全部熔断状态（仅测试使用）。
func resetLoginBreakers() {
	loginBreakerMu.Lock()
	defer loginBreakerMu.Unlock()
	loginBreakerStates = map[string]*loginBreakerState{}
}

// classifyLoginOutcome 把一次登录响应归为 success / failure / neutral。
// 401/403 是明确的鉴权拒绝；2xx 视为成功；其余（5xx、4xx 其他、3xx）中性。
func classifyLoginOutcome(status int) string {
	switch {
	case status == 401 || status == 403:
		return "failure"
	case status >= 200 && status < 300:
		return "success"
	}
	return "neutral"
}
