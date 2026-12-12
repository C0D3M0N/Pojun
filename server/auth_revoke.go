package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/chu0119/pojun/db"
	"github.com/golang-jwt/jwt/v5"
)

// 감사 B1 단기 완화: JWT 발급 시 jti를 포함하여 세션 취소 메커니즘을 제공합니다 — 이전까지 유일한
// 「세션 쫓아내기」 수단은 비밀번호 변경(서명 key 교체)입니다. token 유출 후 관리자가 비밀번호를 바꾸고 싶지 않을 때,
// 이미 발급된 7일 token을 무효화할 방법이 없습니다.
//
// 저장은 settings 테이블 두 행으로 처리하고 새 테이블은 만들지 않습니다:
//   - auth_revoke_all_before: 센티널 타임스탬프(unix 초), iat가 그보다 이른 token은 모두 무효화된다.
//     이것은 「모든 세션 폐기」의 주 구현이며, jti가 없는 기존 token도 포괄한다.
//   - auth_revoked_jtis: JSON 배열 [{"jti":..,"at":unix}], 세션별 폐기.
//     단일 사용자 시스템은 폐기 빈도가 매우 낮고, token은 7일 TTL 후 자연히 무효가 되므로 읽을 때 메모리 정리만 하면 됩니다,
//     행이 팽창하지 않습니다.
//
// 검증은 requireAuth에 연결한다: 서명/만료 통과 후 메모리 캐시를 조회한다(30s TTL은 settings에서 새로고침하며,
// 쓰기 endpoint가 주도적으로 갱신), 요청마다 DB를 한 번씩 치지 않도록 한다. settings 읽기 실패 시에는 캐시된 이전 값을 유지한다
// 통과(fail-open)——폐기는 심층 방어이므로 서명이 유효한 정상 요청을 막아서는 안 됩니다.

const (
	authRevokeAllBeforeKey = "auth_revoke_all_before"
	authRevokedJtisKey     = "auth_revoked_jtis"

	revocationRefreshInterval = 30 * time.Second
)

type revokedJti struct {
	JTI string `json:"jti"`
	At  int64  `json:"at"` // unix 초, 트리밍에만 사용
}

type revocationCache struct {
	mu     sync.Mutex
	before int64           // 센티널: iat < before인 token은 모두 무효화됩니다
	jtis   map[string]bool // 폐기된 jti 집합
	loaded time.Time       // settings에서 마지막으로 새로 고친 시간
}

func (s *Server) revocations() *revocationCache {
	s.revokeCacheOnce.Do(func() { s.revokeCache = &revocationCache{jtis: map[string]bool{}} })
	return s.revokeCache
}

// refreshIfStale이 새로고침 간격을 넘으면 settings에서 다시 읽는다. 읽기 실패 시 기존 값을 유지한다(fail-open),
// loaded는 계속 진행 — DB 장애 중에는 매 요청마다 한 번씩 부딪히지 않도록 한다.
func (c *revocationCache) refreshIfStale(pg *db.DB) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.loaded.IsZero() && time.Since(c.loaded) < revocationRefreshInterval {
		return
	}
	before, _, err := pg.GetSetting(authRevokeAllBeforeKey)
	if err == nil {
		if v, perr := strconv.ParseInt(before, 10, 64); perr == nil {
			c.before = v
		} else if before == "" {
			c.before = 0
		}
	}
	if raw, _, err := pg.GetSetting(authRevokedJtisKey); err == nil {
		list := parseRevokedJtis(raw)
		jtis := make(map[string]bool, len(list))
		for _, e := range list {
			jtis[e.JTI] = true
		}
		c.jtis = jtis
	}
	c.loaded = time.Now()
}

// revoked reports whether a token with these claims must be rejected.
// 센티널은 iat <= before를 사용합니다: 철회 요청과 새 발급이 같은 초에 발생하면 선후를 구분할 수 없습니다,
// 일괄적으로 이미 해지된 것으로 처리(fail-closed)하며, 다시 로그인하면 복구됩니다.
func (c *revocationCache) revoked(jti string, iat int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.before > 0 && iat > 0 && iat <= c.before {
		return true
	}
	return jti != "" && c.jtis[jti]
}

// update는 메모리 캐시를 직접 갱신한다(쓰기 엔드포인트가 영속화 성공 후 호출되어 즉시 보이며, 30s 새로고침을 기다리지 않는다).
func (c *revocationCache) update(before int64, jti string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if before > 0 {
		c.before = before
	}
	if jti != "" {
		c.jtis[jti] = true
	}
	c.loaded = time.Now()
}

func parseRevokedJtis(raw string) []revokedJti {
	if raw == "" {
		return nil
	}
	var list []revokedJti
	if err := json.Unmarshal([]byte(raw), &list); err != nil {
		return nil
	}
	// 정리: token TTL을 초과한 폐기 기록은 의미가 없다(token은 이미 만료됨).
	cutoff := time.Now().Add(-jwtTTL).Unix()
	kept := list[:0]
	for _, e := range list {
		if e.At >= cutoff && e.JTI != "" {
			kept = append(kept, e)
		}
	}
	return kept
}

// parseTokenClaims는 서명 검증 통과 후 claims(iat/jti)를 가져와 폐기 검사와 세션 식별에 사용합니다.
// 주의: jwt v5 Parse의 Claims는 MapClaims로 됩니다(발급용 RegisteredClaims가 아님).
func parseTokenClaims(tokenStr string, key []byte) (iat int64, jti string, ok bool) {
	t, err := parseJWT(tokenStr, key)
	if err != nil {
		return 0, "", false
	}
	cl, okClaims := t.Claims.(jwt.MapClaims)
	if !okClaims {
		return 0, "", false
	}
	if f, okF := cl["iat"].(float64); okF {
		iat = int64(f)
	}
	jti, _ = cl["jti"].(string)
	return iat, jti, true
}

// POST /api/sessions/revoke-all — 현재 발급된 모든 세션을 폐기합니다(호출자 자신 포함).
// 센티널 타임스탬프를 기록하며, iat가 이보다 이른 token은 requireAuth에서 모두 거부된다. 기존 token에는 jti가 없다.
// 센티널로 덮어쓸 수도 있습니다. 관리면의 위험 작업으로 명시적 confirm 플래그를 요구합니다(감사 B1 2차 확인).
func (s *Server) sessionRevokeAll(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if _, _, ok := parseTokenClaims(extractToken(r), s.currentJWTKey()); !ok {
		writeErr(w, 401, "권한 없음")
		return
	}
	var req struct {
		Confirm bool `json:"confirm"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if !req.Confirm {
		writeErr(w, 400, "확인 플래그 누락: 요청 본문에 {\"confirm\":true}를 포함해야 합니다(이 작업은 현재 세션을 포함한 모든 세션을 로그아웃합니다)")
		return
	}
	now := time.Now().Unix()
	if err := pg.SetSetting(authRevokeAllBeforeKey, strconv.FormatInt(now, 10)); err != nil {
		writeErr(w, 500, "저장 실패: "+err.Error())
		return
	}
	s.revocations().update(now, "")
	writeJSON(w, 200, map[string]any{"ok": true, "revoked_before": now})
}

// POST /api/sessions/revoke-current — 호출자의 현재 세션을 폐기합니다(단일 기기 로그아웃).
// 기존 token(jti 없음)은 개별 폐기할 수 없으므로 revoke-all 사용을 안내합니다.
func (s *Server) sessionRevokeCurrent(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	_, jti, ok := parseTokenClaims(extractToken(r), s.currentJWTKey())
	if !ok {
		writeErr(w, 401, "권한 없음")
		return
	}
	if jti == "" {
		writeErr(w, 400, "현재 세션에 세션 식별자가 없습니다(구버전에서 발급된 token). 「모든 세션 폐기」를 사용하거나 비밀번호를 변경하세요")
		return
	}
	raw, _, err := pg.GetSetting(authRevokedJtisKey)
	if err != nil {
		writeErr(w, 503, errDataSourceUnavailable)
		return
	}
	list := parseRevokedJtis(raw)
	list = append(list, revokedJti{JTI: jti, At: time.Now().Unix()})
	b, err := json.Marshal(list)
	if err != nil {
		writeErr(w, 500, "직렬화 실패")
		return
	}
	if err := pg.SetSetting(authRevokedJtisKey, string(b)); err != nil {
		writeErr(w, 500, "저장 실패: "+err.Error())
		return
	}
	s.revocations().update(0, jti)
	writeJSON(w, 200, map[string]any{"ok": true})
}
