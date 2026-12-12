package agent

// cold-digest §4/§5/§7: the Compactor ties the pure algorithms (coldgraph.go)
// to the store (db/digest.go) and the LLM. It runs in two modes:
//
//	maintain — cheap, synchronous, once per planner round: bump round_no,
//	           recompute hot/cold, stamp/clear cold_since_round (§2.3). This is
//	           the bookkeeping the planner does anyway; it never calls the LLM.
//	minor/major — background, off the planner hot path (§7): group cold nodes
//	           and compress each ≥2 block into a digest via the LLM. minor folds
//	           only the not-yet-covered cold set (tiered append); major re-derives
//	           the whole grouping from source and merges fragments (§5.1/§5.2),
//	           reusing bodies whose signature is unchanged (§5.3).
//
// Concurrency: one compaction per task at a time (mutex), ≥cooldown between runs,
// and a commit-time liveness recheck drops any member that revived while the body
// was being generated so a digest never covers a hot node.

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/norma/llm"
	"github.com/Autumn-27/norma/transcript"
	"github.com/chu0119/pojun/db"
)

// Compactor performs background cold-node compaction for many explorations.
type Compactor struct {
	prov     llm.Provider
	model    string
	params   coldParams
	n, m     int           // minor / major thresholds (§7 N=20, M=8)
	cooldown time.Duration // min gap between compactions per task (§7 60s)
	maxDur   time.Duration // hard cap on one background compaction
	// outTokens는 이번 호출을 압축할 때의 출력 예산입니다(사고+본문 공용). 0 = defaultCompactionTokens를 사용합니다.
	//
	// 작은 값을 쓸 수 없는 이유: adaptive thinking 모델(MiniMax-M3.1 등 강제 사고 모델)은 **에 따라
	// max_tokens 예산으로 계속 사고**, 예산이 작을수록 더 오래 생각하고 본문은 더 나올 차례가 없다——실측한 동일한
	// 26 노드의 입력, 예산 1500일 때 사고가 1500을 전부 소진하고 본문은 0자; 예산 2048일 때도 본문은 여전히 0;
	// 예산이 32768이면 약 2000 token만 생각하고 마무리해 정상적으로 본문을 출력합니다. 즉 예산이 너무 작았습니다
	// "출력이 잘린 것"이 아니라 **모델이 본문에 아예 도달하지 못한 것**입니다.
	outTokens int
	// maxBlockMembers는 단일 압축 요청의 멤버 노드 수 상한입니다. 0 = 제한 없음.
	//
	// 왜 제한하는가: 실측 결과 **마무리 가능 여부는 단일 입력 규모에 달려 있고, 예산 크기가 아니다** — 3개 노드
	// (743 prompt token)은 32768 예산에서 정상 마무리됨(약 2000 token 사고), 26개 노드
	// (3084 prompt token) 32768을 주더라도 예산을 소진하고 211초 동안 본문 없이 실행됩니다.
	// 따라서 초대형 연결 블록은 반드시 나눠야 하며, 요청마다 규모가 모델이 감당할 수 있는 범위 안에 들도록 해야 합니다.
	maxBlockMembers int

	mu      sync.Mutex
	running map[int64]bool
	lastRun map[int64]time.Time
	// consecFails는 각 탐색의 연속 압축 실패 라운드 수를 기록하며, 실패 백오프에 사용됩니다(cooldownForLocked 참조).
	consecFails map[int64]int
}

// defaultCompactionTokens는 압축 호출의 기본 출력 예산이다.
//
// 65536의 유래: 실측에서 6 노드/블록이 65536 예산에서 124초 만에 정상 종료됨(11733 사용
// token);9개 노드/블록이 32768 예산에서 3개 블록 중 1개가 예산을 모두 태워 실패합니다. 예산을 충분히 주면
// 성공률을 현저히 높일 수 있습니다——사고형 모델은 max_tokens 예산에 따라 계속 사고하며, 예산이 클수록 그것은
// 더 오래 생각하지만, 그 덕분에 마무리할 방법을 떠올릴 가능성이 더 큽니다.
//
// 65536은 여전히 "사고+본문 공용" 할당량이라, 작게 주면 모델이 계속 생각만 하고 본문 차례가 오지 않습니다
// (outTokens 필드의 주석 참고).
const defaultCompactionTokens = 65536

// defaultCompactionDuration은 단일 백그라운드 압축의 wall-clock 상한이다.
//
// 압축은 **백그라운드 코루틴**이며, worker의 의도 수령과 병렬로 동작합니다(로그에서 압축과 「의도 수령」이 교차하는 것을 볼 수 있음),
// 조금 더 기다려도 주 흐름 진행에는 영향이 없고, 콜드 노드 압축이 조금 늦게 반영될 뿐이다. 긴 입력에 5분은
// adaptive thinking 모델이 확실히 부족해(실측 26개 노드에 10분 이상 소요) 완화했습니다.
const defaultCompactionDuration = 20 * time.Minute

// defaultCompactionMaxMembers는 단일 압축 요청의 멤버 노드 수 상한입니다.
//
// 6의 유래(동일한 26개 노드 실제 입력을 실측하여 단계별로 분할):
//   - 26 노드/블록: max_tokens를 65536으로 줘도 예산이 다 소진되어 10분 동안 본문이 나오지 않습니다.
//   - 9개 노드/블록: 3개 블록 중 2개 성공(194s / 324s), 1개 실패(32768 소진).
//   - 6개 노드/블록: 124초면 정상적으로 마무리되며, 11733 token을 사용한다.
//
// 즉, 더 잘게 나눌수록 모델이 마무리하기 쉽고 소요 시간도 짧아집니다. 6은 '성공률'과
// 「요약을 너무 잘게 자르지 말 것(자르면 『종합』의 의미를 잃음)」 사이의 균형점.
const defaultCompactionMaxMembers = 6

// compactionSubConcurrency는 단일 블록 내 하위 블록 압축의 동시성입니다.
//
// 4의 유래: 실측 단일 하위 블록(6 노드)은 약 124초. 200 노드의 연결 블록은 6 노드/블록 기준
// 32개 하위 블록으로 나누면 직렬 처리 시 32×124 ≈ 66분으로, 단일 백그라운드 압축의 20분 실제 경과 시간을 훨씬 넘습니다.
// 상한 — 필연적으로 context deadline exceeded. 4-way 동시성이 이를 약 17분으로 낮춰 안정적으로
// 상한 이내입니다.
//
// 왜 더 높이지 않나: 업스트림은 공유 rate-limit 게이트웨이라 32-way 동시성이 업스트림을 과부하시켜 오히려 전부 실패한다.
// 4는 'wall clock에 걸리지 않음'과 '업스트림을 과부하시키지 않음' 사이의 균형점입니다.
const compactionSubConcurrency = 4

// NewCompactor builds a compactor. prov/model are used for the §4 body LLM call
// (same model the agent runs on, per §4). A nil Compactor is a safe no-op.
func NewCompactor(prov llm.Provider, model string) *Compactor {
	return &Compactor{
		prov:      prov,
		model:     model,
		params:    defaultColdParams(),
		n:         20,
		m:         8,
		cooldown:  60 * time.Second,
		maxDur:    defaultCompactionDuration,
		outTokens: defaultCompactionTokens,
		// maxBlockMembers 기본 분할: 초대형 연결 블록은 사고형 모델을 지나치게 긴 사고에 빠지게 합니다.
		maxBlockMembers: defaultCompactionMaxMembers,
		running:         map[int64]bool{},
		lastRun:         map[int64]time.Time{},
		consecFails:     map[int64]int{},
	}
}

// SetOutputTokens는 압축 호출의 출력 예산을 설정합니다. 0 = 기본값으로 복원.
// 배포자가 '사고형 모델에 필요한 예산'에 맞춰 조정하게 하고, 코드의 상수를 고치지 않게 한다.
func (c *Compactor) SetOutputTokens(n int) {
	if c == nil {
		return
	}
	if n <= 0 {
		n = defaultCompactionTokens
	}
	c.outTokens = n
}

// SetMaxDuration은 단일 백그라운드 압축의 실제 시간(wall clock) 상한을 설정한다. <=0 = 기본값으로 복원.
func (c *Compactor) SetMaxDuration(d time.Duration) {
	if c == nil {
		return
	}
	if d <= 0 {
		d = defaultCompactionDuration
	}
	c.maxDur = d
}

// SetMaxBlockMembers는 단일 압축 요청의 멤버 노드 수 상한을 설정합니다. <=0 = 기본값 복원.
// 의도적으로 「분할 안 함」 옵션을 제공하지 않음: 실측상 초대형 연결 블록은 사고형 모델을 반드시 초장문 사고에 빠뜨린다,
// 분할은 압축이 실제로 적용되기 위한 필수 조건이며, 선택적 최적화가 아닙니다.
func (c *Compactor) SetMaxBlockMembers(n int) {
	if c == nil {
		return
	}
	if n <= 0 {
		n = defaultCompactionMaxMembers
	}
	c.maxBlockMembers = n
}

// OnPlannerRound is the single entry the planner calls each wake-up. It bumps the
// round, maintains the cold stamps synchronously, then (if a threshold is hit and
// no compaction is running / cooling down) launches a background compaction that
// outlives this planner round.
func (c *Compactor) OnPlannerRound(ctx context.Context, ts *db.ExplorationStore) {
	if c == nil || c.prov == nil || ts == nil {
		return
	}
	round, uncompressed, activeDigests, err := c.maintain(ts)
	if err != nil {
		log.Printf("[compaction] maintain exp=%d: %v", ts.ID(), err)
		return
	}
	needMinor := uncompressed >= c.n
	needMajor := activeDigests >= c.m
	if !needMinor && !needMajor {
		return
	}
	if !c.tryStart(ts.ID()) {
		return // already running, or within cooldown — 파생 상태는 최종적으로 일관되며, 다음 라운드에 다시 압박
	}
	go func() {
		defer c.finish(ts.ID())
		bg, cancel := context.WithTimeout(context.WithoutCancel(ctx), c.maxDur)
		defer cancel()
		// 압축은 순수 provider 호출입니다(compress에서 prov.Complete 직접 호출). agentcore를 거치지 않습니다.
		// …의 세션 루프라서 ctx에는 session id가 없습니다; session-id 헤더 기준으로 프롬프트 캐시/스티키
		// 라우팅 게이트웨이(opencode zen은 x-opencode-session이 없으면 바로 400)는 해당 헤더를 받지 못합니다.
		// 여기에 탐색별로 안정적인 id를 보충합니다: 같은 탐색의 모든 압축 요청이 이를 공유하므로 헤더에 실을 수 있고,
		// 또한 llmrec이 이번 호출의 token을 해당 탐색에 귀속할 수 있게 합니다(이전에는 기록할 수 없었음).
		bg = transcript.WithSessionID(bg, fmt.Sprintf("exp%d-compactor", ts.ID()))
		if needMajor {
			c.major(bg, ts)
		} else {
			c.minor(bg, ts)
		}
	}()
	_ = round
}

// maintain bumps round_no, recomputes hot/cold over the whole graph, and applies
// the cold_since_round stamp/clear ops (§2.3). Returns the new round plus the
// counts that drive the trigger: how many eligible-cold nodes are not yet covered
// (minor) and how many active digests exist (major).
func (c *Compactor) maintain(ts *db.ExplorationStore) (round int64, uncompressed, activeDigests int, err error) {
	round, err = ts.BumpRound()
	if err != nil {
		return
	}
	g, _, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	hot := g.hotSet()
	structCold := g.structuralCold(hot)
	ops := computeStampOps(structCold, stamps, round)
	if err = ts.ApplyStampOps(toDBStampOps(ops)); err != nil {
		return
	}
	applyStampsInPlace(stamps, ops)
	elig := g.eligibleCold(structCold, stamps, round, c.params)
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed++
		}
	}
	ad, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	activeDigests = len(ad)
	return
}

// minor folds the not-yet-covered eligible-cold set into new digest segments
// (tiered append, §5). Existing digests are untouched.
func (c *Compactor) minor(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	covered, err := ts.CoveredMembers()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	uncompressed := map[int64]bool{}
	for id := range elig {
		if _, ok := covered[id]; !ok {
			uncompressed[id] = true
		}
	}
	blocks := g.group(uncompressed, c.params)
	if len(blocks) == 0 {
		return // this batch has no ≥2 connected/shared-parent block — nothing to fold (§7)
	}
	allOK := true
	for _, b := range blocks {
		if !c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, nil)) {
			allOK = false
		}
	}
	c.recordResult(ts.ID(), allOK)
	// A minor may have pushed the segment count over M → merge in the same run.
	if ad, e := ts.ActiveDigests(); e == nil && len(ad) >= c.m {
		c.major(ctx, ts)
	}
}

// major re-derives the whole grouping from source over ALL eligible-cold nodes
// (§5.1 오리진 재조회 부하), then reconciles against the active digests by signature:
// unchanged blocks keep their digest (no LLM), stale digests are superseded, and
// new/changed blocks are compressed afresh. This is where tiered fragments of one
// direction merge and where "later became connected" blocks unify (§5.2).
func (c *Compactor) major(ctx context.Context, ts *db.ExplorationStore) {
	round, err := ts.RoundNo()
	if err != nil {
		return
	}
	g, nodeByID, err := loadColdGraph(ts)
	if err != nil {
		return
	}
	stamps, err := ts.ColdStamps()
	if err != nil {
		return
	}
	cvers, err := ts.ContentVersions()
	if err != nil {
		return
	}
	active, err := ts.ActiveDigests()
	if err != nil {
		return
	}
	hot := g.hotSet()
	elig := g.eligibleCold(g.structuralCold(hot), stamps, round, c.params)
	blocks := g.group(elig, c.params)

	bySig := map[string]*db.Node{}
	for _, d := range active {
		sig, _ := digestSigGen(d)
		bySig[sig] = d
	}
	desired := map[string]bool{}
	var toCreate []block
	for _, b := range blocks {
		sig := blockSignature(b, cvers)
		desired[sig] = true
		if _, ok := bySig[sig]; ok {
			continue // unchanged → reuse the existing digest, skip LLM (§5.3)
		}
		toCreate = append(toCreate, b)
	}
	// Supersede stale digests FIRST (atomic drop of their covers edges) so a member
	// is never covered by both an old and a new digest (§5.1 one-member-one-digest).
	var stale []int64
	for _, d := range active {
		sig, _ := digestSigGen(d)
		if !desired[sig] {
			stale = append(stale, d.ID)
		}
	}
	if err := ts.SupersedeDigests(stale); err != nil {
		log.Printf("[compaction] supersede exp=%d: %v", ts.ID(), err)
	}
	allOK := true
	for _, b := range toCreate {
		if !c.foldBlock(ctx, ts, g, b, nodeByID, cvers, c.generationFor(b, active)) {
			allOK = false
		}
	}
	c.recordResult(ts.ID(), allOK)
}

// foldBlock compresses one block and writes its digest — with a commit-time
// liveness recheck (§ concurrency): between grouping and write the graph may have
// changed, so any member that has since gone hot (revived) is dropped from the
// covers set. If the block dissolves below K it is skipped.
//
// 반환값은 성공 여부(압축+digest 기록 모두 오류 없음)이며, 상위 계층에서 실패 백오프에 사용합니다.
func (c *Compactor) foldBlock(ctx context.Context, ts *db.ExplorationStore, g *coldGraph, b block, nodeByID map[int64]*db.Node, cvers map[int64]int, generation int) bool {
	// 초대형 블록은 여러 하위 블록으로 나뉘어 각각 압축됨(compressChunked 주석 참고: 추론형 모델이 가능한지
	// 마무리는 단일 입력 규모에 따라 달라집니다). 여러 body 세그먼트를 한 세그먼트로 합치면 의미는 원래 한 세그먼트와 동일합니다.
	bodies, err := c.compressChunked(ctx, g, b, nodeByID)
	if err != nil {
		log.Printf("[compaction] compress exp=%d block=%v: %v", ts.ID(), b.Members, err)
		return false
	}
	body := strings.Join(bodies, "\n\n")
	// Re-read fresh state and drop any member that revived while we compressed.
	fresh, _, err := loadColdGraph(ts)
	if err != nil {
		return false
	}
	freshHot := fresh.hotSet()
	members := make([]int64, 0, len(b.Members))
	for _, mID := range b.Members {
		if !freshHot[mID] {
			members = append(members, mID)
		}
	}
	if len(members) < c.params.K {
		return true // block revived out from under us — leave those nodes hot, don't fold
	}
	final := block{Members: members, Anchors: b.Anchors}
	payload := digestPayload(body, final, nodeByID, generation, blockSignature(final, cvers))
	if _, err := ts.AddDigest(payload, members); err != nil {
		log.Printf("[compaction] add digest exp=%d: %v", ts.ID(), err)
		return false
	}
	return true
}

// generationFor computes a digest's 재다이제스트 세대 (§1): 1 for a fresh fold; for a major
// merge, max(generation) over the active digests that overlap this block's
// members, +1.
func (c *Compactor) generationFor(b block, active []*db.Node) int {
	if len(active) == 0 {
		return 1
	}
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	best := 0
	for _, d := range active {
		_, gen := digestSigGen(d)
		for _, m := range digestMemberIDs(d) {
			if memberSet[m] {
				if gen > best {
					best = gen
				}
				break
			}
		}
	}
	return best + 1
}

// tryStart acquires the per-task compaction lock, honoring the cooldown.
//
// 실패 백오프: 연속 실패 시 해당 탐색의 쿨다운 시간이 지수적으로 증가합니다. 이유는 현실적입니다—한 번의 실패
// 압축에는 수백 초의 LLM 시간이 소모됩니다(실측상 추론형 모델은 긴 입력에서 300초 넘게 생각합니다
// 그때서야 포기), 쿨다운이 60초뿐이면 '매분 5분씩 태우는' 무의미한 순환이 됩니다.
// 압축 실패는 주 흐름을 막지 않음(digest가 없으면 planner가 원본 노드를 직접 봄), 따라서 백오프
// 단지 리소스를 절약할 뿐, 기능을 보장하는 것은 아닙니다.
func (c *Compactor) tryStart(expID int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.running[expID] {
		return false
	}
	// cooldownForLocked, not cooldownFor: this method already holds c.mu, and
	// sync.Mutex is NOT reentrant — calling cooldownFor here would try to lock
	// c.mu a second time and self-deadlock forever.
	//
	// How it stayed hidden so long: the branch is only reached once
	// c.lastRun[expID] exists, and lastRun is only set by finish() when a
	// compaction goroutine completes. So the first compaction of an exploration
	// is fine; the next planner round after it completed deadlocks — and
	// because a deadlocked mutex ignores ctx cancellation, the planner's
	// wall-clock timeout could not break it either. Symptom: the task goes
	// permanently silent (no new intents, no planner log at all) while the
	// service keeps running. A service restart cleared it, which is why it
	// looked like an upstream/LLM problem.
	if t, ok := c.lastRun[expID]; ok && time.Since(t) < c.cooldownForLocked(expID) {
		return false
	}
	c.running[expID] = true
	return true
}

// cooldownFor는 해당 탐색의 현재 쿨다운 시간을 반환합니다(성공=기본값, 연속 실패 시 지수 백오프).
//
// 이것은 **락을 잡지 않은** 상태의 진입점입니다; 이미 c.mu를 보유한 호출자는 반드시 cooldownForLocked를 사용해야 함
// (sync.Mutex는 재진입 불가, 한 번 더 잠그면 자체 교착).
func (c *Compactor) cooldownFor(expID int64) time.Duration {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.cooldownForLocked(expID)
}

// cooldownForLocked는 해당 탐색의 현재 쿨다운 시간을 반환합니다(성공=기본값, 연속 실패 시 지수 백오프).
//
// 반드시 Locked 버전이어야 합니다: 호출자가 c.mu 를 보유한 채 잠금을 거는 동명 함수를 다시 호출하면 자기 교착 상태가 됩니다.
// (sync.Mutex는 재진입 불가), ctx 취소로도 해결되지 않음 — 교착된 goroutine은 반환하지 않음,
// planner의 월 클록 상한도 따라서 무효가 된다. 핫 패스 tryStart가 사용하는 것이 바로 이것이다.
func (c *Compactor) cooldownForLocked(expID int64) time.Duration {
	fails := c.consecFails[expID]
	if fails <= 0 {
		return c.cooldown
	}
	// 지수 백오프, 최대 30분.
	d := c.cooldown
	for i := 0; i < fails && d < 30*time.Minute; i++ {
		d *= 2
	}
	if d > 30*time.Minute {
		d = 30 * time.Minute
	}
	return d
}

func (c *Compactor) finish(expID int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.running[expID] = false
	c.lastRun[expID] = time.Now()
}

// recordResult는 한 라운드 압축 결과를 기록합니다: 성공하면 연속 실패 횟수를 0으로 만들고, 실패하면 누적합니다.
func (c *Compactor) recordResult(expID int64, ok bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if ok {
		delete(c.consecFails, expID)
		return
	}
	c.consecFails[expID]++
}

// --- helpers: db ↔ coldgraph ---

// loadColdGraph reads the exploration's nodes + edges and builds the cold-graph
// view plus an id→node index (for summaries/payload during compression).
func loadColdGraph(ts *db.ExplorationStore) (*coldGraph, map[int64]*db.Node, error) {
	// Compaction must see the WHOLE graph, not the default row caps — pass a very
	// high limit so the LIMIT clause is effectively unbounded for real task sizes.
	const allRows = 1 << 30
	nodes, err := ts.Nodes(allRows)
	if err != nil {
		return nil, nil, err
	}
	edges, err := ts.Edges(allRows)
	if err != nil {
		return nil, nil, err
	}
	cgNodes := make([]cgNode, 0, len(nodes))
	byID := make(map[int64]*db.Node, len(nodes))
	for _, n := range nodes {
		cgNodes = append(cgNodes, cgNode{ID: n.ID, Kind: n.Kind, State: n.State})
		byID[n.ID] = n
	}
	cgEdges := make([]cgEdge, 0, len(edges))
	for _, e := range edges {
		cgEdges = append(cgEdges, cgEdge{From: e.From, Rel: e.Rel, To: e.To})
	}
	return newColdGraph(cgNodes, cgEdges), byID, nil
}

func toDBStampOps(ops []stampOp) []db.StampOp {
	out := make([]db.StampOp, len(ops))
	for i, o := range ops {
		out[i] = db.StampOp{ID: o.ID, Set: o.Set, Round: o.Round}
	}
	return out
}

// applyStampsInPlace folds the just-applied ops into the in-memory stamp map so
// eligibility can be computed immediately without a re-read.
func applyStampsInPlace(stamps map[int64]*int64, ops []stampOp) {
	for _, o := range ops {
		if o.Set {
			r := o.Round
			stamps[o.ID] = &r
		} else {
			stamps[o.ID] = nil
		}
	}
}

// --- helpers: digest payload ---

// digestPayload builds the digest node payload (cold-digest §1): the body, the
// member ids split by kind (restore cache; source of truth is the covers edges),
// the anchor ids, the generation, and the change-detection signature.
func digestPayload(body string, b block, nodeByID map[int64]*db.Node, generation int, signature string) map[string]any {
	var facts, intents []int64
	for _, m := range b.Members {
		if n := nodeByID[m]; n != nil && n.Kind == db.KindIntent {
			intents = append(intents, m)
		} else {
			facts = append(facts, m)
		}
	}
	return map[string]any{
		"body":       body,
		"member_ids": map[string]any{"facts": facts, "intents": intents},
		"anchor_ids": b.Anchors,
		"generation": generation,
		"signature":  signature,
	}
}

func digestSigGen(n *db.Node) (string, int) {
	var p struct {
		Signature  string `json:"signature"`
		Generation int    `json:"generation"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return p.Signature, p.Generation
}

func digestMemberIDs(n *db.Node) []int64 {
	var p struct {
		MemberIDs struct {
			Facts   []int64 `json:"facts"`
			Intents []int64 `json:"intents"`
		} `json:"member_ids"`
	}
	_ = json.Unmarshal(n.Payload, &p)
	return append(append([]int64{}, p.MemberIDs.Facts...), p.MemberIDs.Intents...)
}

// --- helpers: compression input + LLM (§4) ---

func nodeSummary(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if s, ok := p["summary"].(string); ok {
			return s
		}
		if t, ok := p["text"].(string); ok {
			return t
		}
	}
	return ""
}

func nodeConfidence(n *db.Node) string {
	if n == nil {
		return ""
	}
	var p map[string]any
	if json.Unmarshal(n.Payload, &p) == nil {
		if c, ok := p["confidence"].(string); ok {
			return c
		}
	}
	return ""
}

// buildCompressionInput renders the connected sub-graph for the §4 prompt:
// member nodes (summary + id + kind + state + confidence), the internal blood
// edges among members, and — for a §3.1 shared-parent group — the anchor parents
// as context("공통 부모 #p")이며, 이들은 멤버가 아닙니다.
func buildCompressionInput(g *coldGraph, b block, nodeByID map[int64]*db.Node) string {
	memberSet := make(map[int64]bool, len(b.Members))
	for _, m := range b.Members {
		memberSet[m] = true
	}
	var sb strings.Builder
	sb.WriteString("【멤버 노드(압축할 것)】:\n")
	for _, m := range b.Members {
		n := nodeByID[m]
		kind := "fact"
		if n != nil && n.Kind == db.KindIntent {
			kind = "intent"
		}
		state := ""
		if n != nil {
			state = n.State
		}
		line := fmt.Sprintf("- #%d [%s/%s] %s", m, kind, state, nodeSummary(n))
		if conf := nodeConfidence(n); conf != "" {
			line += fmt.Sprintf(" (confidence=%s)", conf)
		}
		sb.WriteString(line)
		sb.WriteByte('\n')
	}
	// internal edges among members
	var edgeLines []string
	for _, m := range b.Members {
		for _, to := range g.children[m] {
			if memberSet[to] {
				edgeLines = append(edgeLines, fmt.Sprintf("- #%d 산출/파생→ #%d", m, to))
			}
		}
	}
	if len(edgeLines) > 0 {
		sb.WriteString("\n【구성원 간의 혈연 엣지(부모→자식)】:\n")
		sort.Strings(edgeLines)
		sb.WriteString(strings.Join(edgeLines, "\n"))
		sb.WriteByte('\n')
	}
	if len(b.Anchors) > 0 {
		sb.WriteString("\n【공통 부모 / 컨텍스트 앵커(멤버가 아니며, 이 결과들이 어느 의도에서 탐색되었는지 이해하는 데만 사용)】:\n")
		for _, a := range b.Anchors {
			n := nodeByID[a]
			state := ""
			if n != nil {
				state = n.State
			}
			fmt.Fprintf(&sb, "- #%d [%s] %s\n", a, state, nodeSummary(n))
		}
	}
	return sb.String()
}

// compress runs the §4 body LLM call on one block. Uses the same model the agent
// runs on; thinking is left to the model/gateway (a pure summarization step —
// but MiniMax-M3.1 등 **adaptive thinking을 강제하는** 모델은 명시적 지정을 거부합니다
// thinking.type=disabled이므로 여기서는 해당 필드를 보내지 않습니다).
func (c *Compactor) compress(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) (string, error) {
	tokens := c.outTokens
	if tokens <= 0 {
		tokens = defaultCompactionTokens
	}
	req := llm.CompletionRequest{
		System: []string{compressionSystemPrompt},
		// MaxTokens는 사고+본문 공용 예산이라, 작게 주면 모델이 계속 생각만 해서 본문이 나올 차례가 없습니다(참고
		// outTokens 필드의 주석). 여기서는 충분한 리던던시를 둡니다.
		Messages:  []llm.Message{llm.UserText(buildCompressionInput(g, b, nodeByID))},
		MaxTokens: tokens,
	}
	msg, stop, usage, err := c.prov.Complete(ctx, req)
	if err != nil {
		return "", err
	}
	body := strings.TrimSpace(msg.Text())
	if body == "" {
		// 빈 본문일 때는 진단 정보를 반드시 함께 내보내야 합니다. 그렇지 않으면 'empty body from model' 한 줄뿐입니다
		// 전혀 특정할 수 없습니다. 예전에는 여기서 stop reason과 usage가 유실되어, 문제를 조사할 때 추측에만 의존해야 했습니다.
		// 실측한 두 가지 근본 원인:
		//   - stop="length": 출력이 max_tokens에 의해 잘림(adaptive thinking 모델
		//     먼저 긴 사고 과정을 태우고, 본문이 끝까지 이르기 전에 한도에 부딪힙니다).
		//   - thinking 블록만 있고 text 블록이 없음: 모델은 실제로 생각 중이지만 본문은 비어 있음.
		return "", fmt.Errorf("empty body from model (stop=%q blocks=%d in=%d out=%d thinking=%d)",
			stop, len(msg.Content), usage.InputTokens, usage.OutputTokens, countThinking(msg))
	}
	return body, nil
}

// compressChunked는 하나의 청크를 압축하지만, 너무 큰 청크는 먼저 여러 하위 청크로 나눈 뒤 하나씩 압축합니다.
//
// 왜 전환해야 하나: 실측상 사고형 모델이 마무리할 수 있는지는 **단일 입력 규모**에 달려 있으며 출력 예산과는 무관함 —
// 3개 노드(743 prompt token)는 32768 예산에서 정상 마무리, 26개 노드(3084 prompt
// token) 32768을 줘도 예산을 다 태우고 211초 동안 본문이 나오지 않습니다. 초대형 연결 블록(하나
// 연결 성분은 수십 개 노드일 수 있음) 실제로는 이렇기 때문에 반드시 분할해야 합니다.
//
// 분할은 기존 의미를 유지합니다: 각 블록은 여전히 「서로 연관된 노드 집합」이고, 규모만 더 작습니다. 반환되는
// 여러 body는 호출자가 구분 표식으로 하나의 요약으로 이어 붙이며, 의미는 원래 하나의 body와 동일하다.
//
// 하위 블록은 **동시** 압축됩니다(직렬은 벽시계 상한에 부딪힘): 200개 노드의 연결 블록을 6개 노드/블록으로
// 32개 하위 블록으로 나누며, 실측 시 단일 하위 블록은 약 124초입니다. 직렬로 하면 32×124 ≈ 66분이고, 단일
// 백그라운드 압축의 wall-clock 상한은 단 20분(defaultCompactionDuration)이다——필연적으로
// context deadline exceeded. 실측 온라인에서 바로 이 형태입니다: 한 블록이 '하위 블록 15/32'라고 보고합니다
// 압축 실패」, 앞 14개 하위 블록은 이미 30분의 LLM 시간을 낭비했고 전체 블록은 폐기됩니다.
//
// 동시성을 전체 32가 아닌 4로 설정: 업스트림은 공유 속도 제한 게이트웨이라 32개 동시 연결이 업스트림을 과부하시킵니다.
// 오히려 전부 실패했습니다; 4개 병렬 처리로 66분을 약 17분으로 줄여 20분 상한 안에 안정적으로 들어갔습니다.
// 개별 하위 블록 실패 시에도 전체 블록 실패(절반짜리 요약을 쓰기보다 재시도), 그러나 **성공한 하위 블록
// 결과가 보존되므로**, 실패 후 재시도할 때 처음부터 다시 시작할 필요가 없습니다.
func (c *Compactor) compressChunked(ctx context.Context, g *coldGraph, b block, nodeByID map[int64]*db.Node) ([]string, error) {
	limit := c.maxBlockMembers
	if limit <= 0 || len(b.Members) <= limit {
		body, err := c.compress(ctx, g, b, nodeByID)
		if err != nil {
			return nil, err
		}
		return []string{body}, nil
	}
	// 하위 블록 수: limit에 따라 분할되며, 마지막 블록은 가득 차지 않을 수 있습니다.
	nSubs := (len(b.Members) + limit - 1) / limit
	type subResult struct {
		body string
		err  error
	}
	subs := make([]subResult, nSubs)

	// 동시 실행, 동시성 제한.
	sem := make(chan struct{}, compactionSubConcurrency)
	var wg sync.WaitGroup
	for k := 0; k < nSubs; k++ {
		wg.Add(1)
		go func(k int) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			i := k * limit
			j := i + limit
			if j > len(b.Members) {
				j = len(b.Members)
			}
			sub := block{Members: b.Members[i:j], Anchors: b.Anchors}
			body, err := c.compress(ctx, g, sub, nodeByID)
			subs[k] = subResult{body: body, err: err}
		}(k)
	}
	wg.Wait()

	out := make([]string, 0, nSubs)
	for k, s := range subs {
		if s.err != nil {
			// 특정 하위 블록이 실패하면 전체 블록을 실패로 간주합니다(부분 요약을 기록하느니 재시도하는 편이 낫습니다).
			return nil, fmt.Errorf("하위 블록 %d/%d 압축 실패: %w", k+1, nSubs, s.err)
		}
		out = append(out, s.body)
	}
	return out, nil
}

// countThinking은 메시지에 사고 블록이 몇 개 있는지 셉니다. '모델이 생각만 하고 본문이 없음'을 구분하는 데 사용됩니다
// 「모델이 아무것도 반환하지 않음」과.
func countThinking(msg llm.Message) int {
	n := 0
	for _, b := range msg.Content {
		if b.Type == llm.BlockThinking {
			n++
		}
	}
	return n
}

// compressionSystemPrompt is the §4 body prompt.
const compressionSystemPrompt = `당신은 【서로 연관된】 탐색 노드 그룹을 압축하여, 기획자가 "이 영역에서 무엇이 이미 규명되었는지"를 빠르게 파악할 수 있도록 종합 결론(body) 한 단락을 산출한다.

입력은 하나의 연결된 서브그래프이다:
- 노드: 각 항목은 의도 또는 사실의 summary(한 문장)이며, id, 유형(intent/fact), state, confidence(있는 경우)를 가진다.
- 관계: 노드 간의 혈연 엣지(A가 B에서 파생됨 / A가 B를 산출함)로, 이들이 어떻게 연결되는지를 설명한다.
- 노드 간에 직접 혈연 엣지가 없지만 동일한 상위 의도에 속하는 경우(해당 상위 의도가 "공통 부모 #p"로 별도 제공됨), "이 의도(#p)가 무엇을 탐색했는가" 기준으로 종합한다 — 공통 부모는 컨텍스트 앵커일 뿐, 압축 대상 구성원이 아니다.

이에 따라 body 한 단락을 작성한다:
1. 종합할 것, 나열하지 말 것: 관계를 따라 인과를 연결하고(어떤 사실이 어떤 의도를 낳았고, 어떤 의도가 어떤 결론을 산출했는지), "이 영역의 탐색이 무엇을 도출했는가"로 서술하며, 각 summary를 그대로 옮겨 쓰지 않는다.
2. 구별점 유지: 서로 다른 결론은 각각 명확히 서술하고, 하나의 두루뭉술한 문장으로 뭉개지 않는다.
3. 증거 강도 유지: confidence가 있는 결론은 observed / inferred로 표시하고, inferred인 부정/의문 결론은 단지 추론이며 재검증 가능함을 명시하고 단정으로 쓰지 않는다.
4. id 포함: 각 결론 뒤에 출처 노드 id를 표기한다(예: "…(#12,#28)"). 기획자가 id로 원래 노드를 복원할 수 있도록 한다.
5. 긍정 서술, 입력에 있는 것만: 추측하지 않고, 입력에 없는 판단을 도입하지 않는다.
6. 길이는 내용에 맞게: 결론이 적으면 짧게, 많고 서로 다르면 충분히 쓰되, 전체는 모든 입력 summary 총합보다 현저히 짧아야 한다.
7. 종국 상태 의미 유지: intent 구성원과 관련된 경우 그 state와 종결 의미를 유지한다 — exhausted는 「수단이 고갈되어 방향에 증분이 없음」인지 「스텝/시간이 끊겨 미완료이며 막다른 길이 아님」인지(입력에 stop_reason이 있으면 그대로 옮김)를 명시하고, blocked는 외부 장애임을 표시한다. 기획자는 이를 근거로 「이 방향을 계속 이어갈 수 있는가」를 판단하므로, 압축 시 이 부분을 삼키면 이어가기 판단의 근거가 상실된다.

body 본문 자체만 출력한다.`
