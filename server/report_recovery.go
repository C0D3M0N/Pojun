package server

import (
	"database/sql"
	"fmt"
	"log"
	"strconv"
	"time"
)

// 补写空报告（v0.4.63：启动扫描 + 常驻巡检）。
//
// 现网两次踩到：reporter 正在写报告时后端重启（一键更新/部署），会话被中断，
// finding 的报告留空——任务 #5 的 finding#24 就是这样（日志「运行被中断：后端进程
// 正在关闭；停在模型输出阶段」）。触发式 reporter 只在 report_finding 那一刻排队，
// 重启后没有任何人记得这个漏洞还缺报告；运行中 reporter 崩溃/模型空回答同样会留空。
//
// 启动 45 秒后先扫一遍，之后每 15 分钟一轮；「报告为空且任务未删除、创建超过 20 分钟」
// 的 finding 逐个用新会话重新唤起 reporter；同一个 finding 按指数退避（1/2/4/8h）
// 唤起、最多 reportRecoverMaxTries 次（settings 里记次数与上次时间），避免重启风暴
// 刷屏；超限后停止自动重试并告警一次（v0.4.63）。

// reportRecoverMaxTries 是单个 finding 自动补写的尝试上限。
const reportRecoverMaxTries = 6

func (s *Server) recoverEmptyFindingReports() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	// 等引擎恢复任务、调度器就绪，别和启动抢资源；Shutdown 取消 ctx 时立刻退出。
	select {
	case <-s.ctx.Done():
		return
	case <-time.After(45 * time.Second):
	}
	for {
		s.recoverEmptyReportsOnce()
		select {
		case <-s.ctx.Done():
			return
		case <-time.After(15 * time.Minute):
			// 常驻巡检：不只启动时补——reporter 可能运行中崩溃、模型空回答、用户删了报告，
			// 15 分钟一轮兜底（同一 finding 1 小时内不重复唤起）。
		}
	}
}

func (s *Server) recoverEmptyReportsOnce() {
	rows, err := s.m.pg.Query(`
SELECT f.id, f.node_id, f.severity, left(f.name, 80), f.task_id
FROM findings f JOIN tasks t ON t.id = f.task_id
WHERE length(f.report) = 0 AND t.deleted_at IS NULL
  AND f.created_at > now() - interval '7 days'
  -- 실제로 끊긴 것만 보충: 20분 이내의 신규 취약점은 트리거 방식 reporter가 작성 중일 수 있으므로 중복 호출하지 말 것
  AND f.created_at < now() - interval '20 minutes'
ORDER BY f.created_at DESC LIMIT 20`)
	if err != nil {
		log.Printf("[reporter] 빈 보고서 보완 작성: 조회 실패: %v", err)
		return
	}
	type item struct {
		findingID int64
		// nodeID 可能是 NULL：探索节点被删时 findings.node_id 会被置空（ON DELETE SET NULL）。
		// 这类漏洞照样要补报告，只是唤起时不带节点 ID。
		nodeID   sql.NullInt64
		taskID   int64
		severity string
		name     string
	}
	var items []item
	for rows.Next() {
		var it item
		if err := rows.Scan(&it.findingID, &it.nodeID, &it.severity, &it.name, &it.taskID); err != nil {
			log.Printf("[reporter] 빈 보고서 보충 작성: 스캔 줄 실패: %v", err)
			continue
		}
		items = append(items, it)
	}
	_ = rows.Close()
	triggered := 0
	for _, it := range items {
		nodeID := it.nodeID.Int64
		key := fmt.Sprintf("report_recover_%d", it.findingID)
		triesKey := fmt.Sprintf("report_recover_tries_%d", it.findingID)
		tries := 0
		if v, ok, _ := s.m.pg.GetSetting(triesKey); ok {
			tries, _ = strconv.Atoi(v)
		}
		// v0.4.63：尝试上限 + 指数退避。现网实测（finding#143）：坏 LLM 配置期间
		// 每小时被拉起一次、连续 ~20 次全是白烧 token，模型修好后自己就补上了。
		// 6 次上限 + 1/2/4/8h 退避；超限后停止自动补写并告警一次，交人工。
		if tries >= reportRecoverMaxTries {
			if tries == reportRecoverMaxTries {
				log.Printf("[reporter] finding #%d 자동 보완 작성이 %d회 상한에 도달하여 자동 재시도를 중지합니다(보고서가 여전히 비어 있으니 모델 구성을 수동으로 확인하거나 직접 보완 작성하세요)", it.findingID, tries)
				_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1)) // 只告警一次
			}
			continue
		}
		backoff := time.Hour << uint(min(tries, 3)) // 1h → 2h → 4h → 8h 封顶
		if v, ok, _ := s.m.pg.GetSetting(key); ok {
			if ts, err := strconv.ParseInt(v, 10, 64); err == nil && time.Since(time.Unix(ts, 0)) < backoff {
				continue
			}
		}
		_ = s.m.pg.SetSetting(key, strconv.FormatInt(time.Now().Unix(), 10))
		_ = s.m.pg.SetSetting(triesKey, strconv.Itoa(tries+1))
		where := fmt.Sprintf("finding #%d", it.findingID)
		if nodeID > 0 {
			where = fmt.Sprintf("finding #%d, 탐색 노드 %d", it.findingID, nodeID)
		}
		msg := fmt.Sprintf("【보고서 보완 작성】취약점 %s(%s)의 보고서가 아직 비어 있습니다—지난 작성이 중단되었습니다(백엔드 재시작/세션 충돌)."+
			"기존 증거/트래픽을 확인하고 update_finding_report(finding_id=%d, report=<전체 Markdown>)를 호출해 작성을 완료하세요;"+
			"증거가 부족해도 끝까지 작성하고 「미검증 범위」에 사실대로 표시해야 합니다.",
			it.severity, where, it.findingID)
		triggered++
		log.Printf("[reporter] 빈 보고서 보충 작성: finding #%d(node %d)", it.findingID, nodeID)
		// 公开版 StartTriggeredRun 无 findingNodeID 参数：finding 锚定已写在 message 里
		// （update_finding_report 只认 finding_id），触发式 reporter 按 finding_id 撰写即可。
		s.StartTriggeredRun("reporter", fmt.Sprintf("보고서 보완 작성 · finding#%d", it.findingID), msg, it.taskID, false, "", "")
	}
	if len(items) > 0 {
		log.Printf("[reporter] 빈 보고서 점검: 후보 %d건, 이번 호출 %d건", len(items), triggered)
	}
}
