package db

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

// 회귀 가드: egress_snapshot은 절대 taskCols에 들어가지 않습니다——ListTasks/GetTask는 모든 활성 작업을 스캔합니다,
// 회신 JSONB를 핫 패스에 넣으면 작업마다 파싱이 한 번씩 더 늘어납니다.
func TestTaskEgressSnapshotNotInTaskCols(t *testing.T) {
	if strings.Contains(taskCols, "egress_snapshot") {
		t.Fatal("taskCols 不得包含 egress_snapshot（任务列表热路径）")
	}
}

// t.Cleanup은 후입선출: 연결 종료를 가장 먼저 등록하고 데이터 정리는 그다음에 등록해야 하며,
// 그래야 '데이터를 먼저 정리하고 연결을 나중에 닫기'를 보장할 수 있다. defer d.Close()를 사용하면 defer가 먼저 오게 한다
// 모든 t.Cleanup이 실행되고, 정리 문은 이미 닫힌 연결에 적용되어 조용히 버려집니다,
// 매 실행마다 공유 라이브러리에 task/archive 행을 누출한다(db/company_scope_test.go의 같은 교훈 참고).
func TestTaskEgressSnapshotRoundTrip(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })

	task, err := d.CreateTaskWithOptions("egress snapshot test", "round trip", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() {
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup delete task %d: %v", task.ID, err)
		}
	})

	// Never built → task exists, column NULL.
	raw, found, err := d.GetTaskEgressSnapshot(task.ID)
	if err != nil || !found || len(raw) != 0 {
		t.Fatalf("initial get = (%q, %v, %v), want (empty, true, nil)", raw, found, err)
	}

	snap := []byte(`{"schema_version":1,"captured_at":"2026-11-23T12:00:00Z","egress":{"kind":"direct","address":"","has_auth":false,"parse_ok":true},"ua":{"surfaces":[]}}`)
	if err := d.SetTaskEgressSnapshot(task.ID, snap); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}
	got, found, err := d.GetTaskEgressSnapshot(task.ID)
	if err != nil || !found {
		t.Fatalf("get after set = (%v, %v)", found, err)
	}
	var want, have any
	if err := json.Unmarshal(snap, &want); err != nil {
		t.Fatalf("unmarshal want: %v", err)
	}
	if err := json.Unmarshal(got, &have); err != nil {
		t.Fatalf("unmarshal got: %v", err)
	}
	if !reflect.DeepEqual(want, have) {
		t.Fatalf("round trip mismatch:\nwant %s\ngot  %s", snap, got)
	}

	// DB 저장은 조립 잠금 밖에서 수행되므로 느린 쓰기가 더 빠른 재구성보다 늦을 수 있음; captured_at이 더 오래된 쓰기
	// 반드시 버려야 하며, 그렇지 않으면 작업 페이지가 만료된 출구로 되돌아갑니다.
	stale := []byte(`{"schema_version":1,"captured_at":"2026-11-23T11:00:00Z","egress":{"kind":"proxy_pool","address":"http://stale:1","has_auth":false,"parse_ok":true},"ua":{"surfaces":[]}}`)
	if err := d.SetTaskEgressSnapshot(task.ID, stale); err != nil {
		t.Fatalf("set stale snapshot: %v", err)
	}
	got, _, err = d.GetTaskEgressSnapshot(task.ID)
	if err != nil {
		t.Fatalf("get after stale write: %v", err)
	}
	var staleCheck struct {
		Egress struct{ Kind string } `json:"egress"`
	}
	if err := json.Unmarshal(got, &staleCheck); err != nil || staleCheck.Egress.Kind != "direct" {
		t.Fatalf("旧快照覆盖了较新的回执: kind=%q err=%v", staleCheck.Egress.Kind, err)
	}

	// Soft-deleted (archived) tasks must be invisible.
	if _, err := d.Exec(`UPDATE tasks SET deleted_at=now() WHERE id=$1`, task.ID); err != nil {
		t.Fatalf("soft delete: %v", err)
	}
	if _, found, err := d.GetTaskEgressSnapshot(task.ID); err != nil || found {
		t.Fatalf("deleted task get = (found=%v, err=%v), want (false, nil)", found, err)
	}
}

// 아카이빙은 종료 영수증을 반드시 명시적으로 비워야 합니다: 아카이브 stub은 tasks 행에 계속 남으며, 비우지 않으면,
// 복구 후 작업 페이지에는 아카이브 전의 오래된 「빌드됨」 확인서가 표시됩니다; restoreTaskStub의 명시적
// 컬럼 목록에 해당 컬럼이 없어 복원 후 NULL로 유지되며, 다음 Agent 어셈블리에서 다시 기록될 때까지 그대로입니다.
func TestTaskArchiveClearsEgressSnapshot(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	t.Cleanup(func() { _ = d.Close() })
	if err := d.EnsureLLMRecordsTable(); err != nil {
		t.Fatal(err)
	}
	if err := d.EnsureLLMUsageTable(); err != nil {
		t.Fatal(err)
	}

	task, err := d.CreateTaskWithOptions("archive clears egress", "goal", TaskCreateOptions{})
	if err != nil {
		t.Fatalf("create task: %v", err)
	}
	t.Cleanup(func() {
		if _, err := d.Exec(`DELETE FROM task_archives WHERE task_id=$1`, task.ID); err != nil {
			t.Errorf("cleanup task_archives for %d: %v", task.ID, err)
		}
		if err := d.DeleteTask(task.ID); err != nil {
			t.Errorf("cleanup delete task %d: %v", task.ID, err)
		}
	})
	raw := []byte(`{"schema_version":1,"captured_at":"2026-11-23T12:00:00Z","egress":{"kind":"direct","has_auth":false,"parse_ok":true},"ua":{"surfaces":[]}}`)
	if err := d.SetTaskEgressSnapshot(task.ID, raw); err != nil {
		t.Fatalf("set snapshot: %v", err)
	}
	// 아카이브 전제 조건: 작업이 일시 중지되었거나 종료 상태여야 함(작업 페이지의 아카이브 버튼과 동일한 제약).
	if err := d.SetPaused(task.ID, true); err != nil {
		t.Fatalf("pause task: %v", err)
	}

	archive, err := d.QueueTaskArchive(task.ID)
	if err != nil {
		t.Fatalf("queue archive: %v", err)
	}
	// ClaimTaskArchiveJob은 전역 큐입니다(ORDER BY requested_at,id LIMIT 1): 공유 DB에서
	// 더 이른 레거시 큐 행이 있으면 여기서 다른 사람의 작업을 가져옵니다. 받은 것이 이 테스트 케이스에서 큐에 넣은 그 항목임을 단언합니다,
	// 그렇지 않으면 이후 CompleteTaskArchive가 모호한 identity/state mismatch만 보고합니다.
	claimed, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil {
		t.Fatalf("claim archive: %v", err)
	}
	if claimed == nil || claimed.ID != archive.ID {
		t.Fatalf("claim archive 领到 %+v，want id=%d（库里有更早的遗留队列行，先清理）", claimed, archive.ID)
	}
	snap, err := d.SnapshotTaskArchive(task.ID)
	if err != nil {
		t.Fatalf("snapshot archive: %v", err)
	}
	if err := d.CompleteTaskArchive(archive.ID, snap, "/tmp/test-egress.tar", "abc", 1, 1); err != nil {
		t.Fatalf("complete archive: %v", err)
	}
	var isNull bool
	if err := d.QueryRow(`SELECT egress_snapshot IS NULL FROM tasks WHERE id=$1`, task.ID).Scan(&isNull); err != nil {
		t.Fatalf("read archived stub: %v", err)
	}
	if !isNull {
		t.Fatal("归档后 egress_snapshot 必须为 NULL")
	}

	if _, err := d.QueueTaskArchiveRestore(archive.ID); err != nil {
		t.Fatalf("queue restore: %v", err)
	}
	claimedRestore, err := d.ClaimTaskArchiveJob(t.Context())
	if err != nil {
		t.Fatalf("claim restore: %v", err)
	}
	if claimedRestore == nil || claimedRestore.ID != archive.ID {
		t.Fatalf("claim restore 领到 %+v，want id=%d", claimedRestore, archive.ID)
	}
	if _, err := d.RestoreTaskArchive(archive.ID, snap, 600); err != nil {
		t.Fatalf("restore archive: %v", err)
	}
	if err := d.QueryRow(`SELECT egress_snapshot IS NULL FROM tasks WHERE id=$1`, task.ID).Scan(&isNull); err != nil {
		t.Fatalf("read restored stub: %v", err)
	}
	if !isNull {
		t.Fatal("恢复后不得回填归档前的 egress_snapshot")
	}
}
