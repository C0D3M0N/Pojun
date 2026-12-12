package db

import (
	"strings"
	"testing"
)

// v0.4.60: 내장 작업 Playbook 시드 — 두 배치의 템플릿을 적재하고, 멱등하며, 검색 가능합니다.
func TestSeedBuiltinTaskPlaybooks(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	// 깨끗한 배치: 이 테스트의 이전 시드 마커와 같은 이름의 템플릿을 지웁니다 (공유 테스트 DB).
	_, _ = d.Exec(`DELETE FROM task_templates WHERE name LIKE 'Playbook：%'`)
	_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('task_playbooks_v1','task_playbooks_v2')`)

	if err := d.seedBuiltinTaskPlaybooks(); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	if err := d.seedBuiltinTaskPlaybooksV2(); err != nil {
		t.Fatalf("seed v2: %v", err)
	}
	list, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, tpl := range list {
		if strings.HasPrefix(tpl.Name, "Playbook：") {
			count++
			if !strings.Contains(tpl.Goal, "【内部工作流") && !strings.Contains(tpl.Goal, "【工作流") && !strings.Contains(tpl.Goal, "【产出】") {
				t.Errorf("playbook %q 缺少结构化工作流段", tpl.Name)
			}
		}
	}
	want := len(builtinTaskPlaybooks) + len(builtinTaskPlaybooksV2)
	if count != want {
		t.Fatalf("playbook 数=%d want %d", count, want)
	}
	// 멱등: 다시 실행해도 새로 추가되지 않고 오류도 나지 않음(flag가 이미 done).
	before := len(list)
	if err := d.seedBuiltinTaskPlaybooks(); err != nil {
		t.Fatalf("second seed v1: %v", err)
	}
	if err := d.seedBuiltinTaskPlaybooksV2(); err != nil {
		t.Fatalf("second seed v2: %v", err)
	}
	after, _ := d.ListTaskTemplates()
	if len(after) != before {
		t.Fatalf("重复种子不应新增：before=%d after=%d", before, len(after))
	}
}

// 구 DB 마이그레이션: v1이 이미 done일 때 v2는 여전히 삽입해야 한다(이는 첫 배치 flag 설계의 알려진 함정이다).
func TestSeedBuiltinTaskPlaybooksV2OnOldDB(t *testing.T) {
	d, err := Open(testDSN(t))
	if err != nil {
		t.Skipf("postgres unavailable (%v) — skipping", err)
	}
	defer d.Close()
	_, _ = d.Exec(`DELETE FROM task_templates WHERE name LIKE 'Playbook：%'`)
	_, _ = d.Exec(`DELETE FROM settings WHERE key IN ('task_playbooks_v1','task_playbooks_v2')`)
	// 구 라이브러리 시뮬레이션: v1은 실행 완료, v2는 실행된 적 없음.
	if _, err := d.Exec(`INSERT INTO settings(key,value) VALUES ('task_playbooks_v1','done') ON CONFLICT (key) DO UPDATE SET value='done'`); err != nil {
		t.Fatalf("set v1 done: %v", err)
	}
	if err := d.seedBuiltinTaskPlaybooks(); err != nil {
		t.Fatalf("seed v1: %v", err)
	}
	if err := d.seedBuiltinTaskPlaybooksV2(); err != nil {
		t.Fatalf("seed v2: %v", err)
	}
	list, err := d.ListTaskTemplates()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, tpl := range list {
		if strings.Contains(tpl.Name, "微信小程序") {
			found = true
		}
	}
	if !found {
		t.Fatalf("v2 模板未插入（v1=done 不应阻塞 v2）")
	}
}
