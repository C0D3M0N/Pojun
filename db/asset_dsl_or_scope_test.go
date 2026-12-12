package db

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// =====================================================================
// 구성 계층(DB 없음): 최상위 OR는 전체가 그룹이어야 하며, 그렇지 않으면 호출자가 추가한 AND가 마지막 분기에만 묶입니다.
// =====================================================================

// 세 쿼리 호출자(CountDSL / QueryDSL / QueryDSLInScope)는 모두 다음에서
// buildDSLWhere 출력 뒤에 ` AND ...` 추가(type 필터 / task_ids 귀속 /
// 작업 범위 target), 그리고 SQL에서 AND의 우선순위가 OR보다 높습니다. 최상위 OR에 외부 괄호가 없을 때
// `a OR b AND scope`는 scope를 마지막 분기에만 바인딩한다.
//
// 실측 v0.4.72 작업 6(scope는 172.32.0.0/24만): list_assets 사용
// `url=profile OR url=token OR url=register`는 11건을 반환해야 하는데 5건이어야 하며, 초과된
// 6개 항목은 다른 작업에 속합니다.
func TestBuildDSLWhereGroupsTopLevelOr(t *testing.T) {
	for _, dsl := range []string{
		"url=profile OR url=token OR url=register",
		"port==80 OR port==443",
		"(url=profile AND port==443) OR url=token",
	} {
		node, err := ParseDSL(dsl)
		if err != nil {
			t.Fatalf("ParseDSL(%q): %v", dsl, err)
		}
		where, _, err := buildDSLWhere(node)
		if err != nil {
			t.Fatalf("buildDSLWhere(%q): %v", dsl, err)
		}
		if !strings.Contains(where, " OR ") {
			t.Fatalf("dsl=%q where=%q 未生成 OR，测试前提不成立", dsl, where)
		}
		if hasTopLevelOr(where) {
			t.Errorf("dsl=%q where=%q 的 OR 未整体成组：追加 AND 只会约束最后一个分支", dsl, where)
		}
	}
}

// 리프, AND 조합, 빈 값과 cidr 쿼리도 똑같이 AND를 안전하게 덧붙일 수 있어야 합니다 — 수정이 원래
// 올바른 절을 괄호 불균형으로 바꾸더라도 새로운 bare OR를 도입할 수는 없습니다.
func TestBuildDSLWhereStaysComposable(t *testing.T) {
	for _, dsl := range []string{
		"url=profile",
		"port==443 AND technology=nginx",
		`service_name==""`,
		"cidr=10.10.0.0/16",
	} {
		node, err := ParseDSL(dsl)
		if err != nil {
			t.Fatalf("ParseDSL(%q): %v", dsl, err)
		}
		where, _, err := buildDSLWhere(node)
		if err != nil {
			t.Fatalf("buildDSLWhere(%q): %v", dsl, err)
		}
		if hasTopLevelOr(where) {
			t.Errorf("dsl=%q where=%q 无法安全追加 AND（括号不平衡或顶层 OR 裸露）", dsl, where)
		}
	}
}

// hasTopLevelOr는 절에 괄호 밖 OR가 있는지, 또는 괄호가 불균형인지 판단——이 두 경우 모두
// 더 이상 안전하게 ` AND ...`를 추가할 수 없다.
func hasTopLevelOr(clause string) bool {
	depth := 0
	for i := 0; i < len(clause); i++ {
		switch clause[i] {
		case '(':
			depth++
		case ')':
			depth--
			if depth < 0 {
				return true
			}
		case 'O':
			if depth == 0 && i > 0 && clause[i-1] == ' ' && strings.HasPrefix(clause[i:], "OR ") {
				return true
			}
		}
	}
	return depth != 0
}

// =====================================================================
// DB 계층(실제 PG): OR 쿼리는 작업 scope를 벗어나면 안 됩니다
// =====================================================================

// TestQueryDSLInScopeOrDoesNotEscapeScope는 agent의 list_assets 경로를 커버합니다.
// 두 작업이 각각 endpoint를 등록하며, 작업 A가 OR DSL로 쿼리할 때 작업 B의 자산이 보이면 안 됩니다.
func TestQueryDSLInScopeOrDoesNotEscapeScope(t *testing.T) {
	d, assets, _ := testSetup(t)
	defer d.Close()

	mark := fmt.Sprintf("orx%d", time.Now().UnixNano())
	taskA, err := d.CreateTask(mark+" A", "test goal A", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskA.ID) })

	taskB, err := d.CreateTask(mark+" B", "test goal B", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = d.DeleteTask(taskB.ID) })

	// 두 작업에 각각 겹치지 않는 /24 scope를 할당합니다.
	if _, err := assets.AddAgentScope(taskA.ID, "cidr", "10.99.1.0/24", "test A", "agent"); err != nil {
		t.Fatal(err)
	}
	if _, err := assets.AddAgentScope(taskB.ID, "cidr", "10.99.2.0/24", "test B", "agent"); err != nil {
		t.Fatal(err)
	}

	// SQL로 직접 자산 행을 생성하여 upsert의 자동 범위 귀속 로직을 우회
	var ids []int64
	ins := func(host, url string, taskID int64) int64 {
		var id int64
		if err := d.QueryRow(`INSERT INTO assets(type,domain,root_domain,url,task_ids,last_seen)
			VALUES ('endpoint',$1,$1,$2,ARRAY[$3]::bigint[],now()) RETURNING id`,
			host, url, taskID).Scan(&id); err != nil {
			t.Fatalf("insert %s: %v", url, err)
		}
		ids = append(ids, id)
		return id
	}
	ins("10.99.1.10", "http://10.99.1.10/"+mark+"-profile", taskA.ID) // url=profile 적중, A에 속함
	ins("10.99.1.10", "http://10.99.1.10/"+mark+"-token", taskA.ID)   // url=token에 매칭됨, A에 속함
	ins("10.99.2.10", "http://10.99.2.10/"+mark+"-profile", taskB.ID) // url=profile에 걸리며 B에 해당 —— 수정 전에는 누출된다
	t.Cleanup(func() { _, _ = d.Exec(`DELETE FROM assets WHERE id = ANY($1::bigint[])`, ids) })

	got, err := assets.QueryDSLInScope(
		"url="+mark+"-profile OR url="+mark+"-token", "", taskA.ID, 50, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) == 0 {
		t.Fatal("查询结果为空：修复后应至少返回任务 A 的两条资产（测试前提不成立）")
	}
	for _, a := range got {
		if strings.Contains(a.URL, "10.99.2.10") {
			t.Fatalf("任务 A 的 OR 查询返回了任务 B 网段的资产 id=%d url=%s —— scope 被绕过", a.ID, a.URL)
		}
		for _, tid := range a.TaskIDs {
			if tid == taskB.ID {
				t.Fatalf("任务 A 的 OR 查询返回了任务 B 的资产 id=%d domain=%s", a.ID, a.Domain)
			}
		}
	}
}
