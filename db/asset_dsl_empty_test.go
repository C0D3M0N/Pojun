package db

import (
	"strings"
	"testing"
)

// Null 조회: agent는 「포트는 열려 있지만 서비스가 식별되지 않은」 자산을 조회할 수 있어야 합니다.
//
// 배경: 실측 작업에서 2380개 service 자산 중 2073개의 service_name이 비어 있음
// (포트를 스캔했지만 서비스 식별은 하지 않음), 그리고 이것들이 바로 다음 단계에서 파고들어야 할 영역입니다. agent는 반드시
// 이들을 보지만—`service_name=`은 퍼지 매칭입니다(ILIKE '%%'는 모든 비어 있지 않은 값을 매칭).
// `service_name==""`만이 빈 문자열을 정확히 일치시킵니다.
func TestDSLEmptyValueQuery(t *testing.T) {
	node, err := ParseDSL(`service_name==""`)
	if err != nil {
		t.Fatalf("service_name==\"\" 应能解析: %v", err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatalf("构建 where 失败: %v", err)
	}
	if !strings.Contains(where, "service_name") {
		t.Errorf("where 应含 service_name: %s", where)
	}
	// 빈 값은 NULL과 빈 문자열을 모두 일치시켜야 함: 자산 저장소에서 많은 HTTP 서비스의 service_name
	// 저장값은 NULL이며(실측 2180개 중 2073개), ''만 매칭하면 아무것도 찾을 수 없습니다.
	if !strings.Contains(where, "IS NULL") {
		t.Errorf("空值查询应覆盖 NULL: %s", where)
	}
	if !strings.Contains(where, "= ''") {
		t.Errorf("空值查询应覆盖空串: %s", where)
	}
	if len(args) != 0 {
		t.Errorf("空值查询不需要参数,得到 %v", args)
	}
}

// 비어 있지 않은 값의 == 시맨틱은 그대로입니다(정확한 일치, ILIKE 미포함).
func TestDSLEmptyValueDoesNotAffectNonEmpty(t *testing.T) {
	node, err := ParseDSL(`service_name==mysql`)
	if err != nil {
		t.Fatal(err)
	}
	where, args, err := buildDSLWhere(node)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(where, "IS NULL") {
		t.Errorf("非空值不应带 NULL 判定: %s", where)
	}
	if !strings.Contains(where, "= $1") {
		t.Errorf("应为精确等值: %s", where)
	}
	if len(args) != 1 || args[0] != "mysql" {
		t.Errorf("参数应为 mysql,得到 %v", args)
	}
}

// 반대로: service_name=으로는 빈 값을 조회할 수 없습니다(퍼지 매칭이라 모든 비어 있지 않은 값과 일치).
// 이 단언은 의미를 고정해, 나중에 누군가 =도 정확 일치로 바꾸는 것을 막기 위한 것입니다.
func TestDSLFuzzyEmptyValueDoesNotMatchEmpty(t *testing.T) {
	node, err := ParseDSL(`service_name=`)
	if err == nil {
		where, _, _ := buildDSLWhere(node)
		if !strings.Contains(where, "ILIKE") {
			t.Errorf("= 语义应是模糊匹配(ILIKE): %s", where)
		}
	}
}
