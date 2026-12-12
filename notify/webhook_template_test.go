package notify

import (
	"context"
	"reflect"
	"sort"
	"strings"
	"testing"
)

// 이 파일은 일반 Webhook 템플릿의 **능력 경계**를 고정합니다.
//
// 이것은 전체 패키지에서 유일하게 '사용자가 제공한 문자열이 코드로 평가되는' 곳이므로, 무엇을 할 수 있는지 분명히 해야 합니다,
// 무엇을 할 수 없는지, 그리고 테스트로 이러한 성질을 고정해야 함—그렇지 않으면 나중에 누군가 무심코 템플릿 컨텍스트에
// 메서드, 또는 FuncMap에 readFile을 추가하는 것만으로 기능 표면이 조용히 확장되는데, diff는 겉보기에는
// 단지 무해한 작은 함수입니다.

// TestTemplateContextHasNoMethods가 가장 중요한 항목입니다.
//
// text/template은 내보낸 메서드를 호출합니다({{.Foo}}는 필드 조회와 메서드 호출 모두 가능). 따라서 템플릿 컨텍스트
// **어떤** 타입이든 내보낸 메서드가 있는 타입에 접근할 수만 있으면, 그 메서드들을 템플릿 작성자에게 노출하는 것과 같습니다.
// 이 기능의 컨텍스트는 의도적으로 전부 순수 데이터입니다(내보낸 필드만 있고 메서드는 없음).
//
// 이 항목이 실패하면: 누군가 webhookTemplateData / webhookItem에 메서드를 추가했다는 뜻입니다.
// 허용하기 전에, 그 메서드가 템플릿에서 노출하고 싶지 않은 것을 읽는 데 사용될 수 있는지 먼저 생각하세요.
func TestTemplateContextHasNoMethods(t *testing.T) {
	for _, v := range []any{webhookTemplateData{}, webhookItem{}} {
		typ := reflect.TypeOf(v)
		if n := typ.NumMethod(); n != 0 {
			var names []string
			for i := 0; i < n; i++ {
				names = append(names, typ.Method(i).Name)
			}
			t.Fatalf("%s 暴露了 %d 个方法（%s）：text/template 可以调用它们，"+
				"等于把这些方法的能力开放给了模板作者", typ.Name(), n, strings.Join(names, ", "))
		}
	}
}

// TestTemplateFuncsAreMinimal은 템플릿에 노출되는 함수 집합을 고정합니다.
//
// FuncMap에 함수가 하나 늘 때마다 기능도 하나 늘어납니다. 현재는 json / jsons뿐이며, 값 직렬화 역할을 합니다.
// JSON 조각으로 생성 — 파일 읽기, 요청 전송, 명령 실행 불가.
func TestTemplateFuncsAreMinimal(t *testing.T) {
	var got []string
	for name := range webhookTemplateFuncs {
		got = append(got, name)
	}
	sort.Strings(got)
	want := []string{"json", "jsons"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("模板函数集合变了：得到 %v，期望 %v。新增函数前请确认它不会扩大能力面"+
			"（不能读写文件、不能发起网络请求、不能执行命令）", got, want)
	}
}

// TestTemplateCannotReachUnknownData는 템플릿의 범위를 벗어난 접근을 커버합니다:
// 존재하지 않는 항목 접근은 무엇인가를 에코하는 대신 반드시 실패해야 합니다; 실패 메시지에 내부 데이터가 포함되어서는 안 됩니다.
func TestTemplateCannotReachUnknownData(t *testing.T) {
	_, err := renderWebhookBody(`{"x": {{.Environment}}, "y": {{.Env}}}`, singleMsg())
	if err == nil {
		t.Fatal("访问不存在的字段应报错")
	}
	// 오류에는 템플릿 컨텍스트의 실제 내용(취약점 제목/요약)이 나오면 안 됩니다.
	for _, leak := range []string{"SQL注入", "参数 id"} {
		if strings.Contains(err.Error(), leak) {
			t.Errorf("模板错误泄露了消息内容 %q: %v", leak, err)
		}
	}
}

// TestTemplateRenderFailsPermanently 템플릿 작성 오류는 구성 오류이므로 재시도해도 자가 치유되지 않습니다.
// 재시도 가능으로 판정되면 잘못된 템플릿 하나가 매 전달마다 3회 백오프를 무의미하게 소모하게 합니다.
func TestTemplateRenderFailsPermanently(t *testing.T) {
	cfg := map[string]any{
		"url":           "https://example.com/hook",
		"body_template": `{{.Items.`,
	}
	if err := (webhookChannel{}).Validate(cfg); err == nil {
		t.Fatal("模板语法错误应在保存时就被拦下")
	}
	// 검증을 우회해 직접 전달하더라도 반복 재시도가 아니라 영구 실패로 판정해야 함.
	_, err := (webhookChannel{}).Send(context.Background(), cfg, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("坏模板应判永久失败，得到 %v", err)
	}
}

// TestTemplateCanOnlyProduceJSON은 '템플릿 렌더링 결과는 반드시 유효한 JSON이어야 한다'는 제약을 검증합니다.
// 이는 덤으로 '템플릿으로 순수 텍스트를 생성해 다른 프로토콜을 트리거하는' 식의 사용법도 막는다.
func TestTemplateCanOnlyProduceJSON(t *testing.T) {
	// 유효한 템플릿은 통과합니다.
	ok := map[string]any{"url": "https://example.com/hook", "body_template": `{"t":{{json .Title}}}`}
	if err := (webhookChannel{}).Validate(ok); err != nil {
		t.Fatalf("合法模板应通过校验: %v", err)
	}
	// 렌더링 결과가 JSON이 아니면 반드시 거부해야 합니다(원본 그대로 보내지 말고).
	bad := map[string]any{"url": "http://127.0.0.1:1/hook", "body_template": `not json {{.Count}}`}
	_, err := (webhookChannel{}).Send(context.Background(), bad, singleMsg())
	if err == nil || !IsPermanent(err) {
		t.Fatalf("渲染出非 JSON 应判永久失败，得到 %v", err)
	}
	if !strings.Contains(err.Error(), "合法 JSON") {
		t.Errorf("错误信息应说明是 JSON 问题，得到 %v", err)
	}
}
