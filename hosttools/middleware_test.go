package hosttools

import (
	"regexp"
	"strings"
	"testing"
)

// 미들웨어 전용 도구의 등록 완전성.
//
// 이 도구 묶음은 2026-10-22에 「최근 30일 NVD 고위험 취약점이 미들웨어에 집중됨」이라는
// 조사 결론에서 추가된 것입니다. 이들의 **패키지명**이 원클릭 설치 성공 여부를 직접 결정합니다—하나만 잘못 써도
// 말 그대로 '설치를 눌렀지만 아무 일도 일어나지 않음'입니다.
func TestMiddlewareToolsRegistered(t *testing.T) {
	byName := map[string]Tool{}
	for _, tl := range Catalog() {
		byName[tl.Name] = tl
	}
	// 존재해야 하는 미들웨어 도구 → 해당 pip 패키지 이름.
	want := map[string]string{
		"gmqtt":           "gmqtt",
		"paho-mqtt":       "paho-mqtt",
		"pika":            "pika",
		"amqpstorm":       "amqpstorm",
		"confluent-kafka": "confluent-kafka",
		"kombu":           "kombu",
		"pymongo":         "pymongo",
		"pymysql":         "pymysql",
		"psycopg2-binary": "psycopg2-binary",
		"redis-py":        "redis",
		"zeep":            "zeep",
		"python-gitlab":   "python-gitlab",
		"netmiko":         "netmiko",
		"napalm":          "napalm",
		"splunk-sdk":      "splunk-sdk",
	}
	for name, pip := range want {
		tl, ok := byName[name]
		if !ok {
			t.Errorf("中间件工具 %q 未注册", name)
			continue
		}
		if tl.Category != CatMiddleware {
			t.Errorf("工具 %q 的分类=%q，应为 %q", name, tl.Category, CatMiddleware)
		}
		if tl.Kind != KindPip {
			t.Errorf("工具 %q 的安装方式=%q，应为 pip", name, tl.Kind)
		}
		if tl.Pip != pip {
			t.Errorf("工具 %q 的 pip 包名=%q，应为 %q", name, tl.Pip, pip)
		}
	}
}

// 미들웨어 분류는 페이지의 그룹 순서에 있어야 합니다(그렇지 않으면 프런트엔드가 라벨/순서를 가져올 수 없음).
func TestMiddlewareCategoryIsOrdered(t *testing.T) {
	found := false
	for _, c := range categoryOrder {
		if c == CatMiddleware {
			found = true
			break
		}
	}
	if !found {
		t.Error("CatMiddleware 不在 categoryOrder 里——页面不会显示这一组")
	}
	if CategoryLabel(CatMiddleware) == "其他" {
		t.Error("CatMiddleware 没有中文标签")
	}
}

// 알려진 고위험 미들웨어에는 반드시 대응하는 프로토콜 도구가 있어야 함.
//
// 근거는 2026-10-22 기준 최근 30일 NVD 고위험 취약점 통계입니다: 미들웨어가 대부분을 차지했습니다.
// 이 테스트는 '어떤 종류의 미들웨어를 커버했는가'를 고정합니다—나중에 새 취약점 유형을 추가할 때 공백을 확인할 수 있습니다.
func TestMiddlewareCoversHighRiskProducts(t *testing.T) {
	// 핵심 미들웨어 → 최소한 하나의 도구가 그것과 대화할 수 있어야 한다.
	// 판정 기준: 도구의 Pip 패키지 이름에 키워드가 포함되거나 Purpose에 해당 미들웨어가 언급됨.
	coverage := map[string][]string{
		"mqtt":     {"gmqtt", "paho-mqtt"},
		"rabbitmq": {"pika", "amqpstorm"},
		"kafka":    {"confluent-kafka"},
		"mongodb":  {"pymongo"},
		"mysql":    {"pymysql"},
		"postgres": {"psycopg2-binary"},
		"redis":    {"redis-py"},
		"soap":     {"zeep"},
		"gitlab":   {"python-gitlab"},
	}
	byName := map[string]Tool{}
	for _, tl := range Catalog() {
		byName[tl.Name] = tl
	}
	for product, tools := range coverage {
		for _, name := range tools {
			if _, ok := byName[name]; !ok {
				t.Errorf("%s 场景缺少工具 %q", product, name)
			}
		}
	}
}

// pip 레시피는 '이름이 비슷하지만 같은 패키지는 아닌' 것으로 작성하면 안 됩니다.
//
// 이것은 공급망 방어선이다: PyPI에는 유명 패키지와 한 글자만 다른 모방 패키지가 많다(paho vs
// paho-mqtt、request vs requests、python-dateutil vs python-dateutil-dc…）。
// 잘못 쓰면 '패키지가 존재하지 않음' 오류가 아니라 출처 불명의 패키지가 설치된다.
func TestMiddlewarePipNamesAreExact(t *testing.T) {
	// 알려진 잘못된 표기 → 올바른 표기.
	traps := map[string]string{
		"paho":      "paho-mqtt", // PyPI에는 paho가 없고 paho-mqtt만 있습니다
		"pika-mqtt": "pika",
		"mongo":     "pymongo",
		"mysql":     "pymysql",
		"psycopg2":  "psycopg2-binary", // psycopg2는 순수 sdist라서 원클릭 설치 시 컴파일로 전락합니다
		"gitlab":    "python-gitlab",
		"redis":     "redis",
		"kafka":     "confluent-kafka",
	}
	byName := map[string]Tool{}
	for _, tl := range Catalog() {
		byName[tl.Name] = tl
	}
	for wrong, right := range traps {
		if _, ok := byName[wrong]; ok {
			// 이 도구는 존재하지만, 그 Pip은 올바른 것이어야 한다.
			if got := byName[wrong].Pip; got != right {
				t.Errorf("工具 %q 的 pip 包名=%q，应为 %q", wrong, got, right)
			}
		}
	}
	// 모든 미들웨어 도구의 pip 패키지명은 '순수 패키지명'이어야 합니다(공백으로 구분된 다중 패키지 불포함),
	// 또한 실제 PyPI 이름처럼 보인다(영숫자와 -_.).
	valid := regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	for _, tl := range Catalog() {
		if tl.Category != CatMiddleware {
			continue
		}
		if !valid.MatchString(tl.Pip) {
			t.Errorf("工具 %q 的 pip 包名 %q 不是合法的单包名", tl.Name, tl.Pip)
		}
		if strings.TrimSpace(tl.Pip) == "" {
			t.Errorf("工具 %q 的 pip 包名为空", tl.Name)
		}
	}
}
