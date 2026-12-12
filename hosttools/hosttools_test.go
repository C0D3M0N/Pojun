package hosttools

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestInventoryCoversCatalog(t *testing.T) {
	inv := Inventory()
	// 디렉터리 항목 수는 도구 추가에 따라 변하므로, 여기서는 「기준선 이상」만 단언하고 각 항목의 필드 완전성을 검사합니다.
	if len(inv) < 22 {
		t.Fatalf("目录不应少于 22 项,得到 %d", len(inv))
	}
	// curl은 모든 테스트 환경에 있어야 한다(Git/CI 이미지에 기본 포함), 그것으로 탐지가 참인지 검증한다.
	foundCurl := false
	for _, t2 := range inv {
		if t2.Bin == "" {
			t.Errorf("%s: Bin 未回填", t2.Name)
		}
		if t2.Name == "curl" {
			foundCurl = true
			if !t2.Available {
				t.Error("curl 应被探测为可用")
			}
			if t2.Install != "" {
				t.Error("可用工具不应带安装提示")
			}
		}
	}
	if !foundCurl {
		t.Fatal("目录里没有 curl")
	}
}

func TestSummaryShape(t *testing.T) {
	s := Summary()
	avail, ok := s["available"].([]string)
	if !ok || len(avail) == 0 {
		t.Fatalf("available 应为非空字符串数组: %#v", s["available"])
	}
	// missing에는 이름만 제공됩니다: 설치 안내는 사람이 보기 위한 것이고(호스트 환경 페이지), 모델은 설치할 수도 없으며
	// 설치 방법도 몰라도 되고, 설치 명령 수십 개를 주는 건 매 라운드 컨텍스트만 소모할 뿐입니다.
	missing, ok := s["missing"].([]string)
	if !ok {
		t.Fatalf("missing 类型不对: %#v", s["missing"])
	}
	for _, m := range missing {
		if m == "" {
			t.Error("缺失项不应为空串")
		}
	}
	// available 각 항목에 용도를 붙여야 함: 모델이 이름만 보면 도구를 잘못 사용함.
	for _, a := range avail {
		if !strings.Contains(a, ": ") {
			t.Errorf("available 项 %q 应带用途", a)
		}
	}
	if s["hint"] == "" {
		t.Fatal("hint 不能为空")
	}
}

func TestSummaryTextMarksAvailability(t *testing.T) {
	// 임시 PATH에 빈 디렉터리만 포함시켜 모든 도구를 누락시키기(환경에 의존하지 않음)
	dir := t.TempDir()
	t.Setenv("PATH", dir)
	txt := SummaryText()
	// PATH 계열 도구는 빈 PATH에서 반드시 누락됩니다; 그러나 python:module 검사 계열 도구(kombu/pymysql/redis)는
	// python3 -c import를 사용하므로 PATH의 영향을 받지 않습니다——이 머신에 모듈이 설치되어 있으면 사용 가능으로 표시됩니다.
	// 여기서는 PATH 계열 도구가 없음만 확인합니다(이름 매칭). 전체 문자열이 비어야 한다고 요구하지 않습니다.
	for _, name := range []string{"curl", "nmap"} {
		if strings.Contains(txt, "✓ "+name+" ") || strings.Contains(txt, "✓ "+name+"\n") {
			t.Errorf("空 PATH 下不应出现 PATH 类工具 %s: %s", name, txt)
		}
	}
	// 도구가 있으면 반드시 용도를 함께 줘야 합니다 — 이름만 주면 모델이 어떤 상황에서 어떤 도구를 호출해야 할지 판단할 수 없습니다.
	dir2 := t.TempDir()
	fake := dir2 + string(os.PathSeparator) + "curl"
	if runtime.GOOS == "windows" {
		fake += ".exe"
	}
	if err := os.WriteFile(fake, []byte("x"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir2)
	txt2 := SummaryText()
	if !strings.Contains(txt2, "curl") {
		t.Errorf("有工具时应列出 curl: %s", txt2)
	}
	if !strings.Contains(txt2, "HTTP") {
		t.Errorf("可用项应带用途: %s", txt2)
	}
	if strings.Contains(txt2, "nmap") {
		t.Errorf("缺失的工具不该出现在清单里: %s", txt2)
	}
	// 가짜 curl을 PATH에 두면 사용 가능하게 해석되어야 합니다(Windows에서 LookPath는 .exe 등 실행 확장자만 인정).
	name := "curl"
	if runtime.GOOS == "windows" {
		name = "curl.exe"
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	txt = SummaryText()
	if !containsAll(txt, "✓ curl") {
		t.Errorf("假 curl 应被标记可用: %s", txt)
	}
}

func containsAll(s string, subs ...string) bool {
	for _, sub := range subs {
		if !strings.Contains(s, sub) {
			return false
		}
	}
	return true
}
