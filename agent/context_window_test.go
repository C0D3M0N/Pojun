package agent

import "testing"

// 컨텍스트 창이 설정되지 않았을 때는 200K가 아니라 1M로 계산해야 합니다.
//
// 회귀 배경: 이 플랫폼에서 흔히 쓰는 minimax-m3.1-flash-free의 네이티브 컨텍스트는 1M(모델 자체 보고
// 1000000), 반면 profile의 context_window_k가 비어 있으면 코드는 200K(Claude 기본값)로 처리합니다
// 압축 임계값을 계산합니다. 그래서 압축이 상한에 훨씬 못 미쳐도 트리거됩니다—압축 자체가 LLM을 한 번 더 호출해야 합니다
// (게다가 32768의 출력 예산까지), 예산만 소모하고 흐름을 늦춥니다.
//
// 임계값 계산은 1M에서 안전합니다: effectiveWindow = 1M − 20K = 980K, buffer 50K,
// 자동 압축 임계값 930K(norma의 buffer 구간은 >= 800000 구간을 지원합니다).
func TestDefaultContextWindowIs1Million(t *testing.T) {
	if defaultWindowK != 1000 {
		t.Errorf("默认上下文窗口 %dK，应为 1000K(1M)", defaultWindowK)
	}
	c := Config{}
	got := c.CompactionWindow()
	if got != 1_000_000 {
		t.Errorf("未设置时 CompactionWindow=%d，应为 1000000", got)
	}
}

// 명시적으로 구성된 값이 우선하며, [32K, 1M] 사이로 클램프됩니다.
func TestCompactionWindowClamps(t *testing.T) {
	if got := (Config{ContextWindowK: 500}).CompactionWindow(); got != 500_000 {
		t.Errorf("显式 500K 应生效,得到 %d", got)
	}
	if got := (Config{ContextWindowK: 5}).CompactionWindow(); got != 32_000 {
		t.Errorf("低于下限应夹到 32K,得到 %d", got)
	}
	if got := (Config{ContextWindowK: 5000}).CompactionWindow(); got != 1_000_000 {
		t.Errorf("高于上限应夹到 1M,得到 %d", got)
	}
}
