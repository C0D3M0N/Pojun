// 호스트 도구 상태 점검 API: 로컬 PATH에 있는 침투 도구의 사용 가능 목록을 반환합니다.
// 바이너리 배포의 "시스템에 무엇이 있으면 무엇을 쓸 수 있다"를 명시화——프런트엔드는 시스템 페이지에서 표시,
// agent 측 동일한 데이터가 graph_overview를 통해 주입된다.
package server

import (
	"net/http"
	"os"

	"github.com/chu0119/pojun/hosttools"
)

func (s *Server) toolsInventory(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"tools":       hosttools.Inventory(),
		"summary":     hosttools.Summary(),
		"deploy_mode": deployMode(),
	})
}

// deployMode 현재 배포 형태 힌트: Docker 컨테이너 내 도구 집합 고정, 호스트 바이너리 형태
// 도구는 시스템과 함께 설치/제거됩니다. 탐지 근거: Dockerfile에 기록된 마커 파일.
func deployMode() string {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return "docker"
	}
	return "host"
}
