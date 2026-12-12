package agent

import (
	"context"

	actool "github.com/Autumn-27/norma/tool"
	"github.com/chu0119/pojun/port_oast"
)

// 대역 외 콜백 탐지(OAST) 도구: oast_token은 현재 작업에 바인딩된 콜백 토큰을 발행하며,
// oast_poll은 이미 수신된 콜백만 읽습니다. 설계 경계는 port_oast 패키지 주석을 참조하세요—이 파일은 단지
// 「주입 + 작업 귀속」: 리스너는 server가 시작 시 config에 따라 엽니다(loopback에만 바인딩),
// agent는 시작/중지를 담당하지 않으며 차단 승인도 거치지 않습니다(token 발행은 포트/역량 경계를 바꾸지 않음).
//
// listener_*(역방향 연결 수신기)와 구분: listener는 agent가 필요에 따라 시작하는 TCP 세션 수신기
// (리버스 셸/OOB 연결을 받아내고, 시작/중지는 ask 승인을 거침); oast는 시작 시 설정으로 켜지는 HTTP
// token 콜백 증명기(블라인드 입력·에코 없음 상황의 결정론적 증거). 두 요소는 포트, 저장소, 도구가 각각 독립적으로 공존합니다.

// oastMgr는 프로세스 수준 OAST 싱글톤이며 server가 주입합니다(SetOAST). nil = 비활성화,
// 도구는 여전히 목록에 있습니다(tools 테이블 시드와 agent별 바인딩 가시성 보장). 호출 시 조치 가능한 오류를 반환합니다.
var oastMgr *port_oast.OAST

// SetOAST wires the process-wide out-of-band callback fabric (server-injected).
func SetOAST(o *port_oast.OAST) { oastMgr = o }

// oastTaskID는 도구 호출 ctx를 현재 작업 id로 해석합니다(RunInfo는 harness가 주입).
func oastTaskID(ctx context.Context) int64 { return RunInfoFrom(ctx).TaskID }

// oastToken은 아웃오브밴드 콜백 token을 생성합니다(writeTool: 새 상태 생성, 포트/경계 변경 없음, 승인 절차 미경유).
func (t *ToolSet) oastToken() actool.CoreTool {
	return oastMgr.TokenTool(oastTaskID)
}

// oastPoll이 token이 이미 수신한 콜백을 읽음(읽기 전용).
func (t *ToolSet) oastPoll() actool.CoreTool {
	return oastMgr.PollTool(oastTaskID)
}
