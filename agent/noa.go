package agent

import (
	"log"
	"path/filepath"

	"github.com/Autumn-27/norma/agentcore"
	"github.com/Autumn-27/norma/noaadapter"
)

// noaWarn returns a diagnostics sink tagging non-fatal noa messages with the
// session, routed through the package logger (agents have no per-instance one).
func noaWarn(session string) func(string) {
	return func(msg string) { log.Printf("[noa] %s: %s", session, msg) }
}

// noa는 norma v0.4.0에서 도입된 「모델 기반 컨텍스트 압축」 메커니즘으로, 플랫폼 실험 기능으로 사용자가
// 시스템 설정의 스위치입니다. 내장 compaction과 상호 배타적입니다: noaadapter.Enable이 유일한 진입점이며, 한 번 연결하면
// 컨텍스트 인계기(Compactor), Compress 도구 및 3단계 상주 프롬프트, Enable을 호출하지 않으면 꺼진 상태
// (내장 compaction은 평소대로 동작한다). 스위치는 각 agent가 주입한 noaEnabledFn이 해석하며, 매 run 읽는다
// 한 번뿐이므로 전환은 이후에 시작되는 run에만 영향을 주며 agent를 다시 빌드할 필요가 없습니다.

// enableNoa는 파서가 활성화되었다고 보고할 때 noa를 opts에 연결한다. archiveRoot는 압축 원문을 영속 저장하는 기본 디렉터리이다
// (전역 workDir을 사용하며, 각 agent는 모두 <workDir>/noa 아래에 통일적으로 위치하고, 작업/의도 디렉터리에 따라 분산되지 않음), sessionID
// 그 아래의 아카이브 하위 디렉터리를 명명한다(전역 고유하므로 같은 기본 디렉터리 내에서는 충돌하지 않는다).
//
// noa는 실험 기능입니다: 연결에 실패해도 실제 작업을 중단해서는 안 됩니다. 오류 발생 시 onWarn으로 보고하고 내장 압축으로 폴백합니다.
// 활성화 성공 시 opts.Compaction을 지워 agentcore가 '두 컨텍스트 관리자가 동시에 설정됨' 경고를 내지 않도록 합니다.
func enableNoa(opts *agentcore.Options, enabled func() bool, archiveRoot, sessionID string, onWarn func(string)) {
	if enabled == nil || !enabled() {
		return
	}
	if opts.OnWarn == nil {
		opts.OnWarn = onWarn
	}
	if err := noaadapter.Enable(opts, noaadapter.Options{
		ArchiveBaseDir: filepath.Join(archiveRoot, "noa"),
		SessionID:      sessionID,
		OnWarn:         onWarn,
	}); err != nil {
		if onWarn != nil {
			onWarn("noa 압축 활성화 실패, 내장 압축으로 폴백:" + err.Error())
		}
		return
	}
	// Compactor가 Compaction을 덮어쓰지만, 둘 다 존재하면 agentcore가 매번 경고합니다; 명시적으로 제거하세요.
	opts.Compaction = nil
}
