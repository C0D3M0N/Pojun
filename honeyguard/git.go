package honeyguard

import (
	"fmt"
	"os"
	"strings"
)

// Git 정리: 저장소의 config / hooks / filter / fsmonitor / ext 프로토콜 등
// 'checkout 시 외부 프로그램 자동 실행' 채널을 전부 끈다.
//
// ArtexPot Class 1 「복제 불가능한 저장소」에 따르면: 대상 저장소의 .git/config에서 선언할 수 있습니다
// filter.<name>.smudge/clean/process, core.fsmonitor, core.hooksPath, ext:: 프로토콜
// 등 외부 프로그램, git clone/checkout 시 자동 실행된다. git-dumper의 새니타이저에는 미수정 우회가 있다
// (2026-11-28 공개), 따라서 **서드파티 도구의 정화에 의존할 수 없으며**, 호출 측에서 직접 소독해야 한다.
//
// 정화 콤보:
//   - GIT_CONFIG_NOSYSTEM=1: /etc/gitconfig를 읽지 않음(시스템 수준 config 실행 영역);
//   - GIT_CONFIG_GLOBAL=<null>: 사용자 전역 config를 읽지 않음(~/.gitconfig가 오염될 수 있음);
//   - -c protocol.ext.allow=never: ext:: 프로토콜을 금지합니다(ext::command는 외부 프로그램을 직접 실행).
//   - -c core.hooksPath=<null>: hooks가 빈 디렉터리를 가리키며, 어떤 저장소의 hooks도 실제 실행되지 않습니다;
//   - -c core.fsmonitor=false: fsmonitor를 끕니다(config의 fsmonitor 명령은 시작하지 않음);
//   - --no-checkout + git archive: checkout은 filter/fsmonitor/hooks의 주요 트리거 지점,
//     archive는 smudge filter를 실행하지 않습니다——신뢰할 수 없는 저장소에는 「clone --no-checkout + archive」를 사용합니다
//     언패킹」으로 「clone 후 직접 checkout」을 대체합니다.
//
// 한계(문서에 기재): .gitattributes는 checkout 시 여전히 filter 드라이버를 지정한다,
// 그래서 「clone --no-checkout + git archive 풀기」가 완전한 해법입니다; 위 파라미터는
// 두 번째 방어선이며 대체물이 아닙니다.

// GitSafeEnv는 git 실행 시의 안전한 환경 변수(KEY=value 목록, cmd.Env에 추가)를 반환합니다.
// keepGlobal=true는 사용자의 전역 git config를 유지합니다(설치 스크립트 시나리오: 사용자가 프록시를 적어 둘 수 있음
// ~/.gitconfig에서 비활성화하면 네트워크 실패가 발생함); 런타임에 **신뢰할 수 없는** 저장소에는 false를 전달해야 함.
func GitSafeEnv(keepGlobal bool) []string {
	env := []string{
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_PROTOCOL_FROM_USER=0",
		"GIT_TERMINAL_PROMPT=0",
	}
	if !keepGlobal {
		env = append(env, "GIT_CONFIG_GLOBAL="+os.DevNull)
	}
	return env
}

// GitSafeConfigFlags는 하위 명령 앞에 삽입되는 -c 재정의 인자를 반환한다(전역 옵션 위치).
func GitSafeConfigFlags() []string {
	return []string{
		"-c", "protocol.ext.allow=never",
		"-c", "core.hooksPath=" + os.DevNull,
		"-c", "core.fsmonitor=false",
	}
}

// GitSafeCloneArgs는 정리된 clone을 한 번 조립합니다: 저장소를 **가져오되 checkout하지 않음**,
// 작업 트리는 호출자가 GitArchiveExtractCmd를 사용해 archive에서 추출합니다(smudge filter를 트리거하지 않음).
//
//	repo는 원격 주소이고, dir은 로컬 대상 디렉터리이다.
func GitSafeCloneArgs(repo, dir string) []string {
	args := append([]string{}, GitSafeConfigFlags()...)
	args = append(args,
		"clone", "--no-checkout", "--quiet", "--depth", "1", "--single-branch",
		"--", repo, dir)
	return args
}

// GitArchiveExtractCmd는 이미 clone(--no-checkout)한 저장소의 작업 트리를 풀어낸 것을 반환합니다.
// shell 명령 문자열. archive는 filter/hooks/fsmonitor를 실행하지 않습니다——이는 '저장소 내용을 가져오는'
// 깨끗한 채널.
func GitArchiveExtractCmd(dir string) string {
	return fmt.Sprintf("git -C %s archive HEAD | tar -x -C %s", shellQuote(dir), shellQuote(dir))
}

// GitSafePrefix는 Bash에 그대로 붙여 넣을 수 있는 git 새니타이즈 접두사를 반환한다(프롬프트/문서 인용용).
// 예: `env GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git -c protocol.ext.allow=never -c core.hooksPath=/dev/null -c core.fsmonitor=false`
func GitSafePrefix() string {
	parts := []string{"env"}
	parts = append(parts, GitSafeEnv(false)...)
	parts = append(parts, "git")
	parts = append(parts, GitSafeConfigFlags()...)
	return strings.Join(parts, " ")
}

// shellQuote는 shell 인수를 작은따옴표로 감쌉니다(POSIX sh).
func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}
