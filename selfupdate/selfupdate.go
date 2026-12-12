// Package selfupdate implements POJUN의 페이지 원클릭 업데이트: GitHub Release에서 새 버전 가져오기
// 바이너리, 검증, 스테이징 후 다음 시작 시 원자적으로 교체합니다.
//
// 전체 분업(start.sh / start.bat 참조):
//
//	시작 스크립트  = 단순 가디언 루프로, "프로세스 종료 후 종료 코드에 따라 재기동할지 결정"만 담당
//	이 패키지      = 모든 오류 발생이 쉬운 로직(다운로드 / SHA256 검증 / 스모크 / 교체 / 실패 롤백)
//
// 교체 작업을 스크립트가 아니라 Go에 둔 이유는 sha256 검증과 스모크 테스트가 sh와 bat에서
// 두 벌을 작성해야 합니다(sha256sum / shasum / certutil). 그런데 바로 이 부분이 가장 오류가 나면 안 되는 고리입니다 — 하나를 교체하면
// 실행할 수 없는 바이너리를 데몬이 충실히 계속 재시작하고, 사용자는 장비에 들어가 수동으로만 구제할 수 있다.
//
// 한 번의 전체 업그레이드는 세 번의 프로세스 시작을 거칩니다:
//
//	① 구버전 server가 /api/update/apply 수신 → 다운로드 검증 → pojun.new 임시 저장 → exit 75
//	② 스크립트가 구버전을 다시 실행 → Bootstrap이 pojun.new 발견 → 검증+스모크 → 교체 설치 → exit 75
//	③ 스크립트가 다시 기동되며, 이때는 이미 새 버전 → Bootstrap이 시도 1회 기록 → 시작 성공 후 마커 제거
//
// 어느 한 단계라도 실패하면 구버전으로 되돌린다: ② 검증에 실패하면 임시 파일을 지우고 구버전을 계속 실행한다; ③ 연속 3회를 버티지 못하면
// 클리어 마커(시작하지 못하면 크래시)이면 자동으로 pojun.old를 되돌려 놓습니다.
package selfupdate

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
)

// ExitRestart는 "데몬이 나를 다시 띄워 주세요"라는 의미의 종료 코드(EX_TEMPFAIL)입니다. 시작 스크립트가 이를 보면
// 즉시 다시 실행하며, 크래시 백오프에 포함하지 않습니다. 0은 사용자가 정상 중지한 것(스크립트가 루프 종료)을 의미하고, 나머지는 모두 크래시로 간주합니다.
const ExitRestart = 75

// maxAttempts는 교체 설치 후 허용되는 시작 시도 횟수입니다. 새 버전은 매번 시작할 때 카운트를 +1 하며, 살아남으면
// settleDelay는 표시를 지웁니다. maxAttempts번 연속 크래시하면 새 버전이 아예 시작되지 않는 것이므로 자동 롤백합니다.
const maxAttempts = 3

// Paths는 한 번의 업그레이드와 관련된 모든 파일이며, 모두 **실행 파일이 있는 디렉터리** 아래에 둡니다.
// 의도적으로 CWD 미사용: 서비스화 실행 시 작업 디렉터리는 / 또는 임의 경로일 수 있어 CWD를 쓰면 임시 보관 파일이 떨어짐
// 다른 곳에서는 교체 로직이 곧바로 무효화됨.
type Paths struct {
	Dir     string // 실행 파일이 있는 디렉터리
	Current string // 현재 실행 중인 바이너리        pojun      / pojun.exe
	New     string // 임시 저장된 새 버전            pojun.new  / pojun.new.exe
	Sum     string // 새 버전의 sha256(hex)  pojun.new.sha256 / pojun.new.exe.sha256
	Old     string // 교체 전 백업된 이전 버전      pojun.old  / pojun.old.exe
	Marker  string // 업그레이드 상태 표시            pojun.upgrade.json
}

// ResolvePaths는 현재 실행 파일을 기준으로 모든 업그레이드 경로를 도출합니다.
//
// Windows에서 .new/.old에도 .exe 접미사가 있어야 하며, 그렇지 않으면 스모크 테스트와 교체 후 실행이 모두 실패합니다,
// 그래서 먼저 접미사를 떼어낸 뒤 붙여야 두 플랫폼의 명명이 대칭을 이룹니다.
func ResolvePaths() (Paths, error) {
	exe, err := os.Executable()
	if err != nil {
		return Paths{}, fmt.Errorf("실행 파일 위치 확인: %w", err)
	}
	if resolved, err := filepath.EvalSymlinks(exe); err == nil {
		exe = resolved
	}
	dir := filepath.Dir(exe)
	name := filepath.Base(exe)
	ext := filepath.Ext(name) // Windows에서는 ".exe"이고 Unix에서는 보통 비어 있습니다.
	stem := strings.TrimSuffix(name, ext)

	join := func(suffix string) string { return filepath.Join(dir, stem+suffix+ext) }
	return Paths{
		Dir:     dir,
		Current: exe,
		New:     join(".new"),
		Sum:     join(".new") + ".sha256",
		Old:     join(".old"),
		Marker:  filepath.Join(dir, stem+".upgrade.json"),
	}, nil
}

// marker는 한 번의 교체 진행 상황을 기록하며, 새 버전이 시작되지 않을 때 자동 롤백을 트리거하는 데 사용됩니다.
type marker struct {
	From     string `json:"from"`     // 업그레이드 전 버전
	To       string `json:"to"`       // 대상 버전
	Attempts int    `json:"attempts"` // 교체 후 시작을 시도한 횟수
	StagedAt int64  `json:"staged_at"`
}

func readMarker(path string) (marker, bool) {
	b, err := os.ReadFile(path)
	if err != nil {
		return marker{}, false
	}
	var m marker
	if json.Unmarshal(b, &m) != nil {
		return marker{}, false
	}
	return m, true
}

func writeMarker(path string, m marker) error {
	b, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, b, 0o644)
}

// cleanStaged는 스테이징된 항목을 지웁니다. 교체 성공, 검증 실패, 사용자 취소 모두 이 경로를 거치므로 남은
// pojun.new는 다음 시작 시 다시 시도된다.
func cleanStaged(p Paths) {
	_ = os.Remove(p.New)
	_ = os.Remove(p.Sum)
}

// versionTagRe는 순수한 3단계 버전 번호만 허용합니다(v 접두사 가능).
var versionTagRe = regexp.MustCompile(`^v?\d+\.\d+\.\d+$`)

// ValidVersionTag는 문자열이 허용되는 버전 번호 형식인지 보고합니다. hostd의 /self-upgrade에서 이를 사용합니다
// 입력 파라미터 검증을 수행하세요——그 파라미터는 결국 GitHub API의 URL에 이어 붙으므로 형태를 좁혀야 합니다.
// 의도적으로 **TrimSpace를 수행하지 않음**: 공백이 있는 입력은 바로 거부하고, 조용히 교정한 뒤 사용하지 않습니다.
func ValidVersionTag(s string) bool { return versionTagRe.MatchString(s) }

// CompareVersions는 두 버전 번호를 비교하여 -1/0/1(a<b / a==b / a>b)을 반환합니다.
// ok=false는 최소 한쪽이 비교 가능한 버전 번호가 아님을 나타냅니다(예: 로컬 개발 빌드의 "dev" 또는
// git describe가 생성한 "0.3.7-2-gabc1234-dirty"), 이때 호출자는 원클릭 업데이트를 비활성화해야 합니다,
// 그렇지 않으면 개발 중인 빌드를 정식 버전으로 "업그레이드"하여 커밋되지 않은 변경 사항을 덮어씁니다.
func CompareVersions(a, b string) (int, bool) {
	av, aok := parseVersion(a)
	bv, bok := parseVersion(b)
	if !aok || !bok {
		return 0, false
	}
	for i := range 3 {
		if av[i] != bv[i] {
			if av[i] < bv[i] {
				return -1, true
			}
			return 1, true
		}
	}
	return 0, true
}

// parseVersion은 "v0.3.7" / "0.3.7" 형식의 버전을 [3]int로 파싱합니다.
//
// 순수한 3단 형식만 허용: build.sh는 비-tag 빌드에서 git describe로 생성
// "0.3.7-2-gabc1234" 같은 접미사가 붙은 버전은 비교 불가로 판정되어야 하며, ...로 취급되어서는 안 됩니다
// 0.3.7 —— 그렇지 않으면 개발 빌드가 "최신"으로 오판되거나 정식 버전으로 덮어씌워짐.
func parseVersion(s string) ([3]int, bool) {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "v")
	// Local Korean builds carry a "-ko" suffix (e.g. 0.4.133-ko). They are
	// based on the same upstream tag, so compare the base semantic version.
	// Other git-describe suffixes (0.3.7-2-gabc, -dirty) stay non-comparable.
	s = strings.TrimSuffix(s, "-ko")
	if s == "" {
		return [3]int{}, false
	}
	parts := strings.Split(s, ".")
	if len(parts) != 3 {
		return [3]int{}, false
	}
	var out [3]int
	for i, p := range parts {
		n, err := strconv.Atoi(p)
		if err != nil || n < 0 {
			return [3]int{}, false
		}
		out[i] = n
	}
	return out, true
}

// InDocker는 프로세스가 컨테이너 안에서 실행 중인지 보고합니다. Docker에서 재설치는 컨테이너의 쓰기 가능 계층에 기록됩니다,
// `docker compose up -d`로 컨테이너를 재생성하면 이미지에 포함된 버전으로 되돌아간다——이는 예상된 동작이다
// (그때 사용자는 원래 새 이미지를 받고 있었음), 하지만 프런트엔드는 이를 근거로 상황을 명확히 설명할 수 있어야 함.
func InDocker() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	b, err := os.ReadFile("/proc/1/cgroup")
	if err != nil {
		return false
	}
	s := string(b)
	return strings.Contains(s, "docker") || strings.Contains(s, "containerd")
}
