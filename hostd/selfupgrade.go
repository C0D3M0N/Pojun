package hostd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chu0119/pojun/selfupdate"
)

// ValidVersionTag는 tag가 허용된 버전 번호 형식인지 보고합니다. 검증 구현은 selfupdate에 두며,
// 「버전 번호로 Release 가져오기」 로직과 함께 두어 두 곳의 규칙이 달라지는 것을 방지합니다.
func ValidVersionTag(tag string) bool { return selfupdate.ValidVersionTag(tag) }

// sanitizeMirrors는 메인 프로그램이 넘긴 미러 접두사 목록을 정리: https 접두사만, 공백 제거, 중복 제거,
// 상한 5개. 미러는 다운로드 경로에만 영향을 주며(내용은 여전히 공식 SHA256SUMS가 보증), 여기서 방지하는 것은
// 형태 악용이며 내용 변조가 아닙니다.
func sanitizeMirrors(in []string) []string {
	out := make([]string, 0, len(in))
	seen := make(map[string]bool, len(in))
	for _, m := range in {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m == "" || !strings.HasPrefix(m, "https://") || seen[m] {
			continue
		}
		if len(m) > 128 {
			continue
		}
		seen[m] = true
		out = append(out, m)
		if len(out) >= 5 {
			break
		}
	}
	return out
}

// UpgradeSelf는 어시스턴트 자신을 지정된 Release 버전으로 교체 설치한다.
//
// 왜 도우미가 직접 해야 하는가: 도우미는 root가 소유한 /usr/local/bin에 설치되어 있고, 메인 서비스는
// ProtectSystem=strict 제한으로 인해 쓸 수 없음.
//
// 왜 '직접 다운로드'이며 '메인 서비스가 건네는 파일 수신'이 아닌가: 메인 서비스는 오직 비즈니스 사용자를 실행하는
// 권한으로 실행되며, 한 번 뚫리면 어시스턴트가 지정한 임의의 바이너리를 설치하게 하는 것은 root 실행 권한을 넘기는 것과 같습니다.
// 여기서는 직접 공식 Release에서 패키지를 받고, 직접 SHA256SUMS로 검증하고, 직접 스모크 테스트하며,
// 주 서비스가 영향을 줄 수 있는 것은 「어떤 배포된 버전을 설치할지」뿐이며, 「무엇을 설치할지」에는 영향을 줄 수 없습니다.
func (s *Server) UpgradeSelf(ctx context.Context, tag, proxy string, mirrors []string) error {
	tag = strings.TrimSpace(tag)
	if !ValidVersionTag(tag) {
		return fmt.Errorf("버전 번호 형식이 잘못됨: %q", tag)
	}
	if s.SelfPath == "" {
		return fmt.Errorf("자신의 경로를 알 수 없어 교체할 수 없습니다")
	}
	dir := filepath.Dir(s.SelfPath)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("대상 디렉터리 %s 준비: %w", dir, err)
	}

	c := selfupdate.NewClient(proxy)
	rel, err := selfupdate.FetchByTag(ctx, c, tag)
	if err != nil {
		return err
	}
	// zip 과 임시 바이너리 모두 대상 디렉터리에 위치합니다: 파일 시스템 간 rename 은 실패하므로,
	// /tmp는 흔히 독립 마운트 지점이다. mirrors는 다운로드 경로에만 영향을 주며, 내용은 여전히 공식에서 제공된다.
	// SHA256SUMS 최후 수단.
	zipPath, err := selfupdate.FetchVerifiedZip(ctx, c, rel, mirrors, dir, nil)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(zipPath) }()

	tmp := filepath.Join(dir, ".pojun-hostd.new")
	defer func() { _ = os.Remove(tmp) }()
	if err := selfupdate.ExtractMember(zipPath, "pojun-hostd", tmp); err != nil {
		return fmt.Errorf("릴리스 패키지에 pojun-hostd가 없습니다: %w", err)
	}
	if err := selfupdate.SmokeTestBinary(tmp, "-version"); err != nil {
		return fmt.Errorf("새 버전은 현재 시스템에서 실행할 수 없습니다: %w", err)
	}
	if err := selfupdate.ReplaceBinary(tmp, s.SelfPath); err != nil {
		return err
	}
	return nil
}
