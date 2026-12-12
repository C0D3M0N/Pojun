package selfupdate

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"runtime"
	"strings"
	"time"
)

// sumsAsset은 release.yml이 생성한 체크섬 목록으로, Release의 모든 zip을 포함합니다.
const sumsAsset = "SHA256SUMS"

// maxBinarySize는 압축 해제된 바이너리 크기를 제한하여, 비정상 zip이 디스크를 가득 채우는 것을 방지한다.
const maxBinarySize = 512 << 20 // 512 MiB

// Phase는 업그레이드 과정의 단계이며, SSE 이벤트의 phase 필드로 직접 사용됩니다.
type Phase string

const (
	PhaseIdle     Phase = "idle"
	PhaseDownload Phase = "downloading"
	PhaseVerify   Phase = "verifying"
	PhaseExtract  Phase = "extracting"
	PhaseStaged   Phase = "staged"
	PhaseFailed   Phase = "failed"
)

// Progress는 호출자가 제공하며, 진행률을 프런트엔드로 푸시하는 데 사용된다. pct는 다운로드 단계에서만 의미가 있다(0-100),
// 나머지 단계는 -1을 전달합니다.
type Progress func(ph Phase, pct int, msg string)

// Stage는 지정된 Release의 현재 플랫폼 배포 패키지를 다운로드하고, 검증 후 새 바이너리를 pojun.new로 임시 저장합니다.
//
// 전체 zip을 사용하고 생 바이너리는 쓰지 않습니다. 이유는 두 가지입니다: 기존 Release의 SHA256SUMS는 원래
// zip만 덮어쓰면 되고, zip 방식을 쓰면 CI를 수정할 필요가 없으며, 이미 배포된 이전 버전과도 호환됩니다; zip 안에는 여전히 함께 들어 있습니다
// skills/, 향후 내장 skill 동기화를 위한 여지를 남겼습니다. 대가는 skills의 몇백 KB를 더 다운로드하는 것뿐입니다.
//
// mirrors는 미러 접두사 후보입니다(비어 있으면 순수 공식). zip은 정상 미러 우선 후보 순환을 사용합니다,
// SHA256SUMS는 항상 공식 경로를 사용합니다. 함수가 반환되면 임시 저장이 완료된 것이며, 호출자는 이후 정상 종료하고
// ExitRestart 종료.
func Stage(ctx context.Context, c *http.Client, rel *Release, mirrors []string, currentVersion string, prog Progress) error {
	if prog == nil {
		prog = func(Phase, int, string) {}
	}
	p, err := ResolvePaths()
	if err != nil {
		return err
	}
	if err := checkWritable(p.Dir); err != nil {
		return err
	}

	binPath := p.New + ".part"
	defer func() { _ = os.Remove(binPath) }()

	// 다운로드 및 검증은 공유 구현(bundle.go)을 사용: 동반 바이너리 pojun-hostd의 자체 교체에 사용하는 것은
	// 동일한 로직으로, 양쪽에 각각 작성해 언젠가 한쪽에서 검증이 누락되는 일을 피합니다.
	// 임시 파일은 프로그램 디렉터리에 생성되어 마지막 rename이 동일 파일 시스템 내 원자적 작업임을 보장합니다.
	zipPath, err := FetchVerifiedZip(ctx, c, rel, mirrors, p.Dir, prog)
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(zipPath) }()

	prog(PhaseExtract, -1, "압축 해제 및 스모크 테스트…")
	if err := extractBinary(zipPath, binPath); err != nil {
		return err
	}
	if err := smokeTest(binPath); err != nil {
		return fmt.Errorf("새 버전은 현재 시스템에서 실행할 수 없습니다: %w", err)
	}

	// 스테이징 파일 자체의 sha256을 별도로 한 부 저장: 다음 시작 시 교체 전에 한 번 더 검증해야 함,
	// 스테이징 후 재시작 전까지의 기간에 파일이 변경되거나 손상되는 것을 방지한다.
	binSum, err := fileSHA256(binPath)
	if err != nil {
		return fmt.Errorf("새 바이너리 체크섬 계산: %w", err)
	}
	if err := os.WriteFile(p.Sum, []byte(binSum), 0o644); err != nil {
		return fmt.Errorf("체크섬 쓰기: %w", err)
	}
	if err := os.Rename(binPath, p.New); err != nil {
		_ = os.Remove(p.Sum)
		return fmt.Errorf("새 버전 임시 저장: %w", err)
	}

	if err := writeMarker(p.Marker, marker{
		From:     currentVersion,
		To:       strings.TrimPrefix(rel.TagName, "v"),
		StagedAt: time.Now().Unix(),
	}); err != nil {
		// 표시는 자동 롤백 기능에만 영향을 미치고, 스테이징된 파일 자체는 이미 제자리에 있으므로 이 때문에 업그레이드가 중단되지는 않습니다.
		prog(PhaseStaged, -1, "경고: 업그레이드 표시를 쓰지 못했습니다. 이번 업그레이드에는 자동 롤백 보호가 없습니다")
	}

	prog(PhaseStaged, 100, "새 버전이 준비되었습니다. 재시작 중…")
	return nil
}

// fetchSums는 SHA256SUMS를 다운로드하고 파싱하여 파일명 → 16진수 다이제스트를 반환합니다.
func fetchSums(ctx context.Context, c *http.Client, rel *Release) (map[string]string, error) {
	asset, ok := rel.FindAsset(sumsAsset)
	if !ok {
		return nil, fmt.Errorf("이 Release에는 %s가 없어 무결성을 검증할 수 없으므로 업그레이드를 거부합니다", sumsAsset)
	}
	body, err := get(ctx, c, asset.URL)
	if err != nil {
		return nil, fmt.Errorf("다운로드 %s: %w", sumsAsset, err)
	}
	defer body.Close()

	raw, err := io.ReadAll(io.LimitReader(body, 1<<20))
	if err != nil {
		return nil, fmt.Errorf("읽기 %s: %w", sumsAsset, err)
	}
	out := parseSums(string(raw))
	if len(out) == 0 {
		return nil, fmt.Errorf("%s 내용이 비어 있거나 형식을 인식할 수 없습니다", sumsAsset)
	}
	return out, nil
}

// parseSums는 sha256sum 스타일 목록을 파싱하여 파일 이름 → 16진수 다이제스트를 반환합니다.
//
// 첫 번째 필드가 64자리 16진수여야만 수집한다. '정확히 두 필드'만으로 판단하는 것은 충분하지 않다—
// 두 단어로 된 설명 문구가 어느 한 줄에 있어도 유효 항목으로 처리되어 쓰레기 값이 요약 테이블에 들어갑니다,
// 실제 자산이 오히려 잘못된 요약에 매칭될 수 있습니다.
func parseSums(raw string) map[string]string {
	out := map[string]string{}
	for line := range strings.Lines(raw) {
		// 형식은 "<sha256>  <filename>"입니다(sha256sum은 공백 두 개 사용; shasum의 바이너리
		// 모드는 파일 이름에 * 접두사를 추가합니다).
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) != 2 || !isHexSHA256(fields[0]) {
			continue
		}
		name := strings.TrimPrefix(fields[1], "*")
		if name == "" {
			continue
		}
		out[name] = strings.ToLower(fields[0])
	}
	return out
}

func isHexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'f', c >= 'A' && c <= 'F':
		default:
			return false
		}
	}
	return true
}

// download는 자산을 dst에 기록하며(이어받기 + 다중 후보 순환 + 백오프 재시도), 전체 파일을 반환합니다
// SHA256. urls[0]은 공식 주소이며, 그 뒤는 헬스 상태를 확인하는 미러 접두사입니다(mirror.go 참조).
func download(ctx context.Context, c *http.Client, urls []string, a Asset, dst string, prog Progress) (string, error) {
	return downloadResilient(ctx, c, urls, dst, a.Size, prog, a.Name)
}

// get은 화이트리스트 제약을 받는 GET을 시작합니다(작은 파일: 네트워크성 실패는 백오프 재시도 3회), 응답 본문을 반환합니다.
func get(ctx context.Context, c *http.Client, rawURL string) (io.ReadCloser, error) {
	return getWithRetry(ctx, c, rawURL)
}

// extractBinary는 릴리스 패키지에서 pojun 실행 파일을 추출합니다.
//
// 패키지 내부 구조는 pojun-<버전>-<os>-<arch>/pojun이지만, 여기서는 전체를 조립하지 않고 **기본 이름**으로 매칭합니다.
// 경로: 버전 번호가 패키지명에 한 번 나타나고, 한 글자만 틀려도 업그레이드 전체가 실패하므로 베이스 이름으로 찾는 것이 변경에 더 강하다.
func extractBinary(zipPath, dst string) error {
	want := "pojun"
	if runtime.GOOS == "windows" {
		want = "pojun.exe"
	}
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("릴리스 패키지 열기: %w", err)
	}
	defer zr.Close()

	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() || !strings.EqualFold(path.Base(entry.Name), want) {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("읽기 %s: %w", entry.Name, err)
		}
		defer rc.Close()

		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return fmt.Errorf("새 바이너리 작성: %w", err)
		}
		defer f.Close()

		n, err := io.Copy(f, io.LimitReader(rc, maxBinarySize+1))
		if err != nil {
			return fmt.Errorf("압축 해제 %s: %w", entry.Name, err)
		}
		if n > maxBinarySize {
			return fmt.Errorf("배포 패키지 내 실행 파일이 %s를 초과하여 압축 해제를 거부함", humanSize(maxBinarySize))
		}
		if n == 0 {
			return fmt.Errorf("배포 패키지 내의 %s는 빈 파일입니다", want)
		}
		return f.Sync()
	}
	return fmt.Errorf("릴리스 패키지에서 %s을(를) 찾지 못했습니다", want)
}

// checkWritable은 디렉터리가 쓰기 가능한지 미리 확인합니다. 이 단계가 없으면 비 root로 실행하거나 바이너리가 시스템에 놓인 경우
// 디렉터리일 때는 수십 MB 다운로드를 마친 뒤 교체 설치하는 순간에야 실패합니다.
func checkWritable(dir string) error {
	probe, err := os.CreateTemp(dir, ".pojun-update-probe-*")
	if err != nil {
		return fmt.Errorf("프로그램 디렉터리 %s에 쓸 수 없어 자동 업데이트할 수 없습니다(권한을 확인하거나 수동 업그레이드를 사용하세요): %w", dir, err)
	}
	name := probe.Name()
	_ = probe.Close()
	_ = os.Remove(name)
	return nil
}

// humanSize는 바이트 수를 사람이 읽기 쉬운 형식으로 변환한다(진행 문구와 오류 메시지에서 공용).
func humanSize(n int64) string {
	const unit = 1024
	if n < unit {
		return fmt.Sprintf("%d B", n)
	}
	div, exp := int64(unit), 0
	for v := n / unit; v >= unit; v /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.1f %cB", float64(n)/float64(div), "KMGT"[exp])
}

func short(sum string) string {
	if len(sum) > 12 {
		return sum[:12] + "…"
	}
	return sum
}
