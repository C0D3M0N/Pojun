package selfupdate

import (
	"archive/zip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// 이 파일은 "릴리스 패키지 다운로드 및 검증 / 패키지에서 특정 파일 추출" 두 가지 원자적 작업을 제공한다.
//
// 분리한 이유는 **동반 바이너리**(pojun-hostd)가 동일한 보안 검증을 재사용하게 하기 위함입니다: 이는 root로 상주하며,
// /usr/local/bin에 설치되어 있으며, 주 서비스는 기록할 수 없고 자체적으로만 교체 설치할 수 있습니다; 만약 별도로 다운로드 검증을 작성한다면
// 로직상 양쪽 중 한쪽에는 머지않아 검증 누락이 생깁니다.
//
// 검증 체인은 메인 프로그램과 완전히 동일: Release 자산명 → SHA256SUMS에 수록된 다이제스트 → 실계산 다이제스트 대조.

// FetchVerifiedZip은 rel에 해당하는 현재 플랫폼/아키텍처 릴리스 패키지를 다운로드하고 SHA256SUMS로 검증한 뒤 반환
// 로컬 경로. 호출자가 반환된 파일 삭제를 담당한다.
//
// mirrors는 미러 접두사 후보(비어 있을 수 있음): zip 자산은 「정상 미러 우선 + 공식 폴백」 후보를 사용
// 순환 및 이어받기 지원; SHA256SUMS는 항상 공식 소스에서 가져옴(무결성 앵커는 미러를 거치지 않으며, 미러가 제공한
// zip은 공식 다이제스트를 통과해야 하며, 그렇지 않으면 디스크 기록을 거부).
//
// 파일은 dir 아래에 두고 /tmp에는 두지 않습니다: /tmp는 흔히 별도 마운트 지점이어서 장치 간 rename이 실패합니다.
// 다운로드가 중단되면 .part가 유지되고 다음 업그레이드 때 중단 지점부터 계속합니다. SHA256이 일치하지 않을 때(내용 손상)만
// 그제서야 삭제합니다. 이어받기로는 이미 손상된 바이트를 복구할 수 없기 때문입니다.
func FetchVerifiedZip(ctx context.Context, c *http.Client, rel *Release, mirrors []string, dir string, prog Progress) (string, error) {
	if rel == nil {
		return "", fmt.Errorf("Release 정보 누락")
	}
	if prog == nil {
		prog = func(Phase, int, string) {}
	}
	name := AssetName(rel.TagName, runtime.GOOS, runtime.GOARCH)
	asset, ok := rel.FindAsset(name)
	if !ok {
		return "", fmt.Errorf("이 버전은 %s/%s 릴리스 패키지를 제공하지 않습니다(%s 누락)", runtime.GOOS, runtime.GOARCH, name)
	}

	prog(PhaseDownload, 0, "체크섬 목록 가져오는 중…")
	sums, err := fetchSums(ctx, c, rel)
	if err != nil {
		return "", err
	}
	want, ok := sums[name]
	if !ok {
		return "", fmt.Errorf("%s에 %s이(가) 등록되지 않아 검증되지 않은 바이너리 설치를 거부합니다", sumsAsset, name)
	}

	zipPath := filepath.Join(dir, name+".part")
	urls := assetURLCandidates(ctx, c, mirrors, asset)
	prog(PhaseDownload, 0, fmt.Sprintf("%s 다운로드 중(%s)…", name, humanSize(asset.Size)))
	got, err := download(ctx, c, urls, asset, zipPath, prog)
	if err != nil {
		// 이어받기: 네트워크 계열 실패(길이 불일치 포함)는 예외 없이 .part를 보존하며, 다음 업그레이드는
		// 수신된 바이트는 계속 진행; 아래 SHA256 검증을 통과하지 못할 때만(내용 손상, 이어받기 무의미)
		// 비로소 삭제한다.
		return "", err
	}

	prog(PhaseVerify, -1, "SHA256 검증 중…")
	if !strings.EqualFold(got, want) {
		_ = os.Remove(zipPath)
		return "", fmt.Errorf("SHA256 불일치: 예상 %s, 실제 %s (다운로드 손상 또는 변조됨)", short(want), short(got))
	}
	return zipPath, nil
}

// ExtractMember는 릴리스 패키지에서 **기본 이름**이 baseName인 파일을 꺼내 dst에 씁니다(0755).
//
// 전체 경로를 조합하지 않고 베이스 이름으로 매칭합니다: 패키지 내 디렉터리 이름에 버전 번호가 붙어 있어 한 글자만 틀려도 전체가 실패합니다;
// 베이스 이름으로 찾는 방식이 수정에 더 견고하고, 패키지 내 불필요한 계층의 영향도 받지 않습니다.
func ExtractMember(zipPath, baseName, dst string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("릴리스 패키지 열기: %w", err)
	}
	defer zr.Close()

	for _, entry := range zr.File {
		if entry.FileInfo().IsDir() || !strings.EqualFold(path.Base(entry.Name), baseName) {
			continue
		}
		rc, err := entry.Open()
		if err != nil {
			return fmt.Errorf("읽기 %s: %w", entry.Name, err)
		}
		defer rc.Close()

		f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return fmt.Errorf("%s 쓰기: %w", baseName, err)
		}
		defer f.Close()

		n, err := io.Copy(f, io.LimitReader(rc, maxBinarySize+1))
		if err != nil {
			return fmt.Errorf("압축 해제 %s: %w", entry.Name, err)
		}
		if n > maxBinarySize {
			return fmt.Errorf("배포 패키지 내 %s이(가) %s을(를) 초과하여 압축 해제를 거부합니다", baseName, humanSize(maxBinarySize))
		}
		if n == 0 {
			return fmt.Errorf("배포 패키지 내의 %s는 빈 파일입니다", baseName)
		}
		return f.Sync()
	}
	return fmt.Errorf("릴리스 패키지에서 %s을(를) 찾지 못했습니다", baseName)
}

// ReplaceBinary는 newPath를 target에 원자적으로 설치한다(이전 버전은 target+".prev"로 보존).
//
// 동반 바이너리의 자체 교체에 사용됩니다: 같은 디렉터리에서 rename은 원자적이며, 이전 버전을 남겨 두면 설치 후 시작되지 않을 때 수동으로 롤백할 수 있습니다.
func ReplaceBinary(newPath, target string) error {
	prev := target + ".prev"
	_ = os.Remove(prev)
	if _, err := os.Stat(target); err == nil {
		if err := os.Rename(target, prev); err != nil {
			return fmt.Errorf("현재 버전 백업: %w", err)
		}
	}
	if err := os.Rename(newPath, target); err != nil {
		// 설치할 수 없으면 이전 것을 다시 넣으세요. 그렇지 않으면 다음 재시작 때 실행 파일이 없습니다.
		if rerr := os.Rename(prev, target); rerr != nil {
			return fmt.Errorf("새 버전 설치 실패(%v), 이전 버전 복구도 실패: %w", err, rerr)
		}
		return fmt.Errorf("새 버전 탑재: %w", err)
	}
	_ = os.Chmod(target, 0o755)
	return nil
}

// SmokeTestBinary는 -h로 바이너리를 실행해 현재 시스템에서 실제로 실행 가능한지 확인합니다.
// 다운로드 잘림, 아키텍처 선택 오류(exec format error), 동적 라이브러리 누락 같은 문제를 차단합니다.
func SmokeTestBinary(bin string, args ...string) error {
	if len(args) == 0 {
		args = []string{"-h"}
	}
	return smokeTestWithArgs(bin, args)
}

// SmokeTestBinary 에서 재사용하는 타임아웃 상수입니다.
const smokeTimeout = 30 * time.Second

// smokeTestWithArgs는 스모크 테스트 구현으로, 호출자가 프로브 매개변수를 지정할 수 있습니다
// (pojun은 -h 사용; pojun-hostd는 -version 사용, -h도 exit 0이지만 출력이 더 짧기 때문).
func smokeTestWithArgs(bin string, args []string) error {
	if err := os.Chmod(bin, 0o755); err != nil {
		return fmt.Errorf("실행 권한 부여: %w", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), smokeTimeout)
	defer cancel()

	cmd := exec.CommandContext(ctx, bin, args...)
	cmd.Env = append(os.Environ(), smokeEnv+"=1")
	out, err := cmd.CombinedOutput()
	if ctx.Err() != nil {
		return fmt.Errorf("스모크 테스트 시간 초과(새 바이너리 무응답)")
	}
	if err != nil {
		snippet := strings.TrimSpace(string(out))
		if len(snippet) > 300 {
			snippet = snippet[:300] + "…"
		}
		return fmt.Errorf("스모크 테스트 실패: %v: %s", err, snippet)
	}
	return nil
}
