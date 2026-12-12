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

// 本文件提供"下载并校验发布包 / 从包里取出某个文件"两个原子操作。
//
// 拆出来是为了让**伴随二进制**（pojun-hostd）复用同一套安全校验：它由 root 常驻、
// 装在 /usr/local/bin，主服务写不进去，只能由它自己换装；如果它另写一份下载校验
// 逻辑，两边迟早会出现一处漏校验的情况。
//
// 校验链与主程序完全一致：Release 资产名 → SHA256SUMS 收录的摘要 → 实算摘要比对。

// FetchVerifiedZip 下载 rel 对应当前平台/架构的发布包，按 SHA256SUMS 校验后返回
// 本地路径。调用方负责删除返回的文件。
//
// mirrors 是镜像前缀候选（可空）：zip 资产走「健康镜像优先 + 官方兜底」的候选
// 轮换并支持断点续传；SHA256SUMS 恒走官方源（完整性锚点不经过镜像，镜像给的
// zip 必须能通过官方摘要，否则拒绝落盘）。
//
// 文件落在 dir 下而不是 /tmp：/tmp 常常是独立挂载点，跨设备 rename 会失败。
// 下载中断时 .part 保留，下次升级从断点继续；只有 SHA256 不匹配（内容损坏）
// 才删除，因为续传无法修复已损坏的字节。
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
		// 断点续传：网络类失败（含长度不符）一律保留 .part，下一次升级从
		// 已收字节继续；只有下方 SHA256 校验不过（内容损坏，续传无意义）
		// 才删除。
		return "", err
	}

	prog(PhaseVerify, -1, "SHA256 검증 중…")
	if !strings.EqualFold(got, want) {
		_ = os.Remove(zipPath)
		return "", fmt.Errorf("SHA256 불일치: 예상 %s, 실제 %s (다운로드 손상 또는 변조됨)", short(want), short(got))
	}
	return zipPath, nil
}

// ExtractMember 从发布包里取出**基名**为 baseName 的文件写到 dst（0755）。
//
// 按基名匹配而不是拼完整路径：包内目录名带版本号，拼错一个字符就整个失败；
// 按基名找更耐改，也不会被包内多余的层级影响。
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

// ReplaceBinary 原子地把 newPath 装到 target（保留旧版为 target+".prev"）。
//
// 用于伴随二进制自我换装：同目录 rename 是原子的；旧版留一份，装完起不来还能手工退回。
func ReplaceBinary(newPath, target string) error {
	prev := target + ".prev"
	_ = os.Remove(prev)
	if _, err := os.Stat(target); err == nil {
		if err := os.Rename(target, prev); err != nil {
			return fmt.Errorf("현재 버전 백업: %w", err)
		}
	}
	if err := os.Rename(newPath, target); err != nil {
		// 装不上就把旧的放回去，否则下次重启没有可执行文件。
		if rerr := os.Rename(prev, target); rerr != nil {
			return fmt.Errorf("새 버전 설치 실패(%v), 이전 버전 복구도 실패: %w", err, rerr)
		}
		return fmt.Errorf("새 버전 탑재: %w", err)
	}
	_ = os.Chmod(target, 0o755)
	return nil
}

// SmokeTestBinary 用 -h 拉起一个二进制，确认它在当前系统上真的能执行。
// 挡掉下载截断、架构选错（exec format error）、缺动态库这类问题。
func SmokeTestBinary(bin string, args ...string) error {
	if len(args) == 0 {
		args = []string{"-h"}
	}
	return smokeTestWithArgs(bin, args)
}

// 供 SmokeTestBinary 复用的超时常量。
const smokeTimeout = 30 * time.Second

// smokeTestWithArgs 是冒烟测试的实现，允许调用方指定探测参数
// （pojun 用 -h；pojun-hostd 用 -version，因为它 -h 也会 exit 0 但输出更短）。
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
