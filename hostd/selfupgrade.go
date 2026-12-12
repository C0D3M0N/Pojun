package hostd

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/chu0119/pojun/selfupdate"
)

// ValidVersionTag 报告 tag 是否是允许的版本号形态。校验实现放在 selfupdate，
// 与「按版本号取 Release」的逻辑待在一起，避免两处规则漂移。
func ValidVersionTag(tag string) bool { return selfupdate.ValidVersionTag(tag) }

// sanitizeMirrors 收口主程序递来的镜像前缀清单：仅 https 前缀、去空白、去重、
// 上限 5 个。镜像只影响下载路径（内容仍由官方 SHA256SUMS 兜底），这里防的是
// 形态滥用而不是内容篡改。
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

// UpgradeSelf 把助手自己换装到指定 Release 版本。
//
// 为什么必须由助手自己做：它装在 root 拥有的 /usr/local/bin，而主服务受
// ProtectSystem=strict 限制写不进去。
//
// 为什么是「自己下载」而不是「接收主服务递来的文件」：主服务只以运行业务用户的
// 权限跑，一旦它被攻破，让助手安装它指定的任意二进制就等于把 root 执行权交出去。
// 这里坚持自己从官方 Release 拉包、自己按 SHA256SUMS 校验、自己冒烟测试，
// 主服务能影响的只有「装哪个已发布版本」，影响不到「装什么内容」。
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
	// zip 与临时二进制都落在目标目录：跨文件系统 rename 会失败，
	// 而 /tmp 常常是独立挂载点。mirrors 只影响下载路径，内容仍由官方
	// SHA256SUMS 兜底。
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
