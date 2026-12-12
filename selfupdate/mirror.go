package selfupdate

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// 本文件实现 release 资产的镜像加速层（issue #104：国内弱网直连 github.com 常被
// 干扰，社区反代镜像 gh-proxy / ghproxy 类前缀可显著提高大文件下载成功率）。
//
// 安全边界（完整性锚点不弱化）：
//   - SHA256SUMS 恒走官方源，不经过镜像——镜像可以给内容，但给不了能通过官方
//     SUMS 校验的假 zip；
//   - 镜像 URL 的放行条件是「剥掉镜像前缀后的原始 URL 能通过官方域名白名单」，
//     即镜像只能代理本来就该访问的 GitHub 路径，不能借道指向任意主机（防 SSRF）；
//   - 镜像候选先 HEAD 探测再使用，全部失败回退官方直连，不硬编码依赖任何单一
//     公益站（这类站存活期短）。

// mirrorProbeTimeout 是单个镜像候选的 HEAD 探测预算。
const mirrorProbeTimeout = 5 * time.Second

// builtinMirrorCandidates 是内置探测表（2026-05 实测较稳的社区反代）。
// 运行时仍以用户配置的 update_mirrors 优先，这里只是没配置时的兜底候选。
var builtinMirrorCandidates = []string{
	"https://gh-proxy.com",
	"https://ghproxy.net",
	"https://ghproxy.homeboyc.cn",
}

// BuiltinMirrors 返回内置镜像候选表（供设置面展示与更新链路兜底）。
func BuiltinMirrors() []string {
	out := make([]string, len(builtinMirrorCandidates))
	copy(out, builtinMirrorCandidates)
	return out
}

type checkerKey struct{}

// checkURLCtx 按请求携带的校验器检查 URL：镜像下载链路会挂 mirror 校验器，
// 其余链路默认官方白名单。
func checkURLCtx(ctx context.Context, u *url.URL) error {
	if fn, ok := ctx.Value(checkerKey{}).(func(*url.URL) error); ok && fn != nil {
		return fn(u)
	}
	return checkURL(u)
}

// mirrorChecker 返回挂进请求 ctx 的校验器：镜像主机放行、但要求路径里内嵌一个
// 能通过官方白名单的原始 GitHub URL。
func mirrorChecker(mirror *url.URL) func(*url.URL) error {
	return func(u *url.URL) error {
		if err := checkURL(u); err == nil {
			return nil
		}
		if u.Scheme != "https" || !strings.EqualFold(u.Hostname(), mirror.Hostname()) {
			return fmt.Errorf("화이트리스트도 미러 도메인도 아닌 도메인 거부: %s", u.Hostname())
		}
		if _, err := embeddedGitHubURL(u); err != nil {
			return err
		}
		return nil
	}
}

// withChecker 把校验器挂进 ctx。
func withChecker(ctx context.Context, fn func(*url.URL) error) context.Context {
	return context.WithValue(ctx, checkerKey{}, fn)
}

// embeddedGitHubURL 从镜像 URL 的路径里剥出内嵌的原始 GitHub 地址并做白名单
// 校验。镜像前缀拼法是 https://<mirror>/https://github.com/...，原始地址会
// 原样出现在路径里。
func embeddedGitHubURL(u *url.URL) (*url.URL, error) {
	raw := u.String()
	i := strings.Index(raw[len(u.Scheme)+3:], "https://") // 跳过镜像自身的 scheme+host
	if i < 0 {
		return nil, fmt.Errorf("미러 URL에 GitHub 원본 주소가 포함되어 있지 않습니다: %s", raw)
	}
	emb, err := url.Parse(raw[len(u.Scheme)+3+i:])
	if err != nil {
		return nil, fmt.Errorf("미러 URL에 내장된 주소를 구문 분석할 수 없습니다: %w", err)
	}
	if err := checkURL(emb); err != nil {
		return nil, err
	}
	return emb, nil
}

// assetURLCandidates 返回 zip 资产的下载候选列表：健康镜像在前、官方源兜底。
// SHA256SUMS 等小文件不走这里（fetchSums 恒用 asset.URL 原始官方地址）。
func assetURLCandidates(ctx context.Context, c *http.Client, mirrors []string, a Asset) []string {
	urls := []string{a.URL}
	for _, m := range mirrors {
		m = strings.TrimRight(strings.TrimSpace(m), "/")
		if m == "" || !strings.HasPrefix(m, "https://") {
			continue
		}
		wrapped, err := mirrorWrap(m, a.URL)
		if err != nil {
			continue
		}
		urls = append(urls, wrapped)
	}
	return orderMirrorsFirst(ctx, c, urls)
}

// orderMirrorsFirst 用一次轻量探测把健康候选排到前面（官方源恒在列表里，
// 只是可能在健康镜像之后）。探测全部失败时保持原序（官方优先）。
func orderMirrorsFirst(ctx context.Context, c *http.Client, urls []string) []string {
	if len(urls) <= 1 {
		return urls
	}
	type probe struct {
		idx int
		ok  bool
	}
	ch := make(chan probe, len(urls)-1)
	for i, u := range urls[1:] {
		go func(idx int, u string) {
			ch <- probe{idx: idx, ok: probeMirror(ctx, c, u)}
		}(i, u)
	}
	healthy := make([]int, 0, len(urls)-1)
	for range urls[1:] {
		p := <-ch
		if p.ok {
			healthy = append(healthy, p.idx)
		}
	}
	if len(healthy) == 0 {
		return urls
	}
	out := make([]string, 0, len(urls))
	for _, idx := range healthy {
		out = append(out, urls[1+idx])
	}
	out = append(out, urls[0]) // 官方源兜底
	for i, u := range urls[1:] {
		isHealthy := false
		for _, idx := range healthy {
			if idx == i {
				isHealthy = true
				break
			}
		}
		if !isHealthy {
			out = append(out, u) // 探测失败的镜像垫底，仍可作轮换候选
		}
	}
	return out
}

// probeMirror 对镜像候选发一个 HEAD：2xx/3xx 视为存活。失败静默（调用方按
// 原序回退），镜像探测从不阻塞主流程超过 mirrorProbeTimeout。
func probeMirror(ctx context.Context, c *http.Client, rawURL string) bool {
	mu, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	// 内嵌原始地址过白名单是探测的一部分：非法借道直接判死。
	if _, err := embeddedGitHubURL(mu); err != nil {
		return false
	}
	pctx, cancel := context.WithTimeout(ctx, mirrorProbeTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(pctx, http.MethodHead, rawURL, nil)
	if err != nil {
		return false
	}
	req.Header.Set("User-Agent", "pojun-selfupdate")
	req = req.WithContext(withChecker(pctx, mirrorChecker(mu)))
	resp, err := c.Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.ReadFull(resp.Body, make([]byte, 1)) // 消费一点，确保探测真实往返
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

// mirrorWrap 把官方下载地址包成镜像前缀形式，并预先校验内嵌地址合法。
func mirrorWrap(mirror, raw string) (string, error) {
	emb, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	if err := checkURL(emb); err != nil {
		return "", err
	}
	mu, err := url.Parse(mirror)
	if err != nil || mu.Scheme != "https" || mu.Hostname() == "" {
		return "", fmt.Errorf("이미지 접두사는 https://host 형식이어야 함")
	}
	return strings.TrimRight(mirror, "/") + "/" + raw, nil
}
