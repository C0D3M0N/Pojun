package server

// 代理池 → mihomo 内核 API：状态、安装、启动、停止。
//
// 前端从 /api/proxypool/subscription/fetch 拿到 Clash YAML 后，可直接把 YAML
// POST 到 /api/proxypool/mihomo/start；服务端启动 mihomo 并把 mixed-port 作为
// 普通 HTTP 上游加入代理池。停止时只移除本内核对应的条目，不动用户手工条目。

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/chu0119/pojun/mihomo"
	"github.com/chu0119/pojun/traffic"
)

const settingProxyMihomoPath = "proxypool_mihomo_path"

// settingMihomoMirrors 是安装加速镜像前缀列表（逗号/换行分隔，{url} 占位符可选）。
// 默认走 mihomo.DefaultMirrors；镜像下载必须与 GitHub API 的 digest 对上。
const settingMihomoMirrors = "proxypool_mihomo_mirrors"

func (s *Server) proxyPoolMihomoStatus(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	configured := settingOr(s.m.pg, settingProxyMihomoPath, "")
	if configured != "" {
		if info, err := os.Stat(configured); err == nil && info.Mode().IsRegular() {
			st.Installed = true
			st.Binary = configured
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"path":   configured,
	})
}

// proxyPoolMihomoConfig 把上次成功启动的配置当作订阅回退返回：机场订阅源
// 暂时不可达时，节点管理页仍能基于上次应用的出口策略继续调整。
// 响应只走已鉴权路由，与 subscription/fetch 的 clash_yaml 同级。
func (s *Server) proxyPoolMihomoConfig(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	if strings.TrimSpace(st.ConfigPath) == "" {
		writeErr(w, 404, "사용 가능한 mihomo 구성이 없습니다")
		return
	}
	raw, err := os.ReadFile(st.ConfigPath)
	if err != nil {
		writeErr(w, 404, "현재 mihomo 구성 읽기 실패: "+err.Error())
		return
	}
	res := parseSubscriptionText(string(raw))
	if res.Format != "clash" {
		writeErr(w, 409, "현재 mihomo 설정이 Clash 형식이 아닙니다")
		return
	}
	res.Note = "마지막으로 성공적으로 시작된 mihomo 구성에서 가져옴(구독 소스를 사용할 수 없을 때의 폴백); 재시작 시 규칙은 여전히 MATCH로 수렴됩니다"
	writeJSON(w, 200, res)
}

func (s *Server) proxyPoolMihomoInstall(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		Proxy  string `json:"proxy"`
		URL    string `json:"url"`    // 可选：自定义安装包 URL（内网镜像/文件服务）
		SHA256 string `json:"sha256"` // 可选：自定义来源的强校验
		Path   string `json:"path"`   // 可选：服务器本地安装包路径（离线安装）
		Source string `json:"source"` // 保留字段（默认已是官方+镜像链路）
	}
	_ = decode(r, &req)
	proxy := strings.TrimSpace(req.Proxy)
	if proxy == "" {
		proxy = settingOr(s.m.pg, settingGlobalProxy, "")
	}
	var res mihomo.InstallResult
	var err error
	// 安装可能持续几十分钟（慢链路续传）：不要绑在请求 ctx 上，页面刷新/代理超时
	// 不应该把下载打断。超时由 mihomo 包内部的整体预算控制。
	installCtx, cancelInstall := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Minute)
	defer cancelInstall()
	switch {
	case strings.TrimSpace(req.Path) != "":
		// 离线：运维把安装包拷到服务器后，从本地文件安装（不依赖外网）。
		res, err = s.m.mihomo.InstallFromFile(req.Path)
	case strings.TrimSpace(req.URL) != "":
		// 镜像：任意 http(s) 地址（.gz/.zip/裸二进制），可带 sha256 强校验。
		res, err = s.m.mihomo.InstallFromURL(installCtx, req.URL, req.SHA256, proxy)
	default:
		// 官方 GitHub + 加速镜像（镜像下载必须与 GitHub API 给出的 SHA-256 对上）。
		mirrors := mihomo.ParseMirrors(settingOr(s.m.pg, settingMihomoMirrors, strings.Join(mihomo.DefaultMirrors, ",")))
		res, err = s.m.mihomo.Install(installCtx, proxy, mirrors)
	}
	if err != nil {
		writeErr(w, 502, "mihomo 설치 실패: "+err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "install": res})
}

func (s *Server) proxyPoolMihomoStart(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		YAML     string   `json:"yaml"`
		URL      string   `json:"url"`
		Port     int      `json:"port"`
		Binary   string   `json:"binary"`
		Outbound string   `json:"outbound"` // 可选：MATCH 到哪个出口组/节点（订阅里的组名）
		Mode     string   `json:"mode"`     // 可选：group/node/load-balance/url-test/fallback
		Nodes    []string `json:"nodes"`    // 可选：轮询/测速/故障转移用的节点名
		Use      *bool    `json:"use"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	yamlText := strings.TrimSpace(req.YAML)
	if yamlText == "" && strings.TrimSpace(req.URL) != "" {
		body, _, err := fetchSubscriptionBody(r.Context(), req.URL)
		if err != nil {
			writeErr(w, 502, err.Error())
			return
		}
		yamlText = string(body)
	}
	if yamlText == "" {
		writeErr(w, 400, "yaml 또는 url을 하나 이상 제공해야 합니다")
		return
	}
	binary := strings.TrimSpace(req.Binary)
	if binary == "" {
		binary = settingOr(s.m.pg, settingProxyMihomoPath, "")
	}
	st, err := s.m.mihomo.Start(r.Context(), yamlText, binary, req.Port, mihomo.StartOptions{
		Preferred: req.Outbound,
		Mode:      req.Mode,
		Nodes:     req.Nodes,
	})
	if err != nil {
		writeErr(w, 500, err.Error())
		return
	}

	use := true
	if req.Use != nil {
		use = *req.Use
	}
	proxyURL := fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	if s.proxyLoopsToRecorder(proxyURL) {
		writeErr(w, http.StatusConflict, "mihomo 포트가 레코딩 프록시와 같아 연결을 거부합니다(루프 발생). mixed-port를 다른 값으로 변경한 뒤 다시 시도하세요")
		return
	}
	added := false
	if use && st.Port > 0 {
		ps := s.loadProxyPool()
		if ps.Entries == nil {
			ps.Entries = []traffic.PoolEntry{}
		}
		found := false
		for i := range ps.Entries {
			if ps.Entries[i].Name == "mihomo-local" || ps.Entries[i].URL == proxyURL {
				ps.Entries[i].URL = proxyURL
				ps.Entries[i].Name = "mihomo-local"
				ps.Entries[i].Enabled = true
				found = true
				added = true
				break
			}
		}
		if !found {
			ps.Entries = append(ps.Entries, traffic.PoolEntry{URL: proxyURL, Name: "mihomo-local", Enabled: true, Weight: 1})
			added = true
		}
		// 「接入」语义 = 启用代理池：否则条目加进去了、总开关还关着，流量仍走
		// 全局代理/直连，用户会以为启动失败（实测反馈）。严格出口下代理挂了会
		// 失败而不是漏真实 IP，符合「配置了代理就不回退直连」的约定。
		ps.Enabled = true
		if err := s.applyProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 시작되었으나 프록시 풀에 쓰지 못했습니다: "+err.Error())
			return
		}
		if err := s.saveProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 시작되었지만 프록시 풀 저장에 실패했습니다: "+err.Error())
			return
		}
		if s.m.traffic != nil {
			s.m.traffic.ProxyPoolClearBreak(proxyURL)
			s.m.persistProxyBreaks()
		}
	}
	writeJSON(w, 200, map[string]any{
		"ok":     true,
		"status": st,
		"proxy":  proxyURL,
		"added":  added,
		"note":   "mihomo가 시작되었습니다. 출구 탐지가 실패하면 구독 노드/규칙이 사용 가능한지 확인하세요",
	})
}

// proxyPoolMihomoDelays 对订阅节点做真实延迟测试（经 mihomo external-controller
// 的 /proxies/{name}/delay）。需要内核已启动；names 为空时测全部真实节点。
func (s *Server) proxyPoolMihomoDelays(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	var req struct {
		Names      []string `json:"names"`
		Target     string   `json:"target"`
		TimeoutSec int      `json:"timeout_seconds"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, 400, "요청 형식 오류")
		return
	}
	if len(req.Names) > mihomo.MaxDelayNodes {
		writeErr(w, 400, fmt.Sprintf("한 번에 최대 %d개 노드 속도 측정(현재 %d), 범위를 좁혀 주세요", mihomo.MaxDelayNodes, len(req.Names)))
		return
	}
	timeout := mihomo.NormalizeDelayTimeout(time.Duration(req.TimeoutSec) * time.Second)
	// 预算按「节点数/并发 × 单节点超时」算：固定 90s 会让大订阅（200+ 节点）
	// 在中途被 ctx 截断，剩下没轮到的节点全被记成假超时。
	budget := 10 * time.Minute
	if n := len(req.Names); n > 0 {
		rounds := (n + mihomo.DelayConcurrency - 1) / mihomo.DelayConcurrency
		// 每个节点的实际上限是 timeout+3s（delayOne 的 client.Timeout），按它算预算，
		// 否则全线超时的大订阅会在最后一轮被 ctx 截断成假超时。
		budget = time.Duration(rounds)*(timeout+3*time.Second) + 30*time.Second
		if budget > 10*time.Minute {
			budget = 10 * time.Minute
		}
	}
	ctx, cancel := context.WithTimeout(r.Context(), budget)
	defer cancel()
	results, err := s.m.mihomo.Delay(ctx, req.Names, req.Target, timeout)
	if err != nil {
		writeErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{
		"target":  req.Target,
		"results": results,
	})
}

func (s *Server) proxyPoolMihomoStop(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.mihomo == nil {
		writeErr(w, 503, "mihomo 관리자가 초기화되지 않았습니다")
		return
	}
	st := s.m.mihomo.Status()
	if err := s.m.mihomo.Stop(); err != nil {
		writeErr(w, 500, "mihomo 중지 실패: "+err.Error())
		return
	}
	removed := 0
	ps := s.loadProxyPool()
	proxyURL := ""
	if st.Port > 0 {
		proxyURL = fmt.Sprintf("http://127.0.0.1:%d", st.Port)
	}
	kept := ps.Entries[:0]
	for _, e := range ps.Entries {
		// v0.8：mihomo 进程可能已经自行退出，Status().Port 会是 0；
		// 此时仍要按名字清掉残留的 mihomo-local 池条目。
		if e.Name == "mihomo-local" || (proxyURL != "" && e.URL == proxyURL) {
			removed++
			continue
		}
		kept = append(kept, e)
	}
	if removed > 0 {
		ps.Entries = kept
		if err := s.applyProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 중지되었지만 프록시 풀 핫 업데이트 실패: "+err.Error())
			return
		}
		if err := s.saveProxyPool(*ps); err != nil {
			writeErr(w, 500, "mihomo가 중지되었지만 프록시 풀 저장 실패: "+err.Error())
			return
		}
	}
	writeJSON(w, 200, map[string]any{"ok": true, "removed": removed})
}
