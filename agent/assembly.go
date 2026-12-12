package agent

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"runtime/debug"
	"strings"

	actool "github.com/Autumn-27/norma/tool"
)

// DeferredInfo carries the deferred-tools wiring an agent needs to build its
// Options: the MCP tool names whose schemas are withheld, the subset listed in the
// global system-prompt block (non-skill-gated), and the shared session unlock set.
// UnlockSkill unlocks a named skill's MCPs — hosts call it to rebuild the unlock set
// from history on a resumed session (design doc C2).
type DeferredInfo struct {
	FindingGuidance string            // derived from the final permitted tools, including DB overrides
	Deferred        []string          // all MCP tool names (schema withheld)
	GlobalNames     []string          // MCP names to list in the system-prompt block
	Unlock          *actool.UnlockSet // shared call-gate; nil when no MCP tools
	UnlockSkill     func(skillName string)
}

// ToolAugment, if set, returns the EXTRA tools an agent should see beyond its
// built-in base set — the agent's visible skills (packed into one Skill meta-tool)
// and visible MCP servers (expanded to mcp__server__tool). It also returns the
// DeferredInfo describing how those MCP tools are deferred/gated. The server wires
// it to the PG agent_visibility table. cleanup releases any spawned MCP clients.
//
// When nil, agents run with only their built-in tools — behavior is unchanged
// until a user assigns a skill/MCP to the agent in the UI.
var ToolAugment func(ctx context.Context, agentKey string) (extra []actool.CoreTool, def DeferredInfo, cleanup func())

// AugmentTools returns base plus the agent's visible skill/MCP tools, the
// DeferredInfo, and a cleanup func the caller must defer (closes MCP clients).
// Built-in base tools are kept as-is — never filtered (内置工具留代码层，不做可见性过滤).
func AugmentTools(ctx context.Context, agentKey string, base []actool.CoreTool) ([]actool.CoreTool, DeferredInfo, func()) {
	var (
		def     DeferredInfo
		cleanup = func() {}
		out     = base
	)
	if ToolAugment != nil {
		var extra []actool.CoreTool
		var cl func()
		extra, def, cl = ToolAugment(ctx, agentKey)
		if cl != nil {
			cleanup = cl
		}
		if len(extra) > 0 {
			out = append(append([]actool.CoreTool{}, base...), extra...)
		}
	}
	// DB tools table has the final say on the built-in tools: drop the ones this
	// agent isn't bound to (or that are disabled) and swap in overridden
	// descriptions/schemas + default injection. MCP/skill/host tools have no row
	// and pass through untouched, so deferred/unlock wiring stays consistent.
	if ToolResolve != nil {
		out = ToolResolve(ctx, agentKey, out)
	}
	out, def.FindingGuidance = findingWorkflowTools(agentKey, out)
	// P2-2：schema 预算（默认 30 个可见，其余 deferred + BM25 search_tools）。
	// 放在 findingWorkflowTools 之后，确保平台补进来的写回工具也参与评估。
	out, def = applyToolVisibility(ctx, out, def)
	for i, t := range out {
		// 内层 panic 兜底，外层给外部回显加不可信边界（P2-5）。顺序不能反：
		// panic 也要被包成普通 tool_result，再统一进入隔离层。
		out[i] = &tracedTool{CoreTool: &untrustedTool{CoreTool: guardPanic(t)}}
	}
	return out, def, cleanup
}

// guardPanic turns a panicking tool handler into an ordinary tool error. The
// harness runs each tool on its own goroutine, so a panic inside a handler can't
// be recovered by the caller that started the run — it takes the whole process
// down, and on restart the agent replays the same call and crashes again. Applied
// last, so it covers every tool the agent can reach: domain, SDK, MCP and skill.
func guardPanic(t actool.CoreTool) actool.CoreTool { return &guardedTool{CoreTool: t} }

// localExecToolNames are the SDK default tools that actually *do* something on this
// host (run commands / mutate files). Dropped for agents whose local_exec is off.
// Read-only inspection tools (Read/LS/Glob/Grep) are deliberately kept: 编排 agent
// 看 skill 目录、翻产物是合理的，能跑命令才是问题。
var localExecToolNames = map[string]bool{
	"Bash":         true,
	"Write":        true,
	"Edit":         true,
	"MultiEdit":    true,
	"NotebookEdit": true,
	// 领域工具也会在本机执行：semgrep 子进程与规则文件写入。
	"sast_scan":  true,
	"taint_spec": true,
}

// DropLocalExecTools returns tools minus the local-execution ones, for agents whose
// local_exec is off: they keep read-only inspection + platform tools, so the only
// way to get real work done is to dispatch a task (spawn_task). Enforced in the
// server's ToolResolve hook — the SDK DefaultTools have no tools-table rows, so the
// usual per-agent binding filter can't reach them.
//
// 除按名字摘，还整族摘掉 `shell_*`（持久 PTY 会话工具）：它等价于一条不受管的命令
// 执行通道，跟 Bash 是同一件事的两种入口，只摘 Bash 等于没摘。
func DropLocalExecTools(tools []actool.CoreTool) []actool.CoreTool {
	out := make([]actool.CoreTool, 0, len(tools))
	for _, t := range tools {
		if localExecToolNames[t.Name()] || strings.HasPrefix(t.Name(), "shell_") {
			continue
		}
		out = append(out, t)
	}
	return out
}

type guardedTool struct{ actool.CoreTool }

func (g *guardedTool) AcceptsRawInput() bool {
	if r, ok := g.CoreTool.(interface{ AcceptsRawInput() bool }); ok {
		return r.AcceptsRawInput()
	}
	return false
}

func (g *guardedTool) Call(ctx context.Context, in json.RawMessage, tc *actool.ToolContext) (res actool.Result, err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Printf("[tools] %s panic: %v\n%s", g.Name(), r, debug.Stack())
			res, err = actool.Errorf(fmt.Sprintf("도구 %s 내부 오류: %v(이번 호출은 실패했습니다. 다른 매개변수를 사용하거나 다른 도구를 사용하세요)", g.Name(), r)), nil
		}
	}()
	return g.CoreTool.Call(ctx, in, tc)
}
