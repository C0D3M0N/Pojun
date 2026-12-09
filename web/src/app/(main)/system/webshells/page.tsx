"use client";

import * as React from "react";

import {
  HeartPulseIcon,
  Loader2Icon,
  PencilIcon,
  PlayIcon,
  PlusIcon,
  RefreshCwIcon,
  ScrollTextIcon,
  SearchIcon,
  Trash2Icon,
} from "lucide-react";
import { toast } from "sonner";

import { PageHeader } from "@/components/page-header";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { WebShellRow, WebShellStats } from "@/lib/types";
import { formatDateTime } from "@/lib/datetime";

// WebShell 台账（S2）：管理员手工登记/执行/探活；必须绑定任务并勾选已授权；
// 全量审计。探活口径：HTTP 2xx/3xx 且响应含随机探活标记才算存活。
export default function WebShellsPage() {
  const [rows, setRows] = React.useState<WebShellRow[]>([]);
  const [loading, setLoading] = React.useState(true);
  const [addOpen, setAddOpen] = React.useState(false);
  const [saving, setSaving] = React.useState(false);
  const [exec, setExec] = React.useState<WebShellRow | null>(null);
  const [command, setCommand] = React.useState("");
  const [output, setOutput] = React.useState("");
  const [running, setRunning] = React.useState(false);
  const [audit, setAudit] = React.useState<{ id: number; command: string; status: number; at: string }[] | null>(null);
  const [q, setQ] = React.useState("");
  const [status, setStatus] = React.useState<"all" | "alive" | "dead" | "unchecked">("all");
  const [taskFilter, setTaskFilter] = React.useState("all");
  const [stats, setStats] = React.useState<WebShellStats | null>(null);
  const [probing, setProbing] = React.useState(false);
  const [edit, setEdit] = React.useState<WebShellRow | null>(null);
  const [editForm, setEditForm] = React.useState({
    name: "", url: "", method: "POST", encoding: "raw", kind: "", host: "", os: "", privilege: "", path: "", note: "", body_template: "",
  });
  const [editSaving, setEditSaving] = React.useState(false);
  const [form, setForm] = React.useState({
    task_id: "",
    asset_id: "",
    name: "",
    url: "",
    method: "POST",
    body_template: "cmd={cmd}",
    encoding: "raw",
    authorized: false,
  });

  const load = React.useCallback(async () => {
    setLoading(true);
    try {
      const r = await api.webshells({
        q: q.trim() || undefined,
        status: status === "all" ? undefined : status,
        task_id: taskFilter === "all" ? undefined : Number(taskFilter),
      });
      setRows(r.webshells ?? []);
      setStats(r.stats ?? null);
    } catch (e) {
      toast.error(`加载失败：${String(e)}`);
    } finally {
      setLoading(false);
    }
  }, [q, status, taskFilter]);
  React.useEffect(() => {
    const t = window.setTimeout(() => void load(), 250);
    return () => window.clearTimeout(t);
  }, [load]);

  const probeOne = async (r: WebShellRow) => {
    try {
      const res = await api.probeWebshell(r.id);
      toast[res.alive ? "success" : "error"](res.alive ? `WebShell#${r.id} 存活` : `WebShell#${r.id} 失联：${res.error || res.status}`);
      void load();
    } catch (e) {
      toast.error(`探活失败：${String(e)}`);
    }
  };

  const probeAll = async () => {
    if (probing) return;
    setProbing(true);
    try {
      const res = await api.probeAllWebshells();
      const alive = res.items.filter((i) => i.alive).length;
      toast.success(`探活完成：${alive}/${res.items.length} 存活`);
      void load();
    } catch (e) {
      toast.error(`批量探活失败：${String(e)}`);
    } finally {
      setProbing(false);
    }
  };

  const openEdit = (r: WebShellRow) => {
    setEdit(r);
    setEditForm({
      name: r.name, url: r.url, method: r.method, encoding: r.encoding, kind: r.kind || "",
      host: r.host || "", os: r.os || "", privilege: r.privilege || "", path: r.path || "", note: r.note || "",
      body_template: "",
    });
  };

  const saveEdit = async () => {
    if (!edit) return;
    setEditSaving(true);
    try {
      await api.updateWebshell(edit.id, {
        name: editForm.name, url: editForm.url, method: editForm.method,
        encoding: editForm.encoding as "raw" | "base64",
        kind: editForm.kind, host: editForm.host, os: editForm.os,
        privilege: editForm.privilege, path: editForm.path, note: editForm.note,
        ...(editForm.body_template.trim() ? { body_template: editForm.body_template } : {}),
      });
      toast.success("已保存");
      setEdit(null);
      void load();
    } catch (e) {
      toast.error(`保存失败：${String(e)}`);
    } finally {
      setEditSaving(false);
    }
  };

  const add = async () => {
    if (!form.authorized) {
      toast.error("必须勾选“已授权”");
      return;
    }
    setSaving(true);
    try {
      await api.createWebshell({
        task_id: Number(form.task_id) || 0,
        asset_id: form.asset_id ? Number(form.asset_id) : undefined,
        name: form.name.trim() || form.url,
        url: form.url.trim(),
        method: form.method,
        body_template: form.body_template,
        encoding: form.encoding as "raw" | "base64",
        authorized: true,
      });
      toast.success("已登记（模板已加密入库）");
      setAddOpen(false);
      setForm({ task_id: "", asset_id: "", name: "", url: "", method: "POST", body_template: "cmd={cmd}", encoding: "raw", authorized: false });
      void load();
    } catch (e) {
      toast.error(`登记失败：${String(e)}`);
    } finally {
      setSaving(false);
    }
  };

  const run = async () => {
    if (!exec || !command.trim() || running) return;
    setRunning(true);
    try {
      const r = await api.execWebshell(exec.id, command);
      setOutput(`status=${r.status}\n\n${r.body}`);
      toast.success("已执行（写入审计）");
    } catch (e) {
      toast.error(`执行失败：${String(e)}`);
    } finally {
      setRunning(false);
    }
  };

  const del = async (r: WebShellRow) => {
    if (!window.confirm(`删除 WebShell#${r.id}？`)) return;
    try {
      await api.deleteWebshell(r.id);
      void load();
    } catch (e) {
      toast.error(`删除失败：${String(e)}`);
    }
  };

  const showAudit = async (r: WebShellRow) => {
    try {
      const a = await api.webshellAudit(r.id);
      setAudit(a.audit ?? []);
    } catch (e) {
      toast.error(`读取审计失败：${String(e)}`);
    }
  };

  return (
    <div className="space-y-4 p-4 md:p-6">
      <PageHeader
        title="WebShell 台账"
        description="已获取 WebShell 的统一台账：管理员手工登记与执行；必须绑定任务并确认授权。请求模板加密存保险库，每次执行写审计；探活以「随机标记回显」为准，200 但无标记按失联计。"
        actions={
          <>
            <span className="hidden items-center gap-2 text-xs text-muted-foreground sm:flex">
              <span className="inline-flex items-center gap-1">
                <HeartPulseIcon className="size-3.5 text-emerald-600" /> 存活 {stats?.alive ?? "—"}
              </span>
              <span>失联 {stats?.dead ?? "—"}</span>
              <span>未探活 {stats?.unchecked ?? "—"}</span>
            </span>
            <Button variant="outline" onClick={() => void probeAll()} disabled={probing}>
              {probing ? <Loader2Icon className="size-4 animate-spin" /> : <HeartPulseIcon className="size-4" />}
              全部探活
            </Button>
            <Button variant="outline" size="icon" onClick={() => void load()} disabled={loading}>
              <RefreshCwIcon className={loading ? "size-4 animate-spin" : "size-4"} />
            </Button>
            <Button onClick={() => setAddOpen(true)}>
              <PlusIcon className="size-4" /> 登记 WebShell
            </Button>
          </>
        }
      />
      <Card>
        <CardContent className="pt-4">
          <div className="mb-3 flex flex-wrap items-center gap-2">
            <div className="relative min-w-[12rem] flex-1">
              <SearchIcon className="pointer-events-none absolute top-2.5 left-2 size-4 text-muted-foreground" />
              <Input value={q} onChange={(e) => setQ(e.target.value)} placeholder="搜索名称 / URL / 主机 / 备注" className="pl-8" />
            </div>
            <Select value={status} onValueChange={(v) => setStatus(v as typeof status)}>
              <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="alive">存活</SelectItem>
                <SelectItem value="dead">失联</SelectItem>
                <SelectItem value="unchecked">未探活</SelectItem>
              </SelectContent>
            </Select>
            {stats && Object.keys(stats.by_task).length > 1 && (
              <Select value={taskFilter} onValueChange={setTaskFilter}>
                <SelectTrigger className="w-32"><SelectValue /></SelectTrigger>
                <SelectContent>
                  <SelectItem value="all">全部任务</SelectItem>
                  {Object.entries(stats.by_task).map(([tid, n]) => (
                    <SelectItem key={tid} value={tid}>任务 #{tid}（{n}）</SelectItem>
                  ))}
                </SelectContent>
              </Select>
            )}
          </div>
          <Table className="w-full table-fixed">
            <TableHeader>
              <TableRow>
                <TableHead className="hidden w-10 lg:table-cell">ID</TableHead>
                <TableHead className="w-auto sm:w-28">名称 / 类型</TableHead>
                <TableHead className="hidden w-28 lg:table-cell">主机 / 权限</TableHead>
                <TableHead className="w-auto sm:w-40">URL</TableHead>
                <TableHead className="hidden w-24 xl:table-cell">任务 / 来源</TableHead>
                <TableHead className="hidden w-24 lg:table-cell">探活状态</TableHead>
                <TableHead className="w-28 text-right">操作</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.length === 0 && (
                <TableRow>
                  <TableCell colSpan={7} className="py-10 text-center text-sm text-muted-foreground">
                    {loading ? "加载中…" : "暂无登记。"}
                  </TableCell>
                </TableRow>
              )}
              {rows.map((r) => (
                <TableRow key={r.id}>
                  <TableCell className="hidden font-mono text-xs lg:table-cell">#{r.id}</TableCell>
                  <TableCell className="max-w-0 text-xs">
                    <div className="truncate font-medium" title={r.note || r.name}>{r.name}</div>
                    <div className="truncate text-[10px] text-muted-foreground">
                      {[r.kind, r.path].filter(Boolean).join(" · ") || "—"}
                    </div>
                  </TableCell>
                  <TableCell className="hidden max-w-0 text-xs lg:table-cell">
                    <div className="truncate font-mono" title={r.host}>{r.host || "—"}</div>
                    <div className="truncate text-[10px] text-muted-foreground">
                      {[r.os, r.privilege].filter(Boolean).join(" · ") || "—"}
                    </div>
                  </TableCell>
                  <TableCell className="max-w-0 text-xs">
                    <div className="truncate font-mono" title={`${r.method} ${r.url}`}>{r.url}</div>
                  </TableCell>
                  <TableCell className="hidden text-xs xl:table-cell">
                    #{r.task_id}
                    <span className="ml-1 text-[10px] text-muted-foreground">{r.source || "manual"}</span>
                  </TableCell>
                  <TableCell className="hidden text-xs lg:table-cell">
                    {r.last_checked_at ? (
                      <span className={r.last_status && r.last_status >= 200 && r.last_status < 400 && !r.last_error ? "text-emerald-600" : "text-destructive"} title={r.last_error || ""}>
                        {r.last_status && r.last_status >= 200 && r.last_status < 400 && !r.last_error ? "存活" : "失联"}
                        <span className="ml-1 font-mono text-[10px]">{r.last_status || ""}</span>
                      </span>
                    ) : (
                      <span className="text-muted-foreground">未探活</span>
                    )}
                  </TableCell>
                  <TableCell className="text-right">
                    <div className="flex justify-end gap-1">
                      <Button variant="ghost" size="icon" title="探活" onClick={() => void probeOne(r)}>
                        <HeartPulseIcon className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" title="编辑" onClick={() => openEdit(r)}>
                        <PencilIcon className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" title="执行" onClick={() => { setExec(r); setCommand(""); setOutput(""); }}>
                        <PlayIcon className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" title="审计" onClick={() => void showAudit(r)}>
                        <ScrollTextIcon className="size-4" />
                      </Button>
                      <Button variant="ghost" size="icon" title="删除" onClick={() => void del(r)}>
                        <Trash2Icon className="size-4 text-destructive" />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </CardContent>
      </Card>

      <Dialog open={addOpen} onOpenChange={setAddOpen}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>登记 WebShell</DialogTitle>
            <DialogDescription>
              仅用于书面授权主机。模板里用 <code>{"{cmd}"}</code> 或 <code>{"{b64}"}</code> 占位；GET 型 shell
              可把占位符只写在 URL 上、请求体留空。
            </DialogDescription>
          </DialogHeader>
          <div className="grid gap-3">
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>任务 ID</Label>
                <Input value={form.task_id} onChange={(e) => setForm({ ...form, task_id: e.target.value })} placeholder="必填" />
              </div>
              <div className="space-y-1.5">
                <Label>资产 ID（可选）</Label>
                <Input value={form.asset_id} onChange={(e) => setForm({ ...form, asset_id: e.target.value })} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>名称</Label>
              <Input value={form.name} onChange={(e) => setForm({ ...form, name: e.target.value })} placeholder="例如：shop-admin-upload" />
            </div>
            <div className="space-y-1.5">
              <Label>URL</Label>
              <Input value={form.url} onChange={(e) => setForm({ ...form, url: e.target.value })} placeholder="https://target/uploads/x.php" className="font-mono text-xs" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>方法</Label>
                <Select value={form.method} onValueChange={(v) => setForm({ ...form, method: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="POST">POST</SelectItem>
                    <SelectItem value="GET">GET</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>编码</Label>
                <Select value={form.encoding} onValueChange={(v) => setForm({ ...form, encoding: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="raw">raw</SelectItem>
                    <SelectItem value="base64">base64</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>请求体模板（GET 型可留空，占位符写 URL）</Label>
              <Textarea rows={4} className="font-mono text-xs" value={form.body_template} onChange={(e) => setForm({ ...form, body_template: e.target.value })} />
            </div>
            <div className="flex items-center gap-2">
              <Checkbox checked={form.authorized} onCheckedChange={(v) => setForm({ ...form, authorized: !!v })} id="ws-auth" />
              <Label htmlFor="ws-auth">我确认该主机在书面授权范围内</Label>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAddOpen(false)}>取消</Button>
            <Button onClick={() => void add()} disabled={saving}>{saving ? "保存中…" : "保存"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!exec} onOpenChange={(o) => !o && setExec(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>执行命令 · WebShell#{exec?.id}</DialogTitle>
            <DialogDescription>
              <span className="font-mono text-xs break-all">{exec?.url}</span>
              <br />
              任务 #{exec?.task_id} · {exec?.method} · 命令与输出会写审计；不要贴进报告。
            </DialogDescription>
          </DialogHeader>
          <div className="space-y-2">
            <Input value={command} onChange={(e) => setCommand(e.target.value)} placeholder="id / whoami" className="font-mono text-xs" />
            <div className="max-h-[40vh] overflow-auto rounded border bg-muted/30 p-2">
              <pre className="whitespace-pre-wrap text-xs">{output || "（尚无输出）"}</pre>
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setExec(null)}>关闭</Button>
            <Button onClick={() => void run()} disabled={!command.trim() || running}>
              {running ? "执行中…" : "执行"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!edit} onOpenChange={(o) => !o && setEdit(null)}>
        <DialogContent className="sm:max-w-lg">
          <DialogHeader>
            <DialogTitle>编辑 WebShell#{edit?.id}</DialogTitle>
            <DialogDescription>任务绑定不可修改；模板留空表示沿用原模板。</DialogDescription>
          </DialogHeader>
          <div className="grid max-h-[70vh] gap-3 overflow-auto pr-1">
            <div className="space-y-1.5">
              <Label>名称</Label>
              <Input value={editForm.name} onChange={(e) => setEditForm({ ...editForm, name: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label>URL</Label>
              <Input value={editForm.url} onChange={(e) => setEditForm({ ...editForm, url: e.target.value })} className="font-mono text-xs" />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>方法</Label>
                <Select value={editForm.method} onValueChange={(v) => setEditForm({ ...editForm, method: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="POST">POST</SelectItem>
                    <SelectItem value="GET">GET</SelectItem>
                  </SelectContent>
                </Select>
              </div>
              <div className="space-y-1.5">
                <Label>编码</Label>
                <Select value={editForm.encoding} onValueChange={(v) => setEditForm({ ...editForm, encoding: v })}>
                  <SelectTrigger><SelectValue /></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="raw">raw</SelectItem>
                    <SelectItem value="base64">base64</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <Label>主机</Label>
                <Input value={editForm.host} onChange={(e) => setEditForm({ ...editForm, host: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <Label>类型</Label>
                <Input value={editForm.kind} onChange={(e) => setEditForm({ ...editForm, kind: e.target.value })} placeholder="php / jsp / aspx" />
              </div>
              <div className="space-y-1.5">
                <Label>OS</Label>
                <Input value={editForm.os} onChange={(e) => setEditForm({ ...editForm, os: e.target.value })} />
              </div>
              <div className="space-y-1.5">
                <Label>权限</Label>
                <Input value={editForm.privilege} onChange={(e) => setEditForm({ ...editForm, privilege: e.target.value })} />
              </div>
            </div>
            <div className="space-y-1.5">
              <Label>落地路径</Label>
              <Input value={editForm.path} onChange={(e) => setEditForm({ ...editForm, path: e.target.value })} className="font-mono text-xs" />
            </div>
            <div className="space-y-1.5">
              <Label>备注</Label>
              <Input value={editForm.note} onChange={(e) => setEditForm({ ...editForm, note: e.target.value })} />
            </div>
            <div className="space-y-1.5">
              <Label>请求体模板（留空不修改）</Label>
              <Textarea rows={3} className="font-mono text-xs" value={editForm.body_template}
                onChange={(e) => setEditForm({ ...editForm, body_template: e.target.value })}
                placeholder={editForm.encoding === "base64" ? "cmd={b64}" : "cmd={cmd}"} />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEdit(null)}>取消</Button>
            <Button onClick={() => void saveEdit()} disabled={editSaving}>{editSaving ? "保存中…" : "保存"}</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog open={!!audit} onOpenChange={(o) => !o && setAudit(null)}>
        <DialogContent className="sm:max-w-2xl">
          <DialogHeader>
            <DialogTitle>执行审计</DialogTitle>
          </DialogHeader>
          <div className="max-h-[60vh] overflow-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead>时间</TableHead>
                  <TableHead>命令</TableHead>
                  <TableHead>状态</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {(audit ?? []).map((a) => (
                  <TableRow key={a.id}>
                    <TableCell className="text-xs">{a.at ? formatDateTime(a.at) : "—"}</TableCell>
                    <TableCell className="font-mono text-xs">{a.command}</TableCell>
                    <TableCell className="text-xs">{a.status}</TableCell>
                  </TableRow>
                ))}
                {(audit ?? []).length === 0 && (
                  <TableRow>
                    <TableCell colSpan={3} className="py-8 text-center text-sm text-muted-foreground">暂无记录</TableCell>
                  </TableRow>
                )}
              </TableBody>
            </Table>
          </div>
          <DialogFooter>
            <Button onClick={() => setAudit(null)}>关闭</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
