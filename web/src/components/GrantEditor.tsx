import { useEffect, useState } from "react";
import { patch } from "../api";
import type { Capability, Grant, GrantUpdate } from "../types";
import { errMsg, remaining, timeAgo } from "../util";
import { GrantStatusBadge } from "./Bits";
import { useToast } from "./Toast";

// Editable capabilities: observe is always granted and not shown.
const EDITABLE: { cap: Capability; label: string; hint: string }[] = [
  { cap: "exec", label: "提交命令", hint: "命令审核模式下提交命令、发送 Ctrl-C" },
  { cap: "interact", label: "交互模式", hint: "可以申请交互模式：在限定时间内直接向终端发送按键（vim、y/N 确认等），按键不逐条审核；每次进入仍按设置页的规则审批。默认不开通，确实需要时再勾选" },
  { cap: "assist", label: "请求人工协助", hint: "请求人类协助 / 进入敏感模式" },
];
const EXPIRES: [string, string][] = [["0", "不限"], ["1800", "30 分钟"], ["3600", "1 小时"], ["28800", "8 小时"], ["86400", "24 小时"], ["604800", "7 天"]];

// GrantEditor edits one grant in place: name, capabilities, approval
// requirement and expiry are PATCHed immediately and take effect on the
// agent's next request. Revoked / expired grants render read-only.
export function GrantEditor({ grant, compact, onChanged, onRevoke, onDelete }: {
  grant: Grant;
  compact?: boolean;
  onChanged: () => void;
  onRevoke?: (g: Grant) => void;
  onDelete?: (g: Grant) => void;
}) {
  const toast = useToast();
  const live = grant.status === "active";
  const [name, setName] = useState(grant.agent_name);
  const [editingName, setEditingName] = useState(false);
  const [busy, setBusy] = useState(false);
  useEffect(() => { if (!editingName) setName(grant.agent_name); }, [grant.agent_name, editingName]);

  const update = async (body: GrantUpdate, ok?: string) => {
    setBusy(true);
    try {
      await patch(`/api/grants/${encodeURIComponent(grant.id)}`, body);
      if (ok) toast(ok);
      onChanged();
    } catch (e) { toast(errMsg(e), "err"); onChanged(); } finally { setBusy(false); }
  };
  const commitName = () => {
    setEditingName(false);
    const n = name.trim();
    if (!n || n === grant.agent_name) { setName(grant.agent_name); return; }
    void update({ agent_name: n }, "已重命名");
  };
  const toggleCap = (c: Capability, on: boolean) => {
    const caps = new Set<Capability>(grant.capabilities);
    caps.add("observe");
    if (on) caps.add(c); else caps.delete(c);
    void update({ capabilities: Array.from(caps) });
  };
  const has = (c: Capability) => grant.capabilities.includes(c);
  // The select always shows a disabled label for the current state; picking a
  // preset replaces the expiry (counted from now).
  const currentLabel = grant.expires_at ? remaining(grant.expires_at) : "不限";

  return (
    <div className={`grant-edit${compact ? " compact" : ""}${live ? "" : " dim"}`} data-grant={grant.id}>
      <div className="who">
        {live && editingName ? (
          <input className="name-input" type="text" value={name} autoFocus onChange={(e) => setName(e.target.value)}
            onBlur={commitName} onKeyDown={(e) => { if (e.key === "Enter") commitName(); if (e.key === "Escape") { setName(grant.agent_name); setEditingName(false); } }} />
        ) : (
          <span className="name" title={live ? "点击修改名称" : undefined} onClick={() => live && setEditingName(true)}>{grant.agent_name}{live && <span className="pen" aria-hidden="true">✎</span>}</span>
        )}
        <GrantStatusBadge status={grant.status} />
      </div>
      <div className="caps">
        {EDITABLE.map(({ cap, label, hint }) => (
          <label key={cap} title={hint}><input type="checkbox" checked={has(cap)} disabled={!live || busy} onChange={(e) => toggleCap(cap, e.target.checked)} />{label}</label>
        ))}
        <label title="开启后即使策略允许也会进入审批；拒绝规则仍直接拒绝"><input type="checkbox" checked={grant.require_approval} disabled={!live || busy} onChange={(e) => void update({ require_approval: e.target.checked })} />每条命令需审批</label>
      </div>
      <div className="exp">
        <span className="lbl">有效期</span>
        {live ? (
          <select value="" disabled={busy} onChange={(e) => { const v = e.target.value; if (v !== "") void update({ expires_in: Number(v) }, "有效期已更新"); }}>
            <option value="" disabled>{currentLabel}</option>
            {EXPIRES.map(([v, l]) => <option key={v} value={v}>{v === "0" ? "不限" : `${l}（从现在起）`}</option>)}
          </select>
        ) : <span className="note">{grant.expires_at ? remaining(grant.expires_at) : "不限"}</span>}
        <span className="note">最近使用 {timeAgo(grant.last_used_at)} · <span className="mono">{grant.id}</span></span>
      </div>
      <div className="ops">
        {live && onRevoke && <button className="btn sm danger" onClick={() => onRevoke(grant)}>撤销</button>}
        {!live && onDelete && <button className="btn sm" onClick={() => onDelete(grant)}>删除</button>}
      </div>
    </div>
  );
}
