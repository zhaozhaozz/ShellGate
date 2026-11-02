import { useEffect, useState } from "react";
import { get, put } from "../api";
import { SENSITIVE_TEMPLATE, TMP_TEMPLATE, appendUnique } from "../policy";
import type { ConnectionPolicy } from "../types";
import { errMsg } from "../util";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

export interface PolicyLists { writable_dirs: string[]; sensitive_paths: string[] }

// ConnectionPolicyEditor edits one connection's whitelist directories and
// extra sensitive paths. It is controlled: the parent loads and saves.
// startDir enables the "起始目录可写" template (local: the configured initial
// directory; otherwise the directory the last shell reported).
export function ConnectionPolicyEditor({ value, onChange, startDir }: { value: PolicyLists; onChange: (v: PolicyLists) => void; startDir?: string }) {
  const [dir, setDir] = useState("");
  const [pat, setPat] = useState("");
  const addDir = () => { if (dir.trim()) { onChange({ ...value, writable_dirs: appendUnique(value.writable_dirs, [dir.trim()]) }); setDir(""); } };
  const addPat = () => { if (pat.trim()) { onChange({ ...value, sensitive_paths: appendUnique(value.sensitive_paths, [pat.trim()]) }); setPat(""); } };
  const enter = (fn: () => void) => (e: React.KeyboardEvent) => { if (e.key === "Enter") { e.preventDefault(); fn(); } };
  return (
    <div className="conn-policy">
      <div className="field">
        <label>白名单目录</label>
        <span className="hint">目录内的读、写、删自动放行。敏感文件、sudo、远程 / 容器内执行和带动态参数的删除仍按命令策略处理。写绝对路径或 ~/ 开头的路径。</span>
        <PathList items={value.writable_dirs} empty="还没有白名单目录：所有写、删都按「白名单外写删」处理。" onRemove={(v) => onChange({ ...value, writable_dirs: value.writable_dirs.filter((x) => x !== v) })} />
        <div className="inline">
          <input type="text" className="mono" value={dir} onChange={(e) => setDir(e.target.value)} onKeyDown={enter(addDir)} placeholder="/home/me/project" />
          <button type="button" className="btn sm" onClick={addDir} disabled={!dir.trim()}>添加目录</button>
        </div>
      </div>
      <div className="field">
        <label>敏感路径</label>
        <span className="hint">在内置识别（.env、.ssh/、*.pem 等，始终生效）之外追加：读取询问、写入不自动放行、外传拒绝。写路径前缀或 glob，例如 ~/.aws/、*.key。</span>
        <PathList items={value.sensitive_paths} empty="没有追加的敏感路径。" onRemove={(v) => onChange({ ...value, sensitive_paths: value.sensitive_paths.filter((x) => x !== v) })} />
        <div className="inline">
          <input type="text" className="mono" value={pat} onChange={(e) => setPat(e.target.value)} onKeyDown={enter(addPat)} placeholder="~/.aws/" />
          <button type="button" className="btn sm" onClick={addPat} disabled={!pat.trim()}>添加路径</button>
        </div>
      </div>
      <div className="field">
        <label>一键模板</label>
        <div className="inline">
          <button type="button" className="btn sm" onClick={() => onChange({ ...value, sensitive_paths: appendUnique(value.sensitive_paths, SENSITIVE_TEMPLATE) })} title={SENSITIVE_TEMPLATE.join("  ")}>常见敏感文件</button>
          <button type="button" className="btn sm" onClick={() => onChange({ ...value, writable_dirs: appendUnique(value.writable_dirs, TMP_TEMPLATE) })}>临时目录可写</button>
          <button type="button" className="btn sm" disabled={!startDir} onClick={() => startDir && onChange({ ...value, writable_dirs: appendUnique(value.writable_dirs, [startDir]) })}
            title={startDir ? `把 ${startDir} 加入白名单` : "打开过一次会话、知道起始目录后可用"}>起始目录可写</button>
        </div>
        <span className="hint">只追加不覆盖，重复点击不会产生重复项；加入后可以逐条删除。{startDir ? <>起始目录：<span className="mono">{startDir}</span></> : "SSH 连接在会话打开过一次后才知道远端起始目录。"}</span>
      </div>
    </div>
  );
}

function PathList({ items, empty, onRemove }: { items: string[]; empty: string; onRemove: (v: string) => void }) {
  if (items.length === 0) return <div className="note">{empty}</div>;
  return (
    <ul className="path-list">
      {items.map((v) => (
        <li key={v}><span className="mono">{v}</span><button type="button" className="btn link sm" onClick={() => onRemove(v)}>删除</button></li>
      ))}
    </ul>
  );
}

export const policyPath = (connId: string) => `/api/policy/connections/${encodeURIComponent(connId)}`;

// useConnectionPolicy loads a connection's policy for editing.
export function useConnectionPolicy(connId: string | null) {
  const [loaded, setLoaded] = useState<ConnectionPolicy | null>(null);
  const [lists, setLists] = useState<PolicyLists>({ writable_dirs: [], sensitive_paths: [] });
  const [err, setErr] = useState("");
  useEffect(() => {
    if (!connId) return;
    get<ConnectionPolicy>(policyPath(connId))
      .then((p) => { setLoaded(p); setLists({ writable_dirs: p.writable_dirs ?? [], sensitive_paths: p.sensitive_paths ?? [] }); })
      .catch((e) => setErr(errMsg(e)));
  }, [connId]);
  const dirty = !!loaded && (JSON.stringify(lists.writable_dirs) !== JSON.stringify(loaded.writable_dirs ?? []) || JSON.stringify(lists.sensitive_paths) !== JSON.stringify(loaded.sensitive_paths ?? []));
  const save = async (id = connId): Promise<ConnectionPolicy | null> => {
    if (!id) return null;
    const p = await put<ConnectionPolicy>(policyPath(id), lists);
    setLoaded(p);
    return p;
  };
  return { loaded, lists, setLists, err, dirty, save };
}

// ConnectionPolicyDialog edits one connection's policy on its own (ad-hoc
// local shells, the session sidebar).
export function ConnectionPolicyDialog({ connId, title, startDir, onClose, onSaved }: { connId: string; title: string; startDir?: string; onClose: () => void; onSaved?: (p: ConnectionPolicy) => void }) {
  const toast = useToast();
  const cp = useConnectionPolicy(connId);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const save = async () => {
    setBusy(true); setErr("");
    try {
      const p = await cp.save();
      toast("命令策略已保存，下一条命令起生效");
      if (p) onSaved?.(p);
      onClose();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <Modal title={title} onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" onClick={save} disabled={busy || !cp.loaded}>{busy ? "保存中…" : "保存"}</button>
    </>}>
      {cp.err && <div className="err">{cp.err}</div>}
      {cp.loaded && <ConnectionPolicyEditor value={cp.lists} onChange={cp.setLists} startDir={startDir ?? cp.loaded.start_dir} />}
      {err && <div className="err">{err}</div>}
    </Modal>
  );
}
