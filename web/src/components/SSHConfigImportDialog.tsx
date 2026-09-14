import { useCallback, useEffect, useState } from "react";
import { get, post } from "../api";
import type { Connection, ImportResult, SSHConfigHost, SSHConfigListing } from "../types";
import { errMsg } from "../util";
import { Badge, Empty } from "./Bits";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

const basename = (p: string) => p.split("/").filter(Boolean).pop() ?? p;

// SSHConfigImportDialog lists the hosts of the service user's ssh_config and
// imports selected ones as connections. Key material is never copied: the
// created connection only references the identity file path on the server.
export function SSHConfigImportDialog({ onClose, onImported, onOpen }: { onClose: () => void; onImported: () => void; onOpen: (conn: Connection) => void }) {
  const toast = useToast();
  const [listing, setListing] = useState<SSHConfigListing | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [errors, setErrors] = useState<Record<string, string>>({});

  const load = useCallback(() => get<SSHConfigListing>("/api/ssh-config/hosts").then((l) => { setListing(l); setErr(""); }).catch((e) => setErr(errMsg(e))), []);
  useEffect(() => { load(); }, [load]);

  const hosts = listing?.hosts ?? [];
  const importable = hosts.filter((h) => h.importable);
  const allSelected = importable.length > 0 && importable.every((h) => selected.has(h.alias));

  const toggle = (alias: string) => setSelected((s) => { const n = new Set(s); if (n.has(alias)) n.delete(alias); else n.add(alias); return n; });
  const toggleAll = () => setSelected(allSelected ? new Set() : new Set(importable.map((h) => h.alias)));

  // runImport posts the aliases and reports counts; returns the imported connections.
  const runImport = async (aliases: string[]): Promise<Connection[]> => {
    setBusy(true); setErrors({});
    try {
      const r = await post<ImportResult>("/api/ssh-config/import", { aliases });
      const errs = r.errors ?? {};
      setErrors(errs);
      const ok = r.imported?.length ?? 0;
      const bad = Object.keys(errs).length;
      toast(bad ? `已导入 ${ok} 个，${bad} 个失败` : `已导入 ${ok} 个连接`, bad ? "warn" : "ok");
      await load();
      onImported();
      return r.imported ?? [];
    } catch (e) { toast(errMsg(e), "err"); return []; } finally { setBusy(false); }
  };

  const importSelected = async () => {
    const imported = await runImport(Array.from(selected));
    if (imported.length > 0) setSelected(new Set());
  };

  const importAndOpen = async (h: SSHConfigHost) => {
    const imported = await runImport([h.alias]);
    const conn = imported.find((c) => c.ssh?.alias === h.alias) ?? imported[0];
    if (conn) onOpen(conn);
  };

  const status = (h: SSHConfigHost) => {
    if (h.connection_id) return <Badge tone="green">已导入</Badge>;
    if (!h.importable) return <Badge tone="red" title={h.reason}>不可导入</Badge>;
    return <Badge tone="grey">未导入</Badge>;
  };

  const identity = (h: SSHConfigHost) => {
    if (h.identity_file) return <span className="mono" title={h.identity_file}>{basename(h.identity_file)}</span>;
    if (h.identity_files && h.identity_files.length > 0) return <><span className="mono" title={h.identity_files[0]}>{basename(h.identity_files[0])}</span> <Badge tone="grey">未找到</Badge></>;
    return <span className="note">-</span>;
  };

  return (
    <Modal title="从 ssh_config 导入" onClose={onClose} wide foot={<>
      <button className="btn" onClick={onClose}>关闭</button>
      <button className="btn primary" disabled={busy || selected.size === 0} onClick={importSelected}>{busy ? "导入中…" : `导入所选 (${selected.size})`}</button>
    </>}>
      <p className="note">配置文件：<span className="mono">{listing?.path ?? "…"}</span></p>
      <p className="hint">导入只记录主机、端口、用户名、私钥文件路径和跳板机；私钥内容不会被复制，连接时由服务读取。</p>
      {err && <div className="err">{err}</div>}
      {listing && !listing.exists && <Empty title="该主机上没有 ssh_config">（{listing.path}）</Empty>}
      {listing && listing.exists && hosts.length === 0 && <Empty title="ssh_config 里没有可导入的主机">只有通配 Host 条目或文件为空。</Empty>}
      {hosts.length > 0 && (
        <div className="tbl-wrap">
          <table>
            <thead>
              <tr>
                <th><input type="checkbox" checked={allSelected} disabled={importable.length === 0} onChange={toggleAll} aria-label="全选" /></th>
                <th>别名</th><th>目标</th><th>私钥</th><th>跳板</th><th>状态</th><th></th>
              </tr>
            </thead>
            <tbody>
              {hosts.map((h) => (
                <tr key={h.alias}>
                  <td><input type="checkbox" checked={selected.has(h.alias)} disabled={!h.importable || busy} onChange={() => toggle(h.alias)} /></td>
                  <td><b>{h.alias}</b>{h.source && <div className="note mono" title={h.source}>{basename(h.source)}</div>}</td>
                  <td className="mono">{h.user}@{h.hostname}:{h.port}</td>
                  <td>{identity(h)}</td>
                  <td className="mono">{h.proxy_jump || "-"}</td>
                  <td>
                    {status(h)}
                    {!h.importable && h.reason && <div className="note">{h.reason}</div>}
                    {errors[h.alias] && <div className="err" style={{ marginTop: 4 }}>{errors[h.alias]}</div>}
                  </td>
                  <td className="actions">
                    {h.importable && <button className="btn sm" disabled={busy} onClick={() => importAndOpen(h)}>导入并打开</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Modal>
  );
}
