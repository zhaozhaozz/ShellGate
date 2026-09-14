import { useCallback, useEffect, useState } from "react";
import { get, post } from "../api";
import { useToast } from "./Toast";
import type { SSHConfigListing, SSHConfigSyncResult } from "../types";
import { errMsg } from "../util";

// Shows where ssh_config hosts come from and lets the user force a sync. The
// server reconciles the file on its own; the listing only explains the path
// and why a host was skipped.
export function SSHConfigStrip({ onSynced }: { onSynced: () => void }) {
  const toast = useToast();
  const [listing, setListing] = useState<SSHConfigListing | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncErrors, setSyncErrors] = useState<Record<string, string>>({});
  const loadListing = useCallback(() => get<SSHConfigListing>("/api/ssh-config/hosts").then(setListing).catch(() => setListing(null)), []);
  useEffect(() => { loadListing(); }, [loadListing]);

  const sync = async () => {
    setSyncing(true);
    try {
      const r = await post<SSHConfigSyncResult>("/api/ssh-config/sync");
      toast(`已同步：新增 ${r.added.length}，更新 ${r.updated.length}，移除 ${r.removed.length}`);
      setSyncErrors(r.errors ?? {});
      loadListing(); onSynced();
    } catch (e) { toast(errMsg(e), "err"); } finally { setSyncing(false); }
  };

  if (!listing) return null;
  const skipped = listing.hosts.filter((h) => !h.importable);
  const errorAliases = Object.keys(syncErrors);
  return (
    <>
      <div className="note" style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", margin: "0 0 12px" }}>
        <span>ssh_config：<span className="mono">{listing.path}</span>{!listing.exists && <span style={{ color: "var(--grey)" }}>（文件不存在）</span>}</span>
        <button className="btn sm" onClick={sync} disabled={syncing}>{syncing ? "同步中…" : "立即同步"}</button>
        {skipped.length > 0 && (
          <details>
            <summary style={{ cursor: "pointer" }}>{skipped.length} 个主机未同步</summary>
            <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
              {skipped.map((h) => <li key={h.alias}><span className="mono">{h.alias}</span> — {h.reason || "不可导入"}</li>)}
            </ul>
          </details>
        )}
      </div>
      {errorAliases.length > 0 && <div className="err">同步时跳过：{errorAliases.map((a) => `${a}（${syncErrors[a]}）`).join("；")}</div>}
    </>
  );
}
