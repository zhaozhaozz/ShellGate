import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get } from "../api";
import { Empty } from "../components/Bits";
import type { AuditEvent } from "../types";
import { errMsg, fmtTime } from "../util";

export function Audit() {
  const [items, setItems] = useState<AuditEvent[]>([]);
  const [err, setErr] = useState("");
  const [f, setF] = useState({ session_id: "", agent: "", type: "", since: "", until: "" });
  const [busy, setBusy] = useState(false);

  const load = useCallback(async (beforeId?: number) => {
    setBusy(true); setErr("");
    const q = new URLSearchParams();
    if (f.session_id) q.set("session_id", f.session_id.trim());
    if (f.agent) q.set("agent", f.agent.trim());
    if (f.type) q.set("type", f.type.trim());
    if (f.since) q.set("since", new Date(f.since).toISOString());
    if (f.until) q.set("until", new Date(f.until).toISOString());
    q.set("limit", "200");
    if (beforeId) q.set("before_id", String(beforeId));
    try {
      const xs = await get<AuditEvent[]>(`/api/audit?${q.toString()}`);
      setItems((old) => (beforeId ? [...old, ...xs] : xs));
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }, [f]);
  useEffect(() => { load(); }, [load]);

  const last = items[items.length - 1];
  return (
    <>
      <div className="page-head">
        <div><h1>审计</h1><div className="sub">操作主体、命令提交、规则判定、审批结果、控制权切换、授权变更。敏感阶段的内容不会出现在这里。</div></div>
      </div>
      <div className="panel section">
        <div className="panel-body filters">
          <input type="text" placeholder="会话 ID" value={f.session_id} onChange={(e) => setF({ ...f, session_id: e.target.value })} />
          <input type="text" placeholder="Agent（grant/名称）" value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} />
          <input type="text" placeholder="事件类型，如 op.submit" value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })} />
          <input type="datetime-local" value={f.since} onChange={(e) => setF({ ...f, since: e.target.value })} title="起始时间" />
          <input type="datetime-local" value={f.until} onChange={(e) => setF({ ...f, until: e.target.value })} title="截止时间" />
          <button className="btn" onClick={() => load()} disabled={busy}>刷新</button>
        </div>
      </div>
      {err && <div className="err">{err}</div>}
      {items.length === 0 ? <Empty title="没有匹配的审计事件" /> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>时间</th><th>类型</th><th>会话</th><th>主体</th><th>操作</th><th>详情</th></tr></thead>
            <tbody>
              {items.map((e) => (
                <tr key={e.id}>
                  <td className="mono nowrap">{fmtTime(e.ts)}</td>
                  <td className="mono">{e.type}</td>
                  <td className="mono">{e.session_id ? <Link to={`/sessions/${e.session_id}`}>{e.session_id}</Link> : "-"}</td>
                  <td className="mono">{e.agent || "-"}</td>
                  <td className="mono">{e.op_id || "-"}</td>
                  <td>{e.detail && Object.keys(e.detail).length > 0 ? <details><summary className="note">{summary(e.detail)}</summary><pre className="snippet">{JSON.stringify(e.detail, null, 2)}</pre></details> : <span className="note">-</span>}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {last && <div className="actions" style={{ marginTop: 10 }}><button className="btn" disabled={busy} onClick={() => load(last.id)}>加载更早</button></div>}
        </div>
      )}
    </>
  );
}

function summary(d: Record<string, unknown>): string {
  const s = Object.entries(d).map(([k, v]) => `${k}=${typeof v === "string" ? v : JSON.stringify(v)}`).join("  ");
  return s.length > 100 ? s.slice(0, 100) + "…" : s;
}
