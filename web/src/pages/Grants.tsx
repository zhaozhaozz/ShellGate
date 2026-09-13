import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { del, get, post } from "../api";
import { CapChips, Empty, GrantStatusBadge } from "../components/Bits";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Grant, Session } from "../types";
import { errMsg, fmtTime, remaining, timeAgo } from "../util";

export function Grants() {
  const toast = useToast();
  const [items, setItems] = useState<Grant[]>([]);
  const [sessions, setSessions] = useState<Record<string, Session>>({});
  const [err, setErr] = useState("");
  const load = useCallback(() => {
    get<Grant[]>("/api/grants").then(setItems).catch((e) => setErr(errMsg(e)));
    get<Session[]>("/api/sessions?all=1").then((xs) => setSessions(Object.fromEntries(xs.map((s) => [s.id, s])))).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  useEvents(["grant", "session"], load);

  const revoke = async (g: Grant) => {
    if (!confirm(`撤销 ${g.agent_name} 对会话的授权？其尚未执行的请求会被清理。`)) return;
    try { await post(`/api/grants/${encodeURIComponent(g.id)}/revoke`); toast("已撤销"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const remove = async (g: Grant) => {
    if (!confirm("删除这条授权记录？")) return;
    try { await del(`/api/grants/${encodeURIComponent(g.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  return (
    <>
      <div className="page-head">
        <div><h1>共享授权</h1><div className="sub">每条授权只针对一个会话和一个 Agent；撤销后所有接口立即停止接受该令牌。在会话页创建新授权。</div></div>
      </div>
      {err && <div className="err">{err}</div>}
      {items.length === 0 ? <Empty title="还没有授权">打开一个会话，在右侧「共享授权」中创建。</Empty> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>Agent</th><th>会话</th><th>能力</th><th>审批</th><th>状态</th><th>有效期</th><th>最近使用</th><th>创建时间</th><th></th></tr></thead>
            <tbody>
              {items.map((g) => (
                <tr key={g.id}>
                  <td><b>{g.agent_name}</b><div className="note mono">{g.id}</div>{g.note && <div className="note">{g.note}</div>}</td>
                  <td>{sessions[g.session_id] ? <Link to={`/sessions/${g.session_id}`}>{sessions[g.session_id].name}</Link> : <span className="mono">{g.session_id}</span>}</td>
                  <td><CapChips caps={g.capabilities} /></td>
                  <td>{g.require_approval ? "每条审批" : "按策略"}</td>
                  <td><GrantStatusBadge status={g.status} /></td>
                  <td>{g.status === "active" ? remaining(g.expires_at) : g.expires_at ? fmtTime(g.expires_at) : "长期"}</td>
                  <td>{timeAgo(g.last_used_at)}</td>
                  <td>{fmtTime(g.created_at)}</td>
                  <td className="actions">
                    {g.status === "active" ? <button className="btn sm danger" onClick={() => revoke(g)}>撤销</button> : <button className="btn sm" onClick={() => remove(g)}>删除</button>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  );
}
