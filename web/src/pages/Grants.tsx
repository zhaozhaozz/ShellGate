import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { del, get, post } from "../api";
import { Empty } from "../components/Bits";
import { useConfirm } from "../components/Confirm";
import { GrantEditor } from "../components/GrantEditor";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Grant, Session } from "../types";
import { errMsg, fmtTime } from "../util";

export function Grants() {
  const toast = useToast();
  const confirm = useConfirm();
  const [items, setItems] = useState<Grant[] | null>(null);
  const [sessions, setSessions] = useState<Record<string, Session>>({});
  const [err, setErr] = useState("");
  const [showAll, setShowAll] = useState(false);
  const load = useCallback(() => {
    get<Grant[]>("/api/grants").then(setItems).catch((e) => setErr(errMsg(e)));
    get<Session[]>("/api/sessions?all=1").then((xs) => setSessions(Object.fromEntries(xs.map((s) => [s.id, s])))).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  useEvents(["grant", "session"], load);

  const revoke = async (g: Grant) => {
    if (!(await confirm({ title: `撤销 ${g.agent_name} 的授权？`, body: "Agent 用这个令牌的下一次请求会被拒绝，它尚未执行的请求会被清理。", confirmLabel: "撤销", danger: true }))) return;
    try { await post(`/api/grants/${encodeURIComponent(g.id)}/revoke`); toast("已撤销"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const remove = async (g: Grant) => {
    if (!(await confirm({ title: "删除这条授权记录？", body: "授权已经失效，删除后这条记录不再显示。", confirmLabel: "删除" }))) return;
    try { await del(`/api/grants/${encodeURIComponent(g.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  // Ended grants (revoked, expired, session ended) stay folded by default.
  const all = items ?? [];
  const live = all.filter((g) => g.status === "active");
  const shown = showAll ? all : live;
  const ended = all.length - live.length;

  return (
    <>
      <div className="page-head">
        <div><h1>共享授权</h1><div className="sub">每条授权只针对一个会话和一个 Agent；能力、审批与有效期可随时修改，撤销后所有接口立即停止接受该令牌。在会话页创建新授权。</div></div>
      </div>
      {err && <div className="err">{err}</div>}
      {items === null ? <div className="empty">加载中…</div> : items.length === 0 ? <Empty title="还没有授权">打开一个会话，在右侧「共享授权」中创建。</Empty>
        : shown.length === 0 ? <Empty title="没有生效中的授权">已撤销、已过期和会话已结束的授权默认收起。</Empty> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>会话</th><th>授权（可直接修改）</th><th>创建时间</th></tr></thead>
            <tbody>
              {shown.map((g) => (
                <tr key={g.id}>
                  <td>{sessions[g.session_id] ? <Link to={`/sessions/${g.session_id}`}>{sessions[g.session_id].name}</Link> : <span className="mono">{g.session_id}</span>}{g.note && <div className="note">{g.note}</div>}</td>
                  <td><GrantEditor grant={g} onChanged={load} onRevoke={revoke} onDelete={remove} /></td>
                  <td>{fmtTime(g.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {ended > 0 && <button className="btn link sm" style={{ marginTop: 10 }} onClick={() => setShowAll(!showAll)}>{showAll ? "只看有效的" : `显示 ${ended} 条已失效的授权`}</button>}
    </>
  );
}
