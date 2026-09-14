import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { get, patch, post } from "../api";
import { ApprovalCard } from "../components/ApprovalCard";
import { Badge, CapChips, Empty, GrantStatusBadge, SessionStateBadge } from "../components/Bits";
import { ConnectFlow, credentialNeeded } from "../components/ConnectFlow";
import { ControlPanel } from "../components/ControlPanel";
import { GrantDialog } from "../components/GrantDialog";
import { OpsList } from "../components/OpsList";
import { Terminal } from "../components/Terminal";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Connection, ConnectResult, Credential, Grant, Op, Session } from "../types";
import { errMsg, remaining } from "../util";

const INTEGRATION_LABEL: Record<string, string> = { pending: "检测集成中", prompt: "Shell 集成", suffix: "后缀标记" };

export function SessionView() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const toast = useToast();
  const [session, setSession] = useState<Session | null>(null);
  const [ops, setOps] = useState<Op[]>([]);
  const [grants, setGrants] = useState<Grant[]>([]);
  const [conn, setConn] = useState<Connection | null>(null);
  const [err, setErr] = useState("");
  const [panel, setPanel] = useState(true);
  const [granting, setGranting] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [editName, setEditName] = useState<string | null>(null);

  const loadSession = useCallback(() => get<Session>(`/api/sessions/${encodeURIComponent(id)}`).then((s) => { setSession(s); setErr(""); }).catch((e) => setErr(errMsg(e))), [id]);
  const loadOps = useCallback(() => get<Op[]>(`/api/sessions/${encodeURIComponent(id)}/ops?limit=100`).then(setOps).catch(() => {}), [id]);
  const loadGrants = useCallback(() => get<Grant[]>(`/api/grants?session_id=${encodeURIComponent(id)}`).then(setGrants).catch(() => {}), [id]);
  useEffect(() => { loadSession(); loadOps(); loadGrants(); }, [loadSession, loadOps, loadGrants]);
  useEffect(() => {
    if (!session?.connection_id) { setConn(null); return; }
    get<Connection[]>("/api/connections").then((xs) => setConn(xs.find((c) => c.id === session.connection_id) ?? null)).catch(() => {});
  }, [session?.connection_id]);
  useEvents(["session", "op", "grant"], (ev) => {
    if (ev.session_id && ev.session_id !== id && ev.id !== id) return;
    if (ev.kind === "session") loadSession();
    if (ev.kind === "op") loadOps();
    if (ev.kind === "grant") { loadGrants(); loadSession(); }
  });

  // Ops arrive both from the WebSocket (fast path) and from refetches.
  const upsertOp = useCallback((op: Op) => setOps((xs) => (xs.some((x) => x.id === op.id) ? xs.map((x) => (x.id === op.id ? op : x)) : [op, ...xs])), []);
  const onNotice = useCallback((level: "info" | "warn", text: string) => toast(text, level === "warn" ? "warn" : "ok"), [toast]);

  const take = async () => {
    try { setSession(await post<Session>(`/api/sessions/${encodeURIComponent(id)}/control`, { action: "take" })); toast("已接管"); } catch (e) { toast(errMsg(e), "err"); }
  };
  const terminate = async () => {
    if (!confirm("终止整个会话？Shell 进程将被结束，所有针对该会话的授权失效。")) return;
    try { setSession(await post<Session>(`/api/sessions/${encodeURIComponent(id)}/terminate`)); toast("会话已终止"); } catch (e) { toast(errMsg(e), "err"); }
  };
  const revoke = async (g: Grant) => {
    if (!confirm(`撤销 ${g.agent_name} 的授权？`)) return;
    try { await post(`/api/grants/${encodeURIComponent(g.id)}/revoke`); toast("已撤销"); loadGrants(); loadSession(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const saveName = async () => {
    if (editName === null) return;
    const name = editName.trim();
    setEditName(null);
    if (!name || name === session?.name) return;
    try { setSession(await patch<Session>(`/api/sessions/${encodeURIComponent(id)}`, { name })); } catch (e) { toast(errMsg(e), "err"); }
  };

  const pending = ops.filter((o) => o.state === "pending_approval" || o.state === "waiting_human");
  const activeGrants = grants.filter((g) => g.status === "active");

  if (err && !session) return <><div className="crumbs"><Link to="/sessions">会话</Link> / {id}</div><div className="err">{err}</div></>;
  return (
    <div className="session-page">
      <div className="session-head">
        <div className="title">
          <Link to="/sessions" className="note">← 会话</Link>
          {editName !== null
            ? <input type="text" className="name-edit" value={editName} autoFocus onChange={(e) => setEditName(e.target.value)} onBlur={saveName} onKeyDown={(e) => { if (e.key === "Enter") saveName(); if (e.key === "Escape") setEditName(null); }} />
            : <h1 onClick={() => setEditName(session?.name ?? "")} title="点击重命名">{session?.name ?? id}</h1>}
          <span className="mono note">{session?.target}</span>
          {session && <SessionStateBadge state={session.state} />}
          {session && <Badge tone={session.integration === "pending" ? "amber" : "grey"} title="命令完成检测方式">{INTEGRATION_LABEL[session.integration] ?? session.integration}</Badge>}
          {session && session.state === "running" && <span className="note">{session.cols}×{session.rows}</span>}
        </div>
        <div className="actions">
          {(pending.length > 0) && <Badge tone="amber">{pending.length} 项待处理</Badge>}
          <button className="btn sm" onClick={() => setPanel((p) => !p)}>{panel ? "隐藏面板" : "显示面板"}</button>
        </div>
      </div>

      <div className={`session-body ${panel ? "" : "no-panel"}`}>
        <Terminal sessionId={id} session={session} onSession={setSession} onOp={upsertOp} onNotice={onNotice} onTakeControl={take} />
        {panel && (
          <aside className="side">
            {session && (
              <div className="panel">
                <div className="panel-head"><h2>控制</h2></div>
                <div className="panel-body">
                  <ControlPanel session={session} onSession={setSession} onReconnect={() => setReconnecting(true)} onTerminate={terminate} />
                </div>
              </div>
            )}
            <div className="panel">
              <div className="panel-head"><h2>待处理</h2>{pending.length > 0 && <Badge tone="amber">{pending.length}</Badge>}</div>
              <div className="panel-body">
                {pending.length === 0 ? <div className="note">没有等待你处理的请求。</div> : pending.map((op) => <ApprovalCard key={op.id} op={op} onChanged={upsertOp} />)}
              </div>
            </div>
            <div className="panel">
              <div className="panel-head"><h2>共享授权</h2><button className="btn sm primary" onClick={() => setGranting(true)} disabled={!session || session.state === "terminated"}>创建授权</button></div>
              <div className="panel-body">
                {grants.length === 0 ? <div className="note">还没有把这个会话共享给 Agent。</div> : grants.map((g) => (
                  <div className="grant" key={g.id}>
                    <div className="who"><span>{g.agent_name}</span><GrantStatusBadge status={g.status} /></div>
                    <div className="acts"><CapChips caps={g.capabilities} />{g.require_approval && <Badge tone="amber">每条审批</Badge>}</div>
                    <div className="when">{g.status === "active" ? remaining(g.expires_at) : ""} · <span className="mono">{g.id}</span></div>
                    {g.status === "active" && <div className="ops"><button className="btn sm danger" onClick={() => revoke(g)}>撤销</button></div>}
                  </div>
                ))}
                {activeGrants.length === 0 && grants.length > 0 && <div className="note">没有生效中的授权。</div>}
              </div>
            </div>
            <div className="panel">
              <div className="panel-head"><h2>操作记录</h2><span className="note">{ops.length} 条</span></div>
              <div className="panel-body">
                {ops.length === 0 ? <Empty title="还没有操作记录" /> : <OpsList ops={ops} onChanged={upsertOp} />}
              </div>
            </div>
          </aside>
        )}
      </div>

      {granting && session && <GrantDialog sessionId={id} sessionName={session.name} onClose={() => setGranting(false)} onCreated={() => { loadGrants(); loadSession(); }} />}
      {reconnecting && session && (
        <ConnectFlow
          title={`重新连接：${session.name}`}
          askCredential={credentialNeeded(session.kind, conn?.ssh?.auth_method, conn?.has_credential ?? session.kind !== "ssh", conn?.ssh?.identity_file, conn?.ssh?.key_id)}
          begin={(cred?: Credential) => post<ConnectResult>(`/api/sessions/${encodeURIComponent(id)}/reconnect`, cred ? { credential: cred } : {})}
          onDone={(s) => { setReconnecting(false); setSession(s); toast("已重新连接；这是一个新的 Shell 进程，远端原有进程状态不会恢复", "warn"); }}
          onCancel={() => setReconnecting(false)}
        />
      )}
      {session?.state === "terminated" && <div className="warn" style={{ marginTop: 12 }}>会话已终止。<button className="btn link" onClick={() => nav("/sessions")}>返回会话列表</button></div>}
    </div>
  );
}
