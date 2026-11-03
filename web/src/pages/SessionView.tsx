import { useCallback, useEffect, useState } from "react";
import { Link, useNavigate, useParams } from "react-router-dom";
import { del, get, patch, post } from "../api";
import { ApprovalCard } from "../components/ApprovalCard";
import { Badge, Empty, SessionStateBadge } from "../components/Bits";
import { ConnectFlow, credentialNeeded } from "../components/ConnectFlow";
import { useConfirm } from "../components/Confirm";
import { policyPath } from "../components/ConnectionPolicyEditor";
import { ControlPanel } from "../components/ControlPanel";
import { ModeControl } from "../components/ModeControl";
import { GrantEditor } from "../components/GrantEditor";
import { Modal } from "../components/Modal";
import { Ticket } from "../components/Ticket";
import { OpsList } from "../components/OpsList";
import { Terminal } from "../components/Terminal";
import { TerminalHistory } from "../components/TerminalHistory";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import { exactCommand } from "../policy";
import type { ConnectionPolicy, Connection, ConnectResult, Credential, Grant, GrantCreated, Op, Rule, Session } from "../types";
import { errMsg, remaining } from "../util";

// How command completion is detected. The prompt hook is the normal case and
// is not shown; the other two are worth a hint.
const INTEGRATION_LABEL: Record<string, string> = { pending: "正在检测 Shell 集成", suffix: "完成检测：后缀标记" };
const INTEGRATION_HINT: Record<string, string> = {
  pending: "刚启动的 Shell 还没报告提示符；在此之前 Agent 命令的完成时间和当前目录可能不准。",
  suffix: "这个 Shell 没有装上提示符钩子，命令完成靠在命令后追加标记判断；当前目录未知，相对路径按白名单外处理。",
};

export function SessionView() {
  const { id = "" } = useParams();
  const nav = useNavigate();
  const toast = useToast();
  const confirm = useConfirm();
  const [session, setSession] = useState<Session | null>(null);
  const [ops, setOps] = useState<Op[]>([]);
  const [grants, setGrants] = useState<Grant[]>([]);
  const [conn, setConn] = useState<Connection | null>(null);
  const [err, setErr] = useState("");
  const [panel, setPanel] = useState(true);
  const [created, setCreated] = useState<GrantCreated | null>(null);
  const [creating, setCreating] = useState(false);
  const [reconnecting, setReconnecting] = useState(false);
  const [editName, setEditName] = useState<string | null>(null);
  const [showEndedGrants, setShowEndedGrants] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const policyConnId = session?.connection_id || "adhoc";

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

  // A new session starts under human control; agents get "human_in_control"
  // until the human hands input over, so the share flow offers it right away.
  const release = async () => {
    try { setSession(await post<Session>(`/api/sessions/${encodeURIComponent(id)}/control`, { action: "release" })); toast("已交还给 Agent"); return true; }
    catch (e) { toast(errMsg(e), "err"); return false; }
  };
  const humanHolds = !!session && session.state === "running" && session.controller === "human";
  const take = async () => {
    try { setSession(await post<Session>(`/api/sessions/${encodeURIComponent(id)}/control`, { action: "take" })); toast("已接管"); } catch (e) { toast(errMsg(e), "err"); }
  };
  const terminate = async () => {
    if (!(await confirm({ title: "终止整个会话？", body: "Shell 进程会被结束，授权仍按有效期保留。Agent 不会自动恢复手动终止的会话，需要你重新连接；若要停止授权，请撤销授权。", confirmLabel: "终止会话", danger: true }))) return;
    try { setSession(await post<Session>(`/api/sessions/${encodeURIComponent(id)}/terminate`)); toast("会话已终止"); } catch (e) { toast(errMsg(e), "err"); }
  };
  // One-click grant: defaults apply (observe+exec+assist, no expiry); the
  // editor below the token adjusts everything afterwards.
  const createGrant = async () => {
    setCreating(true);
    try {
      const r = await post<GrantCreated>("/api/grants", { session_id: id });
      setCreated(r); loadGrants(); loadSession();
    } catch (e) { toast(errMsg(e), "err"); } finally { setCreating(false); }
  };
  const removeGrant = async (g: Grant) => {
    if (!(await confirm({ title: "删除这条授权记录？", body: "授权已经失效，删除后这条记录不再显示。", confirmLabel: "删除" }))) return;
    try { await del(`/api/grants/${encodeURIComponent(g.id)}`); toast("已删除"); loadGrants(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const revoke = async (g: Grant) => {
    if (!(await confirm({ title: `撤销 ${g.agent_name} 的授权？`, body: "Agent 用这个令牌的下一次请求会被拒绝，它尚未执行的请求会被清理。", confirmLabel: "撤销", danger: true }))) return;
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
            ? <input type="text" className="name-edit" aria-label="会话名称" value={editName} autoFocus onChange={(e) => setEditName(e.target.value)} onBlur={saveName} onKeyDown={(e) => { if (e.key === "Enter") saveName(); if (e.key === "Escape") setEditName(null); }} />
            : <><h1 onClick={() => setEditName(session?.name ?? "")} title="点击重命名">{session?.name ?? id}</h1><button className="btn sm" aria-label="重命名会话" title="重命名会话" disabled={!session} onClick={() => setEditName(session?.name ?? "")}><span aria-hidden="true">✎</span></button></>}
          <span className="mono note">{session?.target}</span>
          {session && <SessionStateBadge state={session.state} />}
          {session && INTEGRATION_LABEL[session.integration] && (session.state === "running" || session.state === "starting") && (
            <Badge tone="amber" title={INTEGRATION_HINT[session.integration]}>{INTEGRATION_LABEL[session.integration]}</Badge>
          )}
        </div>
        <div className="actions">
          <button className="btn sm" disabled={!session} onClick={() => setHistoryOpen(true)}>会话记录</button>
          {!panel && pending.length > 0 && <Badge tone="amber">{pending.length} 项待处理</Badge>}
          <button className="btn sm" onClick={() => setPanel((p) => !p)}>{panel ? "隐藏面板" : "显示面板"}</button>
        </div>
      </div>

      {/* End states go above the terminal: below it they fall off the screen. */}
      {session?.recording_error && <div className="err session-notice" role="alert">{session.recording_error}</div>}
      {session?.state === "terminated" && (
        <div className="warn session-notice">会话已终止：可以查看历史输入输出，授权仍按有效期保留，Agent 不会自动重连。<button className="btn link" onClick={() => setReconnecting(true)}>重新连接</button><button className="btn link" onClick={() => nav("/sessions")}>返回会话列表</button></div>
      )}
      {session?.state === "disconnected" && (
        <div className="warn session-notice">
          <span>连接已断开{session.error ? `：${session.error}` : "。"}授权保持有效，Agent 再次访问时自动重连。重连会启动新的 Shell。</span>
          <button className="btn sm primary" onClick={() => setReconnecting(true)}>重新连接</button>
        </div>
      )}
      <div className={`session-body ${panel ? "" : "no-panel"}`}>
        <Terminal sessionId={id} session={session} onSession={setSession} onOp={upsertOp} onNotice={onNotice} onTakeControl={take} pending={pending} />
        {panel && (
          <aside className="side">
            {/* Grouped by who it concerns. "Agent 访问" holds everything about the
                agent: requests waiting for you, what each grant may do, and the
                rules its commands are judged by (whitelist, sensitive paths,
                temporary approvals). Then the human's own controls, then the log. */}
            <div className="panel">
              <div className="panel-head">
                <h2>Agent 访问</h2>
                <button className="btn sm primary" onClick={createGrant} disabled={creating || !session || session.state === "terminated"}>{creating ? "创建中…" : "创建授权"}</button>
              </div>
              <div className="panel-body">
                {pending.length > 0 && (
                  <section className="side-section">
                    <div className="side-section-head"><h3>待审批</h3><Badge tone="amber">{pending.length}</Badge></div>
                    {pending.map((op) => <ApprovalCard key={op.id} op={op} onChanged={upsertOp} />)}
                  </section>
                )}
                <section className="side-section">
                  <div className="side-section-head"><h3>授权与能力</h3>{activeGrants.length > 0 && <span className="note">{activeGrants.length} 个生效中</span>}</div>
                  {humanHolds && activeGrants.length > 0 && !session?.sensitive && (
                    <div className="share-hint">输入控制权在你这里，Agent 提交的命令会被拒绝。<button className="btn sm" onClick={release}>交还给 Agent</button></div>
                  )}
                  {grants.length === 0 ? <div className="note">还没有把这个会话共享给 Agent。点击「创建授权」立即生成令牌；能力、审批和有效期可以随后在这里修改。</div>
                    : (showEndedGrants ? grants : activeGrants).map((g) => (
                      <GrantEditor key={g.id} grant={g} compact onChanged={() => { loadGrants(); loadSession(); }} onRevoke={revoke} onDelete={removeGrant} />
                    ))}
                  {activeGrants.length === 0 && grants.length > 0 && !showEndedGrants && <div className="note">没有生效中的授权。</div>}
                  {grants.length > activeGrants.length && <button className="btn link sm" onClick={() => setShowEndedGrants(!showEndedGrants)}>{showEndedGrants ? "只看有效的" : `显示 ${grants.length - activeGrants.length} 条已失效的授权`}</button>}
                </section>
                {session && (
                  <section className="side-section">
                    <div className="side-section-head"><h3>命令审核</h3><Link className="btn sm" to={`/policy?scope=${encodeURIComponent(policyConnId)}&session=${encodeURIComponent(id)}`}>配置执行策略</Link></div>
                    <SessionRules session={session} onSession={setSession} canInteract={activeGrants.some((g) => g.capabilities.includes("interact"))} connId={policyConnId} />
                  </section>
                )}
              </div>
            </div>
            {session && session.state !== "terminated" && (
              <div className="panel">
                <div className="panel-head"><h2>人工控制</h2></div>
                <div className="panel-body">
                  <ControlPanel session={session} onSession={setSession} onReconnect={() => setReconnecting(true)} onTerminate={terminate} />
                </div>
              </div>
            )}
            <div className="panel">
              <div className="panel-head"><h2>操作记录</h2><span className="note">{ops.length} 条</span></div>
              <div className="panel-body">
                {ops.length === 0 ? <Empty title="还没有操作记录" /> : <OpsList ops={ops} onChanged={upsertOp} />}
              </div>
            </div>
          </aside>
        )}
      </div>

      {historyOpen && session && <TerminalHistory sessionId={id} name={session.name} onClose={() => setHistoryOpen(false)} />}
      {created && (
        <Modal title={`已为 ${created.grant.agent_name} 创建授权`} onClose={() => setCreated(null)} wide foot={humanHolds && !session?.sensitive
          ? <><button className="btn" onClick={() => setCreated(null)}>完成，稍后交还</button><button className="btn primary" onClick={async () => { if (await release()) setCreated(null); }}>交还给 Agent 并完成</button></>
          : <button className="btn primary" onClick={() => setCreated(null)}>完成</button>}>
          <p className="sub" style={{ marginTop: 0 }}>能力、审批与有效期可在会话侧栏随时修改。</p>
          {humanHolds && <div className="warn" style={{ marginBottom: 10 }}>现在输入控制权在你这里：Agent 能看到输出，但提交的命令会被拒绝，直到你交还给 Agent。之后随时可以在「控制」里接管。</div>}
          <Ticket result={created} />
        </Modal>
      )}
      {reconnecting && session && (
        <ConnectFlow
          title={`重新连接：${session.name}`}
          askCredential={credentialNeeded(session.kind, conn?.ssh?.auth_method, conn?.has_credential ?? session.kind !== "ssh", conn?.ssh?.identity_file, conn?.ssh?.key_id)}
          begin={(cred?: Credential) => post<ConnectResult>(`/api/sessions/${encodeURIComponent(id)}/reconnect`, cred ? { credential: cred } : {})}
          onDone={(s) => { setReconnecting(false); setSession(s); toast("已重新连接；这是一个新的 Shell 进程，远端原有进程状态不会恢复", "warn"); }}
          onCancel={() => setReconnecting(false)}
        />
      )}

    </div>
  );
}

// SessionRules shows how the agent's commands are reviewed in this session: the
// review mode (command / interactive window), the directory the shell is in,
// the connection's whitelist and extra sensitive paths, and the temporary
// approvals granted here (revocable in place).
function SessionRules({ session, onSession, canInteract, connId }: { session: Session; onSession: (s: Session) => void; canInteract: boolean; connId: string }) {
  const toast = useToast();
  const [cp, setCp] = useState<ConnectionPolicy | null>(null);
  const [rules, setRules] = useState<Rule[]>([]);
  const load = useCallback(() => { get<ConnectionPolicy>(policyPath(connId)).then(setCp).catch(() => {}); }, [connId]);
  const loadRules = useCallback(() => {
    get<Rule[]>("/api/policy/rules").then((xs) => setRules(xs.filter((r) => r.session_id === session.id && !(r.expires_at && new Date(r.expires_at).getTime() < Date.now())))).catch(() => {});
  }, [session.id]);
  useEffect(() => { load(); }, [load]);
  useEffect(() => { loadRules(); }, [loadRules]);
  useEvents(["policy"], (ev) => { if (!ev.id || ev.id === connId) load(); });
  useEvents(["rule"], loadRules);
  const revokeRule = async (r: Rule) => {
    try { await del(`/api/policy/rules/${encodeURIComponent(r.id)}`); toast("已撤销临时放行"); loadRules(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const dirs = cp?.writable_dirs ?? [];
  const sensitive = cp?.sensitive_paths ?? [];
  return (
    <>
      <dl className="rule-kv">
        {session.state !== "terminated" && <><dt>审核方式</dt><dd><ModeControl session={session} onSession={onSession} canInteract={canInteract} /></dd></>}
        <dt>策略</dt>
        <dd>{cp?.command_policy ? <Badge tone="teal">单独配置</Badge> : <Badge tone="grey">跟随全局</Badge>}</dd>
        <dt>当前目录</dt><dd>{session.cwd ? <span className="mono">{session.cwd}</span> : <span className="note">未知</span>}</dd>
        <dt>白名单目录</dt><dd>{dirs.length ? dirs.map((d) => <div key={d} className="mono">{d}</div>) : <span className="note">无，按命令策略判定</span>}</dd>
        <dt>敏感路径</dt><dd>{sensitive.length ? <span title={sensitive.join("\n")}>内置识别 + 追加 {sensitive.length} 条</span> : <span className="note">只用内置识别</span>}</dd>
        <dt>临时放行</dt>
        <dd>
          {rules.length === 0 && <span className="note">无</span>}
          {rules.map((r) => (
            <div key={r.id} className="temp-rule">
              <div className="mono">{r.kind === "interact" ? "（交互模式申请）" : exactCommand(r.pattern)}</div>
              <div className="note">{r.kind !== "interact" && <>在 <span className="mono">{r.cwd || "未知目录"}</span> · </>}{r.expires_at ? remaining(r.expires_at) : "长期"} · <button className="btn link sm" onClick={() => revokeRule(r)}>撤销</button></div>
            </div>
          ))}
        </dd>
      </dl>
      <p className="note" style={{ margin: 0 }}>策略、白名单和敏感路径{session.connection_id ? `属于连接「${session.connection_name ?? ""}」，同一连接的会话共用` : "由本地临时会话共用"}；临时放行只放行这个会话里同一授权在同一目录下提交的相同命令。</p>
    </>
  );
}
