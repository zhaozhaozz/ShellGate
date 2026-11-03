import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useNavigate } from "react-router-dom";
import { del, get, post } from "../api";
import { Badge, ControllerBadge, ModeBadge, SessionStateBadge } from "../components/Bits";
import { ConnectFlow, credentialNeeded } from "../components/ConnectFlow";
import { useConfirm } from "../components/Confirm";
import { ConnectionDialog } from "../components/ConnectionDialog";
import { basename } from "../components/KeyDialogs";
import { Modal } from "../components/Modal";
import { SSHConfigStrip } from "../components/SSHConfigStrip";
import { SessionGrantsDialog } from "../components/SessionGrantsDialog";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { ConnectResult, Connection, Credential, KeyPair, Proxy, Session } from "../types";
import { errMsg, fmtTime, parseEnvLines } from "../util";

// Ids of the two synthetic groups: ad-hoc local shells and sessions whose
// connection no longer exists.
const LOCAL_ID = "local";
const OTHER_ID = "other";

interface Group {
  id: string;
  conn: Connection | null; // null for the synthetic groups
  sessions: Session[];
}

function readExpanded(id: string): boolean | null {
  try {
    const v = localStorage.getItem(`shellgate_expand_${id}`);
    return v === null ? null : v === "1";
  } catch { return null; }
}
function writeExpanded(id: string, on: boolean) {
  try { localStorage.setItem(`shellgate_expand_${id}`, on ? "1" : "0"); } catch { /* private mode */ }
}

export function Sessions() {
  const nav = useNavigate();
  const toast = useToast();
  const confirm = useConfirm();
  const [sessions, setSessions] = useState<Session[]>([]);
  const [conns, setConns] = useState<Connection[]>([]);
  const [connsLoaded, setConnsLoaded] = useState(false);
  const [keys, setKeys] = useState<KeyPair[]>([]);
  const [proxies, setProxies] = useState<Proxy[]>([]);
  const [showAll, setShowAll] = useState(false);
  const [err, setErr] = useState("");
  const [expanded, setExpanded] = useState<Record<string, boolean>>({});
  const [creatingLocal, setCreatingLocal] = useState(false);
  const [editing, setEditing] = useState<Connection | null | "new">(null);
  const [copying, setCopying] = useState<Connection | null>(null);
  const [opening, setOpening] = useState<Connection | null>(null);
  const [grantSession, setGrantSession] = useState<Session | null>(null);
  const [reconnecting, setReconnecting] = useState<{ session: Session; conn: Connection | null } | null>(null);

  const load = useCallback(() => {
    get<Session[]>(`/api/sessions${showAll ? "?all=1" : ""}`).then(setSessions).catch((e) => setErr(errMsg(e)));
    get<Connection[]>("/api/connections").then((xs) => { setConns(xs); setConnsLoaded(true); }).catch((e) => setErr(errMsg(e)));
    get<KeyPair[]>("/api/keys").then(setKeys).catch(() => {});
    get<Proxy[]>("/api/proxies").then(setProxies).catch(() => {});
  }, [showAll]);
  useEffect(() => { load(); }, [load]);
  useEvents(["session", "connection", "grant", "op", "proxy"], load);

  // Group sessions under their connection; local shells without a saved
  // connection form the first group, orphans (deleted connection) the last.
  const groups = useMemo<Group[]>(() => {
    const byConn = new Map<string, Session[]>();
    const local: Session[] = [];
    const other: Session[] = [];
    const known = new Set(conns.map((c) => c.id));
    for (const s of sessions) {
      if (s.connection_id && known.has(s.connection_id)) {
        byConn.set(s.connection_id, [...(byConn.get(s.connection_id) ?? []), s]);
      } else if (!s.connection_id && s.kind === "local") local.push(s);
      else other.push(s);
    }
    const out: Group[] = [{ id: LOCAL_ID, conn: null, sessions: local }];
    for (const c of conns) out.push({ id: c.id, conn: c, sessions: byConn.get(c.id) ?? [] });
    if (other.length > 0) out.push({ id: OTHER_ID, conn: null, sessions: other });
    return out;
  }, [sessions, conns]);

  const isExpanded = (g: Group) => {
    if (expanded[g.id] !== undefined) return expanded[g.id];
    const stored = readExpanded(g.id);
    if (stored !== null) return stored;
    return g.sessions.some((s) => s.state !== "terminated");
  };
  const toggle = (g: Group) => {
    const next = !isExpanded(g);
    setExpanded((m) => ({ ...m, [g.id]: next }));
    writeExpanded(g.id, next);
  };
  // Buttons and links inside the row must not toggle it.
  const onRowClick = (g: Group) => (e: React.MouseEvent) => {
    if ((e.target as HTMLElement).closest("button, a, input, select")) return;
    toggle(g);
  };

  const removeConn = async (c: Connection) => {
    if (!(await confirm({ title: `删除连接「${c.name}」？`, body: "已保存的凭据、这个连接的白名单目录和敏感路径会一起删除；它的会话记录保留在「其他会话」里。", confirmLabel: "删除", danger: true }))) return;
    try { await del(`/api/connections/${encodeURIComponent(c.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const terminate = async (s: Session) => {
    if (!(await confirm({ title: `终止会话「${s.name}」？`, body: "Shell 会被结束，授权仍按有效期保留。Agent 不会自动恢复手动终止的会话，需要你重新连接；若要停止授权，请撤销授权。", confirmLabel: "终止会话", danger: true }))) return;
    try { await post(`/api/sessions/${encodeURIComponent(s.id)}/terminate`); toast("会话已终止"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const keyName = (id: string) => keys.find((k) => k.id === id)?.name ?? id.slice(0, 12);

  return (
    <>
      <div className="page-head">
        <div><h1>会话与连接</h1><div className="sub">每个连接下列出它的会话；人类与 Agent 共享同一个持久 Shell，后台服务持有会话，关闭浏览器后仍然存在。</div></div>
        <div className="actions">
          <label className="inline note"><input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} /> 显示已结束</label>
          <button className="btn primary" onClick={() => setEditing("new")}>新建连接</button>
        </div>
      </div>
      <SSHConfigStrip onSynced={load} />
      {err && <div className="err">{err}</div>}
      <div className="tbl-wrap">
        <table className="grp-table">
          <thead><tr><th>名称</th><th>类型</th><th>目标</th><th>认证</th><th>会话</th><th className="num">待审批</th><th></th></tr></thead>
          {groups.map((g) => {
            const open = isExpanded(g);
            const c = g.conn;
            const synced = !!c?.ssh?.alias;
            const pending = g.sessions.reduce((n, s) => n + s.pending_approvals + s.waiting_human, 0);
            return (
              <tbody key={g.id} className="grp" data-item={g.id} data-expanded={open ? "1" : "0"}>
                <tr className="grp-row" onClick={onRowClick(g)}>
                  <td>
                    <span className="chev" aria-hidden="true">{open ? "▼" : "▶"}</span>
                    {c ? (
                      <><b title={c.id}>{c.name}</b>{synced && <div><Badge tone="grey">ssh_config: {c.ssh!.alias}</Badge></div>}</>
                    ) : g.id === LOCAL_ID ? (
                      <><b>本地 Shell</b><div className="note">在 ShellGate 所在主机上直接启动的 Shell</div></>
                    ) : (
                      <><b>其他会话</b><div className="note">所属连接已删除</div></>
                    )}
                  </td>
                  <td>{c ? (c.kind === "ssh" ? <Badge tone="teal">SSH</Badge> : <Badge>本地</Badge>) : g.id === LOCAL_ID ? <Badge>本地</Badge> : "-"}</td>
                  <td className="mono">
                    {c ? (c.kind === "ssh" && c.ssh
                      ? <>{`${c.ssh.user}@${c.ssh.host}:${c.ssh.port}`}{c.ssh.proxy_jump && <> <Badge tone="grey">跳板 {c.ssh.proxy_jump}</Badge></>}{(c.ssh.jump_ids?.length ?? 0) > 0 && <> <Badge tone="grey" title="经这些连接跳转">跳板 {c.ssh.jump_ids!.map((j) => conns.find((x) => x.id === j)?.name ?? "（已删除）").join(" → ")}</Badge></>}<ProxyBadge id={c.ssh.proxy_id} proxies={proxies} /></>
                      : `${c.local?.shell || "$SHELL"}${c.local?.dir ? `  (${c.local.dir})` : ""}`)
                      : g.id === LOCAL_ID ? "$SHELL @ localhost" : "-"}
                  </td>
                  <td>{!c || c.kind !== "ssh" ? "-" : c.ssh?.key_id
                    ? <span title={c.ssh.key_id}>密钥对 · <span className="mono">{keyName(c.ssh.key_id)}</span></span>
                    : c.ssh?.identity_file
                      ? <span title={c.ssh.identity_file}>私钥文件 · <span className="mono">{basename(c.ssh.identity_file)}</span></span>
                      : <>{c.ssh?.auth_method === "key" ? "私钥" : "密码"} · {c.has_credential ? <Badge tone="green">已保存</Badge> : <Badge tone="grey">每次输入</Badge>}</>}</td>
                  <td><SessionSummary sessions={g.sessions} /></td>
                  <td className="num">{pending > 0 ? <Badge tone="amber">{pending}</Badge> : <span className="note">0</span>}</td>
                  <td className="actions">
                    {c ? (
                      <>
                        <button className="btn sm" onClick={() => setOpening(c)}>新建会话</button>
                        <button className="btn sm" onClick={() => setEditing(c)}>{synced ? "凭据" : "编辑"}</button>
                        <Link className="btn sm" to={`/policy?scope=${encodeURIComponent(c.id)}`} title="这个连接的危险类别、规则文件、白名单和敏感路径">命令策略</Link>
                        <button className="btn sm" onClick={() => setCopying(c)} title="以此连接为模板新建一个可修改的连接">复制</button>
                        <button className="btn sm danger" onClick={() => removeConn(c)} disabled={synced} title={synced ? "由 ssh_config 自动同步，请在配置文件中删除" : undefined}>删除</button>
                      </>
                    ) : g.id === LOCAL_ID ? (
                      <>
                        <button className="btn sm" onClick={() => setCreatingLocal(true)}>新建本地会话</button>
                        <Link className="btn sm" to="/policy?scope=adhoc" title="本地临时会话的危险类别、规则文件、白名单和敏感路径">命令策略</Link>
                      </>
                    ) : null}
                  </td>
                </tr>
                {open && (
                  <tr className="grp-sub">
                    <td colSpan={7}>
                      {g.sessions.length === 0 ? <div className="note">还没有会话</div> : (
                        <table className="subtbl">
                          <thead><tr><th>名称</th><th>状态</th><th className="num">待审批</th><th>共享与观看</th><th>创建时间</th><th></th></tr></thead>
                          <tbody>
                            {g.sessions.map((s) => (
                              <tr key={s.id} data-session={s.id}>
                                <td><Link to={`/sessions/${s.id}`} title={s.id}><b>{s.name}</b></Link>{!c && <div className="note mono">{s.target}</div>}</td>
                                <td><SessionStatus s={s} /></td>
                                <td className="num">{s.pending_approvals + s.waiting_human > 0 ? <Badge tone="amber">{s.pending_approvals + s.waiting_human}</Badge> : <span className="note">0</span>}</td>
                                <td><SessionSharing s={s} onView={() => setGrantSession(s)} /></td>
                                <td className="nowrap">{fmtTime(s.created_at)}</td>
                                <td className="actions">
                                  <button className="btn sm" onClick={() => nav(`/sessions/${s.id}`)}>打开</button>
                                  {(s.state === "disconnected" || s.state === "terminated") && <button className="btn sm" onClick={() => setReconnecting({ session: s, conn: c })}>重新连接</button>}
                                  {s.state !== "terminated" && <button className="btn sm danger" onClick={() => terminate(s)}>终止</button>}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      )}
                    </td>
                  </tr>
                )}
              </tbody>
            );
          })}
        </table>
      </div>
      {connsLoaded && conns.length === 0 && (
        <p className="note" style={{ marginTop: 10 }}>还没有保存的连接：点击「新建连接」添加 SSH 主机或带固定配置的本地 Shell；ssh_config 里的 Host 会自动同步到这里。也可以直接在「本地 Shell」一行新建本地会话。</p>
      )}

      {creatingLocal && <LocalSessionDialog onClose={() => setCreatingLocal(false)} onCreated={(s) => { setCreatingLocal(false); nav(`/sessions/${s.id}`); }} />}
      {grantSession && <SessionGrantsDialog session={grantSession} onClose={() => setGrantSession(null)} />}
      {editing && <ConnectionDialog conn={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />}
      {copying && <ConnectionDialog conn={null} copyFrom={copying} onClose={() => setCopying(null)} onSaved={() => { setCopying(null); toast("已复制"); load(); }} />}
      {opening && (
        <ConnectFlow
          title={`新建会话：${opening.name}`}
          askCredential={credentialNeeded(opening.kind, opening.ssh?.auth_method, opening.has_credential, opening.ssh?.identity_file, opening.ssh?.key_id)}
          begin={(cred?: Credential) => post<ConnectResult>(`/api/connections/${encodeURIComponent(opening.id)}/sessions`, cred ? { credential: cred } : {})}
          onDone={(s) => { setOpening(null); toast("会话已建立"); nav(`/sessions/${s.id}`); }}
          onCancel={() => setOpening(null)}
        />
      )}
      {reconnecting && (
        <ConnectFlow
          title={`重新连接：${reconnecting.session.name}`}
          askCredential={credentialNeeded(reconnecting.session.kind, reconnecting.conn?.ssh?.auth_method, reconnecting.conn?.has_credential ?? reconnecting.session.kind !== "ssh", reconnecting.conn?.ssh?.identity_file, reconnecting.conn?.ssh?.key_id)}
          begin={(cred?: Credential) => post<ConnectResult>(`/api/sessions/${encodeURIComponent(reconnecting.session.id)}/reconnect`, cred ? { credential: cred } : {})}
          onDone={() => { setReconnecting(null); toast("已重新连接"); load(); }}
          onCancel={() => setReconnecting(null)}
        />
      )}
    </>
  );
}

// SessionStatus folds state, controller, mode and activity into one cell. Only
// what differs from the quiet default is shown: command mode, not sensitive
// and idle are left out.
function SessionStatus({ s }: { s: Session }) {
  const live = s.state === "running" || s.state === "starting";
  return (
    <span className="chips">
      <SessionStateBadge state={s.state} />
      {live && <ControllerBadge controller={s.controller} />}
      {live && s.mode === "interactive" && <ModeBadge mode={s.mode} />}
      {live && s.sensitive && <Badge tone="red">敏感模式</Badge>}
      {live && s.busy && <Badge tone="amber" title={s.running_op}>执行中</Badge>}
    </span>
  );
}

// SessionSharing: active grants, then who is watching (browser tabs and agents).
function SessionSharing({ s, onView }: { s: Session; onView: () => void }) {
  const watching = [s.viewers > 0 ? `${s.viewers} 个页面` : "", s.agent_viewers > 0 ? `${s.agent_viewers} 个 Agent` : ""].filter(Boolean).join("、");
  return (
    <>
      <button className="btn sm" aria-label={`查看 ${s.name} 的授权`} onClick={onView}>{s.active_grants > 0 ? `${s.active_grants} 个有效授权` : "查看授权"}</button>
      {watching && <div className="note">正在观看：{watching}</div>}
    </>
  );
}

// "2 运行中 · 1 已断开" style summary of a group's sessions.
function SessionSummary({ sessions }: { sessions: Session[] }) {
  if (sessions.length === 0) return <span className="note">无会话</span>;
  const count = (st: Session["state"]) => sessions.filter((s) => s.state === st).length;
  const parts: React.ReactNode[] = [];
  const running = count("running"), starting = count("starting"), disconnected = count("disconnected"), terminated = count("terminated");
  if (running) parts.push(<Badge key="r" tone="green">{running} 运行中</Badge>);
  if (starting) parts.push(<Badge key="s" tone="teal">{starting} 连接中</Badge>);
  if (disconnected) parts.push(<Badge key="d" tone="amber">{disconnected} 已断开</Badge>);
  if (terminated) parts.push(<Badge key="t" tone="grey">{terminated} 已结束</Badge>);
  return <span className="chips">{parts}</span>;
}

function LocalSessionDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (s: Session) => void }) {
  const [name, setName] = useState("");
  const [shell, setShell] = useState("");
  const [dir, setDir] = useState("");
  const [env, setEnv] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const r = await post<ConnectResult>("/api/sessions", { name: name.trim() || undefined, kind: "local", local: { shell: shell.trim(), dir: dir.trim() || undefined, env: parseEnvLines(env) } });
      if (r.session) onCreated(r.session); else setErr("未返回会话");
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <Modal title="新建本地会话" onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" type="submit" form="local-form" disabled={busy}>{busy ? "启动中…" : "启动"}</button>
    </>}>
      <form id="local-form" onSubmit={submit}>
        <div className="field"><label>名称（可选）</label><input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如 dev-box" autoFocus /></div>
        <div className="field"><label>Shell 程序</label><input type="text" value={shell} onChange={(e) => setShell(e.target.value)} placeholder="留空使用服务进程的 $SHELL，如 /bin/bash" /></div>
        <div className="field"><label>初始目录</label><input type="text" value={dir} onChange={(e) => setDir(e.target.value)} placeholder="留空为服务进程的当前目录" /></div>
        <div className="field"><label>环境变量</label><textarea style={{ minHeight: 80 }} value={env} onChange={(e) => setEnv(e.target.value)} placeholder={"KEY=VALUE\n每行一个"} /></div>
        {err && <div className="err">{err}</div>}
      </form>
    </Modal>
  );
}

// ProxyBadge shows which proxy a connection goes through, if any.
function ProxyBadge({ id, proxies }: { id?: string; proxies: Proxy[] }) {
  if (id === "direct") return null;
  const p = id ? proxies.find((x) => x.id === id) : proxies.find((x) => x.is_default);
  if (id && !p) return <> <Badge tone="red">代理已删除</Badge></>;
  if (!p) return null;
  return <> <Badge tone="grey" title={p.url}>代理 {p.name}{id ? "" : "（默认）"}</Badge></>;
}
