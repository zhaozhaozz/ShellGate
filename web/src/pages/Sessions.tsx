import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { get, post } from "../api";
import { Badge, ControllerBadge, Empty, ModeBadge, SessionStateBadge } from "../components/Bits";
import { ConnectFlow, credentialNeeded } from "../components/ConnectFlow";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Connection, ConnectResult, Credential, Session } from "../types";
import { errMsg, fmtTime, parseEnvLines } from "../util";

export function Sessions() {
  const nav = useNavigate();
  const toast = useToast();
  const [items, setItems] = useState<Session[]>([]);
  const [conns, setConns] = useState<Connection[]>([]);
  const [showAll, setShowAll] = useState(false);
  const [err, setErr] = useState("");
  const [creating, setCreating] = useState(false);
  const [picking, setPicking] = useState(false);
  const [opening, setOpening] = useState<Connection | null>(null);

  const load = useCallback(() => {
    get<Session[]>(`/api/sessions${showAll ? "?all=1" : ""}`).then(setItems).catch((e) => setErr(errMsg(e)));
    get<Connection[]>("/api/connections").then(setConns).catch(() => {});
  }, [showAll]);
  useEffect(() => { load(); }, [load]);
  useEvents(["session", "op", "grant", "connection"], load);

  return (
    <>
      <div className="page-head">
        <div><h1>会话</h1><div className="sub">人类与 Agent 共享同一个持久 Shell；后台服务持有会话，关闭浏览器后仍然存在。</div></div>
        <div className="actions">
          <label className="inline note"><input type="checkbox" checked={showAll} onChange={(e) => setShowAll(e.target.checked)} /> 显示已结束</label>
          <button className="btn" onClick={() => setPicking(true)} disabled={conns.length === 0} title={conns.length === 0 ? "还没有保存的连接" : ""}>从连接打开</button>
          <button className="btn primary" onClick={() => setCreating(true)}>新建本地会话</button>
        </div>
      </div>
      {err && <div className="err">{err}</div>}
      {items.length === 0 ? <Empty title="没有会话">新建一个本地 Shell，或在「连接」页保存 SSH 目标后打开。</Empty> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>名称</th><th>目标</th><th>状态</th><th>控制权</th><th>模式</th><th>执行</th><th className="num">待审批</th><th className="num">观察者</th><th className="num">授权</th><th>创建时间</th></tr></thead>
            <tbody>
              {items.map((s) => (
                <tr key={s.id} className="row-link" onClick={() => nav(`/sessions/${s.id}`)}>
                  <td><b>{s.name}</b><div className="note mono">{s.id}</div></td>
                  <td className="mono">{s.target}<div className="note">{s.kind === "ssh" ? "SSH" : "本地"}</div></td>
                  <td><SessionStateBadge state={s.state} /></td>
                  <td><ControllerBadge controller={s.controller} /> {s.sensitive && <Badge tone="red">敏感</Badge>}</td>
                  <td><ModeBadge mode={s.mode} /></td>
                  <td>{s.busy ? <Badge tone="amber">执行中{s.running_op ? ` ${s.running_op}` : ""}</Badge> : <span className="note">空闲</span>}</td>
                  <td className="num">{s.pending_approvals + s.waiting_human > 0 ? <Badge tone="amber">{s.pending_approvals + s.waiting_human}</Badge> : "0"}</td>
                  <td className="num">{s.viewers}{s.agent_viewers > 0 ? ` + ${s.agent_viewers} agent` : ""}</td>
                  <td className="num">{s.active_grants}</td>
                  <td>{fmtTime(s.created_at)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {creating && <LocalSessionDialog onClose={() => setCreating(false)} onCreated={(s) => { setCreating(false); nav(`/sessions/${s.id}`); }} />}
      {picking && (
        <Modal title="从保存的连接打开会话" onClose={() => setPicking(false)}>
          <div className="pick-list">
            {conns.map((c) => (
              <button key={c.id} className="pick" onClick={() => { setPicking(false); setOpening(c); }}>
                <b>{c.name}</b>
                <span className="mono note">{c.kind === "ssh" && c.ssh ? `${c.ssh.user}@${c.ssh.host}:${c.ssh.port}` : c.local?.shell || "本地 Shell"}</span>
                {c.kind === "ssh" && <span className="note">{c.has_credential ? "已保存凭据" : "需要输入凭据"}</span>}
              </button>
            ))}
          </div>
        </Modal>
      )}
      {opening && (
        <ConnectFlow
          title={`打开会话：${opening.name}`}
          askCredential={credentialNeeded(opening.kind, opening.ssh?.auth_method, opening.has_credential, opening.ssh?.identity_file, opening.ssh?.key_id)}
          begin={(cred?: Credential) => post<ConnectResult>(`/api/connections/${encodeURIComponent(opening.id)}/sessions`, cred ? { credential: cred } : {})}
          onDone={(s) => { setOpening(null); toast("会话已建立"); nav(`/sessions/${s.id}`); }}
          onCancel={() => setOpening(null)}
        />
      )}
    </>
  );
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
