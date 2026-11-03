import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get } from "../api";
import { Empty } from "../components/Bits";
import type { AuditEvent, Session } from "../types";
import { errMsg, fmtTime } from "../util";

// Readable names of the audit event types written by internal/service and
// internal/session. Unknown types fall back to the raw code.
const TYPE_LABEL: Record<string, string> = {
  "op.submit": "提交请求", "op.start": "开始执行", "op.finish": "执行结束", "op.approve": "批准", "op.deny": "拒绝",
  "assist.resolve": "协助完成", input: "交互模式按键", interrupt: "中断前台（Ctrl-C）",
  "control.human": "人类接管", "control.agent": "交还 Agent", "mode.interactive": "进入交互模式", "mode.command": "回到命令模式",
  "sensitive.enter": "进入敏感模式", "sensitive.exit": "结束敏感模式",
  "session.create": "创建会话", "session.attach": "Shell 已连接", "session.disconnect": "连接断开", "session.connect_fail": "连接失败", "session.terminate": "终止会话",
  "ssh.connect": "Agent 经 SSH 接入",
  "grant.create": "创建授权", "grant.update": "修改授权", "grant.revoke": "撤销授权", "grant.auth_fail": "令牌验证失败",
  "grant.ticket": "查看授权接入信息", "grant.token_regenerate": "重新生成接入凭证",
  "session.recording_error": "会话记录保存失败",
  "rule.create": "新增临时放行", "rule.delete": "撤销临时放行", "policy.update": "修改命令策略", "connection_policy.update": "修改连接的白名单",
  "connection.create": "新建连接", "connection.update": "修改连接", "connection.copy": "复制连接", "connection.delete": "删除连接",
  "connection.sync": "ssh_config 同步", "connection.sync_remove": "ssh_config 移除",
  "key.create": "新增密钥对", "key.delete": "删除密钥对",
  "proxy.create": "新增代理", "proxy.update": "修改代理", "proxy.delete": "删除代理", "proxy.test": "测试代理",
  "settings.update": "修改设置", "login.success": "登录", "login.fail": "登录失败",
};

// Filter groups: the server matches the type as a prefix.
const TYPE_GROUPS: [string, string][] = [
  ["op.", "命令与请求"], ["control.", "控制权"], ["mode.", "交互模式"], ["sensitive.", "敏感模式"], ["session.", "会话"],
  ["grant.", "授权"], ["rule.", "临时放行"], ["policy.", "命令策略"], ["connection", "连接"], ["key.", "密钥"], ["proxy.", "代理"], ["login.", "登录"],
];

const ACTOR_LABEL: Record<string, string> = { human: "人类", system: "系统", unknown: "未知" };

export function Audit() {
  const [items, setItems] = useState<AuditEvent[] | null>(null);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [err, setErr] = useState("");
  const [f, setF] = useState({ session_id: "", agent: "", type: "", since: "", until: "" });
  const [busy, setBusy] = useState(false);

  useEffect(() => { get<Session[]>("/api/sessions?all=1").then(setSessions).catch(() => {}); }, []);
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
      setItems((old) => (beforeId ? [...(old ?? []), ...xs] : xs));
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }, [f]);
  useEffect(() => { load(); }, [load]);

  const sessionName = (id: string) => sessions.find((s) => s.id === id)?.name;
  const last = items?.[items.length - 1];
  return (
    <>
      <div className="page-head">
        <div><h1>审计</h1><div className="sub">操作主体、命令提交、规则判定、审批结果、控制权切换、授权变更。敏感阶段的内容不会出现在这里。</div></div>
      </div>
      <div className="panel section">
        <div className="panel-body filters">
          <select value={f.type} onChange={(e) => setF({ ...f, type: e.target.value })} title="事件类型">
            <option value="">全部类型</option>
            {TYPE_GROUPS.map(([p, l]) => <option key={p} value={p}>{l}</option>)}
          </select>
          <select value={f.session_id} onChange={(e) => setF({ ...f, session_id: e.target.value })} title="会话">
            <option value="">全部会话</option>
            {sessions.map((s) => <option key={s.id} value={s.id}>{s.name} · {fmtTime(s.created_at)}</option>)}
          </select>
          <input type="text" placeholder="主体（Agent 名称、human）" value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} />
          <input type="datetime-local" value={f.since} onChange={(e) => setF({ ...f, since: e.target.value })} title="起始时间" />
          <input type="datetime-local" value={f.until} onChange={(e) => setF({ ...f, until: e.target.value })} title="截止时间" />
          <button className="btn" onClick={() => load()} disabled={busy}>刷新</button>
        </div>
      </div>
      {err && <div className="err">{err}</div>}
      {items === null ? <div className="empty">加载中…</div> : items.length === 0 ? <Empty title="没有匹配的审计事件" /> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>时间</th><th>事件</th><th>会话</th><th>主体</th><th>详情</th></tr></thead>
            <tbody>
              {items.map((e) => (
                <tr key={e.id}>
                  <td className="mono nowrap">{fmtTime(e.ts)}</td>
                  <td className="nowrap">{TYPE_LABEL[e.type] ?? e.type}<div className="note mono">{e.type}</div></td>
                  <td>{e.session_id ? <Link to={`/sessions/${e.session_id}`} title={e.session_id}>{sessionName(e.session_id) ?? <span className="mono">{e.session_id}</span>}</Link> : <span className="note">-</span>}</td>
                  <td><Actor agent={e.agent} /></td>
                  <td>{e.detail && Object.keys(e.detail).length > 0
                    ? <details><summary className="note">{summary(e.detail)}</summary><pre className="snippet">{JSON.stringify({ ...e.detail, ...(e.op_id ? { op_id: e.op_id } : {}) }, null, 2)}</pre></details>
                    : e.op_id ? <span className="note mono">{e.op_id}</span> : <span className="note">-</span>}</td>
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

// Actor shows who acted: agents are recorded as "<grant id>/<agent name>",
// so the name leads and the grant id moves into the tooltip.
function Actor({ agent }: { agent?: string }) {
  if (!agent) return <span className="note">-</span>;
  if (ACTOR_LABEL[agent]) return <>{ACTOR_LABEL[agent]}</>;
  const i = agent.indexOf("/");
  if (agent.startsWith("grant_") && i > 0) return <span title={agent.slice(0, i)}>{agent.slice(i + 1)} <span className="note">Agent</span></span>;
  return <span className="mono">{agent}</span>;
}

// summary leads with the field a human looks for first (the command, the
// request text, a reason or a name), then the rest as key=value.
const LEAD = ["command", "message", "reason", "error", "name", "target", "alias"];
function summary(d: Record<string, unknown>): string {
  const str = (v: unknown) => (typeof v === "string" ? v : JSON.stringify(v));
  const lead = LEAD.filter((k) => typeof d[k] === "string" && d[k]).map((k) => str(d[k]));
  const rest = Object.entries(d).filter(([k, v]) => !(LEAD.includes(k) && typeof v === "string") && v !== "" && v !== null).map(([k, v]) => `${k}=${str(v)}`);
  const s = [...lead, ...rest].join("  ");
  return s.length > 100 ? s.slice(0, 100) + "…" : s;
}
