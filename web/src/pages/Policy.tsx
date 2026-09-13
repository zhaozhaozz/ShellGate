import { useCallback, useEffect, useState } from "react";
import { del, get, post, put } from "../api";
import { ActionBadge, Empty } from "../components/Bits";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Action, Decision, OpKind, Rule, Session, Settings } from "../types";
import { errMsg, fmtTime } from "../util";

const KIND_LABEL: Record<string, string> = { "": "任意", exec: "命令", interact: "交互请求", assist: "协助请求" };

export function Policy() {
  const toast = useToast();
  const [rules, setRules] = useState<Rule[]>([]);
  const [sessions, setSessions] = useState<Session[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState<Rule | null | "new">(null);

  const load = useCallback(() => {
    get<Rule[]>("/api/policy/rules").then(setRules).catch((e) => setErr(errMsg(e)));
    get<Session[]>("/api/sessions").then(setSessions).catch(() => {});
  }, []);
  useEffect(() => { load(); }, [load]);
  useEvents(["rule", "session"], load);

  const toggle = async (r: Rule) => {
    try { await put(`/api/policy/rules/${encodeURIComponent(r.id)}`, { ...r, enabled: !r.enabled }); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const remove = async (r: Rule) => {
    if (!confirm("删除这条规则？")) return;
    try { await del(`/api/policy/rules/${encodeURIComponent(r.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  return (
    <>
      <div className="page-head">
        <div><h1>命令策略</h1><div className="sub">按顺序匹配，第一条命中的规则决定 allow / deny / ask；没有命中时使用下方的默认动作。Agent 无法修改这些规则，也不能批准自己的操作。</div></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}>新增规则</button></div>
      </div>
      {err && <div className="err">{err}</div>}
      <TestBox />
      {rules.length === 0 ? <Empty title="没有规则" /> : (
        <div className="tbl-wrap section">
          <table>
            <thead><tr><th className="num">顺序</th><th>启用</th><th>Agent</th><th>会话</th><th>类型</th><th>匹配（正则）</th><th>动作</th><th>说明</th><th>来源</th><th>过期</th><th></th></tr></thead>
            <tbody>
              {rules.map((r) => (
                <tr key={r.id} className={r.enabled ? "" : "dim"}>
                  <td className="num mono">{r.order}</td>
                  <td><input type="checkbox" checked={r.enabled} onChange={() => toggle(r)} title={r.enabled ? "点击禁用" : "点击启用"} /></td>
                  <td className="mono">{r.agent || "*"}</td>
                  <td className="mono">{r.session_id ? (sessions.find((s) => s.id === r.session_id)?.name ?? r.session_id) : "*"}</td>
                  <td>{KIND_LABEL[r.kind ?? ""] ?? r.kind}</td>
                  <td className="mono pattern">{r.pattern || <span className="note">（匹配全部）</span>}</td>
                  <td><ActionBadge action={r.action} /></td>
                  <td>{r.reason}</td>
                  <td>{r.source === "approval" ? "临时放行" : "策略"}</td>
                  <td>{r.expires_at ? fmtTime(r.expires_at) : "-"}</td>
                  <td className="actions">
                    <button className="btn sm" onClick={() => setEditing(r)}>编辑</button>
                    <button className="btn sm danger" onClick={() => remove(r)}>删除</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      <SettingsForm />
      {editing && <RuleDialog rule={editing === "new" ? null : editing} sessions={sessions} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />}
    </>
  );
}

function TestBox() {
  const [cmd, setCmd] = useState("");
  const [agent, setAgent] = useState("");
  const [kind, setKind] = useState<OpKind>("exec");
  const [res, setRes] = useState<Decision | null>(null);
  const [err, setErr] = useState("");
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(""); setRes(null);
    try { setRes(await post<Decision>("/api/policy/test", { command: cmd, agent: agent.trim() || undefined, kind })); } catch (x) { setErr(errMsg(x)); }
  };
  return (
    <div className="panel section">
      <div className="panel-head"><h2>测试命令</h2><span className="note">只做判定，不执行。</span></div>
      <div className="panel-body">
        <form className="filters" onSubmit={run}>
          <input type="text" className="mono" style={{ flex: 3 }} placeholder="例如 rm -rf build" value={cmd} onChange={(e) => setCmd(e.target.value)} />
          <input type="text" placeholder="Agent 名称（可选）" value={agent} onChange={(e) => setAgent(e.target.value)} />
          <select value={kind} onChange={(e) => setKind(e.target.value as OpKind)}>
            <option value="exec">命令</option><option value="interact">交互请求</option>
          </select>
          <button className="btn" type="submit" disabled={!cmd.trim()}>判定</button>
        </form>
        {err && <div className="err">{err}</div>}
        {res && <div className="inline" style={{ marginTop: 8 }}><ActionBadge action={res.action} /><span>{res.reason}</span>{res.rule_id && <span className="mono note">[{res.rule_id}]</span>}<span className="note">来源：{res.source}</span></div>}
      </div>
    </div>
  );
}

function RuleDialog({ rule, sessions, onClose, onSaved }: { rule: Rule | null; sessions: Session[]; onClose: () => void; onSaved: () => void }) {
  const [f, setF] = useState({
    order: String(rule?.order ?? 100),
    enabled: rule?.enabled ?? true,
    agent: rule?.agent ?? "",
    session_id: rule?.session_id ?? "",
    kind: (rule?.kind ?? "") as string,
    pattern: rule?.pattern ?? "",
    action: (rule?.action ?? "ask") as Action,
    reason: rule?.reason ?? "",
  });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    const body = { order: Number(f.order) || 0, enabled: f.enabled, agent: f.agent.trim(), session_id: f.session_id, kind: f.kind, pattern: f.pattern, action: f.action, reason: f.reason.trim() };
    try {
      if (rule) await put(`/api/policy/rules/${encodeURIComponent(rule.id)}`, body); else await post("/api/policy/rules", body);
      onSaved();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <Modal title={rule ? "编辑规则" : "新增规则"} onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" type="submit" form="rule-form" disabled={busy || !f.reason.trim()}>保存</button>
    </>}>
      <form id="rule-form" onSubmit={submit}>
        <div className="inline">
          <div className="field" style={{ width: 120 }}><label>顺序</label><input type="number" value={f.order} onChange={(e) => setF({ ...f, order: e.target.value })} /></div>
          <div className="field" style={{ flex: 1 }}><label>动作</label>
            <div className="choice">
              {(["allow", "ask", "deny"] as Action[]).map((a) => <label key={a}><input type="radio" checked={f.action === a} onChange={() => setF({ ...f, action: a })} />{a === "allow" ? "允许" : a === "ask" ? "需审批" : "拒绝"}</label>)}
            </div>
          </div>
        </div>
        <div className="field"><label>匹配正则（RE2，留空匹配全部）</label><input type="text" className="mono" value={f.pattern} onChange={(e) => setF({ ...f, pattern: e.target.value })} placeholder="例如 \\brm\\s+-\\w*r" /></div>
        <div className="field"><label>说明（审批时展示给你）</label><input type="text" value={f.reason} onChange={(e) => setF({ ...f, reason: e.target.value })} /></div>
        <div className="inline">
          <div className="field" style={{ flex: 1 }}><label>Agent（留空 = 任意，支持 * 通配）</label><input type="text" value={f.agent} onChange={(e) => setF({ ...f, agent: e.target.value })} /></div>
          <div className="field" style={{ flex: 1 }}><label>会话</label>
            <select value={f.session_id} onChange={(e) => setF({ ...f, session_id: e.target.value })}>
              <option value="">任意</option>
              {sessions.map((s) => <option key={s.id} value={s.id}>{s.name}</option>)}
              {f.session_id && !sessions.some((s) => s.id === f.session_id) && <option value={f.session_id}>{f.session_id}</option>}
            </select>
          </div>
          <div className="field" style={{ width: 140 }}><label>类型</label>
            <select value={f.kind} onChange={(e) => setF({ ...f, kind: e.target.value })}>
              <option value="">任意</option><option value="exec">命令</option><option value="interact">交互请求</option>
            </select>
          </div>
        </div>
        <div className="field"><label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={f.enabled} onChange={(e) => setF({ ...f, enabled: e.target.checked })} /> 启用</label></div>
        {err && <div className="err">{err}</div>}
      </form>
    </Modal>
  );
}

function SettingsForm() {
  const toast = useToast();
  const [s, setS] = useState<Settings | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { get<Settings>("/api/settings").then(setS).catch(() => {}); }, []);
  if (!s) return null;
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try { setS(await put<Settings>("/api/settings", s)); toast("已保存"); } catch (x) { toast(errMsg(x), "err"); } finally { setBusy(false); }
  };
  const num = (k: keyof Settings) => (e: React.ChangeEvent<HTMLInputElement>) => setS({ ...s, [k]: Number(e.target.value) });
  return (
    <div className="panel section">
      <div className="panel-head"><h2>默认动作与限制</h2></div>
      <form className="panel-body settings-grid" onSubmit={save}>
        <div className="field"><label>命令无规则命中时</label>
          <select value={s.default_exec_action} onChange={(e) => setS({ ...s, default_exec_action: e.target.value as Action })}><option value="allow">允许</option><option value="ask">需审批</option><option value="deny">拒绝</option></select></div>
        <div className="field"><label>交互请求无规则命中时</label>
          <select value={s.default_interact_action} onChange={(e) => setS({ ...s, default_interact_action: e.target.value as Action })}><option value="allow">允许</option><option value="ask">需审批</option><option value="deny">拒绝</option></select></div>
        <div className="field"><label>交互模式最长秒数</label><input type="number" value={s.max_interactive_seconds} onChange={num("max_interactive_seconds")} /></div>
        <div className="field"><label>审计保留天数</label><input type="number" value={s.audit_retention_days} onChange={num("audit_retention_days")} /></div>
        <div className="field"><label>会话输出缓冲（字节）</label><input type="number" value={s.output_buffer_bytes} onChange={num("output_buffer_bytes")} /></div>
        <div className="field"><label>单次命令输出上限（字节）</label><input type="number" value={s.op_output_max_bytes} onChange={num("op_output_max_bytes")} /></div>
        <div className="actions" style={{ gridColumn: "1 / -1" }}><button className="btn primary" type="submit" disabled={busy}>保存设置</button></div>
      </form>
    </div>
  );
}
