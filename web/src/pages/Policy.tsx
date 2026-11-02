import { useCallback, useEffect, useMemo, useState } from "react";
import { Link } from "react-router-dom";
import { del, get, post, put } from "../api";
import { ActionBadge, ActionPicker, Badge, Empty, Tabs } from "../components/Bits";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import { categoryLabel } from "../policy";
import type { Action, Connection, ConnectionPolicy, OpKind, PolicyTestResult, PolicyView, Rule, Session, Settings } from "../types";
import { errMsg, fmtTime } from "../util";

type Tab = "simple" | "file" | "temp";

export function Policy() {
  const [view, setView] = useState<PolicyView | null>(null);
  const [err, setErr] = useState("");
  const [tab, setTab] = useState<Tab>("simple");
  const load = useCallback(() => { get<PolicyView>("/api/policy").then(setView).catch((e) => setErr(errMsg(e))); }, []);
  useEffect(() => { load(); }, [load]);
  useEvents(["policy"], load);

  return (
    <>
      <div className="page-head">
        <div><h1>命令策略</h1><div className="sub">Agent 提交的每条命令先由 shell-policy 解析：识别出读、写、删、提权、网络、远程等操作和涉及的路径，再按规则给出允许 / 询问 / 拒绝。修改立即生效；Agent 看不到这些设置，也不能批准自己的操作。</div></div>
      </div>
      {err && <div className="err">{err}</div>}
      {view?.load_error && <div className="err">已保存的规则文件无法加载，当前使用内置默认规则：{view.load_error}</div>}
      <TestBox />
      <Tabs<Tab> value={tab} onChange={setTab} items={[{ key: "simple", label: "简单设置" }, { key: "file", label: "规则文件" }, { key: "temp", label: "临时放行" }]} />
      {tab === "simple" && view && <SimpleSettings view={view} onView={setView} />}
      {tab === "file" && view && <RuleFile view={view} onView={setView} />}
      {tab === "temp" && <TempRules />}
    </>
  );
}

// ---- simple settings ----

function SimpleSettings({ view, onView }: { view: PolicyView; onView: (v: PolicyView) => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState("");
  const set = async (action: string, effect: Action) => {
    setBusy(action);
    try { onView(await put<PolicyView>("/api/policy/categories", { categories: { [action]: effect } })); toast("已保存，下一条命令起生效"); }
    catch (e) { toast(errMsg(e), "err"); } finally { setBusy(""); }
  };
  const dangers = view.categories.filter((c) => c.action !== "default");
  const def = view.categories.find((c) => c.action === "default");
  return (
    <>
      <div className="panel section">
        <div className="panel-head"><h2>危险操作</h2><span className="note">一条命令里的每个操作、每个路径单独判定；命中多类时取最严格的结果。</span></div>
        <div className="tbl-wrap">
          <table className="policy-table">
            <tbody>
              {dangers.map((c) => <CategoryRow key={c.action} c={c} busy={busy === c.action} onSet={set} />)}
            </tbody>
          </table>
        </div>
      </div>
      {def && (
        <div className="panel section">
          <div className="panel-head"><h2>默认规则</h2><span className="note">兜住以上都没判定的命令；cd、pwd、echo 这类无副作用的内建命令始终直接允许。</span></div>
          <div className="tbl-wrap"><table className="policy-table"><tbody><CategoryRow c={def} busy={busy === def.action} onSet={set} /></tbody></table></div>
        </div>
      )}
      <div className="panel section">
        <div className="panel-head"><h2>白名单目录与敏感路径</h2></div>
        <div className="panel-body note">
          按连接分别配置：在 <Link to="/sessions">会话与连接</Link> 页编辑连接（本地临时会话在「本地 Shell」一行），或在会话侧栏的「命令策略」里修改。白名单目录内的读、写、删自动放行；敏感文件、sudo、远程 / 容器内执行、带动态参数的删除仍按上面的类别处理。
        </div>
      </div>
      <SettingsForm />
    </>
  );
}

function CategoryRow({ c, busy, onSet }: { c: PolicyView["categories"][number]; busy: boolean; onSet: (action: string, a: Action) => void }) {
  return (
    <tr className={c.defined ? "" : "dim"}>
      <td><b>{c.label}</b><div className="note">{c.hint}</div></td>
      <td className="pick">
        {c.defined
          ? <ActionPicker name={c.action} value={c.effect} disabled={busy} onChange={(a) => onSet(c.action, a)} />
          : <span className="note">规则文件中未定义</span>}
      </td>
      <td className="note mono">{c.action}{c.defined && c.file_effect && c.file_effect !== c.effect ? <div>规则文件中为 {c.file_effect}</div> : null}</td>
    </tr>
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
      <div className="panel-head"><h2>其他设置</h2></div>
      <form className="panel-body settings-grid" onSubmit={save}>
        <div className="field"><label>Agent 申请交互模式时</label>
          <select value={s.default_interact_action} onChange={(e) => setS({ ...s, default_interact_action: e.target.value as Action })}><option value="allow">允许</option><option value="ask">询问</option><option value="deny">拒绝</option></select></div>
        <div className="field"><label>交互模式最长秒数</label><input type="number" value={s.max_interactive_seconds} onChange={num("max_interactive_seconds")} /></div>
        <div className="field"><label>审计保留天数</label><input type="number" value={s.audit_retention_days} onChange={num("audit_retention_days")} /></div>
        <div className="field"><label>会话输出缓冲（字节）</label><input type="number" value={s.output_buffer_bytes} onChange={num("output_buffer_bytes")} /></div>
        <div className="field"><label>单次命令输出上限（字节）</label><input type="number" value={s.op_output_max_bytes} onChange={num("op_output_max_bytes")} /></div>
        <div className="actions" style={{ gridColumn: "1 / -1" }}><button className="btn primary" type="submit" disabled={busy}>保存设置</button></div>
      </form>
    </div>
  );
}

// ---- rule file ----

function RuleFile({ view, onView }: { view: PolicyView; onView: (v: PolicyView) => void }) {
  const toast = useToast();
  const [text, setText] = useState(view.rule_file);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { setText(view.rule_file); }, [view.rule_file]);
  const dirty = text !== view.rule_file;
  const save = async () => {
    setBusy(true); setErr("");
    try { onView(await put<PolicyView>("/api/policy/rule-file", { rule_file: text })); toast("规则文件已保存，下一条命令起生效"); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  const reset = async () => {
    if (!confirm("恢复为内置默认规则文件？当前自定义内容会被丢弃。")) return;
    setBusy(true); setErr("");
    try { onView(await del<PolicyView>("/api/policy/rule-file")); toast("已恢复内置默认"); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <div className="panel section">
      <div className="panel-head">
        <h2>规则文件 {view.custom ? <Badge tone="amber">已自定义</Badge> : <Badge tone="grey">内置默认</Badge>}</h2>
        <div className="actions">
          <button className="btn sm" onClick={() => { setText(view.rule_file); setErr(""); }} disabled={busy || !dirty}>放弃修改</button>
          <button className="btn sm" onClick={reset} disabled={busy || !view.custom}>恢复内置默认</button>
          <button className="btn sm primary" onClick={save} disabled={busy || !dirty}>{busy ? "校验中…" : "校验并保存"}</button>
        </div>
      </div>
      <div className="panel-body">
        <p className="note" style={{ marginTop: 0 }}>完整的 shell-policy YAML，语法见 shell_permission 的 docs/AUTHORING_RULES.md。规则决定命令怎样匹配；「简单设置」里每个类别覆盖同名 action 的效果（允许 / 询问 / 拒绝）。删掉某个 action 后，对应类别显示为「规则文件中未定义」。保存前会校验：语法错误、未知字段或操作符、错误的正则、引用不存在的 action 都会被拒绝并显示原因。</p>
        {err && <div className="err">{err}</div>}
        <textarea className="code-edit" spellCheck={false} value={text} onChange={(e) => setText(e.target.value)} />
      </div>
    </div>
  );
}

// ---- temporary approvals ----

function TempRules() {
  const toast = useToast();
  const [rules, setRules] = useState<Rule[]>([]);
  const [sessions, setSessions] = useState<Session[]>([]);
  const load = useCallback(() => {
    get<Rule[]>("/api/policy/rules").then(setRules).catch((e) => toast(errMsg(e), "err"));
    get<Session[]>("/api/sessions?all=1").then(setSessions).catch(() => {});
  }, [toast]);
  useEffect(() => { load(); }, [load]);
  useEvents(["rule"], load);
  const remove = async (r: Rule) => {
    try { await del(`/api/policy/rules/${encodeURIComponent(r.id)}`); toast("已撤销临时放行"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };
  const now = Date.now();
  if (rules.length === 0) return <Empty title="没有临时放行">审批时选「批准并临时放行」，会在一段时间内自动放行同一 Agent 在同一会话里提交的完全相同的命令；命令策略的拒绝不受影响。</Empty>;
  return (
    <div className="tbl-wrap section">
      <table>
        <thead><tr><th>Agent</th><th>会话</th><th>命令</th><th>到期</th><th></th></tr></thead>
        <tbody>
          {rules.map((r) => {
            const expired = !!r.expires_at && new Date(r.expires_at).getTime() < now;
            return (
              <tr key={r.id} className={expired ? "dim" : ""}>
                <td className="mono">{r.agent || "*"}</td>
                <td>{r.session_id ? (sessions.find((s) => s.id === r.session_id)?.name ?? r.session_id) : "*"}</td>
                <td className="mono pattern">{r.kind === "interact" ? "（交互模式申请）" : exactCommand(r.pattern)}</td>
                <td>{r.expires_at ? fmtTime(r.expires_at) : "-"}{expired && <> <Badge tone="grey">已过期</Badge></>}</td>
                <td className="actions"><button className="btn sm danger" onClick={() => remove(r)}>撤销</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

// exactCommand turns the anchored, quoted pattern of a temporary approval
// back into the command text.
function exactCommand(p?: string): string {
  if (!p) return "";
  return p.replace(/^\^/, "").replace(/\$$/, "").replace(/\\([\\.+*?()|[\]{}^$])/g, "$1");
}

// ---- test ----

const ADHOC = "adhoc";

function TestBox() {
  const [conns, setConns] = useState<Connection[]>([]);
  const [policies, setPolicies] = useState<Record<string, ConnectionPolicy>>({});
  const [connId, setConnId] = useState(ADHOC);
  const [cwd, setCwd] = useState("");
  const [cmd, setCmd] = useState("");
  const [kind, setKind] = useState<OpKind>("exec");
  const [res, setRes] = useState<PolicyTestResult | null>(null);
  const [err, setErr] = useState("");
  useEffect(() => { get<Connection[]>("/api/connections").then(setConns).catch(() => {}); }, []);
  // Prefill the directory with where the connection's shell starts.
  useEffect(() => {
    const conn = conns.find((c) => c.id === connId);
    const apply = (p?: ConnectionPolicy) => setCwd(conn?.local?.dir || p?.start_dir || "");
    if (policies[connId]) { apply(policies[connId]); return; }
    get<ConnectionPolicy>(`/api/policy/connections/${encodeURIComponent(connId)}`)
      .then((p) => { setPolicies((m) => ({ ...m, [connId]: p })); apply(p); }).catch(() => apply());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [connId, conns]);
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(""); setRes(null);
    try { setRes(await post<PolicyTestResult>("/api/policy/test", { command: cmd, connection_id: connId, cwd: cwd.trim(), kind })); } catch (x) { setErr(errMsg(x)); }
  };
  return (
    <div className="panel section">
      <div className="panel-head"><h2>测试命令</h2><span className="note">只做判定，不执行；按所选连接的白名单和敏感路径判定。</span></div>
      <div className="panel-body">
        <form className="test-form" onSubmit={run}>
          <input type="text" className="mono cmd" placeholder="例如 cd /etc && rm -f passwd" value={cmd} onChange={(e) => setCmd(e.target.value)} />
          <select value={connId} onChange={(e) => setConnId(e.target.value)} title="按哪个连接的配置判定">
            <option value={ADHOC}>本地临时会话</option>
            {conns.map((c) => <option key={c.id} value={c.id}>{c.name}</option>)}
          </select>
          <input type="text" className="mono" placeholder="当前目录（留空 = 未知）" value={cwd} onChange={(e) => setCwd(e.target.value)} title="命令开始执行时所在的目录；相对路径按它解析" />
          <select value={kind} onChange={(e) => setKind(e.target.value as OpKind)}>
            <option value="exec">命令</option><option value="interact">交互模式申请</option>
          </select>
          <button className="btn primary" type="submit" disabled={!cmd.trim()}>判定</button>
        </form>
        {err && <div className="err">{err}</div>}
        {res && <TestResult res={res} />}
      </div>
    </div>
  );
}

function TestResult({ res }: { res: PolicyTestResult }) {
  const d = res.decision;
  const r = res.result;
  const steps = useMemo(() => (r?.steps ?? []).filter((s) => s.mode === "decide"), [r]);
  return (
    <div className="test-result">
      <div className="inline">
        <ActionBadge action={d.action} />
        {d.category && <b>{categoryLabel(d.category)}</b>}
        <span>{d.reason}</span>
        {d.rule_id && <span className="mono note">[{d.rule_id}]</span>}
        {d.source === "grant" && <Badge tone="amber">授权要求审批</Badge>}
        {d.source === "approval" && <Badge tone="green">临时放行</Badge>}
      </div>
      <div className="note">
        当前目录 <span className="mono">{res.env.cwd || "未知"}</span>
        {" · "}白名单 {res.env.writable_dirs?.length ? <span className="mono">{res.env.writable_dirs.join("  ")}</span> : "无"}
        {res.env.sensitive_paths?.length ? <> · 追加敏感路径 <span className="mono">{res.env.sensitive_paths.join("  ")}</span></> : null}
      </div>
      {r && (r.operations?.length ?? 0) > 0 && (
        <div className="section">
          <h3>识别到的操作</h3>
          <ul className="ops-found">
            {r.operations!.map((o, i) => (
              <li key={i}>
                <span className="mono">{o.type}</span>{o.target ? <span className="mono note"> → {o.target}</span> : null}
                {(o.paths ?? []).map((p, j) => (
                  <span key={j} className="path">
                    <span className="mono">{p.absolute || p.raw}</span>
                    <Badge tone={p.sensitive ? "red" : p.writable ? "green" : "grey"}>{p.sensitive ? "敏感" : p.writable ? "白名单内" : SCOPE_LABEL[p.scope] ?? p.scope}</Badge>
                  </span>
                ))}
              </li>
            ))}
          </ul>
        </div>
      )}
      {steps.length > 0 && (
        <div className="section">
          <h3>命中的规则</h3>
          <div className="tbl-wrap">
            <table className="trace">
              <thead><tr><th>子命令</th><th>规则</th><th>类别 / action</th><th>效果</th><th>说明</th></tr></thead>
              <tbody>
                {steps.map((s, i) => (
                  <tr key={i}>
                    <td className="mono">{s.command}</td>
                    <td className="mono">{s.rule_id}</td>
                    <td>{categoryLabel(s.action)}<div className="note mono">{s.action}</div></td>
                    <td>{s.effect ? <ActionBadge action={s.effect} /> : null}{s.partial && <div className="note">只放行了部分操作</div>}</td>
                    <td className="note">{s.reason}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
      {r && steps.length === 0 && <div className="note">没有规则判定这条命令，使用默认规则。</div>}
    </div>
  );
}

const SCOPE_LABEL: Record<string, string> = {
  inside_workspace: "白名单目录内", outside_workspace: "白名单外", home: "HOME 下", system: "系统目录", tmp: "临时目录",
  secret_candidate: "敏感", unknown: "位置未知", stdin: "标准输入",
};
