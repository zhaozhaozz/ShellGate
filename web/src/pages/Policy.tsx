import { useCallback, useEffect, useMemo, useState } from "react";
import { Link, useSearchParams } from "react-router-dom";
import { del, get, post, put } from "../api";
import { ActionBadge, ActionPicker, Badge, Empty, Tabs } from "../components/Bits";
import { useConfirm } from "../components/Confirm";
import { ConnectionPolicyEditor, useConnectionPolicy } from "../components/ConnectionPolicyEditor";
import { PolicyGuide } from "../components/PolicyGuide";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import { categoryLabel, exactCommand } from "../policy";
import type { Action, Connection, ConnectionPolicy, OpKind, PolicyTestResult, PolicyView, Rule, Session } from "../types";
import { copy, errMsg, fmtTime } from "../util";

type Tab = "simple" | "file" | "temp" | "test";

const ADHOC = "adhoc";

// scopeQuery is the ?connection_id= part of the policy endpoints ("" = global).
const scopeQuery = (scope: string) => (scope ? `?connection_id=${encodeURIComponent(scope)}` : "");

// Policy edits the command policy of one scope, picked at the top (?scope=):
// the global policy, or one connection ("adhoc" = ad-hoc local shells). A
// connection follows the global rule file and simple settings until it is
// switched to its own copy; its whitelist and sensitive paths are always its own.
export function Policy() {
  const [sp, setSp] = useSearchParams();
  const scope = sp.get("scope") ?? "";
  const sessionId = sp.get("session");
  const [conns, setConns] = useState<Connection[]>([]);
  const [view, setView] = useState<PolicyView | null>(null);
  const [own, setOwn] = useState<string[]>([]);
  const [err, setErr] = useState("");
  const [tab, setTab] = useState<Tab>("simple");
  const [guide, setGuide] = useState(false);
  const load = useCallback(() => {
    get<PolicyView>(`/api/policy${scopeQuery(scope)}`).then((v) => { setView(v); setErr(""); }).catch((e) => setErr(errMsg(e)));
    get<PolicyView>("/api/policy").then((v) => setOwn(v.own_policies ?? [])).catch(() => {});
  }, [scope]);
  useEffect(() => { setView(null); load(); }, [load]);
  useEffect(() => { get<Connection[]>("/api/connections").then(setConns).catch(() => {}); }, []);
  useEvents(["policy", "connection"], load);

  const pick = (v: string) => { const n = new URLSearchParams(sp); if (v) n.set("scope", v); else n.delete("scope"); setSp(n, { replace: true }); };
  const scopeName = (id: string) => (id === ADHOC ? "本地临时会话" : conns.find((c) => c.id === id)?.name ?? id);
  const onView = (v: PolicyView) => { setView(v); load(); };
  const readOnly = !!view?.inherited;
  const tabs: { key: Tab; label: string }[] = [{ key: "simple", label: "简单设置" }, { key: "file", label: "规则文件" }];
  tabs.push({ key: "temp", label: "临时放行" }, { key: "test", label: "测试命令" });

  return (
    <>
      <div className="page-head">
        <div>{sessionId && <Link to={`/sessions/${encodeURIComponent(sessionId)}`} className="note">← 返回会话</Link>}<h1>命令策略</h1><div className="sub">授权的执行策略为「按策略」时，Agent 提交的命令由 shell-policy 解析：识别出读、写、删、提权、网络、远程等操作和涉及的路径，再按规则给出允许 / 询问 / 拒绝。修改立即生效；Agent 看不到这些设置，也不能批准自己的操作。</div></div>
      </div>
      {err && <div className="err">{err}</div>}
      <div className="panel section scope-bar">
        <div className="panel-body">
          <label className="scope-pick">
            <span>配置对象</span>
            <select value={scope} onChange={(e) => pick(e.target.value)}>
              <option value="">全局策略（默认）</option>
              <option value={ADHOC}>本地临时会话 · {own.includes(ADHOC) ? "单独配置" : "跟随全局"}</option>
              {conns.map((c) => <option key={c.id} value={c.id}>{c.name} · {own.includes(c.id) ? "单独配置" : "跟随全局"}</option>)}
            </select>
          </label>
          {view && <ScopeBanner view={view} name={scopeName(scope)} own={own} scopeName={scopeName} onPick={pick} onView={onView} />}
        </div>
      </div>
      {view?.load_error && <div className="err">已保存的规则文件无法加载，当前使用{scope ? "全局策略" : "内置默认规则"}：{view.load_error}</div>}
      <Tabs<Tab> value={tab} onChange={setTab} items={tabs} />
      {tab === "simple" && view && <>
        {scope && <ScopeLists key={scope} connId={scope} />}
        <SimpleSettings view={view} readOnly={readOnly} onView={onView} />
      </>}
      {tab === "file" && view && <RuleFile view={view} readOnly={readOnly} onView={onView} onGuide={() => setGuide(true)} />}
      {tab === "temp" && <TempRules />}
      {/* Kept mounted: switching away to change a setting and back keeps the command and result. */}
      <div hidden={tab !== "test"}><TestBox key={scope} initialConn={scope || ADHOC} /></div>
      {guide && <PolicyGuide onClose={() => setGuide(false)} />}
    </>
  );
}

// ScopeBanner says which policy the scope uses and switches a connection
// between the global policy and its own copy.
function ScopeBanner({ view, name, own, scopeName, onPick, onView }: {
  view: PolicyView; name: string; own: string[]; scopeName: (id: string) => string; onPick: (id: string) => void; onView: (v: PolicyView) => void;
}) {
  const toast = useToast();
  const confirm = useConfirm();
  const [busy, setBusy] = useState(false);
  const setOwnPolicy = async (on: boolean) => {
    if (!on && !(await confirm({ title: `「${name}」恢复跟随全局策略？`, body: "这个连接单独设置的危险类别和规则文件会被删除，之后按全局策略判定；白名单和敏感路径不受影响。", confirmLabel: "恢复跟随全局", danger: true }))) return;
    setBusy(true);
    try { onView(await put<PolicyView>(`/api/policy/connections/${encodeURIComponent(view.scope)}/own`, { own: on })); toast(on ? "已切换为单独配置，下一条命令起生效" : "已恢复跟随全局策略"); }
    catch (e) { toast(errMsg(e), "err"); } finally { setBusy(false); }
  };
  if (!view.scope) {
    return (
      <div className="scope-note">
        所有跟随全局的连接都按这里的危险类别和规则文件判定；白名单和敏感路径按连接各自配置。
        {own.length > 0 && <> 单独配置的连接不受这里的修改影响：{own.map((id, i) => <span key={id}>{i > 0 && "、"}<button className="btn link" onClick={() => onPick(id)}>{scopeName(id)}</button></span>)}。</>}
      </div>
    );
  }
  if (view.inherited) {
    return (
      <div className="scope-note">
        <span><Badge tone="grey">跟随全局</Badge> 「{name}」按全局策略判定，下面显示的就是全局策略。需要不同的危险类别或规则文件时，复制一份单独修改。</span>
        <button className="btn sm primary" disabled={busy} onClick={() => setOwnPolicy(true)}>单独配置（从全局复制）</button>
      </div>
    );
  }
  return (
    <div className="scope-note">
      <span><Badge tone="teal">单独配置</Badge> 「{name}」使用自己的危险类别和规则文件，全局策略的修改不会影响它。</span>
      <button className="btn sm" disabled={busy} onClick={() => setOwnPolicy(false)}>恢复跟随全局</button>
    </div>
  );
}

// ---- simple settings ----

function SimpleSettings({ view, readOnly, onView }: { view: PolicyView; readOnly: boolean; onView: (v: PolicyView) => void }) {
  const toast = useToast();
  const [busy, setBusy] = useState("");
  const set = async (action: string, effect: Action) => {
    setBusy(action);
    try { onView(await put<PolicyView>(`/api/policy/categories${scopeQuery(view.scope)}`, { categories: { [action]: effect } })); toast("已保存，下一条命令起生效"); }
    catch (e) { toast(errMsg(e), "err"); } finally { setBusy(""); }
  };
  const dangers = view.categories.filter((c) => c.action !== "default");
  const def = view.categories.find((c) => c.action === "default");
  return (
    <>
      <div className="panel section">
        <div className="panel-head"><h2>危险操作</h2><span className="note">一条命令里的每个操作、每个路径单独判定，命中多类时取最严格的结果。设为「允许」的类别放行它覆盖的操作，同一操作上其他类别照常判定；提权、远程或容器内执行设为允许后，只放行 sudo / ssh / docker exec 这层，里面的命令照常判定。</span></div>
        <div className="tbl-wrap">
          <table className="policy-table">
            <tbody>
              {dangers.map((c) => <CategoryRow key={c.action} c={c} busy={busy === c.action} readOnly={readOnly} onSet={set} />)}
            </tbody>
          </table>
        </div>
      </div>
      {def && (
        <div className="panel section">
          <div className="panel-head"><h2>默认规则</h2><span className="note">兜住以上都没判定的命令；cd、pwd、echo 这类无副作用的内建命令始终直接允许。</span></div>
          <div className="tbl-wrap"><table className="policy-table"><tbody><CategoryRow c={def} busy={busy === def.action} readOnly={readOnly} onSet={set} /></tbody></table></div>
        </div>
      )}
      {!view.scope && (
        <div className="panel section">
          <div className="panel-head"><h2>白名单目录与敏感路径</h2></div>
          <div className="panel-body note">按连接分别配置：在上面的「配置对象」里选一个连接（或「本地临时会话」），在当前「简单设置」页同时修改白名单、敏感路径和危险类别；会话侧栏的「配置执行策略」会直接选中对应连接。白名单目录内的读、写、删自动放行；敏感文件、sudo、远程 / 容器内执行、带动态参数的删除仍按上面的类别处理。</div>
        </div>
      )}
      <p className="note">交互模式申请的默认动作、输出缓冲等其他全局配置在 <Link to="/settings">设置</Link> 页。</p>
    </>
  );
}

function CategoryRow({ c, busy, readOnly, onSet }: { c: PolicyView["categories"][number]; busy: boolean; readOnly: boolean; onSet: (action: string, a: Action) => void }) {
  return (
    <tr className={c.defined ? "" : "dim"}>
      <td><b>{c.label}</b><div className="note">{c.hint}</div></td>
      <td className="pick-cell">
        {c.defined
          ? <ActionPicker name={c.action} value={c.effect} disabled={busy || readOnly} onChange={(a) => onSet(c.action, a)} />
          : <span className="note">规则文件中未定义</span>}
      </td>
      <td className="note mono">{c.action}{c.defined && c.file_effect && c.file_effect !== c.effect ? <div>规则文件中为 {c.file_effect}</div> : null}</td>
    </tr>
  );
}

// ---- rule file ----

function RuleFile({ view, readOnly, onView, onGuide }: { view: PolicyView; readOnly: boolean; onView: (v: PolicyView) => void; onGuide: () => void }) {
  const toast = useToast();
  const confirm = useConfirm();
  const [text, setText] = useState(view.rule_file);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  useEffect(() => { setText(view.rule_file); }, [view.rule_file]);
  const dirty = text !== view.rule_file;
  const q = scopeQuery(view.scope);
  const save = async () => {
    setBusy(true); setErr("");
    try { onView(await put<PolicyView>(`/api/policy/rule-file${q}`, { rule_file: text })); toast("规则文件已保存，下一条命令起生效"); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  const reset = async () => {
    if (!(await confirm({ title: "恢复为内置默认规则文件？", body: "当前自定义的规则文件会被丢弃，简单设置里的选择保留。", confirmLabel: "恢复默认", danger: true }))) return;
    setBusy(true); setErr("");
    try { onView(await del<PolicyView>(`/api/policy/rule-file${q}`)); toast("已恢复内置默认"); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <div className="panel section">
      <div className="panel-head">
        <h2>规则文件 {view.custom ? <Badge tone="amber">已自定义</Badge> : <Badge tone="grey">内置默认</Badge>}</h2>
        <div className="actions">
          <button className="btn sm" onClick={onGuide}>语法说明</button>
          <button className="btn sm" onClick={async () => toast((await copy(text)) ? "已复制规则文件" : "复制失败，请手动选择文本", "ok")}>复制</button>
          {!readOnly && (
            <>
              <button className="btn sm" onClick={() => { setText(view.rule_file); setErr(""); }} disabled={busy || !dirty}>放弃修改</button>
              <button className="btn sm" onClick={reset} disabled={busy || !view.custom}>恢复内置默认</button>
              <button className="btn sm primary" onClick={save} disabled={busy || !dirty}>{busy ? "校验中…" : "校验并保存"}</button>
            </>
          )}
        </div>
      </div>
      <div className="panel-body">
        <p className="note" style={{ marginTop: 0 }}>
          {readOnly && <b>这个连接跟随全局策略，这里只读；要修改，先在上面切换为单独配置。</b>}
          完整的 shell-policy YAML，点「语法说明」查看字段、操作符和示例。规则决定命令怎样匹配；「简单设置」里每个类别覆盖同名 action 的效果（允许 / 询问 / 拒绝）。删掉某个 action 后，对应类别显示为「规则文件中未定义」。保存前会校验：语法错误、未知字段或操作符、错误的正则、引用不存在的 action 都会被拒绝并显示原因。
        </p>
        {err && <div className="err">{err}</div>}
        <textarea className="code-edit" spellCheck={false} value={text} readOnly={readOnly} onChange={(e) => setText(e.target.value)} />
      </div>
    </div>
  );
}

// ---- whitelist and sensitive paths of one connection ----

function ScopeLists({ connId }: { connId: string }) {
  const toast = useToast();
  const cp = useConnectionPolicy(connId);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const save = async () => {
    setBusy(true); setErr("");
    try { await cp.save(); toast("白名单与敏感路径已保存，下一条命令起生效"); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <div className="panel section">
      <div className="panel-head">
        <h2>白名单与敏感路径</h2>
        <div className="actions">
          <button className="btn sm" disabled={busy || !cp.dirty} onClick={() => cp.loaded && cp.setLists({ writable_dirs: cp.loaded.writable_dirs ?? [], sensitive_paths: cp.loaded.sensitive_paths ?? [] })}>放弃修改</button>
          <button className="btn sm primary" disabled={busy || !cp.dirty} onClick={save}>{busy ? "保存中…" : "保存"}</button>
        </div>
      </div>
      <div className="panel-body">
        {cp.err && <div className="err">{cp.err}</div>}
        {cp.loaded && <ConnectionPolicyEditor value={cp.lists} onChange={cp.setLists} startDir={cp.loaded.start_dir} />}
        {err && <div className="err">{err}</div>}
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
  if (rules.length === 0) return <Empty title="没有临时放行">审批时选「批准并临时放行」，会在一段时间内自动放行同一授权在同一会话、同一目录下提交的完全相同的命令；命令策略的拒绝不受影响。</Empty>;
  return (
    <div className="tbl-wrap section">
      <table>
        <thead><tr><th>Agent</th><th>会话</th><th>目录</th><th>命令</th><th>到期</th><th></th></tr></thead>
        <tbody>
          {rules.map((r) => {
            const expired = !!r.expires_at && new Date(r.expires_at).getTime() < now;
            return (
              <tr key={r.id} className={expired ? "dim" : ""}>
                <td className="mono">{r.agent || "*"}</td>
                <td>{r.session_id ? (sessions.find((s) => s.id === r.session_id)?.name ?? r.session_id) : "*"}</td>
                <td className="mono">{r.kind === "interact" ? "-" : r.cwd || "未知"}</td>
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


// ---- test ----

function TestBox({ initialConn }: { initialConn: string }) {
  const [conns, setConns] = useState<Connection[]>([]);
  const [policies, setPolicies] = useState<Record<string, ConnectionPolicy>>({});
  const [connId, setConnId] = useState(initialConn);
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
      <div className="panel-head"><h2>测试命令</h2><span className="note">只做判定，不执行；按所选连接的策略（全局或单独配置）、白名单和敏感路径判定。</span></div>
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
        {res.own_policy ? <Badge tone="teal">按连接的单独策略</Badge> : <Badge tone="grey">按全局策略</Badge>}{" "}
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
                    {p.maybe_sensitive && <Badge tone="amber">可能含敏感文件</Badge>}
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
