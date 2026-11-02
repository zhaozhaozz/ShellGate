import { useCallback, useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { del, get, loadMeta, post, put } from "../api";
import { Badge, Empty } from "../components/Bits";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Action, Meta, Proxy, ProxyTestResult, Settings as SettingsT, SSHConfigListing } from "../types";
import { errMsg } from "../util";

// Settings gathers everything that applies to the whole service. The command
// policy keeps its own page because it is large.
export function Settings() {
  return (
    <>
      <div className="page-head">
        <div><h1>设置</h1><div className="sub">对整个服务生效的配置。命令审核（危险类别、默认规则、规则文件）在 <Link to="/policy">命令策略</Link> 页；白名单目录按连接配置。</div></div>
      </div>
      <Proxies />
      <GeneralSettings />
      <ServiceInfo />
    </>
  );
}

function GeneralSettings() {
  const toast = useToast();
  const [s, setS] = useState<SettingsT | null>(null);
  const [busy, setBusy] = useState(false);
  useEffect(() => { get<SettingsT>("/api/settings").then(setS).catch((e) => toast(errMsg(e), "err")); }, [toast]);
  if (!s) return null;
  const save = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try { setS(await put<SettingsT>("/api/settings", s)); toast("已保存"); } catch (x) { toast(errMsg(x), "err"); } finally { setBusy(false); }
  };
  const num = (k: keyof SettingsT) => (e: React.ChangeEvent<HTMLInputElement>) => setS({ ...s, [k]: Number(e.target.value) });
  return (
    <div className="panel section">
      <div className="panel-head"><h2>会话与交互</h2></div>
      <form className="panel-body settings-grid" onSubmit={save}>
        <div className="field"><label>Agent 申请交互模式时</label>
          <select value={s.default_interact_action} onChange={(e) => setS({ ...s, default_interact_action: e.target.value as Action })}><option value="allow">允许</option><option value="ask">询问</option><option value="deny">拒绝</option></select>
          <span className="hint">交互模式申请不是命令，不经过命令策略。</span></div>
        <div className="field"><label>交互模式最长秒数</label><input type="number" value={s.max_interactive_seconds} onChange={num("max_interactive_seconds")} /></div>
        <div className="field"><label>审计保留天数</label><input type="number" value={s.audit_retention_days} onChange={num("audit_retention_days")} /><span className="hint">0 表示永久保留。</span></div>
        <div className="field"><label>会话输出缓冲（字节）</label><input type="number" value={s.output_buffer_bytes} onChange={num("output_buffer_bytes")} /><span className="hint">重新打开会话时回放的滚动缓冲，新会话生效。</span></div>
        <div className="field"><label>单次命令输出上限（字节）</label><input type="number" value={s.op_output_max_bytes} onChange={num("op_output_max_bytes")} /><span className="hint">新会话生效。</span></div>
        <div className="actions" style={{ gridColumn: "1 / -1" }}><button className="btn primary" type="submit" disabled={busy}>保存设置</button></div>
      </form>
    </div>
  );
}

function ServiceInfo() {
  const [meta, setMeta] = useState<Meta | null>(null);
  const [sshCfg, setSshCfg] = useState<SSHConfigListing | null>(null);
  useEffect(() => {
    loadMeta().then(setMeta).catch(() => {});
    get<SSHConfigListing>("/api/ssh-config/hosts").then(setSshCfg).catch(() => {});
  }, []);
  return (
    <div className="panel section">
      <div className="panel-head"><h2>服务信息</h2><span className="note">由启动参数和环境变量决定，这里只读。</span></div>
      <div className="panel-body">
        <dl className="kv">
          <dt>版本</dt><dd className="mono">{meta?.version ?? "…"}</dd>
          <dt>公开地址</dt><dd className="mono">{meta?.public_url ?? "…"}<div className="note">写进发给 Agent 的票据（SHELLGATE_PUBLIC_URL）。</div></dd>
          <dt>Agent SSH 入口</dt><dd className="mono">{meta ? (meta.ssh_addr || "已关闭") : "…"}{meta?.ssh_host_fingerprint && <div className="note">主机密钥 {meta.ssh_host_fingerprint}</div>}</dd>
          <dt>ssh_config</dt><dd className="mono">{sshCfg ? <>{sshCfg.path}{!sshCfg.exists && <span className="note">（文件不存在）</span>}<div className="note">其中的主机自动同步为连接，见 <Link to="/sessions">会话与连接</Link>。</div></> : "…"}</dd>
        </dl>
      </div>
    </div>
  );
}

// ---- proxies ----

function Proxies() {
  const toast = useToast();
  const [list, setList] = useState<Proxy[]>([]);
  const [editing, setEditing] = useState<Proxy | "new" | null>(null);
  const [testing, setTesting] = useState<Proxy | null>(null);
  const load = useCallback(() => { get<Proxy[]>("/api/proxies").then(setList).catch((e) => toast(errMsg(e), "err")); }, [toast]);
  useEffect(() => { load(); }, [load]);
  useEvents(["proxy", "connection"], load);

  const setDefault = async (p: Proxy, on: boolean) => {
    try { await put(`/api/proxies/${encodeURIComponent(p.id)}`, { name: p.name, url: p.url, is_default: on }); toast(on ? `「${p.name}」已设为默认代理` : "已取消默认代理"); load(); }
    catch (e) { toast(errMsg(e), "err"); }
  };
  const remove = async (p: Proxy) => {
    if (!confirm(`删除代理「${p.name}」？${p.is_default ? "它是默认代理，跟随默认的连接之后会直连。" : ""}`)) return;
    try { await del(`/api/proxies/${encodeURIComponent(p.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  return (
    <div className="panel section">
      <div className="panel-head">
        <h2>代理服务器</h2>
        <button className="btn sm primary" onClick={() => setEditing("new")}>新增代理</button>
      </div>
      <div className="panel-body">
        <p className="note" style={{ marginTop: 0 }}>SSH 连接经 HTTP CONNECT 或 SOCKS5 代理连到第一跳（目标主机，或第一个 ProxyJump 跳板）。每个连接可以选「默认」「不使用代理」或某个代理；选「默认」的连接使用这里标为默认的代理，没有默认代理时直连。ssh_config 里经代理的 ProxyCommand 会自动对应到这里的代理。</p>
        {list.length === 0 ? <Empty title="还没有代理服务器">所有连接都直连。</Empty> : (
          <div className="tbl-wrap">
            <table>
              <thead><tr><th>名称</th><th>地址</th><th>密码</th><th className="num">指定使用</th><th></th></tr></thead>
              <tbody>
                {list.map((p) => (
                  <tr key={p.id}>
                    <td><b>{p.name}</b> {p.is_default && <Badge tone="teal">默认</Badge>} {p.source === "ssh_config" && <Badge tone="grey">来自 ssh_config</Badge>}</td>
                    <td className="mono">{p.url}</td>
                    <td>{p.has_password ? <Badge tone="green">已保存</Badge> : <span className="note">无</span>}</td>
                    <td className="num">{p.used_by}</td>
                    <td className="actions">
                      <button className="btn sm" onClick={() => setTesting(p)}>测试</button>
                      <button className="btn sm" onClick={() => setDefault(p, !p.is_default)}>{p.is_default ? "取消默认" : "设为默认"}</button>
                      <button className="btn sm" onClick={() => setEditing(p)}>编辑</button>
                      <button className="btn sm danger" onClick={() => remove(p)} disabled={p.used_by > 0} title={p.used_by > 0 ? "仍有连接指定使用它" : undefined}>删除</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
      {editing && <ProxyDialog proxy={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />}
      {testing && <ProxyTestDialog proxy={testing} onClose={() => setTesting(null)} />}
    </div>
  );
}

function ProxyDialog({ proxy, onClose, onSaved }: { proxy: Proxy | null; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  const [name, setName] = useState(proxy?.name ?? "");
  const [url, setUrl] = useState(proxy?.url ?? "");
  const [password, setPassword] = useState("");
  const [clearPassword, setClearPassword] = useState(false);
  const [isDefault, setIsDefault] = useState(proxy?.is_default ?? false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    const body = { name: name.trim(), url: url.trim(), password: password || undefined, clear_password: clearPassword, is_default: isDefault };
    try {
      if (proxy) await put(`/api/proxies/${encodeURIComponent(proxy.id)}`, body); else await post("/api/proxies", body);
      toast("代理已保存，下次连接起生效");
      onSaved();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <Modal title={proxy ? `编辑代理：${proxy.name}` : "新增代理"} onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" type="submit" form="proxy-form" disabled={busy || !url.trim()}>{busy ? "保存中…" : "保存"}</button>
    </>}>
      <form id="proxy-form" onSubmit={submit}>
        <div className="field"><label>名称</label><input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="留空使用 host:port" autoFocus /></div>
        <div className="field">
          <label>地址</label>
          <input type="text" className="mono" value={url} onChange={(e) => setUrl(e.target.value)} placeholder="socks5://127.0.0.1:1080" />
          <span className="hint">socks5://（目标主机名在本机解析）、socks5h://（由代理解析）、http://、https://；端口必填，需要认证时写上用户名，例如 socks5://alice@proxy:1080。</span>
        </div>
        <div className="field">
          <label>密码{proxy?.has_password ? "（留空保持已保存的密码）" : "（可选）"}</label>
          <input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" disabled={clearPassword} />
          <span className="hint">加密保存在服务内，不会通过 API 返回；直接写在地址里（user:pass@）也会被移到这里。</span>
          {proxy?.has_password && <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={clearPassword} onChange={(e) => setClearPassword(e.target.checked)} /> 删除已保存的密码</label>}
        </div>
        <div className="field"><label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={isDefault} onChange={(e) => setIsDefault(e.target.checked)} /> 设为默认代理</label>
          <span className="hint">连接的代理选「默认」时使用它；同一时间只有一个默认代理。</span></div>
        {err && <div className="err">{err}</div>}
      </form>
    </Modal>
  );
}

function ProxyTestDialog({ proxy, onClose }: { proxy: Proxy; onClose: () => void }) {
  const [target, setTarget] = useState("github.com:22");
  const [busy, setBusy] = useState(false);
  const [res, setRes] = useState<ProxyTestResult | null>(null);
  const [err, setErr] = useState("");
  const run = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr(""); setRes(null);
    try { setRes(await post<ProxyTestResult>(`/api/proxies/${encodeURIComponent(proxy.id)}/test`, { target: target.trim() })); } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  return (
    <Modal title={`测试代理：${proxy.name}`} onClose={onClose} foot={<button className="btn" onClick={onClose}>关闭</button>}>
      <form className="inline" onSubmit={run}>
        <input type="text" className="mono" value={target} onChange={(e) => setTarget(e.target.value)} placeholder="host:port" />
        <button className="btn primary" type="submit" disabled={busy || !target.trim()}>{busy ? "连接中…" : "经代理连接"}</button>
      </form>
      <p className="note">经 <span className="mono">{proxy.url}</span> 建立到目标的 TCP 隧道后立即关闭，用来检查地址、认证和代理是否放行该目标。</p>
      {err && <div className="err">{err}</div>}
      {res && (res.ok
        ? <div className="inline"><Badge tone="green">成功</Badge><span>已经代理连到 <span className="mono">{res.target}</span>（{res.elapsed_ms} ms）</span></div>
        : <div className="err">失败（{res.elapsed_ms} ms）：{res.error}</div>)}
    </Modal>
  );
}
