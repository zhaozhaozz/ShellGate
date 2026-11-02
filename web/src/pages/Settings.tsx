import { useEffect, useState } from "react";
import { Link } from "react-router-dom";
import { get, loadMeta, put } from "../api";
import { useToast } from "../components/Toast";
import type { Action, Meta, Settings as SettingsT, SSHConfigListing } from "../types";
import { errMsg } from "../util";

// Settings gathers everything that applies to the whole service. The command
// policy keeps its own page because it is large.
export function Settings() {
  return (
    <>
      <div className="page-head">
        <div><h1>设置</h1><div className="sub">对整个服务生效的配置。命令审核（危险类别、默认规则、规则文件）在 <Link to="/policy">命令策略</Link> 页；白名单目录按连接配置。</div></div>
      </div>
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
