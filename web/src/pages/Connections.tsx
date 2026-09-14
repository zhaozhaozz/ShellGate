import { useCallback, useEffect, useState } from "react";
import { useNavigate } from "react-router-dom";
import { ApiError, del, get, post, put } from "../api";
import { Badge, Empty } from "../components/Bits";
import { ConnectFlow, credentialNeeded } from "../components/ConnectFlow";
import { KeyBrowserDialog, PublicKeyPanel, basename } from "../components/KeyDialogs";
import { Modal } from "../components/Modal";
import { useToast } from "../components/Toast";
import { useEvents } from "../events";
import type { Connection, ConnectResult, Credential, KeyBrowseEntry, KeyPair, SSHConfigListing, SSHConfigSyncResult } from "../types";
import { envToLines, errMsg, fmtTime, parseEnvLines } from "../util";

export function Connections() {
  const nav = useNavigate();
  const toast = useToast();
  const [items, setItems] = useState<Connection[]>([]);
  const [keys, setKeys] = useState<KeyPair[]>([]);
  const [err, setErr] = useState("");
  const [editing, setEditing] = useState<Connection | null | "new">(null);
  const [copying, setCopying] = useState<Connection | null>(null);
  const [opening, setOpening] = useState<Connection | null>(null);
  const [listing, setListing] = useState<SSHConfigListing | null>(null);
  const [syncing, setSyncing] = useState(false);
  const [syncErrors, setSyncErrors] = useState<Record<string, string>>({});

  const load = useCallback(() => {
    get<Connection[]>("/api/connections").then(setItems).catch((e) => setErr(errMsg(e)));
    get<KeyPair[]>("/api/keys").then(setKeys).catch(() => {});
  }, []);
  // The server syncs ssh_config on its own; the listing is only shown so the
  // user can see the path and why a host was skipped.
  const loadListing = useCallback(() => get<SSHConfigListing>("/api/ssh-config/hosts").then(setListing).catch(() => setListing(null)), []);
  useEffect(() => { load(); loadListing(); }, [load, loadListing]);
  useEvents(["connection"], load);

  const sync = async () => {
    setSyncing(true);
    try {
      const r = await post<SSHConfigSyncResult>("/api/ssh-config/sync");
      toast(`已同步：新增 ${r.added.length}，更新 ${r.updated.length}，移除 ${r.removed.length}`);
      setSyncErrors(r.errors ?? {});
      load(); loadListing();
    } catch (e) { toast(errMsg(e), "err"); } finally { setSyncing(false); }
  };

  const remove = async (c: Connection) => {
    if (!confirm(`删除连接「${c.name}」？已保存的凭据会一起删除。`)) return;
    try { await del(`/api/connections/${encodeURIComponent(c.id)}`); toast("已删除"); load(); } catch (e) { toast(errMsg(e), "err"); }
  };

  const keyName = (id: string) => keys.find((k) => k.id === id)?.name ?? id.slice(0, 12);
  const skipped = (listing?.hosts ?? []).filter((h) => !h.importable);
  const errorAliases = Object.keys(syncErrors);

  return (
    <>
      <div className="page-head">
        <div><h1>连接配置</h1><div className="sub">保存本地 Shell 或 SSH 目标。凭据可以不保存，或加密保存在本服务内；共享给 Agent 的只是连接完成后的会话。<code>~/.ssh/config</code> 中的主机会自动同步为连接（服务端路径显示在下方）。</div></div>
        <div className="actions"><button className="btn primary" onClick={() => setEditing("new")}>新建连接</button></div>
      </div>
      {listing && (
        <div className="note" style={{ display: "flex", alignItems: "center", gap: 10, flexWrap: "wrap", margin: "0 0 12px" }}>
          <span>ssh_config：<span className="mono">{listing.path}</span>{!listing.exists && <span style={{ color: "var(--grey)" }}>（文件不存在）</span>}</span>
          <button className="btn sm" onClick={sync} disabled={syncing}>{syncing ? "同步中…" : "立即同步"}</button>
          {skipped.length > 0 && (
            <details>
              <summary style={{ cursor: "pointer" }}>{skipped.length} 个主机未同步</summary>
              <ul style={{ margin: "4px 0 0", paddingLeft: 18 }}>
                {skipped.map((h) => <li key={h.alias}><span className="mono">{h.alias}</span> — {h.reason || "不可导入"}</li>)}
              </ul>
            </details>
          )}
        </div>
      )}
      {errorAliases.length > 0 && (
        <div className="err">同步时跳过：{errorAliases.map((a) => `${a}（${syncErrors[a]}）`).join("；")}</div>
      )}
      {err && <div className="err">{err}</div>}
      {items.length === 0 ? <Empty title="还没有连接配置">新建一个 SSH 或本地 Shell 连接，或在 ssh_config 中添加主机后点击「立即同步」。</Empty> : (
        <div className="tbl-wrap">
          <table>
            <thead><tr><th>名称</th><th>类型</th><th>目标</th><th>认证</th><th>主机密钥</th><th>更新时间</th><th></th></tr></thead>
            <tbody>
              {items.map((c) => {
                const synced = !!c.ssh?.alias;
                return (
                  <tr key={c.id}>
                    <td><b>{c.name}</b><div className="note mono">{c.id}</div>{synced && <div><Badge tone="grey">ssh_config: {c.ssh!.alias}</Badge></div>}</td>
                    <td>{c.kind === "ssh" ? <Badge tone="teal">SSH</Badge> : <Badge>本地</Badge>}</td>
                    <td className="mono">{c.kind === "ssh" && c.ssh ? <>{`${c.ssh.user}@${c.ssh.host}:${c.ssh.port}`}{c.ssh.proxy_jump && <> <Badge tone="grey">跳板 {c.ssh.proxy_jump}</Badge></>}</> : `${c.local?.shell || "$SHELL"}${c.local?.dir ? `  (${c.local.dir})` : ""}`}</td>
                    <td>{c.kind !== "ssh" ? "-" : c.ssh?.key_id
                      ? <span title={c.ssh.key_id}>密钥对 · <span className="mono">{keyName(c.ssh.key_id)}</span></span>
                      : c.ssh?.identity_file
                        ? <span title={c.ssh.identity_file}>私钥文件 · <span className="mono">{basename(c.ssh.identity_file)}</span></span>
                        : <>{c.ssh?.auth_method === "key" ? "私钥" : "密码"} · {c.has_credential ? <Badge tone="green">已保存</Badge> : <Badge tone="grey">每次输入</Badge>}</>}</td>
                    <td className="mono note">{c.kind === "ssh" ? (c.ssh?.host_key ? c.ssh.host_key.slice(0, 24) + "…" : "首次连接时确认") : "-"}</td>
                    <td>{fmtTime(c.updated_at)}</td>
                    <td className="actions">
                      <button className="btn sm primary" onClick={() => setOpening(c)}>打开会话</button>
                      <button className="btn sm" onClick={() => setEditing(c)}>{synced ? "凭据" : "编辑"}</button>
                      <button className="btn sm" onClick={() => setCopying(c)} title="以此连接为模板新建一个可修改的连接">复制</button>
                      <button className="btn sm danger" onClick={() => remove(c)} disabled={synced} title={synced ? "由 ssh_config 自动同步，请在配置文件中删除" : undefined}>删除</button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
      {editing && <ConnectionDialog conn={editing === "new" ? null : editing} onClose={() => setEditing(null)} onSaved={() => { setEditing(null); load(); }} />}
      {copying && <ConnectionDialog conn={null} copyFrom={copying} onClose={() => setCopying(null)} onSaved={() => { setCopying(null); toast("已复制"); load(); }} />}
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

// Where the private key for a connection comes from (SSH + key auth).
type KeySource = "saved" | "file" | "paste";

function ConnectionDialog({ conn, copyFrom, onClose, onSaved }: { conn: Connection | null; copyFrom?: Connection; onClose: () => void; onSaved: () => void }) {
  const toast = useToast();
  // Connections synced from ssh_config keep their target read-only here; the
  // dialog only manages the saved credential for them. A copy (copyFrom) is
  // prefilled from its source but is a new, fully editable connection.
  const synced = !!conn?.ssh?.alias;
  const src = conn ?? copyFrom ?? null;
  const [name, setName] = useState(conn ? conn.name : copyFrom ? `${copyFrom.name}-copy` : "");
  const [kind, setKind] = useState<"local" | "ssh">(src?.kind ?? "ssh");
  const [shell, setShell] = useState(src?.local?.shell ?? "");
  const [dir, setDir] = useState(src?.local?.dir ?? "");
  const [env, setEnv] = useState(envToLines(src?.local?.env));
  const [host, setHost] = useState(src?.ssh?.host ?? "");
  const [port, setPort] = useState(String(src?.ssh?.port ?? 22));
  const [user, setUser] = useState(src?.ssh?.user ?? "");
  const [auth, setAuth] = useState(src?.ssh?.auth_method ?? "password");
  const [identityFile, setIdentityFile] = useState(src?.ssh?.identity_file ?? "");
  const [keyId, setKeyId] = useState(src?.ssh?.key_id ?? "");
  const [proxyJump, setProxyJump] = useState(src?.ssh?.proxy_jump ?? "");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [save, setSave] = useState(src?.has_credential ?? false);
  const [copyCred, setCopyCred] = useState(!!copyFrom?.has_credential);
  const [clearCred, setClearCred] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  // Key pairs managed by the server, and which source the user picked. The
  // default is resolved once the list is known (saved key > file path > paste).
  const [keys, setKeys] = useState<KeyPair[]>([]);
  const [keySource, setKeySource] = useState<KeySource | null>(src?.ssh?.key_id ? "saved" : src?.ssh?.identity_file ? "file" : null);
  const [browsing, setBrowsing] = useState<"import" | "path" | null>(null);
  const [filePub, setFilePub] = useState("");            // public key of a browsed identity file
  const [pendingImport, setPendingImport] = useState<KeyBrowseEntry | null>(null); // encrypted file awaiting its passphrase
  const [importPass, setImportPass] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);
  useEffect(() => {
    get<KeyPair[]>("/api/keys").then((ks) => { setKeys(ks); setKeySource((cur) => cur ?? (ks.length > 0 ? "saved" : "paste")); })
      .catch(() => setKeySource((cur) => cur ?? "paste"));
  }, []);
  const selectedKey = keys.find((k) => k.id === keyId) ?? null;

  const generateInline = async () => {
    setKeyBusy(true); setErr("");
    try {
      const k = await post<KeyPair>("/api/keys/generate", { name: `${name.trim() || host.trim() || "connection"} key`, type: "ed25519" });
      setKeys((ks) => [...ks, k]); setKeyId(k.id); setKeySource("saved");
      toast(`已生成密钥对 ${k.name}，请把公钥加入目标服务器`);
    } catch (x) { setErr(errMsg(x)); } finally { setKeyBusy(false); }
  };
  const importEntry = async (e: KeyBrowseEntry, pass?: string) => {
    setKeyBusy(true); setErr("");
    try {
      const body: Record<string, unknown> = { name: basename(e.name), path: e.path, save_passphrase: true };
      if (pass) body.passphrase = pass;
      const k = await post<KeyPair>("/api/keys/import", body);
      setKeys((ks) => [...ks, k]); setKeyId(k.id); setKeySource("saved"); setPendingImport(null); setImportPass("");
      toast(`已导入 ${k.name}`);
    } catch (x) {
      if (x instanceof ApiError && x.code === "passphrase_required") { setPendingImport(e); setErr("该私钥已加密，请输入口令后导入。"); }
      else setErr(errMsg(x));
    } finally { setKeyBusy(false); }
  };
  const onBrowsePick = (e: KeyBrowseEntry) => {
    const which = browsing; setBrowsing(null);
    if (which === "path") { setIdentityFile(e.path); setFilePub(e.public_key ?? ""); return; }
    if (e.encrypted) { setPendingImport(e); setImportPass(""); return; }
    importEntry(e);
  };

  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try {
      const body: Record<string, unknown> = { name: name.trim(), kind };
      if (kind === "local") body.local = { shell: shell.trim(), dir: dir.trim() || undefined, env: parseEnvLines(env) };
      else {
        const useKey = auth === "key";
        // alias is preserved so a synced connection stays linked to its ssh_config entry.
        body.ssh = { host: host.trim(), port: Number(port) || 22, user: user.trim(), auth_method: auth,
          key_id: useKey && keySource === "saved" ? keyId || undefined : undefined,
          identity_file: useKey && keySource === "file" ? identityFile.trim() || undefined : synced ? conn?.ssh?.identity_file : undefined,
          proxy_jump: proxyJump.trim() || undefined, alias: conn?.ssh?.alias || undefined };
        const cred: Credential = {};
        if (auth === "password" && password) cred.password = password;
        if (useKey && privateKey) { cred.private_key = privateKey; if (passphrase) cred.passphrase = passphrase; }
        if (Object.keys(cred).length > 0) body.credential = cred;
        body.save_credential = save;
        if (clearCred) body.clear_credential = true;
      }
      if (conn) await put(`/api/connections/${encodeURIComponent(conn.id)}`, body);
      else if (copyFrom) await post(`/api/connections/${encodeURIComponent(copyFrom.id)}/duplicate`, { ...body, copy_credential: copyCred });
      else await post("/api/connections", body);
      onSaved();
    } catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };

  const pasteFields = (
    <>
      <div className="field"><label>私钥（PEM）{conn?.has_credential ? "（留空保持已保存的凭据）" : ""}</label><textarea value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" /></div>
      <div className="field"><label>私钥口令（可选）</label><input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="new-password" /></div>
    </>
  );

  const keySection = synced ? (
    // Read-only view of where the synced connection's key comes from; the
    // pasted credential below is the only thing that can be changed.
    <>
      {conn?.ssh?.key_id && <div className="field"><label>私钥来源</label><div>密钥对 · <span className="mono">{selectedKey?.name ?? conn.ssh.key_id}</span></div>{selectedKey && <PublicKeyPanel k={selectedKey} compact />}</div>}
      {!conn?.ssh?.key_id && conn?.ssh?.identity_file && <div className="field"><label>私钥来源</label><div>本机私钥文件 · <span className="mono">{conn.ssh.identity_file}</span></div></div>}
      {pasteFields}
    </>
  ) : (
    <>
      <div className="field">
        <label>私钥来源</label>
        <div className="choice">
          <label><input type="radio" checked={keySource === "saved"} onChange={() => setKeySource("saved")} />已保存的密钥对</label>
          <label><input type="radio" checked={keySource === "file"} onChange={() => setKeySource("file")} />本机私钥文件路径</label>
          <label><input type="radio" checked={keySource === "paste"} onChange={() => setKeySource("paste")} />粘贴私钥（PEM）</label>
        </div>
      </div>
      {keySource === "saved" && (
        <div className="field">
          <label>密钥对</label>
          <select value={keyId} onChange={(e) => setKeyId(e.target.value)}>
            <option value="">{keys.length ? "请选择…" : "还没有密钥对"}</option>
            {keys.map((k) => <option key={k.id} value={k.id}>{k.name} · {k.type} · {k.fingerprint.slice(0, 16)}…</option>)}
          </select>
          {selectedKey && <PublicKeyPanel k={selectedKey} compact />}
          <div className="inline">
            <button type="button" className="btn sm" onClick={generateInline} disabled={keyBusy}>生成新密钥对</button>
            <button type="button" className="btn sm" onClick={() => setBrowsing("import")} disabled={keyBusy}>从本机选择…</button>
            <span className="hint">密钥对由 ShellGate 保管，可在多个连接间复用；在「密钥」页管理。</span>
          </div>
          {pendingImport && (
            <div className="inline" style={{ marginTop: 6 }}>
              <span className="mono note" title={pendingImport.path}>{basename(pendingImport.name)}</span>
              <input type="password" value={importPass} onChange={(e) => setImportPass(e.target.value)} placeholder="私钥口令" autoComplete="new-password" />
              <button type="button" className="btn sm primary" onClick={() => importEntry(pendingImport, importPass)} disabled={keyBusy || !importPass}>导入</button>
              <button type="button" className="btn sm" onClick={() => { setPendingImport(null); setImportPass(""); }}>取消</button>
            </div>
          )}
        </div>
      )}
      {keySource === "file" && (
        <div className="field">
          <label>私钥文件路径（服务端）</label>
          <div className="inline">
            <input type="text" value={identityFile} onChange={(e) => { setIdentityFile(e.target.value); setFilePub(""); }} placeholder="~/.ssh/id_ed25519" />
            <button type="button" className="btn sm" onClick={() => setBrowsing("path")}>浏览…</button>
          </div>
          <span className="hint">ShellGate 所在主机上的私钥路径；连接时由服务读取，不会通过 API 返回。加密私钥会在连接时询问口令。</span>
          {filePub && <PublicKeyPanel k={{ public_key: filePub }} compact />}
        </div>
      )}
      {keySource === "paste" && pasteFields}
    </>
  );

  const title = copyFrom ? `复制连接：${copyFrom.name}` : !conn ? "新建连接" : synced ? `凭据：${conn.name}` : `编辑连接：${conn.name}`;
  return (
    <>
      <Modal title={title} onClose={onClose} foot={<>
        <button className="btn" onClick={onClose}>取消</button>
        <button className="btn primary" type="submit" form="conn-form" disabled={busy || !name.trim() || (kind === "ssh" && (!host.trim() || !user.trim()))}>{busy ? "保存中…" : "保存"}</button>
      </>}>
        <form id="conn-form" onSubmit={submit}>
          {synced && <div className="field"><span className="hint">目标信息来自 ssh_config，自动同步；这里只能保存或清除凭据。</span></div>}
          {copyFrom && <div className="field"><span className="hint">已按「{copyFrom.name}」预填，修改后保存为一个新的连接{copyFrom.ssh?.alias ? "（不再与 ssh_config 绑定）" : ""}。</span></div>}
          {copyFrom?.has_credential && kind === "ssh" && (
            <div className="field"><label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={copyCred} onChange={(e) => setCopyCred(e.target.checked)} /> 复制原连接已保存的凭据</label>
              <span className="hint">凭据在服务端直接复制，不会经过浏览器；下方新填写的凭据优先。</span></div>
          )}
          <div className="field"><label>名称</label><input type="text" value={name} onChange={(e) => setName(e.target.value)} autoFocus={!synced} disabled={synced} /></div>
          <div className="field">
            <label>类型</label>
            <div className="choice">
              <label><input type="radio" checked={kind === "ssh"} onChange={() => setKind("ssh")} disabled={!!conn} />SSH</label>
              <label><input type="radio" checked={kind === "local"} onChange={() => setKind("local")} disabled={!!conn} />本地 Shell</label>
            </div>
          </div>
          {kind === "local" ? (
            <>
              <div className="field"><label>Shell 程序</label><input type="text" value={shell} onChange={(e) => setShell(e.target.value)} placeholder="留空使用 $SHELL" /></div>
              <div className="field"><label>初始目录</label><input type="text" value={dir} onChange={(e) => setDir(e.target.value)} /></div>
              <div className="field"><label>环境变量</label><textarea style={{ minHeight: 80 }} value={env} onChange={(e) => setEnv(e.target.value)} placeholder={"KEY=VALUE\n每行一个"} /></div>
            </>
          ) : (
            <>
              <div className="inline">
                <div className="field" style={{ flex: 2 }}><label>主机</label><input type="text" value={host} onChange={(e) => setHost(e.target.value)} placeholder="example.com 或 IP" disabled={synced} /></div>
                <div className="field" style={{ width: 110 }}><label>端口</label><input type="number" value={port} onChange={(e) => setPort(e.target.value)} disabled={synced} /></div>
              </div>
              <div className="field"><label>用户名</label><input type="text" value={user} onChange={(e) => setUser(e.target.value)} disabled={synced} /></div>
              <div className="field">
                <label>认证方式</label>
                <div className="choice">
                  <label><input type="radio" checked={auth === "password"} onChange={() => setAuth("password")} />密码</label>
                  <label><input type="radio" checked={auth === "key"} onChange={() => setAuth("key")} />私钥</label>
                </div>
                <span className="hint">服务器要求 MFA / 验证码时，会在连接时弹出输入框，由你在浏览器里完成。</span>
              </div>
              {auth === "password"
                ? <div className="field"><label>密码{conn?.has_credential ? "（留空保持已保存的凭据）" : ""}</label><input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="new-password" autoFocus={synced} /></div>
                : keySection}
              <div className="field">
                <label>跳板机（ProxyJump）</label>
                <input type="text" value={proxyJump} onChange={(e) => setProxyJump(e.target.value)} placeholder="[user@]host[:port]，可用 ssh_config 中的别名" disabled={synced} />
              </div>
              {(auth === "password" || keySource === "paste" || synced) && (
                <div className="field">
                  <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={save} onChange={(e) => setSave(e.target.checked)} /> 加密保存凭据在本服务内</label>
                  <span className="hint">不保存时每次打开会话都需要重新输入。凭据永远不会通过 API 返回，也不会交给 Agent。</span>
                </div>
              )}
              {conn?.has_credential && (
                <div className="field"><label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={clearCred} onChange={(e) => setClearCred(e.target.checked)} /> 删除已保存的凭据</label></div>
              )}
            </>
          )}
          {err && <div className="err">{err}</div>}
        </form>
      </Modal>
      {browsing && <KeyBrowserDialog title={browsing === "path" ? "选择私钥文件路径" : "从本机选择私钥并导入"} onPick={onBrowsePick} onClose={() => setBrowsing(null)} />}
    </>
  );
}
