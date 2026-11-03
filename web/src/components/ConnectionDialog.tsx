import { useEffect, useId, useState } from "react";
import { Link } from "react-router-dom";
import { ApiError, get, post, put } from "../api";
import { ConnectionPolicyEditor, useConnectionPolicy } from "./ConnectionPolicyEditor";
import { KeyBrowserDialog, PublicKeyPanel, basename } from "./KeyDialogs";
import { Modal } from "./Modal";
import { useToast } from "./Toast";
import type { Connection, Credential, KeyBrowseEntry, KeyPair, Proxy } from "../types";
import { envToLines, errMsg, parseEnvLines } from "../util";

// Where the private key for a connection comes from (SSH + key auth).
type KeySource = "saved" | "file" | "paste";

export function ConnectionDialog({ conn, copyFrom, title: titleOverride, onClose, onSaved }: { conn: Connection | null; copyFrom?: Connection; title?: string; onClose: () => void; onSaved: (saved: Connection) => void }) {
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
  // Jump hosts are chosen among saved SSH connections. A ProxyJump spec is
  // only kept when it comes from ssh_config (synced) or from an older
  // version, until jumps are chosen here.
  const [proxyJump, setProxyJump] = useState(src?.ssh?.proxy_jump ?? "");
  const [jumpIds, setJumpIds] = useState<string[]>(src?.ssh?.jump_ids ?? []);
  const [conns, setConns] = useState<Connection[]>([]);
  const [newJump, setNewJump] = useState(false);
  const fileJump = synced && !!conn?.ssh?.proxy_jump;
  const loadConns = () => get<Connection[]>("/api/connections").then(setConns).catch(() => {});
  const [proxyId, setProxyId] = useState(src?.ssh?.proxy_id ?? "");
  const [proxies, setProxies] = useState<Proxy[]>([]);
  const proxyFromConfig = synced && !!conn?.ssh?.proxy_from_config;
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [save, setSave] = useState(src?.has_credential ?? false);
  const [copyCred, setCopyCred] = useState(!!copyFrom?.has_credential);
  const [clearCred, setClearCred] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  // The save button sits outside the form and targets it by id; the id must
  // be unique because a "new jump" dialog can be open on top of this one.
  const formId = `conn-form-${useId()}`;
  // Command policy of this connection (whitelist, sensitive paths); a new
  // connection or a copy starts from the source's lists and is saved after it.
  const policy = useConnectionPolicy(conn?.id ?? copyFrom?.id ?? null);

  // Key pairs managed by the server, and which source the user picked. The
  // default is resolved once the list is known (saved key > file path > paste).
  const [keys, setKeys] = useState<KeyPair[]>([]);
  const [keySource, setKeySource] = useState<KeySource | null>(src?.ssh?.key_id ? "saved" : src?.ssh?.identity_file ? "file" : null);
  const [browsing, setBrowsing] = useState<"import" | "path" | null>(null);
  const [filePub, setFilePub] = useState("");            // public key of a browsed identity file
  const [pendingImport, setPendingImport] = useState<KeyBrowseEntry | null>(null); // encrypted file awaiting its passphrase
  const [importPass, setImportPass] = useState("");
  const [keyBusy, setKeyBusy] = useState(false);
  useEffect(() => { get<Proxy[]>("/api/proxies").then(setProxies).catch(() => {}); loadConns(); }, []);
  const jumpCandidates = conns.filter((c) => c.kind === "ssh" && c.ssh && c.id !== conn?.id);
  const chosenJumps = jumpIds.filter(Boolean);
  const firstHopIsJump = chosenJumps.length > 0 || !!proxyJump.trim();
  const defaultProxy = proxies.find((p) => p.is_default);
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
          proxy_jump: fileJump || chosenJumps.length === 0 ? proxyJump.trim() || undefined : undefined,
          jump_ids: fileJump ? undefined : chosenJumps, proxy_id: proxyId || undefined, alias: conn?.ssh?.alias || undefined };
        const cred: Credential = {};
        if (auth === "password" && password) cred.password = password;
        if (useKey && privateKey) { cred.private_key = privateKey; if (passphrase) cred.passphrase = passphrase; }
        if (Object.keys(cred).length > 0) body.credential = cred;
        body.save_credential = save;
        if (clearCred) body.clear_credential = true;
      }
      let saved: Connection;
      if (conn) saved = await put<Connection>(`/api/connections/${encodeURIComponent(conn.id)}`, body);
      else if (copyFrom) saved = await post<Connection>(`/api/connections/${encodeURIComponent(copyFrom.id)}/duplicate`, { ...body, copy_credential: copyCred });
      else saved = await post<Connection>("/api/connections", body);
      const hasLists = policy.lists.writable_dirs.length > 0 || policy.lists.sensitive_paths.length > 0;
      if (saved?.id && (conn ? policy.dirty : hasLists)) await policy.save(saved.id);
      onSaved(saved);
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

  const title = titleOverride ?? (copyFrom ? `复制连接：${copyFrom.name}` : !conn ? "新建连接" : synced ? `凭据：${conn.name}` : `编辑连接：${conn.name}`);
  return (
    <>
      <Modal title={title} onClose={onClose} foot={<>
        <button className="btn" onClick={onClose}>取消</button>
        <button className="btn primary" type="submit" form={formId} disabled={busy || !name.trim() || (kind === "ssh" && (!host.trim() || !user.trim()))}>{busy ? "保存中…" : "保存"}</button>
      </>}>
        <form id={formId} onSubmit={submit}>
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
                <label>跳板机</label>
                {fileJump ? (
                  <><div className="mono">{proxyJump}</div><span className="hint">来自 ssh_config 的 ProxyJump，经 ssh_config 解析；在文件中修改。</span></>
                ) : (
                  <>
                    {jumpIds.map((id, i) => (
                      <div className="inline" key={i} style={{ marginBottom: 6 }}>
                        <span className="note">第 {i + 1} 跳</span>
                        <select value={id} style={{ flex: 1, width: "auto" }} onChange={(e) => setJumpIds((xs) => xs.map((x, k) => (k === i ? e.target.value : x)))}>
                          <option value="">请选择一个 SSH 连接…</option>
                          {jumpCandidates.filter((c) => c.id === id || !jumpIds.includes(c.id)).map((c) => (
                            <option key={c.id} value={c.id}>{c.name} · {c.ssh!.user}@{c.ssh!.host}:{c.ssh!.port}</option>
                          ))}
                          {id && !jumpCandidates.some((c) => c.id === id) && <option value={id}>{id}（已不存在）</option>}
                        </select>
                        <button type="button" className="btn sm" onClick={() => setJumpIds((xs) => xs.filter((_, k) => k !== i))}>移除</button>
                      </div>
                    ))}
                    <div className="inline">
                      <button type="button" className="btn sm" onClick={() => setJumpIds((xs) => [...xs, ""])} disabled={jumpCandidates.length === 0}>{jumpIds.length ? "再加一跳" : "经跳板连接"}</button>
                      <button type="button" className="btn sm" onClick={() => setNewJump(true)}>新增跳板连接…</button>
                    </div>
                    <span className="hint">
                      从已保存的 SSH 连接中选择，按顺序依次经过；跳板用它自己保存的凭据、密钥对或私钥文件认证（它自己的跳板和代理设置不生效）。还没有合适的连接时点「新增跳板连接」，保存后会自动选上。
                    </span>
                    {proxyJump.trim() && (
                      <div className="warn" style={{ marginTop: 6 }}>
                        当前使用 ProxyJump 写法 <span className="mono">{proxyJump}</span>（经 ssh_config 解析）。{chosenJumps.length > 0 ? "保存后由上面选择的跳板连接替换。" : "选择跳板连接后会替换它。"}
                        <button type="button" className="btn link sm" onClick={() => setProxyJump("")}>清除</button>
                      </div>
                    )}
                  </>
                )}
              </div>
              <div className="field">
                <label>代理服务器</label>
                <select value={proxyId} onChange={(e) => setProxyId(e.target.value)} disabled={proxyFromConfig}>
                  <option value="">默认{defaultProxy ? `（当前：${defaultProxy.name}）` : "（当前没有默认代理，直连）"}</option>
                  <option value="direct">不使用代理</option>
                  {proxies.map((p) => <option key={p.id} value={p.id}>{p.name} · {p.url}</option>)}
                  {proxyId && proxyId !== "direct" && !proxies.some((p) => p.id === proxyId) && <option value={proxyId}>{proxyId}（已删除）</option>}
                </select>
                <span className="hint">
                  经 HTTP CONNECT 或 SOCKS5 代理连接{firstHopIsJump ? "第一个跳板" : "目标主机"}。
                  {proxyFromConfig ? "由 ssh_config 的 ProxyCommand 决定，不能在这里修改。" : <>代理服务器在 <Link to="/settings" onClick={onClose}>设置</Link> 页统一管理；选「默认」时跟随那里的默认代理。</>}
                </span>
              </div>
              {(auth === "password" || keySource === "paste" || synced) && (
                <div className="field">
                  <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={save} onChange={(e) => setSave(e.target.checked)} /> 加密保存凭据在本服务内</label>
                  <span className="hint">不保存时每次新建会话都需要重新输入。凭据永远不会通过 API 返回，也不会交给 Agent。</span>
                </div>
              )}
              {conn?.has_credential && (
                <div className="field"><label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={clearCred} onChange={(e) => setClearCred(e.target.checked)} /> 删除已保存的凭据</label></div>
              )}
            </>
          )}
          <div className="form-section">
            <h3>命令策略</h3>
            <span className="hint">Agent 在这个连接的会话里提交命令时使用。危险类别和规则文件默认跟随全局，可以在「命令策略」页为这个连接单独配置。</span>
          </div>
          <ConnectionPolicyEditor value={policy.lists} onChange={policy.setLists} startDir={kind === "local" ? dir.trim() || policy.loaded?.start_dir : policy.loaded?.start_dir} />
          {policy.err && <div className="err">{policy.err}</div>}
          {err && <div className="err">{err}</div>}
        </form>
      </Modal>
      {newJump && (
        <ConnectionDialog conn={null} title="新增跳板连接" onClose={() => setNewJump(false)}
          onSaved={(c) => {
            setNewJump(false);
            loadConns();
            // Fill the first empty hop, or add one.
            setJumpIds((xs) => { const i = xs.indexOf(""); return i >= 0 ? xs.map((x, k) => (k === i ? c.id : x)) : [...xs, c.id]; });
          }} />
      )}
      {browsing && <KeyBrowserDialog title={browsing === "path" ? "选择私钥文件路径" : "从本机选择私钥并导入"} onPick={onBrowsePick} onClose={() => setBrowsing(null)} />}
    </>
  );
}
