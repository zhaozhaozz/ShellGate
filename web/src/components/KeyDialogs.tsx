import { useCallback, useEffect, useState } from "react";
import { ApiError, get, post } from "../api";
import type { KeyBrowseEntry, KeyBrowseResult, KeyPair } from "../types";
import { copy, errMsg, fmtBytes, fmtTime } from "../util";
import { Badge } from "./Bits";
import { Modal } from "./Modal";
import { useToast } from "./Toast";

export const KEY_SOURCE_LABEL: Record<KeyPair["source"], string> = { generated: "生成", file: "本机文件", pasted: "粘贴" };
export const basename = (p: string) => p.split("/").filter(Boolean).pop() ?? p;

// PublicKeyPanel shows the authorized_keys line of a key with a copy button.
// Accepts a full KeyPair or just a public key string (from a browsed file).
export function PublicKeyPanel({ k, compact }: { k: { public_key: string; fingerprint?: string; type?: string }; compact?: boolean }) {
  const toast = useToast();
  if (!k.public_key) return null;
  return (
    <div className="field" style={{ marginBottom: compact ? 8 : 14 }}>
      {!compact && <label>公钥{k.type ? ` · ${k.type}` : ""}{k.fingerprint ? <span className="note mono" style={{ fontWeight: 400, marginLeft: 8 }}>{k.fingerprint}</span> : null}</label>}
      <pre className="pubkey">{k.public_key}</pre>
      <div className="inline">
        <button type="button" className="btn sm" onClick={async () => toast((await copy(k.public_key)) ? "公钥已复制" : "复制失败", "ok")}>复制公钥</button>
        <span className="hint">加入目标服务器 ~/.ssh/authorized_keys 即可用该密钥登录。</span>
      </div>
    </div>
  );
}

// GenerateKeyDialog creates a key pair on the server and shows its public key.
export function GenerateKeyDialog({ onClose, onCreated }: { onClose: () => void; onCreated: (k: KeyPair) => void }) {
  const [name, setName] = useState("");
  const [type, setType] = useState<"ed25519" | "rsa">("ed25519");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");
  const [created, setCreated] = useState<KeyPair | null>(null);
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    try { const k = await post<KeyPair>("/api/keys/generate", { name: name.trim(), type }); setCreated(k); onCreated(k); }
    catch (x) { setErr(errMsg(x)); } finally { setBusy(false); }
  };
  if (created) {
    return (
      <Modal title={`已生成密钥对：${created.name}`} onClose={onClose} foot={<button className="btn primary" onClick={onClose}>完成</button>}>
        <PublicKeyPanel k={created} />
      </Modal>
    );
  }
  return (
    <Modal title="生成密钥对" onClose={onClose} foot={<>
      <button className="btn" onClick={onClose}>取消</button>
      <button className="btn primary" type="submit" form="gen-key-form" disabled={busy || !name.trim()}>{busy ? "生成中…" : "生成"}</button>
    </>}>
      <form id="gen-key-form" onSubmit={submit}>
        <div className="field"><label>名称</label><input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如 deploy-key" autoFocus /></div>
        <div className="field">
          <label>类型</label>
          <div className="choice">
            <label><input type="radio" checked={type === "ed25519"} onChange={() => setType("ed25519")} />ed25519</label>
            <label><input type="radio" checked={type === "rsa"} onChange={() => setType("rsa")} />rsa (4096)</label>
          </div>
          <span className="hint">私钥加密保存在本服务内，永不通过 API 返回；生成后请把公钥加入目标服务器。</span>
        </div>
        {err && <div className="err">{err}</div>}
      </form>
    </Modal>
  );
}

// KeyBrowserDialog is a small file browser over the ShellGate host's
// filesystem (GET /api/keys/browse), used to pick a private key file.
export function KeyBrowserDialog({ title, onPick, onClose }: { title?: string; onPick: (e: KeyBrowseEntry) => void; onClose: () => void }) {
  const [res, setRes] = useState<KeyBrowseResult | null>(null);
  const [path, setPath] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);
  const load = useCallback(async (dir?: string) => {
    setBusy(true); setErr("");
    try {
      const r = await get<KeyBrowseResult>(`/api/keys/browse${dir ? `?dir=${encodeURIComponent(dir)}` : ""}`);
      setRes(r); setPath(r.dir);
    } catch (e) { setErr(errMsg(e)); } finally { setBusy(false); }
  }, []);
  useEffect(() => { load(); }, [load]);
  return (
    <Modal title={title ?? "从本机选择私钥"} onClose={onClose} foot={<button className="btn" onClick={onClose}>取消</button>}>
      <div className="field">
        <div className="inline">
          <button type="button" className="btn sm" onClick={() => res?.parent && load(res.parent)} disabled={!res?.parent || busy}>上级目录</button>
          <input type="text" value={path} onChange={(e) => setPath(e.target.value)} onKeyDown={(e) => { if (e.key === "Enter") { e.preventDefault(); load(path.trim()); } }} className="mono" />
          <button type="button" className="btn sm" onClick={() => load(path.trim())} disabled={busy}>前往</button>
        </div>
        <span className="hint">当前目录：<span className="mono">{res?.dir ?? "…"}</span>（ShellGate 所在主机）。点击目录进入，点击文件选择；标为「私钥」的文件可直接使用。</span>
      </div>
      {err && <div className="err">{err}</div>}
      <div className="browser">
        {res && res.entries.length === 0 && <div className="row dim"><span className="n">（空目录）</span></div>}
        {res?.entries.map((e) => (
          <div key={e.path} className={`row${!e.is_dir && !e.is_key ? " dim" : ""}`} onClick={() => (e.is_dir ? load(e.path) : onPick(e))} title={e.path}>
            <span style={{ width: 16, textAlign: "center", flex: "none" }}>{e.is_dir ? "▸" : e.is_key ? "🔑" : "·"}</span>
            <span className="n">{e.name}{e.is_dir ? "/" : ""}</span>
            {e.is_key && <Badge tone="teal">私钥</Badge>}
            {e.encrypted && <Badge tone="grey">加密</Badge>}
            {!e.is_dir && <span className="meta">{fmtBytes(e.size)} · {fmtTime(e.modified)}</span>}
          </div>
        ))}
      </div>
    </Modal>
  );
}

// ImportKeyDialog registers an existing private key: either a file on the
// ShellGate host (picked with the browser) or pasted PEM text.
export function ImportKeyDialog({ initialMode, onClose, onImported }: { initialMode?: "file" | "paste"; onClose: () => void; onImported: (k: KeyPair) => void }) {
  const [mode, setMode] = useState<"file" | "paste">(initialMode ?? "file");
  const [browsing, setBrowsing] = useState(initialMode !== "paste");
  const [entry, setEntry] = useState<KeyBrowseEntry | null>(null);
  const [name, setName] = useState("");
  const [pem, setPem] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [needPass, setNeedPass] = useState(false);
  const [savePass, setSavePass] = useState(true);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState("");

  const pick = (e: KeyBrowseEntry) => {
    setEntry(e); setBrowsing(false);
    if (!name.trim()) setName(basename(e.name));
    setNeedPass(e.encrypted);
  };
  const submit = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true); setErr("");
    const body: Record<string, unknown> = { name: name.trim(), save_passphrase: savePass };
    if (mode === "file") body.path = entry?.path; else body.private_key = pem;
    if (passphrase) body.passphrase = passphrase;
    try { onImported(await post<KeyPair>("/api/keys/import", body)); }
    catch (x) {
      // An encrypted key without its passphrase: ask for it instead of closing.
      if (x instanceof ApiError && x.code === "passphrase_required") { setNeedPass(true); setErr("该私钥已加密，请输入口令。"); }
      else setErr(errMsg(x));
    } finally { setBusy(false); }
  };
  const canSubmit = !!name.trim() && (mode === "file" ? !!entry : !!pem.trim()) && (!needPass || !!passphrase || mode === "paste");
  return (
    <>
      <Modal title="导入私钥" onClose={onClose} foot={<>
        <button className="btn" onClick={onClose}>取消</button>
        <button className="btn primary" type="submit" form="import-key-form" disabled={busy || !canSubmit}>{busy ? "导入中…" : "导入"}</button>
      </>}>
        <form id="import-key-form" onSubmit={submit}>
          <div className="field">
            <label>来源</label>
            <div className="choice">
              <label><input type="radio" checked={mode === "file"} onChange={() => setMode("file")} />本机文件</label>
              <label><input type="radio" checked={mode === "paste"} onChange={() => setMode("paste")} />粘贴 PEM</label>
            </div>
          </div>
          {mode === "file" ? (
            <div className="field">
              <label>私钥文件</label>
              <div className="inline">
                <input type="text" value={entry?.path ?? ""} readOnly placeholder="尚未选择" className="mono" />
                <button type="button" className="btn sm" onClick={() => setBrowsing(true)}>浏览…</button>
              </div>
              {entry && !entry.is_key && <span className="hint" style={{ color: "var(--amber)" }}>该文件看起来不是 PEM 私钥，导入可能失败。</span>}
              {entry?.public_key && <PublicKeyPanel k={{ public_key: entry.public_key }} compact />}
            </div>
          ) : (
            <div className="field"><label>私钥（PEM）</label><textarea value={pem} onChange={(e) => setPem(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" style={{ minHeight: 140 }} /></div>
          )}
          <div className="field"><label>名称</label><input type="text" value={name} onChange={(e) => setName(e.target.value)} placeholder="例如 work-laptop" /></div>
          {(needPass || mode === "paste") && (
            <div className="field">
              <label>私钥口令{mode === "paste" && !needPass ? "（可选）" : ""}</label>
              <input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} autoComplete="new-password" />
              <label className="inline" style={{ fontWeight: 600 }}><input type="checkbox" checked={savePass} onChange={(e) => setSavePass(e.target.checked)} /> 保存口令</label>
              <span className="hint">不保存时，每次连接都会在浏览器里询问口令。</span>
            </div>
          )}
          {err && <div className="err">{err}</div>}
        </form>
      </Modal>
      {browsing && <KeyBrowserDialog onPick={pick} onClose={() => setBrowsing(false)} />}
    </>
  );
}
