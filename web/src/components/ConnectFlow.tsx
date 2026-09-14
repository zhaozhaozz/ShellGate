import { useEffect, useRef, useState } from "react";
import { post } from "../api";
import type { Challenge, ConnectResult, Credential, Session } from "../types";
import { errMsg } from "../util";
import { Modal } from "./Modal";

export interface ConnectFlowProps {
  title: string;
  // Which credential to collect before the first request (null = none needed).
  askCredential: "password" | "key" | null;
  // Performs the first request (POST .../sessions or .../reconnect) with the collected credential.
  begin: (cred?: Credential) => Promise<ConnectResult>;
  onDone: (s: Session) => void;
  onCancel: () => void;
}

// ConnectFlow drives the in-app authentication loop: optionally collect the
// SSH credential in the trusted UI, send the connect request, then answer
// every challenge the server raises (host key confirmation, keyboard-
// interactive prompts such as MFA) until a session is returned or it fails.
export function ConnectFlow({ title, askCredential, begin, onDone, onCancel }: ConnectFlowProps) {
  const [step, setStep] = useState<"credential" | "working" | "challenge" | "error">(askCredential ? "credential" : "working");
  const [challenge, setChallenge] = useState<Challenge | null>(null);
  const [err, setErr] = useState("");
  const [password, setPassword] = useState("");
  const [privateKey, setPrivateKey] = useState("");
  const [passphrase, setPassphrase] = useState("");
  const [answers, setAnswers] = useState<string[]>([]);
  const started = useRef(false);

  const handle = (p: Promise<ConnectResult>) => {
    setStep("working");
    p.then((r) => {
      if (r.session) { onDone(r.session); return; }
      // The server answers "pending" when the connect is still in progress
      // after its long-poll window; keep waiting on the same attempt.
      if (r.pending && r.attempt_id) { handle(post<ConnectResult>(`/api/connect-attempts/${encodeURIComponent(r.attempt_id)}`, {})); return; }
      if (r.challenge) {
        setChallenge(r.challenge);
        setAnswers(r.challenge.type === "prompt" ? r.challenge.prompts.map(() => "") : []);
        setStep("challenge");
        return;
      }
      setErr("服务端返回了未知结果"); setStep("error");
    }).catch((e) => { setErr(errMsg(e)); setStep("error"); });
  };

  useEffect(() => {
    if (askCredential || started.current) return;
    started.current = true;
    handle(begin());
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const submitCredential = (e: React.FormEvent) => {
    e.preventDefault();
    const cred: Credential = askCredential === "password" ? { password } : { private_key: privateKey, passphrase: passphrase || undefined };
    handle(begin(cred));
  };
  const answer = (body: unknown) => {
    if (!challenge) return;
    handle(post<ConnectResult>(`/api/connect-attempts/${encodeURIComponent(challenge.attempt_id)}`, body));
  };
  const cancelAttempt = () => {
    if (challenge) post(`/api/connect-attempts/${encodeURIComponent(challenge.attempt_id)}`, { cancel: true }).catch(() => {});
    onCancel();
  };

  if (step === "credential") {
    return (
      <Modal title={title} onClose={onCancel}>
        <form onSubmit={submitCredential}>
          <p className="note">凭据只在本服务内用于建立连接，不会交给 Agent。</p>
          {askCredential === "password" ? (
            <div className="field"><label>SSH 密码</label><input type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoFocus /></div>
          ) : (
            <>
              <div className="field"><label>私钥（PEM）</label><textarea value={privateKey} onChange={(e) => setPrivateKey(e.target.value)} placeholder="-----BEGIN OPENSSH PRIVATE KEY-----" /></div>
              <div className="field"><label>私钥口令（可选）</label><input type="password" value={passphrase} onChange={(e) => setPassphrase(e.target.value)} /></div>
            </>
          )}
          <div className="modal-foot" style={{ padding: "8px 0 0" }}>
            <button type="button" className="btn" onClick={onCancel}>取消</button>
            <button type="submit" className="btn primary" disabled={askCredential === "password" ? !password : !privateKey}>连接</button>
          </div>
        </form>
      </Modal>
    );
  }
  if (step === "working") {
    return <Modal title={title} onClose={cancelAttempt}><div className="empty">正在连接…</div></Modal>;
  }
  if (step === "error") {
    return (
      <Modal title={title} onClose={onCancel} foot={<button className="btn" onClick={onCancel}>关闭</button>}>
        <div className="err">{err}</div>
      </Modal>
    );
  }
  if (challenge?.type === "hostkey") {
    return (
      <Modal title="确认主机身份" onClose={cancelAttempt} foot={<>
        <button className="btn" onClick={cancelAttempt}>取消</button>
        <button className={`btn ${challenge.changed ? "danger" : "primary"}`} onClick={() => answer({ accept_hostkey: true })}>{challenge.changed ? "我确认主机密钥已更换，接受" : "接受并继续"}</button>
      </>}>
        {challenge.changed && <div className="err">警告：{challenge.host} 的主机密钥与之前记录的不同。这可能意味着中间人攻击或主机已重装。除非你确定原因，否则不要接受。</div>}
        {!challenge.changed && <p>首次连接 <span className="mono">{challenge.host}</span>，请核对主机指纹。</p>}
        <dl className="kv">
          <dt>主机</dt><dd className="mono">{challenge.host}</dd>
          <dt>密钥类型</dt><dd className="mono">{challenge.key_type}</dd>
          <dt>指纹</dt><dd className="mono">{challenge.fingerprint}</dd>
        </dl>
      </Modal>
    );
  }
  if (challenge?.type === "prompt") {
    return (
      <Modal title="需要补充认证信息" onClose={cancelAttempt}>
        <form onSubmit={(e) => { e.preventDefault(); answer({ answers }); }}>
          {challenge.instruction && <p className="note" style={{ whiteSpace: "pre-wrap" }}>{challenge.instruction}</p>}
          {challenge.prompts.map((p, i) => (
            <div className="field" key={i}>
              <label>{p.text || `输入 ${i + 1}`}</label>
              <input type={p.echo ? "text" : "password"} value={answers[i] ?? ""} autoFocus={i === 0} onChange={(e) => setAnswers((xs) => xs.map((x, j) => (j === i ? e.target.value : x)))} />
            </div>
          ))}
          {challenge.prompts.length === 0 && <p className="note">服务端要求确认，无需输入。</p>}
          <div className="modal-foot" style={{ padding: "8px 0 0" }}>
            <button type="button" className="btn" onClick={cancelAttempt}>取消</button>
            <button type="submit" className="btn primary">提交</button>
          </div>
        </form>
      </Modal>
    );
  }
  return null;
}

// credentialNeeded says which credential the UI must collect before opening a
// session on a connection: none for local shells, when one is saved, or when
// the connection references an identity file the server reads itself.
export function credentialNeeded(kind: string, authMethod: string | undefined, hasCredential: boolean, identityFile?: string, keyId?: string): "password" | "key" | null {
  if (kind !== "ssh" || hasCredential || identityFile || keyId) return null;
  return authMethod === "key" ? "key" : "password";
}
